#!/usr/bin/env bash
# Shared helpers for test/lab/relay.sh (P2-06 unit U7, AB-09, AB-10, AB-21).
# Sourced after test/lab/lib/common.sh; defines no top-level traps or state.

# relay_validate_output_dir matches test/lab/overlay/run.sh (ADR-044, ADR-059):
# the socket parent and any existing agent-* directory must be root-owned
# directories without group/other write bits.
relay_validate_output_dir() {
  python3 - "$1" 2>/dev/null <<'PY' || lab_die "unsafe output directory: socket directory and parent must be root-owned directories without group/other write (ADR-044, ADR-059)"
import os
import stat
import sys

try:
    output = os.path.realpath(sys.argv[1])
    for path in [output] + [os.path.join(output, "agent-" + node) for node in "abc"]:
        try:
            st = os.stat(path, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid != 0
                or st.st_mode & 0o022):
            sys.exit(1)
except (OSError, ValueError):
    sys.exit(1)
PY
}

# relay_valid_bin_dir checks that all four binaries exist as regular executable
# files inside an absolute directory path.
relay_valid_bin_dir() {
  local dir=$1 name
  [[ "$dir" == /* && -d "$dir" && ! -L "$dir" ]] || lab_die "ZHLAB_BIN_DIR must be an existing absolute directory"
  for name in zedhub-controller zedhubd zedhub zedhub-relay; do
    [[ -f "$dir/$name" && ! -L "$dir/$name" && -x "$dir/$name" ]] || lab_die "missing executable binary in ZHLAB_BIN_DIR: $name"
  done
}

# relay_record prints and saves one step outcome without identifiers or secrets (AB-21).
relay_record() {
  local step=$1 status=$2 reason=$3
  local line="${ZHLAB_RESULT_PREFIX:-relay}_${step}=${status} (${reason})"
  printf '%s\n' "$line" | tee -a "$OUTPUT_DIR/result.txt"
  if [[ "$status" == "FAIL" ]]; then
    STEP_FAILURES=$((STEP_FAILURES + 1))
  fi
}

# relay_now_ms prints a monotonic millisecond timestamp for elapsed measurements.
relay_now_ms() {
  python3 -c 'import time; print(int(time.monotonic() * 1000))'
}

# relay_iface_bytes prints "rx<TAB>tx" byte counts for one interface inside ns.
relay_iface_bytes() {
  local ns=$1 iface=$2
  lab_ns_exec "$ns" awk '
    NR == 1 { rx = $1 }
    NR == 2 { tx = $1 }
    END { printf "%d\t%d\n", rx+0, tx+0 }
  ' "/sys/class/net/$iface/statistics/rx_bytes" "/sys/class/net/$iface/statistics/tx_bytes"
}

# relay_tcp_established prints the count of established TCP sockets inside ns.
relay_tcp_established() {
  local ns=$1 out count
  out=$(lab_ns_exec "$ns" ss -Htn state established 2>/dev/null) || return 1
  count=$(printf '%s\n' "$out" | awk 'NF > 0 { n++ } END { print n+0 }')
  printf '%s\n' "$count"
}

# relay_metric prints one value of a metrics listener inside ns. It fails when
# the listener does not answer or has no such series.
relay_metric() {
  local ns=$1 address=$2 series=$3
  lab_ns_exec "$ns" curl -s --max-time 3 "http://$address/metrics" |
    awk -v want="$series" '$1 == want { printf "%.0f\n", $2; found = 1 } END { exit !found }'
}

# relay_make_ca creates a throw-away ECDSA P-256 lab CA with mode 0600 files.
# Keys stay inside the caller's trap-owned fixture directory (AB-21).
relay_make_ca() {
  local ca_cert=$1 ca_key=$2 ext_file=$3
  (
    umask 077
    cat > "$ext_file" <<'EOF'
[req]
distinguished_name = dn
prompt = no
x509_extensions = v3_ca
[dn]
CN = zhlab-ca
[v3_ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
EOF
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$ca_key" >/dev/null 2>&1
    openssl req -new -x509 -sha256 -days 1 -subj "/CN=zhlab-ca" \
      -key "$ca_key" -out "$ca_cert" -config "$ext_file" >/dev/null 2>&1
    chmod 600 -- "$ca_cert" "$ca_key"
  )
}

# relay_issue_leaf_cert issues a non-CA TLS server leaf cert signed by the lab CA.
# internal/relay/certfile rejects CA=TRUE and KeyUsageCertSign (P2-05 §13.1).
relay_issue_leaf_cert() {
  local ca_cert=$1 ca_key=$2 ca_srl=$3 cert_out=$4 key_out=$5 ip=$6 dns=$7 csr ext
  csr="${cert_out}.csr"
  ext="${cert_out}.ext"
  (
    umask 077
    cat > "$ext" <<EOF
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = IP:${ip},DNS:${dns}
EOF
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$key_out" >/dev/null 2>&1
    openssl req -new -sha256 -subj "/CN=${dns}" -key "$key_out" -out "$csr" >/dev/null 2>&1
    openssl x509 -req -sha256 -days "${ZHLAB_CERT_DAYS:-1}" -in "$csr" \
      -CA "$ca_cert" -CAkey "$ca_key" -CAserial "$ca_srl" -CAcreateserial \
      -extfile "$ext" -out "$cert_out" >/dev/null 2>&1
    rm -f -- "$csr" "$ext"
    chmod 600 -- "$cert_out" "$key_out"
  )
}

# relay_write_init_config writes the minimal mode-0600 JSON needed for --print-identity.
relay_write_init_config() {
  local path=$1 stun_addr=$2 id_dir=$3
  (
    umask 077
    mkdir -m 0700 -p -- "$id_dir"
    printf '{"stunListen":["%s"],"identityDir":"%s"}\n' "$stun_addr" "$id_dir" > "$path"
    chmod 600 -- "$path"
  )
}

# relay_write_config writes the full strict mode-0600 zedhub-relay JSON config
# (internal/relay/config/load_linux.go).
relay_write_config() {
  local path=$1 stun_addr=$2 id_dir=$3 relay_id=$4 ctrl_id=$5 ctrl_url=$6 ca_file=$7 listen_addr=$8 cert_file=$9 key_file=${10} metrics=${11:-}
  (
    umask 077
    printf '{%s"stunListen":["%s"],"identityDir":"%s","relayId":"%s","controllerId":"%s","controllerUrl":"%s","caFile":"%s","relay":{"listen":["%s"],"tlsCertFile":"%s","tlsKeyFile":"%s"}}\n' \
      "${metrics:+\"metricsListen\":\"$metrics\",}" "$stun_addr" "$id_dir" "$relay_id" "$ctrl_id" "$ctrl_url" "$ca_file" "$listen_addr" "$cert_file" "$key_file" > "$path"
    chmod 600 -- "$path"
  )
}

# relay_write_agent_config writes the strict mode-0600 zedhubd JSON config with
# relayCAFile set so agents verify the throw-away lab CA (ADR-177).
relay_write_agent_config() {
  local path=$1 ctrl_url=$2 ctrl_id=$3 ca_file=$4 relay_ca_file=$5 state_dir=$6 listen_port=$7 ifname=$8
  (
    umask 077
    mkdir -m 0700 -p -- "$state_dir"
    printf '{"controllerURL":"%s","controllerID":"%s","caFile":"%s","relayCAFile":"%s","stateDir":"%s","listenPort":%s,"interfaceName":"%s"}\n' \
      "$ctrl_url" "$ctrl_id" "$ca_file" "$relay_ca_file" "$state_dir" "$listen_port" "$ifname" > "$path"
    chmod 600 -- "$path"
  )
}

# relay_setup_symmetric_nat installs a destination-keyed symmetric NAT with TCP
# SNAT/forward so control and TCP/TLS relay traffic pass while UDP stays NATed.
relay_setup_symmetric_nat() {
  local label=$1 nat_ns=$2 member_ns=$3 svc_ns=$4
  local m_if=$5 n_in_if=$6 n_ext_if=$7 s_if=$8
  local member_ip=$9 member_net=${10} member_gw=${11}
  local public_ip=${12} service_ip=${13}
  local table="zhlab-${RUN_ID}-${label}"

  new_veth_pair "$m_if" "$n_in_if" "$member_ns" "$nat_ns"
  new_veth_pair "$n_ext_if" "$s_if" "$nat_ns" "$svc_ns"
  lab_ns_exec "$member_ns" ip addr add "$member_ip/24" dev "$m_if"
  lab_ns_exec "$member_ns" ip route add default via "$member_gw" dev "$m_if"
  lab_ns_exec "$nat_ns" ip addr add "$member_gw/24" dev "$n_in_if"
  lab_ns_exec "$nat_ns" ip addr add "$public_ip/24" dev "$n_ext_if"
  lab_ns_exec "$nat_ns" ip route add "198.18.0.0/16" via "$service_ip" dev "$n_ext_if"
  lab_ns_exec "$nat_ns" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null
  lab_ns_exec "$svc_ns" ip addr add "$service_ip/24" dev "$s_if"

  # Distinct SNAT ports per STUN/peer target mimic symmetric NAT mapping.
  lab_ns_exec "$nat_ns" nft -f - <<EOF
table ip ${table} {
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    oifname "${n_ext_if}" ip saddr ${member_net} ip daddr 198.18.31.2 udp dport 3478 snat to ${public_ip}:42001
    oifname "${n_ext_if}" ip saddr ${member_net} ip daddr 198.18.32.2 udp dport 3478 snat to ${public_ip}:42002
    oifname "${n_ext_if}" ip saddr ${member_net} meta l4proto { tcp, udp } snat to ${public_ip}
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    iifname "${n_in_if}" oifname "${n_ext_if}" ip saddr ${member_net} meta l4proto { tcp, udp } accept
    ct state established,related accept
    counter drop
  }
}
EOF
}

# relay_stop_pid sends SIGTERM, polls up to timeout_s, then SIGKILL if still alive.
relay_stop_pid() {
  local pid=$1 timeout_s=${2:-10} max_iter attempt rc=0
  [[ -n "$pid" ]] || return 0
  if ! kill -0 "$pid" 2>/dev/null; then
    wait "$pid" 2>/dev/null || true
    return 0
  fi
  max_iter=$((timeout_s * 20))
  kill -TERM "$pid" 2>/dev/null || true
  for ((attempt=0; attempt<max_iter; attempt++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" || rc=$?
      return "$rc"
    fi
    sleep 0.05
  done
  kill -KILL "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  return 1
}

# relay_wait_for_log polls log_path for a literal substring after start_line.
relay_wait_for_log() {
  local log_path=$1 pid=$2 start_line=$3 needle=$4 timeout_s=${5:-15} label=$6
  local deadline=$((SECONDS + timeout_s))
  while ((SECONDS < deadline)); do
    if [[ -f "$log_path" ]] && awk -v n="$start_line" -v pat="$needle" 'NR > n && index($0, pat) > 0 {found=1; exit} END {exit !found}' "$log_path"; then
      return 0
    fi
    kill -0 "$pid" 2>/dev/null || { lab_die "$label exited before readiness"; return 1; }
    sleep 0.05
  done
  lab_die "$label readiness timed out"
  return 1
}

# relay_wait_for_socket polls for a Unix domain socket while verifying pid lives.
relay_wait_for_socket() {
  local sock_path=$1 pid=$2 timeout_s=${3:-10} label=$4
  local deadline=$((SECONDS + timeout_s))
  while ((SECONDS < deadline)); do
    if [[ -S "$sock_path" ]]; then
      return 0
    fi
    kill -0 "$pid" 2>/dev/null || { lab_die "$label exited before opening socket"; return 1; }
    sleep 0.05
  done
  lab_die "$label socket readiness timed out"
  return 1
}

# relay_wait_for_status polls zedhub status --json until needle matches.
relay_wait_for_status() {
  local ns=$1 sock=$2 pid=$3 out=$4 mode=$5 needle=$6 timeout_s=${7:-20} label=$8
  local deadline=$((SECONDS + timeout_s)) rc json
  while ((SECONDS < deadline)); do
    kill -0 "$pid" 2>/dev/null || { lab_die "$label daemon exited"; return 1; }
    rc=0
    json=$(lab_ns_exec "$ns" "$BIN_DIR/zedhub" status --socket "$sock" --timeout 2s --json 2>&1) || rc=$?
    printf '%s\n' "$json" > "$out"
    if [[ $rc -eq 0 ]]; then
      if [[ "$mode" == "present" ]] && grep -Fq -- "$needle" "$out"; then
        return 0
      fi
      if [[ "$mode" == "absent" ]] && lab_grep_absent -Fq -- "$needle" "$out"; then
        return 0
      fi
    fi
    sleep 0.2
  done
  lab_die "$label status wait timed out"
  return 1
}

# relay_start_capture starts tcpdump in ns on iface and waits until the pcap
# header is written so short tests never miss early packets.
relay_start_capture() {
  local ns=$1 iface=$2 pcap=$3 log=$4 pid deadline
  lab_ns_spawn "$ns" tcpdump -n -U -s 0 -i "$iface" -w "$pcap" >"$log" 2>&1 &
  pid=$!
  CAPTURE_PIDS+=("$pid")
  LAST_CAPTURE_PID=$pid
  deadline=$((SECONDS + 5))
  while ((SECONDS < deadline)); do
    kill -0 "$pid" 2>/dev/null || { lab_die "tcpdump exited before capture started on $iface"; return 1; }
    if [[ -f "$pcap" ]] && [[ $(wc -c < "$pcap") -ge 24 ]]; then
      return 0
    fi
    sleep 0.05
  done
  lab_die "tcpdump readiness timed out on $iface"
  return 1
}

# relay_stop_capture stops one tcpdump process cleanly so buffered packets flush.
relay_stop_capture() {
  local pid=$1
  [[ -n "$pid" ]] || return 0
  relay_stop_pid "$pid" 5 || true
}

# relay_scan_pcap_canary fails if any pcap is missing/empty (when require_packets=1)
# or contains the ASCII/hex canary payload sent inside the ping (P2-06 U7).
relay_scan_pcap_canary() {
  python3 - "$@" <<'PY'
import struct
import sys

canary_ascii = sys.argv[1].encode("ascii")
canary_prefix = sys.argv[2].encode("ascii")
canary_hex = sys.argv[3].encode("ascii")
pcaps = sys.argv[4:]

def count_packets(data: bytes) -> int:
    if len(data) < 24:
        return -1
    magic = data[:4]
    if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    else:
        return -1
    pos = 24
    count = 0
    while pos + 16 <= len(data):
        incl_len = struct.unpack(endian + "I", data[pos + 8 : pos + 12])[0]
        pos += 16
        if pos + incl_len > len(data):
            break
        pos += incl_len
        count += 1
    return count

total_packets = 0
leaks = 0
for path in pcaps:
    with open(path, "rb") as f:
        data = f.read()
    pkts = count_packets(data)
    if pkts < 0:
        print(f"invalid_pcap={path}")
        sys.exit(2)
    total_packets += pkts
    lower = data.lower()
    if (canary_ascii in data or canary_prefix in data
            or canary_ascii.lower() in lower or canary_hex.lower() in lower):
        leaks += 1
        print(f"canary_leak_detected packets={pkts}")
if total_packets == 0:
    print("empty_captures")
    sys.exit(3)
if leaks > 0:
    sys.exit(1)
print(f"clean packets={total_packets}")
PY
}

# relay_check_uplink_no_peer_or_wg parses classic libpcap files and rejects any
# IPv4 packet between A and B or any WireGuard packet (types 1..4) to any IP
# (P2-06 U7, FR-22, AB-10).
relay_check_uplink_no_peer_or_wg() {
  python3 - "$@" <<'PY'
import ipaddress
import struct
import sys

peer_ips = set(sys.argv[1].split(","))
pcap_paths = sys.argv[2:]

def iter_pcap(data: bytes):
    if len(data) < 24:
        raise ValueError("short pcap")
    magic = data[:4]
    if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    else:
        raise ValueError("bad pcap magic")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    pos = 24
    while pos + 16 <= len(data):
        incl_len = struct.unpack(endian + "I", data[pos + 8 : pos + 12])[0]
        pos += 16
        if pos + incl_len > len(data):
            break
        yield linktype, data[pos : pos + incl_len]
        pos += incl_len

def parse_ipv4(linktype: int, frame: bytes):
    if linktype == 1:  # DLT_EN10MB
        if len(frame) < 14:
            return None
        eth_type = struct.unpack("!H", frame[12:14])[0]
        off = 14
        if eth_type == 0x8100 and len(frame) >= 18:
            eth_type = struct.unpack("!H", frame[16:18])[0]
            off = 18
        if eth_type != 0x0800:
            return None
        return frame[off:]
    if linktype == 113:  # DLT_LINUX_SLL
        if len(frame) < 16 or struct.unpack("!H", frame[14:16])[0] != 0x0800:
            return None
        return frame[16:]
    if linktype == 276:  # DLT_LINUX_SLL2
        if len(frame) < 20 or struct.unpack("!H", frame[0:2])[0] != 0x0800:
            return None
        return frame[20:]
    return None

def looks_like_wg(udp_payload: bytes) -> bool:
    if len(udp_payload) < 32:
        return False
    msg_type = struct.unpack("<I", udp_payload[:4])[0]
    if msg_type == 1 and len(udp_payload) == 148:
        return True
    if msg_type == 2 and len(udp_payload) == 92:
        return True
    if msg_type == 3 and len(udp_payload) == 64:
        return True
    if msg_type == 4 and len(udp_payload) >= 32 and (len(udp_payload) % 16) == 0:
        return True
    return False

peer_hits = 0
wg_hits = 0
total_ipv4 = 0
for path in pcap_paths:
    with open(path, "rb") as f:
        data = f.read()
    for linktype, frame in iter_pcap(data):
        ip = parse_ipv4(linktype, frame)
        if ip is None or len(ip) < 20:
            continue
        ihl = (ip[0] & 0x0F) * 4
        if ihl < 20 or len(ip) < ihl:
            continue
        total_ipv4 += 1
        proto = ip[9]
        src = str(ipaddress.IPv4Address(ip[12:16]))
        dst = str(ipaddress.IPv4Address(ip[16:20]))
        if src in peer_ips or dst in peer_ips:
            peer_hits += 1
        if proto == 17 and len(ip) >= ihl + 8:
            payload = ip[ihl + 8 :]
            if looks_like_wg(payload):
                wg_hits += 1

if peer_hits > 0 or wg_hits > 0:
    print(f"violation peer_hits={peer_hits} wg_hits={wg_hits} ipv4={total_ipv4}")
    sys.exit(1)
print(f"clean peer_hits=0 wg_hits=0 ipv4={total_ipv4}")
PY
}

# relay_assert_no_secrets scans saved output files for accidental secret leaks (AB-21).
relay_assert_no_secrets() {
  local f
  for f in "$OUTPUT_DIR"/*.log "$OUTPUT_DIR"/*.json "$OUTPUT_DIR"/*.txt "$OUTPUT_DIR"/*/*.log "$OUTPUT_DIR"/*/*.json; do
    [[ -f "$f" ]] || continue
    if ! lab_grep_absent -Eq 'zhpa_|BEGIN [A-Z ]*PRIVATE KEY' "$f"; then
      lab_die "secret pattern detected in lab evidence"
      return 1
    fi
  done
}
