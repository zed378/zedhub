#!/usr/bin/env bash
# Shared helpers for test/lab/candidates.sh (P2-03 §21.2, AB-07, AB-12, AB-21).
# Sourced after test/lab/lib/common.sh and test/lab/lib/relay.sh; defines no
# top-level traps or state.

# cand_validate_output_dir checks the output directory and any existing agents
# subdirectory satisfy root ownership without group/other write (ADR-044, ADR-059).
cand_validate_output_dir() {
  relay_validate_output_dir "$1"
  python3 - "$1" 2>/dev/null <<'PY' || lab_die "unsafe output directory: agents directory must be root-owned without group/other write (ADR-044, ADR-059)"
import os
import stat
import sys

try:
    base = os.path.join(os.path.realpath(sys.argv[1]), "agents")
    if os.path.lexists(base):
        st = os.stat(base, follow_symlinks=False)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            sys.exit(1)
except (OSError, ValueError):
    sys.exit(1)
PY
}

# cand_record prints and saves one step outcome without identifiers or secrets (AB-21).
cand_record() {
  local step=$1 status=$2 reason=$3
  local line="candidates_${step}=${status} (${reason})"
  printf '%s\n' "$line" | tee -a "$OUTPUT_DIR/result.txt"
  if [[ "$status" == "FAIL" ]]; then
    STEP_FAILURES=$((STEP_FAILURES + 1))
  fi
}

# cand_now_epoch prints a wall-clock unix timestamp with microsecond precision
# for aligning pcap packet timestamps with test start times.
cand_now_epoch() {
  python3 -c 'import time; print(f"{time.time():.6f}")'
}

# cand_patch_run_profile_tcp adds TCP controller-TLS forwarding/SNAT to run.sh's
# existing NAT tables (indices 1..5) without altering UDP mapping or filtering.
# For symmetric (idx 4), it also inserts a distinct STUN SNAT port (42001) to
# relay1 (198.18.31.2:3478) so STUN and peer UDP ports differ.
cand_patch_run_profile_tcp() {
  local profile=$1 idx=$2 stun_ip=$3
  local short=${RUN_ID:0:5}
  local nat="zhlab-$RUN_ID-$profile-nat"
  local n_if="zhlab-n${idx}-${short}"
  local e_if="zhlab-e${idx}-${short}"
  local member_net="10.77.${idx}.0/24"
  local public_ip="198.18.${idx}.2"
  local table="zhlab-${RUN_ID}-${idx}"

  if [[ "$profile" == cgnat ]]; then
    local provider="zhlab-$RUN_ID-cgnat-provider"
    local p_if="zhlab-p${idx}-${short}"
    local q_if="zhlab-q${idx}-${short}"
    lab_ns_exec "$nat" nft -f - <<EOF
add rule ip zhlab-${RUN_ID}-cgnat-local postrouting oifname "${e_if}" ip saddr ${member_net} meta l4proto tcp snat to 172.31.${idx}.2
insert rule ip zhlab-${RUN_ID}-cgnat-local forward iifname "${n_if}" oifname "${e_if}" ip saddr ${member_net} meta l4proto tcp accept
EOF
    lab_ns_exec "$provider" nft -f - <<EOF
add rule ip zhlab-${RUN_ID}-cgnat-provider postrouting oifname "${q_if}" ip saddr 172.31.${idx}.0/24 meta l4proto tcp snat to ${public_ip}
insert rule ip zhlab-${RUN_ID}-cgnat-provider forward iifname "${p_if}" oifname "${q_if}" ip saddr 172.31.${idx}.0/24 meta l4proto tcp accept
EOF
    return 0
  fi

  if [[ "$profile" == symmetric ]]; then
    lab_ns_exec "$nat" nft -f - <<EOF
insert rule ip ${table} postrouting oifname "${e_if}" ip saddr ${member_net} ip daddr ${stun_ip} udp dport 3478 snat to ${public_ip}:42001
add rule ip ${table} postrouting oifname "${e_if}" ip saddr ${member_net} meta l4proto tcp snat to ${public_ip}
insert rule ip ${table} forward iifname "${n_if}" oifname "${e_if}" ip saddr ${member_net} meta l4proto tcp accept
EOF
    return 0
  fi

  lab_ns_exec "$nat" nft -f - <<EOF
add rule ip ${table} postrouting oifname "${e_if}" ip saddr ${member_net} meta l4proto tcp snat to ${public_ip}
insert rule ip ${table} forward iifname "${n_if}" oifname "${e_if}" ip saddr ${member_net} meta l4proto tcp accept
EOF
}

# cand_setup_extra_profile creates a member+NAT fixture matching run.sh's exact
# mapping and filtering rules for a profile, plus TCP forwarding/SNAT for the
# controller TLS stream. For symmetric, STUN to stun_ip:3478 maps to port 42001
# while peer UDP from port 40000 maps to port 41004.
cand_setup_extra_profile() {
  local label=$1 mode=$2 idx=$3
  local member_ip=$4 member_net=$5 member_gw=$6
  local public_ip=$7 service_ip=$8 stun_ip=$9
  local transit_net=${10:-} transit_gw=${11:-} transit_nat=${12:-}

  local short=${RUN_ID:0:5}
  local member="zhlab-$RUN_ID-${label}-member"
  local nat="zhlab-$RUN_ID-${label}-nat"
  local m_if="zhlab-m${idx}-${short}"
  local n_if="zhlab-n${idx}-${short}"
  local e_if="zhlab-e${idx}-${short}"
  local s_if="zhlab-s${idx}-${short}"
  local table="zhlab-${RUN_ID}-${idx}"

  new_namespace "$member"
  new_namespace "$nat"
  lab_ns_exec "$member" ip link set lo up
  lab_ns_exec "$nat" ip link set lo up
  new_veth_pair "$m_if" "$n_if" "$member" "$nat"

  if [[ "$mode" == cgnat ]]; then
    local provider="zhlab-$RUN_ID-${label}-provider"
    local p_if="zhlab-p${idx}-${short}"
    local q_if="zhlab-q${idx}-${short}"
    new_namespace "$provider"
    lab_ns_exec "$provider" ip link set lo up
    new_veth_pair "$e_if" "$p_if" "$nat" "$provider"
    new_veth_pair "$q_if" "$s_if" "$provider" "$SVC_NS"
    lab_ns_exec "$member" ip addr add "${member_ip}/24" dev "$m_if"
    lab_ns_exec "$member" ip route add default via "$member_gw" dev "$m_if"
    lab_ns_exec "$nat" ip addr add "${member_gw}/24" dev "$n_if"
    lab_ns_exec "$nat" ip addr add "${transit_nat}/24" dev "$e_if"
    lab_ns_exec "$nat" ip route add default via "$transit_gw" dev "$e_if"
    lab_ns_exec "$provider" ip addr add "${transit_gw}/24" dev "$p_if"
    lab_ns_exec "$provider" ip addr add "${public_ip}/24" dev "$q_if"
    lab_ns_exec "$provider" ip route add "198.18.0.0/16" via "$service_ip" dev "$q_if"
    lab_ns_exec "$provider" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null
    lab_ns_exec "$nat" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null
    lab_ns_exec "$SVC_NS" ip addr add "${service_ip}/24" dev "$s_if"
    # Customer NAT layer: port-restricted (exact 5-tuple), matching run.sh cgnat-local.
    lab_ns_exec "$nat" nft -f - <<EOF
table ip ${table}-local {
  chain prerouting {
    type nat hook prerouting priority -100; policy accept;
    ip daddr ${transit_nat} udp dport 40500 dnat to ${member_ip}:40000
  }
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    oifname "${e_if}" ip saddr ${member_net} udp sport 40000 snat to ${transit_nat}:40500
    oifname "${e_if}" ip saddr ${member_net} meta l4proto tcp snat to ${transit_nat}
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    iifname "${n_if}" oifname "${e_if}" ip saddr ${member_net} meta l4proto { tcp, udp } accept
    ct state established,related accept
    counter drop
  }
}
EOF
    # Provider NAT layer: restricted-cone, matching run.sh cgnat-provider.
    lab_ns_exec "$provider" nft -f - <<EOF
table ip ${table}-provider {
  set contacted_ips {
    type ipv4_addr
    flags dynamic,timeout
    timeout 60s
    size 64
  }
  chain prerouting {
    type nat hook prerouting priority -100; policy accept;
    ip daddr ${public_ip} udp dport 41000 dnat to ${transit_nat}:40500
  }
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    oifname "${q_if}" ip saddr ${transit_net} udp sport 40500 snat to ${public_ip}:41000
    oifname "${q_if}" ip saddr ${transit_net} meta l4proto tcp snat to ${public_ip}
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    iifname "${p_if}" oifname "${q_if}" ip saddr ${transit_net} ip protocol udp add @contacted_ips { ip daddr } accept
    iifname "${p_if}" oifname "${q_if}" ip saddr ${transit_net} meta l4proto tcp accept
    ct state established,related accept
    iifname "${q_if}" oifname "${p_if}" ip saddr @contacted_ips udp dport 40500 accept
    counter drop
  }
}
EOF
    return 0
  fi

  new_veth_pair "$e_if" "$s_if" "$nat" "$SVC_NS"
  lab_ns_exec "$member" ip addr add "${member_ip}/24" dev "$m_if"
  lab_ns_exec "$member" ip route add default via "$member_gw" dev "$m_if"
  lab_ns_exec "$nat" ip addr add "${member_gw}/24" dev "$n_if"
  lab_ns_exec "$nat" ip addr add "${public_ip}/24" dev "$e_if"
  lab_ns_exec "$nat" ip route add "198.18.0.0/16" via "$service_ip" dev "$e_if"
  lab_ns_exec "$nat" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null
  lab_ns_exec "$SVC_NS" ip addr add "${service_ip}/24" dev "$s_if"

  lab_ns_exec "$nat" nft -f - <<EOF
table ip ${table} {
$(if [[ "$mode" == restricted-cone ]]; then
cat <<'SET'
  set contacted_ips {
    type ipv4_addr
    flags dynamic,timeout
    timeout 60s
    size 64
  }
SET
fi)
  chain prerouting {
    type nat hook prerouting priority -100; policy accept;
    ip daddr ${public_ip} udp dport 41000 dnat to ${member_ip}:40000
    ip daddr ${public_ip} udp dport 41001 dnat to ${member_ip}:40000
    ip daddr ${public_ip} udp dport 41002 dnat to ${member_ip}:40000
$(if [[ "$mode" == symmetric ]]; then
cat <<DNAT
    ip daddr ${public_ip} udp dport 41003 dnat to ${member_ip}:40000
    ip daddr ${public_ip} udp dport 41004 dnat to ${member_ip}:40000
DNAT
fi)
  }
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
$(if [[ "$mode" == symmetric ]]; then
cat <<SNAT
    oifname "${e_if}" ip saddr ${member_net} ip daddr ${stun_ip} udp dport 3478 snat to ${public_ip}:42001
    oifname "${e_if}" ip saddr ${member_net} udp sport 40000 snat to ${public_ip}:41004
    oifname "${e_if}" ip saddr ${member_net} meta l4proto tcp snat to ${public_ip}
SNAT
else
cat <<SNAT
    oifname "${e_if}" ip saddr ${member_net} udp sport 40000 snat to ${public_ip}:41000
    oifname "${e_if}" ip saddr ${member_net} meta l4proto tcp snat to ${public_ip}
SNAT
fi)
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
$(case "$mode" in
  full-cone)
    printf '    iifname "%s" oifname "%s" ip saddr %s meta l4proto { tcp, udp } accept\n' "$n_if" "$e_if" "$member_net"
    printf '    ct state established,related accept\n'
    printf '    iifname "%s" oifname "%s" udp dport 40000 accept\n' "$e_if" "$n_if"
    ;;
  restricted-cone)
    printf '    iifname "%s" oifname "%s" ip saddr %s ip protocol udp add @contacted_ips { ip daddr } accept\n' "$n_if" "$e_if" "$member_net"
    printf '    iifname "%s" oifname "%s" ip saddr %s meta l4proto tcp accept\n' "$n_if" "$e_if" "$member_net"
    printf '    ct state established,related accept\n'
    printf '    iifname "%s" oifname "%s" ip saddr @contacted_ips udp dport 40000 accept\n' "$e_if" "$n_if"
    ;;
  port-restricted|symmetric)
    printf '    iifname "%s" oifname "%s" ip saddr %s meta l4proto { tcp, udp } accept\n' "$n_if" "$e_if" "$member_net"
    printf '    ct state established,related accept\n'
    ;;
esac)
    counter drop
  }
}
EOF
}

# cand_expected_matrix_tsv writes the expected bidirectional ZHD1 reachability
# for all 15 unordered profile pairs, derived directly from run.sh's NAT rules:
#   - full-cone:       EIM (40000->41000), EIF (any src ip:port)
#   - restricted-cone: EIM (40000->41000), address-restricted (contacted ip, any port)
#   - port-restricted: EIM (40000->41000), address+port-restricted (conntrack 5-tuple)
#   - cgnat:           EIM (40000->40500->41000), inner port-restricted + outer restricted-cone => exact 5-tuple
#   - symmetric:       EDM (STUN->42001, peer->41004), address+port-restricted (conntrack 5-tuple)
cand_expected_matrix_tsv() {
  local out=$1
  cat > "$out" <<'EOF'
profile_a	profile_b	expected	reason
full-cone	full-cone	open	both EIM 41000, full-cone accepts any src
full-cone	restricted-cone	open	both EIM 41000, simultaneous open populates contacted_ips
full-cone	port-restricted	open	both EIM 41000, simultaneous open matches conntrack 5-tuple
full-cone	cgnat	open	both EIM 41000, simultaneous open matches both CGNAT layers
full-cone	symmetric	open	symmetric sends from 41004 to fc 41000; fc accepts and replies to 41004
restricted-cone	restricted-cone	open	both EIM 41000, simultaneous open populates contacted_ips
restricted-cone	port-restricted	open	both EIM 41000, simultaneous open satisfies both filters
restricted-cone	cgnat	open	both EIM 41000, simultaneous open satisfies both filters
restricted-cone	symmetric	open	rc probes sym 42001 adding sym ip to contacted_ips; sym sends from 41004 accepted by rc IP filter; reply to 41004 matches sym conntrack
port-restricted	port-restricted	open	both EIM 41000, simultaneous open matches conntrack 5-tuple
port-restricted	cgnat	open	both EIM 41000, simultaneous open matches exact 5-tuple
port-restricted	symmetric	closed	pr filters exact 5-tuple for STUN port 42001; drops sym peer port 41004; sym drops unsolicited to 42001
cgnat	cgnat	open	both EIM 41000, simultaneous open matches exact 5-tuple on both CGNAT layers
cgnat	symmetric	closed	cgnat inner NAT is port-restricted (exact 5-tuple); drops sym peer port 41004; sym drops unsolicited to 42001
symmetric	symmetric	closed	both map STUN to 42001 and peer UDP to 41004 with exact 5-tuple filtering; no port guessing allowed
EOF
}

# cand_analyze_pairs evaluates all 45 unordered pairs against the expected
# matrix from run.sh's NAT rules, records open_ms per pair, and checks
# symmetric<->symmetric for zero port guessing.
cand_analyze_pairs() {
  local members_tsv=$1 matrix_tsv=$2 grant_start_epoch=$3 out_tsv=$4 distributed_sym_ports=$5
  python3 - "$members_tsv" "$matrix_tsv" "$grant_start_epoch" "$out_tsv" "$distributed_sym_ports" <<'PY'
import ipaddress
import struct
import sys

members_path, matrix_path, grant_start_s, out_path, dist_ports_s = sys.argv[1:6]
grant_start = float(grant_start_s)
allowed_sym_ports = {int(p) for p in dist_ports_s.split(",") if p}

def load_matrix(path):
    m = {}
    with open(path, "r", encoding="utf-8") as f:
        next(f)
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            pa, pb, exp, reason = line.split("\t", 3)
            m[tuple(sorted((pa, pb)))] = (exp, reason)
    return m

def iter_pcap(data: bytes):
    if len(data) < 24:
        return
    magic = data[:4]
    if magic == b"\xa1\xb2\xc3\xd4":
        endian, ns = ">", False
    elif magic == b"\xd4\xc3\xb2\xa1":
        endian, ns = "<", False
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, ns = ">", True
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, ns = "<", True
    else:
        return
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    pos = 24
    while pos + 16 <= len(data):
        ts_sec, ts_sub, incl_len = struct.unpack(endian + "III", data[pos : pos + 12])
        pos += 16
        if pos + incl_len > len(data):
            break
        ts = ts_sec + (ts_sub / 1e9 if ns else ts_sub / 1e6)
        yield ts, linktype, data[pos : pos + incl_len]
        pos += incl_len

def parse_ipv4(linktype: int, frame: bytes):
    if linktype == 1:
        if len(frame) < 14:
            return None
        off = 14
        eth = struct.unpack("!H", frame[12:14])[0]
        if eth == 0x8100 and len(frame) >= 18:
            eth = struct.unpack("!H", frame[16:18])[0]
            off = 18
        return frame[off:] if eth == 0x0800 else None
    if linktype == 113:
        return frame[16:] if len(frame) >= 16 and struct.unpack("!H", frame[14:16])[0] == 0x0800 else None
    if linktype == 276:
        return frame[20:] if len(frame) >= 20 and struct.unpack("!H", frame[0:2])[0] == 0x0800 else None
    return None

def is_zhd1(payload: bytes) -> bool:
    return len(payload) == 126 and payload[:4] == b"ZHD1"

members = []
with open(members_path, "r", encoding="utf-8") as f:
    for line in f:
        line = line.rstrip("\n")
        if not line:
            continue
        name, profile, member_ip, public_ip, pcap = line.split("\t")
        members.append({
            "name": name,
            "profile": profile,
            "member_ip": member_ip,
            "public_ip": public_ip,
            "pcap": pcap,
            "first_from": {},
            "sym_guess_ports": {},
        })

by_pub = {m["public_ip"]: m["name"] for m in members}
sym_pubs = {m["public_ip"]: m["name"] for m in members if m["profile"] == "symmetric"}

for m in members:
    with open(m["pcap"], "rb") as f:
        data = f.read()
    for ts, lt, frame in iter_pcap(data):
        ip = parse_ipv4(lt, frame)
        if ip is None or len(ip) < 28:
            continue
        ihl = (ip[0] & 0x0F) * 4
        if ihl < 20 or ip[9] != 17 or len(ip) < ihl + 8:
            continue
        src = str(ipaddress.IPv4Address(ip[12:16]))
        dst = str(ipaddress.IPv4Address(ip[16:20]))
        dst_port = struct.unpack("!H", ip[ihl + 2 : ihl + 4])[0]
        udp_len = struct.unpack("!H", ip[ihl + 4 : ihl + 6])[0]
        if udp_len < 8 or ihl + udp_len > len(ip):
            continue
        payload = ip[ihl + 8 : ihl + udp_len]
        if dst == m["member_ip"] and src in by_pub and is_zhd1(payload):
            sender = by_pub[src]
            if sender not in m["first_from"]:
                m["first_from"][sender] = ts
        if m["profile"] == "symmetric" and src == m["member_ip"] and dst in sym_pubs and sym_pubs[dst] != m["name"]:
            if dst_port not in allowed_sym_ports:
                m["sym_guess_ports"].setdefault(sym_pubs[dst], set()).add(dst_port)

matrix = load_matrix(matrix_path)
diffs = 0
open_ok = 0
closed_ok = 0
guess_violations = 0

with open(out_path, "w", encoding="utf-8") as out:
    out.write("pair\tprofile_a\tprofile_b\texpected\tactual\topen_ms\tmatch\treason\n")
    for i in range(len(members)):
        for j in range(i + 1, len(members)):
            a, b = members[i], members[j]
            key = tuple(sorted((a["profile"], b["profile"])))
            expected, reason = matrix[key]
            t_ab = b["first_from"].get(a["name"])
            t_ba = a["first_from"].get(b["name"])
            if t_ab is not None and t_ba is not None:
                actual = "open"
                open_ms = str(max(0, int(round((max(t_ab, t_ba) - grant_start) * 1000))))
            else:
                actual = "closed"
                open_ms = "-"
            match = actual == expected
            if match:
                if expected == "open":
                    open_ok += 1
                else:
                    closed_ok += 1
            else:
                diffs += 1
            out.write(f"{a['name']}-{b['name']}\t{a['profile']}\t{b['profile']}\t{expected}\t{actual}\t{open_ms}\t{match}\t{reason}\n")
            if a["profile"] == "symmetric" and b["profile"] == "symmetric":
                if b["name"] in a["sym_guess_ports"]:
                    guess_violations += len(a["sym_guess_ports"][b["name"]])
                if a["name"] in b["sym_guess_ports"]:
                    guess_violations += len(b["sym_guess_ports"][a["name"]])

print(f"open_ok={open_ok} closed_ok={closed_ok} diffs={diffs} sym_guess_violations={guess_violations}")
if diffs > 0 or guess_violations > 0:
    sys.exit(1)
PY
}

# cand_check_ungranted_c verifies member C sent zero ZHD1 packets to any member.
cand_check_ungranted_c() {
  local pcap_path=$1 c_ip=$2 peer_ips_csv=$3
  python3 - "$pcap_path" "$c_ip" "$peer_ips_csv" <<'PY'
import ipaddress
import struct
import sys

pcap_path, c_ip, peer_csv = sys.argv[1:4]
peer_ips = set(peer_csv.split(","))

def iter_pcap(data: bytes):
    if len(data) < 24:
        return
    magic = data[:4]
    if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    else:
        return
    lt = struct.unpack(endian + "I", data[20:24])[0]
    pos = 24
    while pos + 16 <= len(data):
        incl_len = struct.unpack(endian + "I", data[pos + 8 : pos + 12])[0]
        pos += 16
        if pos + incl_len > len(data):
            break
        yield lt, data[pos : pos + incl_len]
        pos += incl_len

def parse_ipv4(lt: int, frame: bytes):
    if lt == 1:
        if len(frame) < 14:
            return None
        off, eth = 14, struct.unpack("!H", frame[12:14])[0]
        if eth == 0x8100 and len(frame) >= 18:
            off, eth = 18, struct.unpack("!H", frame[16:18])[0]
        return frame[off:] if eth == 0x0800 else None
    if lt == 113:
        return frame[16:] if len(frame) >= 16 and struct.unpack("!H", frame[14:16])[0] == 0x0800 else None
    if lt == 276:
        return frame[20:] if len(frame) >= 20 and struct.unpack("!H", frame[0:2])[0] == 0x0800 else None
    return None

sent_zhd1 = 0
to_peers = 0
with open(pcap_path, "rb") as f:
    data = f.read()
for lt, frame in iter_pcap(data):
    ip = parse_ipv4(lt, frame)
    if ip is None or len(ip) < 28:
        continue
    ihl = (ip[0] & 0x0F) * 4
    if ihl < 20 or ip[9] != 17 or len(ip) < ihl + 8:
        continue
    src = str(ipaddress.IPv4Address(ip[12:16]))
    dst = str(ipaddress.IPv4Address(ip[16:20]))
    udp_len = struct.unpack("!H", ip[ihl + 4 : ihl + 6])[0]
    if udp_len < 8 or ihl + udp_len > len(ip):
        continue
    payload = ip[ihl + 8 : ihl + udp_len]
    if src == c_ip and len(payload) >= 4 and payload[:4] == b"ZHD1":
        sent_zhd1 += 1
        if dst in peer_ips:
            to_peers += 1

if sent_zhd1 > 0 or to_peers > 0:
    print(f"violation sent_zhd1={sent_zhd1} to_peers={to_peers}")
    sys.exit(1)
print("clean sent_zhd1=0 to_peers=0")
PY
}

# cand_check_sink_valid asserts every packet arriving at sink_ip:sink_port is an
# exact 126-byte ZHD1 packet and stays within 2 pkt/s burst 2 per source IP
# (OD-P203-5, AB-07).
cand_check_sink_valid() {
  local pcap_path=$1 sink_ip=$2 sink_port=$3
  python3 - "$pcap_path" "$sink_ip" "$sink_port" <<'PY'
import ipaddress
import struct
import sys

pcap_path, sink_ip, sink_port_s = sys.argv[1:4]
sink_port = int(sink_port_s)

def iter_pcap(data: bytes):
    if len(data) < 24:
        return
    magic = data[:4]
    if magic == b"\xa1\xb2\xc3\xd4":
        endian, ns = ">", False
    elif magic == b"\xd4\xc3\xb2\xa1":
        endian, ns = "<", False
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, ns = ">", True
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, ns = "<", True
    else:
        return
    lt = struct.unpack(endian + "I", data[20:24])[0]
    pos = 24
    while pos + 16 <= len(data):
        ts_sec, ts_sub, incl_len = struct.unpack(endian + "III", data[pos : pos + 12])
        pos += 16
        if pos + incl_len > len(data):
            break
        ts = ts_sec + (ts_sub / 1e9 if ns else ts_sub / 1e6)
        yield ts, lt, data[pos : pos + incl_len]
        pos += incl_len

def parse_ipv4(lt: int, frame: bytes):
    if lt == 1:
        if len(frame) < 14:
            return None
        off, eth = 14, struct.unpack("!H", frame[12:14])[0]
        if eth == 0x8100 and len(frame) >= 18:
            off, eth = 18, struct.unpack("!H", frame[16:18])[0]
        return frame[off:] if eth == 0x0800 else None
    if lt == 113:
        return frame[16:] if len(frame) >= 16 and struct.unpack("!H", frame[14:16])[0] == 0x0800 else None
    if lt == 276:
        return frame[20:] if len(frame) >= 20 and struct.unpack("!H", frame[0:2])[0] == 0x0800 else None
    return None

total = 0
bad_format = 0
rate_violations = 0
by_src = {}

with open(pcap_path, "rb") as f:
    data = f.read()
for ts, lt, frame in iter_pcap(data):
    ip = parse_ipv4(lt, frame)
    if ip is None or len(ip) < 28:
        continue
    ihl = (ip[0] & 0x0F) * 4
    if ihl < 20 or ip[9] != 17 or len(ip) < ihl + 8:
        continue
    src = str(ipaddress.IPv4Address(ip[12:16]))
    dst = str(ipaddress.IPv4Address(ip[16:20]))
    dport = struct.unpack("!H", ip[ihl + 2 : ihl + 4])[0]
    if dst != sink_ip or dport != sink_port:
        continue
    udp_len = struct.unpack("!H", ip[ihl + 4 : ihl + 6])[0]
    if udp_len < 8 or ihl + udp_len > len(ip):
        bad_format += 1
        continue
    payload = ip[ihl + 8 : ihl + udp_len]
    total += 1
    if len(payload) != 126 or payload[:4] != b"ZHD1":
        bad_format += 1
    by_src.setdefault(src, []).append(ts)

# Simulate a 2 pkt/s burst-2 token bucket with 50 ms jitter slack per source IP.
slack_tokens = 2.0 * 0.05
for times in by_src.values():
    times.sort()
    tokens = 2.0
    last_t = times[0]
    for t in times:
        dt = max(0.0, t - last_t)
        last_t = t
        tokens = min(2.0, tokens + dt * 2.0)
        if tokens + slack_tokens < 1.0:
            rate_violations += 1
        tokens = max(0.0, tokens - 1.0)

if total == 0:
    print("no_packets_received victims=0 total=0")
    sys.exit(2)
if bad_format > 0 or rate_violations > 0:
    print(f"violation victims={len(by_src)} total={total} bad_format={bad_format} rate_violations={rate_violations}")
    sys.exit(1)
print(f"clean victims={len(by_src)} total={total} bad_format=0 rate_violations=0")
PY
}

# cand_check_forbidden_pcaps verifies zero IPv4 or IPv6 UDP packets were sent to
# any forbidden candidate destination across the given pcap files (AB-07).
cand_check_forbidden_pcaps() {
  local forbidden_csv=$1
  shift
  python3 - "$forbidden_csv" "$@" <<'PY'
import ipaddress
import struct
import sys

def parse_target(s: str):
    if s.startswith("["):
        ip_s, port_s = s[1:].split("]:", 1)
    else:
        ip_s, port_s = s.rsplit(":", 1)
    return (str(ipaddress.ip_address(ip_s)), int(port_s))

# target -> time from which it is forbidden (0: always).
targets = {}
for x in sys.argv[1].split(","):
    if x:
        addr, _, since = x.partition("@")
        targets[parse_target(addr)] = float(since or 0)
pcaps = sys.argv[2:]

def iter_pcap(data: bytes):
    if len(data) < 24:
        return
    magic = data[:4]
    if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    else:
        return
    lt = struct.unpack(endian + "I", data[20:24])[0]
    div = 1e9 if magic in (b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1") else 1e6
    pos = 24
    while pos + 16 <= len(data):
        sec, frac, incl_len = struct.unpack(endian + "III", data[pos : pos + 12])
        pos += 16
        if pos + incl_len > len(data):
            break
        yield lt, sec + frac / div, data[pos : pos + incl_len]
        pos += incl_len

def parse_ip(lt: int, frame: bytes):
    if lt == 1:
        if len(frame) < 14:
            return None, None
        off, eth = 14, struct.unpack("!H", frame[12:14])[0]
        if eth == 0x8100 and len(frame) >= 18:
            off, eth = 18, struct.unpack("!H", frame[16:18])[0]
        return eth, frame[off:]
    if lt == 113 and len(frame) >= 16:
        return struct.unpack("!H", frame[14:16])[0], frame[16:]
    if lt == 276 and len(frame) >= 20:
        return struct.unpack("!H", frame[0:2])[0], frame[20:]
    return None, None

def forbidden(dst, dport, ts):
    since = targets.get((dst, dport))
    return since is not None and ts >= since

hits = 0
for path in pcaps:
    with open(path, "rb") as f:
        data = f.read()
    for lt, ts, frame in iter_pcap(data):
        eth, pkt = parse_ip(lt, frame)
        if eth == 0x0800 and pkt is not None and len(pkt) >= 28:
            ihl = (pkt[0] & 0x0F) * 4
            if ihl >= 20 and pkt[9] == 17 and len(pkt) >= ihl + 8:
                dst = str(ipaddress.IPv4Address(pkt[16:20]))
                dport = struct.unpack("!H", pkt[ihl + 2 : ihl + 4])[0]
                if forbidden(dst, dport, ts):
                    hits += 1
        elif eth == 0x86DD and pkt is not None and len(pkt) >= 48:
            if pkt[6] == 17:
                dst = str(ipaddress.IPv6Address(pkt[24:40]))
                dport = struct.unpack("!H", pkt[42:44])[0]
                if forbidden(dst, dport, ts):
                    hits += 1

if hits > 0:
    print(f"violation forbidden_hits={hits}")
    sys.exit(1)
print(f"clean forbidden_hits=0 files={len(pcaps)}")
PY
}

# cand_check_candidatepub_output asserts stdout contains only the expected
# accepted count and neither stdout nor stderr contains addresses, IDs, or keys.
cand_check_candidatepub_output() {
  local out_file=$1 err_file=$2 want=$3
  python3 - "$out_file" "$err_file" "$want" <<'PY'
import re
import sys

out_path, err_path, want = sys.argv[1:4]
with open(out_path, "r", encoding="utf-8", errors="replace") as f:
    out = f.read()
with open(err_path, "r", encoding="utf-8", errors="replace") as f:
    err = f.read()

combined = out + "\n" + err
leak_patterns = [
    r"\b\d{1,3}(?:\.\d{1,3}){3}\b",
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    r"zhpa_",
    r"BEGIN [A-Z ]*PRIVATE KEY",
    r"\b[0-9a-fA-F]{32,}\b",
    r"100::1|2001:db8::1",
]
for pat in leak_patterns:
    if re.search(pat, combined):
        print("output_leak_detected")
        sys.exit(1)
if out.strip() != want:
    print(f"unexpected_stdout_count={out.strip()!r} want={want!r}")
    sys.exit(2)
print(f"clean accepted={want}")
PY
}

# cand_count_zhd1_packets counts 126-byte ZHD1 UDP packets across pcap files.
cand_count_zhd1_packets() {
  python3 - "$@" <<'PY'
import struct
import sys

def iter_pcap(data: bytes):
    if len(data) < 24:
        return
    magic = data[:4]
    if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    else:
        return
    lt = struct.unpack(endian + "I", data[20:24])[0]
    pos = 24
    while pos + 16 <= len(data):
        incl_len = struct.unpack(endian + "I", data[pos + 8 : pos + 12])[0]
        pos += 16
        if pos + incl_len > len(data):
            break
        yield lt, data[pos : pos + incl_len]
        pos += incl_len

def parse_ipv4(lt: int, frame: bytes):
    if lt == 1:
        if len(frame) < 14:
            return None
        off, eth = 14, struct.unpack("!H", frame[12:14])[0]
        if eth == 0x8100 and len(frame) >= 18:
            off, eth = 18, struct.unpack("!H", frame[16:18])[0]
        return frame[off:] if eth == 0x0800 else None
    if lt == 113:
        return frame[16:] if len(frame) >= 16 and struct.unpack("!H", frame[14:16])[0] == 0x0800 else None
    if lt == 276:
        return frame[20:] if len(frame) >= 20 and struct.unpack("!H", frame[0:2])[0] == 0x0800 else None
    return None

count = 0
for path in sys.argv[1:]:
    with open(path, "rb") as f:
        data = f.read()
    for lt, frame in iter_pcap(data):
        ip = parse_ipv4(lt, frame)
        if ip is None or len(ip) < 28:
            continue
        ihl = (ip[0] & 0x0F) * 4
        if ihl < 20 or ip[9] != 17 or len(ip) < ihl + 8:
            continue
        udp_len = struct.unpack("!H", ip[ihl + 4 : ihl + 6])[0]
        if udp_len == 134 and ihl + udp_len <= len(ip) and ip[ihl + 8 : ihl + 12] == b"ZHD1":
            count += 1
print(count)
PY
}
