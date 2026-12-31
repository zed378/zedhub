#!/usr/bin/env bash
# Shared helpers for test/lab/memory.sh (P5-06, PG-05).
# Sourced after test/lab/lib/common.sh and test/lab/lib/relay.sh.

# new_veth_pair matches the argument order expected by relay_setup_symmetric_nat.
new_veth_pair() {
  local left=$1 right=$2 left_ns=$3 right_ns=$4
  [[ "$left" == zhlab-* && "$right" == zhlab-* ]] || lab_die "invalid veth name"
  lab_ns_exec "$left_ns" ip link add "$left" type veth peer name "$right" netns "$right_ns"
  lab_ns_exec "$left_ns" ip link set "$left" up
  lab_ns_exec "$right_ns" ip link set "$right" up
}

mem_new_namespace() {
  local ns=$1
  [[ "$ns" == zhlab-* ]] || lab_die "refusing namespace outside zhlab- prefix: $ns"
  lab_ns_exists "$ns" && lab_die "namespace already exists: $ns"
  ip netns add "$ns"
  NAMESPACES+=("$ns")
  lab_ns_exec "$ns" ip link set lo up
}

# mem_write_agent_config writes strict mode-0600 agent JSON with portMapping
# and host DNS integration disabled so nothing touches the host network.
mem_write_agent_config() {
  local path=$1 ctrl_url=$2 ctrl_id=$3 ca_file=$4 relay_ca_file=$5 state_dir=$6 listen_port=$7 ifname=$8
  (
    umask 077
    mkdir -m 0700 -p -- "$state_dir"
    printf '{"controllerURL":"%s","controllerID":"%s","caFile":"%s","relayCAFile":"%s","stateDir":"%s","listenPort":%s,"interfaceName":"%s","portMapping":false,"dnsMode":"none"}\n' \
      "$ctrl_url" "$ctrl_id" "$ca_file" "$relay_ca_file" "$state_dir" "$listen_port" "$ifname" > "$path"
    chmod 600 -- "$path"
  )
}

mem_extract_field() {
  local text=$1 key=$2
  printf '%s\n' "$text" | awk -v k="${key}=" '
    { for (i = 1; i <= NF; i++) if (index($i, k) == 1) { print substr($i, length(k) + 1); n++ } }
    END { exit n != 1 }'
}

# mem_proc_mem_bytes prints "vmrss_bytes<TAB>vmhwm_bytes" from /proc/<pid>/status.
mem_proc_mem_bytes() {
  local pid=$1
  python3 - "$pid" <<'PY'
import sys

pid = int(sys.argv[1])
rss = -1
hwm = -1
with open(f"/proc/{pid}/status", "r", encoding="ascii", errors="replace") as f:
    for line in f:
        if line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) == 3 and parts[2] == "kB":
                rss = int(parts[1]) * 1024
        elif line.startswith("VmHWM:"):
            parts = line.split()
            if len(parts) == 3 and parts[2] == "kB":
                hwm = int(parts[1]) * 1024
if rss < 0 or hwm < 0:
    sys.exit(1)
print(f"{rss}\t{hwm}")
PY
}

# mem_proc_cpu_and_mem prints "utime_ticks stime_ticks clk_tck vmrss_bytes vmhwm_bytes".
mem_proc_cpu_and_mem() {
  local pid=$1
  python3 - "$pid" <<'PY'
import os
import sys

pid = int(sys.argv[1])
with open(f"/proc/{pid}/stat", "r", encoding="ascii") as f:
    stat_text = f.read()
# Field 2 (comm) may contain spaces; split after the final ')'.
rest = stat_text[stat_text.rfind(")") + 2:].split()
utime = int(rest[11])
stime = int(rest[12])
clk = os.sysconf("SC_CLK_TCK")
rss = -1
hwm = -1
with open(f"/proc/{pid}/status", "r", encoding="ascii", errors="replace") as f:
    for line in f:
        if line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) == 3 and parts[2] == "kB":
                rss = int(parts[1]) * 1024
        elif line.startswith("VmHWM:"):
            parts = line.split()
            if len(parts) == 3 and parts[2] == "kB":
                hwm = int(parts[1]) * 1024
if rss < 0 or hwm < 0 or clk <= 0:
    sys.exit(1)
print(f"{utime}\t{stime}\t{clk}\t{rss}\t{hwm}")
PY
}

# mem_agent_heap_bytes reads zedhub_process_heap_bytes via zedhub metrics.
# Prints -1 if the metric is unavailable rather than failing the measurement.
mem_agent_heap_bytes() {
  local ns=$1 sock=$2 out val
  out=$(lab_ns_exec "$ns" "$ZEDHUB_BIN" metrics --socket "$sock" 2>/dev/null) || { printf '%s\n' "-1"; return 0; }
  val=$(printf '%s\n' "$out" | awk '$1 == "zedhub_process_heap_bytes" { printf "%.0f\n", $2; found=1 } END { if (!found) print -1 }')
  printf '%s\n' "${val:--1}"
}

# mem_sample_agent_phase settles, then records 3 spaced samples (RSS, VmHWM, heap).
mem_sample_agent_phase() {
  local ns=$1 pid=$2 sock=$3 phase=$4 settle_s=$5 out_jsonl=$6
  local i rss hwm heap avail
  sleep "$settle_s"
  for i in 1 2 3; do
    read -r rss hwm < <(mem_proc_mem_bytes "$pid")
    heap=$(mem_agent_heap_bytes "$ns" "$sock")
    avail=false
    if ((heap >= 0)); then
      avail=true
    fi
    python3 - "$phase" "$i" "$rss" "$hwm" "$heap" "$avail" "$out_jsonl" <<'PY'
import json
import sys

phase, idx, rss, hwm, heap, avail, path = sys.argv[1:8]
rec = {
    "phase": phase,
    "sample": int(idx),
    "vmrss_bytes": int(rss),
    "vmhwm_bytes": int(hwm),
    "heap_bytes": int(heap) if avail == "true" else None,
    "heap_available": avail == "true",
}
with open(path, "a", encoding="utf-8") as f:
    f.write(json.dumps(rec) + "\n")
PY
    if ((i < 3)); then
      sleep 1
    fi
  done
}

# mem_member_info extracts nodeID and overlay IPv4 from a zedhub status JSON file.
mem_member_info() {
  local status_json=$1 net_id=$2
  python3 - "$status_json" "$net_id" <<'PY'
import ipaddress
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    st = json.load(f)
if not (st.get("controllerConnected") and st.get("gateOpen") and st.get("nodeID") and st.get("networkID") == sys.argv[2]):
    sys.exit(1)
v4_list = [ipaddress.ip_interface(a).ip for a in st.get("addresses", []) if ":" not in a]
if len(v4_list) != 1:
    sys.exit(1)
print(st["nodeID"], v4_list[0], sep="\t")
PY
}

# mem_wait_peer_count waits until zedhub status reports at least want visible peers.
mem_wait_peer_count() {
  local ns=$1 sock=$2 pid=$3 want=$4 timeout_s=$5 out=$6
  local deadline=$((SECONDS + timeout_s)) count
  while ((SECONDS < deadline)); do
    kill -0 "$pid" 2>/dev/null || { lab_die "zedhubd exited while waiting for peers"; return 1; }
    if lab_ns_exec "$ns" "$ZEDHUB_BIN" status --socket "$sock" --timeout 2s --json > "$out" 2>/dev/null; then
      count=$(python3 - "$out" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        st = json.load(f)
    print(len(st.get("peers") or []))
except Exception:
    print(0)
PY
)
      if ((count >= want)); then
        return 0
      fi
    fi
    sleep 0.25
  done
  lab_die "timed out waiting for ${want} visible peers"
  return 1
}

# mem_setup_agent_relay_topology creates svc, nat-a, member-a, nat-b, member-b,
# and relay1 namespaces with no host-network links.
mem_setup_agent_relay_topology() {
  local short=${RUN_ID:0:5}
  SVC_NS="zhlab-${RUN_ID}-svc"
  RELAY1_NS="zhlab-${RUN_ID}-relay1"
  NAT_A_NS="zhlab-${RUN_ID}-nata"
  MEMBER_A_NS="zhlab-${RUN_ID}-mema"
  NAT_B_NS="zhlab-${RUN_ID}-natb"
  MEMBER_B_NS="zhlab-${RUN_ID}-memb"

  for ns in "$SVC_NS" "$RELAY1_NS" "$NAT_A_NS" "$MEMBER_A_NS" "$NAT_B_NS" "$MEMBER_B_NS"; do
    mem_new_namespace "$ns"
  done
  lab_ns_exec "$SVC_NS" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null
  lab_ns_exec "$SVC_NS" ip addr add "${CTRL_IP}/32" dev lo

  relay_setup_symmetric_nat a "$NAT_A_NS" "$MEMBER_A_NS" "$SVC_NS" \
    "zhlab-ma-${short}" "zhlab-nia-${short}" "zhlab-nea-${short}" "zhlab-sa-${short}" \
    10.77.4.2 10.77.4.0/24 10.77.4.1 198.18.4.2 198.18.4.254
  relay_setup_symmetric_nat b "$NAT_B_NS" "$MEMBER_B_NS" "$SVC_NS" \
    "zhlab-mb-${short}" "zhlab-nib-${short}" "zhlab-neb-${short}" "zhlab-sb-${short}" \
    10.77.21.2 10.77.21.0/24 10.77.21.1 198.18.21.2 198.18.21.1

  new_veth_pair "zhlab-r1-${short}" "zhlab-sr1-${short}" "$RELAY1_NS" "$SVC_NS"
  lab_ns_exec "$RELAY1_NS" ip addr add "${RELAY1_IP}/24" dev "zhlab-r1-${short}"
  lab_ns_exec "$RELAY1_NS" ip route add 198.18.0.0/16 via 198.18.31.1 dev "zhlab-r1-${short}"
  lab_ns_exec "$SVC_NS" ip addr add 198.18.31.1/24 dev "zhlab-sr1-${short}"

  # Keep direct UDP blocked so relay traffic stays on relay1 during step 3.
  lab_ns_exec "$SVC_NS" nft -f - <<EOF
table ip zhlab-${RUN_ID}-block-direct {
  chain forward {
    type filter hook forward priority -10; policy accept;
    ip saddr 198.18.4.2 ip daddr 198.18.21.2 ip protocol udp counter drop
    ip saddr 198.18.21.2 ip daddr 198.18.4.2 ip protocol udp counter drop
  }
}
EOF
}

# mem_parse_ping_summary prints "tx<TAB>rx<TAB>lost" from ping output.
mem_parse_ping_summary() {
  local log=$1
  python3 - "$log" <<'PY'
import re, sys

tx = 0
rx = 0
pat = re.compile(r"(\d+)\s+packets transmitted,\s+(\d+)\s+received")
with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        m = pat.search(line)
        if m:
            tx = int(m.group(1))
            rx = int(m.group(2))
print(f"{tx}\t{rx}\t{max(0, tx - rx)}")
PY
}

# mem_hygiene_scan rejects secrets, lab/loopback IPs, UUIDs, and the host name.
mem_hygiene_scan() {
  python3 - "$@" <<'PY'
import re
import socket
import sys

hostname = socket.gethostname().strip()
host_short = hostname.split(".")[0] if hostname else ""
patterns = [
    ("preauth_key", re.compile(r"zhpa_")),
    ("private_key_header", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    ("ipv4_lab_or_loopback", re.compile(r"(?:127\.0\.0\.1|198\.18\.|10\.77\.|100\.64\.)")),
    ("uuid", re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")),
]
host_names = [h for h in {hostname.lower(), host_short.lower()} if len(h) >= 3 and h != "localhost"]

for path in sys.argv[1:]:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()
    for name, rx in patterns:
        if rx.search(text):
            print(f"hygiene_violation={name}")
            sys.exit(1)
    lower = text.lower()
    for h in host_names:
        if h in lower:
            print("hygiene_violation=hostname")
            sys.exit(1)
print("clean")
PY
}

# mem_build_final_json combines host facts and step fragments into memory.json.
# Never records hostname, host addresses, or secrets.
mem_build_final_json() {
  local out_path=$1 step_selected=$2 elapsed_s=$3 root_links_ok=$4 root_nft_ok=$5 hygiene_status=$6
  local agent_json=$7 storm_json=$8 relay_json=$9
  python3 - "$out_path" "$step_selected" "$elapsed_s" "$root_links_ok" "$root_nft_ok" "$hygiene_status" \
    "$agent_json" "$storm_json" "$relay_json" <<'PY'
import json
import os
import platform
import subprocess
import sys

out_path, step_sel, elapsed_s, links_ok, nft_ok, hygiene, agent_p, storm_p, relay_p = sys.argv[1:10]

def cmd_out(args):
    try:
        return subprocess.check_output(args, stderr=subprocess.DEVNULL, text=True).strip()
    except Exception:
        return "unknown"

def mem_total_bytes():
    try:
        with open("/proc/meminfo", "r", encoding="ascii", errors="replace") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return int(parts[1]) * 1024
    except Exception:
        pass
    return -1

def load_json_opt(path):
    if not path or not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

doc = {
    "schema_version": 1,
    "evidence_scope": "synthetic lab measurement only; not a production capacity claim",
    "port_mapping": False,
    "dns_mode": "none",
    "step_selected": step_sel,
    "environment": {
        "os": platform.system(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "cpu_count": os.cpu_count() or -1,
        "mem_total_bytes": mem_total_bytes(),
        "go_version": cmd_out(["go", "version"]),
        "nft_version": cmd_out(["nft", "--version"]),
        "agent_backend": "linux-kernel-wireguard",
        "controller_db": "sqlite-wal",
        "source_attribution_agent": "none",
        "source_attribution_storm": "none",
    },
    "steps": {},
    "hygiene": hygiene,
    "root_links_unchanged": links_ok == "true",
    "root_nft_unchanged": nft_ok == "true",
    "elapsed_seconds": int(elapsed_s),
}

agent_data = load_json_opt(agent_p)
if agent_data is not None:
    doc["steps"]["agent"] = agent_data
storm_data = load_json_opt(storm_p)
if storm_data is not None:
    doc["steps"]["storm"] = storm_data
relay_data = load_json_opt(relay_p)
if relay_data is not None:
    doc["steps"]["relay"] = relay_data

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2)
    f.write("\n")
PY
}
