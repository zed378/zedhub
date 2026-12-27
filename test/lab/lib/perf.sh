#!/usr/bin/env bash
# Shared helpers for test/lab/perf.sh (P2-11 M2: relay and path timing).
# Sourced after test/lab/lib/upgrade.sh; defines no top-level traps until
# relay_topology_hook runs.

perf_cleanup() {
  local rc=$?
  trap '' INT TERM
  set +e
  if ((rc != 0 && STEP_FAILURES == 0)); then
    relay_record "$PERF_STEP" FAIL "lab command exited with status ${rc}"
  fi
  relay_stop_pid "${FLOW_PID:-}" 2 || true
  if [[ -n "${MEMBER_A_NS:-}" && -n "${IF_MA:-}" ]]; then
    perf_clear_netem "$MEMBER_A_NS" "$IF_MA" || true
  fi
  if [[ -n "${MEMBER_B_NS:-}" && -n "${IF_MB:-}" ]]; then
    perf_clear_netem "$MEMBER_B_NS" "$IF_MB" || true
  fi
  if [[ -n "${MEMBER_A_NS:-}" && -n "${RUN_ID:-}" ]]; then
    lab_ns_exec "$MEMBER_A_NS" nft delete table inet "zhlab-${RUN_ID}-udp-drop" >/dev/null 2>&1 || true
  fi
  if [[ -n "${MEMBER_B_NS:-}" && -n "${RUN_ID:-}" ]]; then
    lab_ns_exec "$MEMBER_B_NS" nft delete table inet "zhlab-${RUN_ID}-udp-drop" >/dev/null 2>&1 || true
  fi
  (exit "$rc")
  relay_cleanup
}

relay_topology_hook() {
  trap perf_cleanup EXIT
  RUN_DEADLINE=$((PERF_START + ZHLAB_RELAY_BUDGET))

  # Override agent config writer before relay.sh writes agent configs so every
  # agent runs with portMapping disabled (ADR-187; namespaces have no router).
  relay_write_agent_config() {
    local path=$1 ctrl_url=$2 ctrl_id=$3 ca_file=$4 relay_ca_file=$5 state_dir=$6 listen_port=$7 ifname=$8
    (
      umask 077
      mkdir -m 0700 -p -- "$state_dir"
      printf '{"controllerURL":"%s","controllerID":"%s","caFile":"%s","relayCAFile":"%s","stateDir":"%s","listenPort":%s,"interfaceName":"%s","portMapping":false}\n' \
        "$ctrl_url" "$ctrl_id" "$ca_file" "$relay_ca_file" "$state_dir" "$listen_port" "$ifname" > "$path"
      chmod 600 -- "$path"
    )
  }

  # Match step1_setup wording to this topology, then restore relay.sh's helper.
  relay_record() {
    # shellcheck source=relay.sh
    source "$PERF_DIR/lib/relay.sh"
    if [[ "$1" == step1_setup && "$2" == PASS ]]; then
      check_budget "$1"
      set -- "$1" "$2" 'controller, two relays, A/B port-restricted (portMapping=false) and C symmetric enrolled, grant A->B active'
    fi
    relay_record "$@"
  }

  upgrade_open_nat "$NAT_A_NS" "zhlab-${RUN_ID}-4" "$IF_NA_EXT" 10.77.4.0/24 "$UPGRADE_A_IP"
  upgrade_open_nat "$NAT_B_NS" "zhlab-${RUN_ID}-nat-b" "$IF_NB_EXT" 10.77.21.0/24 "$UPGRADE_B_IP"
  lab_ns_exec "$NAT_C_NS" nft insert rule ip "zhlab-${RUN_ID}-nat-c" postrouting oifname "$IF_NC_EXT" \
    ip saddr 10.77.22.0/24 ip daddr "$UPGRADE_A_IP" meta l4proto udp snat to "${UPGRADE_C_IP}:42003"
  # Only test pings exceed 500 bytes, so probes and handshakes do not count.
  lab_ns_exec "$SVC_NS" nft -f - <<EOF
table ip zhlab-${RUN_ID}-count {
  counter ab_sent { }
  counter ab_passed { }
  counter ac_sent { }
  set ac_ports { type inet_service; flags dynamic; size 1024; }
  chain sent {
    type filter hook forward priority -20; policy accept;
    ip saddr { ${UPGRADE_A_IP}, ${UPGRADE_B_IP} } ip daddr { ${UPGRADE_A_IP}, ${UPGRADE_B_IP} } udp length > 500 counter name ab_sent
    ip saddr { ${UPGRADE_A_IP}, ${UPGRADE_C_IP} } ip daddr { ${UPGRADE_A_IP}, ${UPGRADE_C_IP} } udp length > 500 counter name ac_sent
    ip saddr ${UPGRADE_A_IP} ip daddr ${UPGRADE_C_IP} meta l4proto udp add @ac_ports { udp dport }
  }
  chain passed {
    type filter hook forward priority -5; policy accept;
    ip saddr { ${UPGRADE_A_IP}, ${UPGRADE_B_IP} } ip daddr { ${UPGRADE_A_IP}, ${UPGRADE_B_IP} } udp length > 500 counter name ab_passed
  }
}
EOF
}

# uutils date drops leading zeros from %3N; use bash's EPOCHREALTIME instead.
perf_epoch_ms() {
  local us=${EPOCHREALTIME//[!0-9]/}
  printf '%s\n' "${us%???}"
}

perf_sample() {
  local step=$1 sample=$2 payload_bytes=$3 path=$4 metric=$5 value=$6 unit=$7
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$step" "$sample" "$payload_bytes" "$path" "$metric" "$value" "$unit" >> "$SAMPLES_TSV"
}

perf_block_direct() {
  if ! lab_ns_exec "$SVC_NS" nft list table ip "zhlab-${RUN_ID}-block-direct" >/dev/null 2>&1; then
    upgrade_block_direct
  fi
}

perf_unblock_direct() {
  if lab_ns_exec "$SVC_NS" nft list table ip "zhlab-${RUN_ID}-block-direct" >/dev/null 2>&1; then
    upgrade_unblock_direct
  fi
}

perf_drop_all_udp() {
  local ns=$1 nat_gw=$2
  lab_ns_exec "$ns" nft -f - <<EOF
table inet zhlab-${RUN_ID}-udp-drop {
  counter dropped { }
  chain output {
    type filter hook output priority 0; policy accept;
    oifname "lo" accept
    ip daddr ${nat_gw} meta l4proto udp accept
    meta l4proto udp counter name dropped drop
  }
}
EOF
}

perf_allow_udp() {
  local ns=$1
  lab_ns_exec "$ns" nft delete table inet "zhlab-${RUN_ID}-udp-drop" >/dev/null 2>&1 || true
}

perf_udp_drop_count() {
  local ns=$1
  lab_ns_exec "$ns" nft list counter inet "zhlab-${RUN_ID}-udp-drop" dropped | awk '$1 == "packets" { print $2 }'
}

perf_add_netem() {
  local ns=$1 iface=$2 delay=$3
  lab_ns_exec "$ns" tc qdisc replace dev "$iface" root netem delay "$delay"
}

perf_clear_netem() {
  local ns=$1 iface=$2
  lab_ns_exec "$ns" tc qdisc del dev "$iface" root >/dev/null 2>&1 || true
}

perf_wait_ping() {
  local ns=$1 address=$2 deadline=$((SECONDS + $3)) start
  start=$(relay_now_ms)
  while ((SECONDS < deadline)); do
    if lab_ns_exec "$ns" ping -n -c 1 -W 1 -p "$CANARY_HEX" "$address" >/dev/null 2>&1; then
      PING_MS=$(($(relay_now_ms) - start))
      return 0
    fi
    sleep 0.05
  done
  PING_MS=$(($(relay_now_ms) - start))
  return 1
}

# Revoking and recreating the grant removes the peer from path.Manager, prober,
# and WireGuard while keeping the control session up (0 restarts; ADR-040).
perf_reset_peer() {
  local st_a="$OUTPUT_DIR/status-a-reset.json" st_b="$OUTPUT_DIR/status-b-reset.json"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant revoke \
    --db "$CTRL_DB_PATH" --network "$NETWORK_ID" --source "$NODE_A_ID" --dest "$NODE_B_ID" >/dev/null
  relay_wait_for_status "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" "$st_a" absent "\"nodeID\":\"$NODE_B_ID\"" 20 "member-a peer revoke"
  relay_wait_for_status "$MEMBER_B_NS" "$SOCK_B" "$DAEMON_B_PID" "$st_b" absent "\"nodeID\":\"$NODE_A_ID\"" 20 "member-b peer revoke"
  grep -Fq '"controllerConnected":true' "$st_a" || lab_die "member-a lost control session during peer reset"
  grep -Fq '"controllerConnected":true' "$st_b" || lab_die "member-b lost control session during peer reset"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
    --db "$CTRL_DB_PATH" --network "$NETWORK_ID" --source "$NODE_A_ID" --dest "$NODE_B_ID" >/dev/null
  relay_wait_for_status "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" "$st_a" present "\"nodeID\":\"$NODE_B_ID\"" 20 "member-a peer add"
  relay_wait_for_status "$MEMBER_B_NS" "$SOCK_B" "$DAEMON_B_PID" "$st_b" present "\"nodeID\":\"$NODE_A_ID\"" 20 "member-b peer add"
  grep -Fq '"controllerConnected":true' "$st_a" || lab_die "member-a lost control session after peer add"
  grep -Fq '"controllerConnected":true' "$st_b" || lab_die "member-b lost control session after peer add"
}

perf_wait_event_delta() {
  local reason=$1 target_a=$2 target_b=$3 timeout_s=$4
  local deadline=$((SECONDS + timeout_s))
  EVENT_A_MS=
  EVENT_B_MS=
  while ((SECONDS < deadline)); do
    if [[ -z "$EVENT_A_MS" ]] && (($(upgrade_events "$LOG_A" "$reason") >= target_a)); then
      EVENT_A_MS=$(relay_now_ms)
    fi
    if [[ -z "$EVENT_B_MS" ]] && (($(upgrade_events "$LOG_B" "$reason") >= target_b)); then
      EVENT_B_MS=$(relay_now_ms)
    fi
    [[ -n "$EVENT_A_MS" && -n "$EVENT_B_MS" ]] && return 0
    sleep 0.05
  done
  return 1
}

perf_start_flow() {
  local log=$1
  FLOW_LOG=$log
  lab_ns_spawn "$MEMBER_A_NS" ping -n -D -i 0.2 -s 1000 -p "$CANARY_HEX" "$NODE_B_V4" > "$log" 2>&1 &
  FLOW_PID=$!
}

perf_stop_flow() {
  if [[ -n "${FLOW_PID:-}" ]]; then
    kill -INT "$FLOW_PID" 2>/dev/null || true
    wait "$FLOW_PID" 2>/dev/null || true
    FLOW_PID=
  fi
}

# Prints milliseconds from t0_ms to the first ping reply whose timestamp is
# strictly after min_ms, or -1 if none arrived yet.
perf_first_reply_after_ms() {
  local log=$1 t0_ms=$2 min_ms=$3
  python3 - "$log" "$t0_ms" "$min_ms" <<'PY'
import re
import sys

path, t0_ms, min_ms = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
pat = re.compile(r"^\[(\d+)\.(\d+)\].* bytes from ")
try:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = pat.match(line)
            if not m:
                continue
            frac = (m.group(2) + "000000")[:6]
            ts_ms = int(m.group(1)) * 1000 + int(frac[:3])
            if ts_ms > min_ms:
                print(ts_ms - t0_ms)
                sys.exit(0)
except OSError:
    pass
print(-1)
PY
}

# Parses ping output, appends every RTT to samples.tsv, and prints
# "transmitted received lost p50_ms p95_ms min_ms max_ms".
perf_parse_ping_rtts() {
  local log=$1 step=$2 payload_bytes=$3 path_label=$4 metric=$5
  python3 - "$log" "$SAMPLES_TSV" "$step" "$payload_bytes" "$path_label" "$metric" <<'PY'
import re
import sys

log_path, tsv_path, step, payload_bytes, path_label, metric = sys.argv[1:7]
rtt_re = re.compile(r"time=([0-9]+(?:\.[0-9]+)?)\s*ms")
sum_re = re.compile(r"(\d+)\s+packets transmitted,\s+(\d+)\s+received")

rtts = []
tx = 0
rx = 0
with open(log_path, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        if " bytes from " in line:
            m = rtt_re.search(line)
            if m:
                rtts.append(float(m.group(1)))
        sm = sum_re.search(line)
        if sm:
            tx = int(sm.group(1))
            rx = int(sm.group(2))

with open(tsv_path, "a", encoding="utf-8") as out:
    for idx, val in enumerate(rtts, 1):
        out.write(f"{step}\t{idx}\t{payload_bytes}\t{path_label}\t{metric}\t{val:.3f}\tms\n")

lost = max(0, tx - rx)
if not rtts:
    print(f"{tx}\t{rx}\t{lost}\t-1\t-1\t-1\t-1")
    sys.exit(0)

s = sorted(rtts)
def pct(vals, p):
    k = (len(vals) - 1) * p
    f = int(k)
    c = min(f + 1, len(vals) - 1)
    return vals[f] + (vals[c] - vals[f]) * (k - f)

print(f"{tx}\t{rx}\t{lost}\t{pct(s, 0.50):.3f}\t{pct(s, 0.95):.3f}\t{s[0]:.3f}\t{s[-1]:.3f}")
PY
}

# Prints "utime_ticks stime_ticks rss_kib clk_tck" for a live process from /proc.
perf_proc_stats() {
  local pid=$1
  python3 - "$pid" <<'PY'
import os
import sys

pid = sys.argv[1]
with open(f"/proc/{pid}/stat", "r", encoding="ascii") as f:
    stat_text = f.read()
# Field 2 (comm) may contain spaces; split only after the final ')'.
rest = stat_text[stat_text.rfind(")") + 2:].split()
utime = int(rest[11])
stime = int(rest[12])
rss_kib = -1
with open(f"/proc/{pid}/status", "r", encoding="ascii", errors="replace") as f:
    for line in f:
        if line.startswith("VmRSS:"):
            rss_kib = int(line.split()[1])
            break
clk_tck = os.sysconf("SC_CLK_TCK")
print(f"{utime}\t{stime}\t{rss_kib}\t{clk_tck}")
PY
}

perf_diff_ms() {
  python3 - "$1" "$2" <<'PY'
import sys
a, b = float(sys.argv[1]), float(sys.argv[2])
print(f"{b - a:+.3f}")
PY
}

perf_ratio() {
  python3 - "$1" "$2" <<'PY'
import sys
num, den = float(sys.argv[1]), float(sys.argv[2])
print(f"{num / den:.3f}" if den > 0 else "0.000")
PY
}

perf_ticks_ms() {
  python3 - "$1" "$2" <<'PY'
import sys
ticks, clk = int(sys.argv[1]), int(sys.argv[2])
print(f"{ticks * 1000.0 / clk:.3f}" if clk > 0 else "0.000")
PY
}

perf_summary_ms() {
  python3 - "$@" <<'PY'
import sys
vals = sorted(float(x) for x in sys.argv[1:])
if not vals:
    print("-1\t-1\t-1\t-1")
    sys.exit(0)
def pct(v, p):
    k = (len(v) - 1) * p
    f = int(k)
    c = min(f + 1, len(v) - 1)
    return v[f] + (v[c] - v[f]) * (k - f)
print(f"{vals[0]:.0f}\t{pct(vals, 0.50):.0f}\t{pct(vals, 0.95):.0f}\t{vals[-1]:.0f}")
PY
}

perf_hygiene() {
  local capture
  for capture in member-a member-b relay-1 relay-2; do
    relay_scan_pcap_canary ZHLAB-CANARY0001 ZHLAB-CANARY "$CANARY_HEX" "$OUTPUT_DIR/$capture.pcap" >/dev/null ||
      { printf '%s\n' "${capture} capture empty, invalid or contains plaintext"; return 1; }
  done
  lab_grep_absent -Ei '198\.18\.|10\.77\.|100\.64\.|[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}' \
    "$OUTPUT_DIR"/zedhubd-{a,b,c}.log ||
    { printf '%s\n' 'address or identifier in agent logs, or unreadable logs'; return 1; }
  lab_grep_absent -Ei '198\.18\.|10\.77\.|100\.64\.|[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}|zhpa_|BEGIN [A-Z ]*PRIVATE KEY' \
    "$SAMPLES_TSV" "$OUTPUT_DIR/result.txt" ||
    { printf '%s\n' 'address, identifier, or secret in samples.tsv or result.txt'; return 1; }
  local leaks
  leaks=$(awk -v ids="$NODE_A_ID $NODE_B_ID $NODE_C_ID $RELAY1_ID $RELAY2_ID 198.18. 10.77. 100.64." '
    BEGIN { n = split(ids, id, " ") }
    /path_select/ { for (i = 1; i <= n; i++) if (index($0, id[i])) { leaks++; break } }
    END { print leaks + 0 }' "$LOG_A" "$LOG_B")
  ((leaks == 0)) || { printf '%s\n' "events_with_identifiers=${leaks}"; return 1; }
  local cfg
  for cfg in "$CFG_A" "$CFG_B" "$CFG_C"; do
    grep -Fq '"portMapping":false' "$cfg" || { printf '%s\n' 'missing portMapping=false in agent config'; return 1; }
  done
  relay_assert_no_secrets || { printf '%s\n' 'secret scan failed'; return 1; }
}
