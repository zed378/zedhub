#!/usr/bin/env bash
# Helpers for test/lab/proxy.sh, after lib/common.sh and lib/relay.sh.

proxy_fail() {
  relay_record "$STEP" FAIL "$1"
  exit 1
}

proxy_cleanup() {
  local rc=$? pid i
  trap '' HUP INT TERM
  set +e
  if ((rc != 0 && STEP_FAILURES == 0)); then
    relay_record "$STEP" FAIL "lab command exited with status $rc"
  fi
  for pid in "$FLOW_PID" "$CAP_PID" "$DAEMON_A_PID" "$DAEMON_B_PID" "$PROXY_PID" "$RELAY_PID" "$CTRL_PID"; do
    relay_stop_pid "$pid" 10 || true
  done
  if [[ -n "$FIXTURE_DIR" ]]; then rm -rf -- "$FIXTURE_DIR" || rc=1; fi
  for ((i=${#NAMESPACES[@]}-1; i>=0; i--)); do
    ip netns del "${NAMESPACES[i]}" || rc=1
  done
  if ((rc != 0 && STEP_FAILURES == 0)); then relay_record cleanup FAIL 'could not remove lab fixtures or namespaces'; fi
  printf 'test-lab: %s evidence: %s\n' "$RUN_TAG" "$OUTPUT_DIR"
  exit "$rc"
}

proxy_traps() {
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
}

# As in run.sh, defer signals until the cleanup trap owns the new object.
defer_signals() {
  trap 'pending=129' HUP
  trap 'pending=130' INT
  trap 'pending=143' TERM
}

new_namespace() {
  local ns=$1 pending=0
  [[ "$ns" == "$RUN_TAG-"* ]] || lab_die 'invalid namespace name'
  defer_signals
  ip netns add "$ns"
  NAMESPACES+=("$ns")
  proxy_traps
  if ((pending)); then exit "$pending"; fi
  lab_ns_exec "$ns" ip link set lo up
}

spawn() {
  local -n child=$1
  local pending=0
  shift
  defer_signals
  lab_ns_spawn "$@" &
  child=$!
  proxy_traps
  if ((pending)); then exit "$pending"; fi
}

stop() {
  local -n child=$1
  local rc=0 pending=0
  kill -0 "$child" 2>/dev/null || proxy_fail "$1 exited before the requested stop"
  defer_signals
  relay_stop_pid "$child" 15 || rc=$?
  child=
  proxy_traps
  if ((pending)); then exit "$pending"; fi
  ((rc == 0 || rc == 143)) || proxy_fail "$1 stop failed (exit=$rc)"
}

# relay_setup_symmetric_nat calls this with the same argument order as run.sh.
new_veth_pair() {
  local left=$1 right=$2 left_ns=$3 right_ns=$4
  [[ "$left" == zhlab-* && "$right" == zhlab-* ]] || lab_die 'invalid veth name'
  lab_ns_exec "$left_ns" ip link add "$left" type veth peer name "$right" netns "$right_ns"
  lab_ns_exec "$left_ns" ip link set "$left" up
  lab_ns_exec "$right_ns" ip link set "$right" up
}

proxy_topology() {
  local ns short=${RUN_ID:0:5}
  for ns in "$SVC_NS" "$PROXY_NS" "$MEMBER_A_NS" "$NAT_A_NS" "$MEMBER_B_NS" "$NAT_B_NS"; do
    new_namespace "$ns"
  done
  lab_ns_exec "$SVC_NS" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null
  relay_setup_symmetric_nat a "$NAT_A_NS" "$MEMBER_A_NS" "$SVC_NS" \
    "zhlab-ma-$short" "$IF_NA_IN" "$IF_NA_EXT" "$IF_SVC_A" \
    10.77.4.2 10.77.4.0/24 10.77.4.1 "$NAT_A_IP" "$SERVER_IP"
  relay_setup_symmetric_nat b "$NAT_B_NS" "$MEMBER_B_NS" "$SVC_NS" \
    "zhlab-mb-$short" "zhlab-nb-$short" "zhlab-eb-$short" "zhlab-sb-$short" \
    10.77.21.2 10.77.21.0/24 10.77.21.1 198.18.21.2 198.18.21.1
  # B uses ordinary SNAT, without the relay lab's per-destination STUN mappings.
  lab_ns_exec "$NAT_B_NS" nft -f - <<EOF
flush chain ip ${RUN_TAG}-b postrouting
add rule ip ${RUN_TAG}-b postrouting oifname "zhlab-eb-$short" ip saddr 10.77.21.2 meta l4proto { tcp, udp } snat to 198.18.21.2
EOF
  new_veth_pair "zhlab-px-$short" "zhlab-sp-$short" "$PROXY_NS" "$SVC_NS"
  lab_ns_exec "$SVC_NS" ip addr add 198.18.31.1/24 dev "zhlab-sp-$short"
  lab_ns_exec "$PROXY_NS" ip addr add "$PROXY_IP/24" dev "zhlab-px-$short"
  lab_ns_exec "$PROXY_NS" ip route add 198.18.0.0/16 via 198.18.31.1 dev "zhlab-px-$short"

  # Keep the drop policy. Count direct service dials separately from UDP probes.
  lab_ns_exec "$NAT_A_NS" nft -f - <<EOF
flush chain ip ${RUN_TAG}-a forward
add counter ip ${RUN_TAG}-a direct_control
add counter ip ${RUN_TAG}-a direct_relay
add rule ip ${RUN_TAG}-a forward iifname "$IF_NA_IN" oifname "$IF_NA_EXT" ip saddr 10.77.4.2 ip daddr $PROXY_IP tcp dport $PROXY_PORT counter accept
add rule ip ${RUN_TAG}-a forward iifname "$IF_NA_EXT" oifname "$IF_NA_IN" ip saddr $PROXY_IP tcp sport $PROXY_PORT ct state established accept
add rule ip ${RUN_TAG}-a forward iifname "$IF_NA_IN" ip daddr $SERVER_IP tcp dport 443 counter name direct_control drop
add rule ip ${RUN_TAG}-a forward iifname "$IF_NA_IN" ip daddr $SERVER_IP tcp dport $RELAY_PORT counter name direct_relay drop
add rule ip ${RUN_TAG}-a forward counter drop
EOF
  # Observe the far end of the veth, before the server routes traffic to the proxy.
  lab_ns_exec "$SVC_NS" nft -f - <<EOF
table ip ${RUN_TAG}-observe {
  counter passed { }
  counter escaped { }
  chain ingress_a {
    type filter hook prerouting priority -150; policy accept;
    iifname "$IF_SVC_A" ip saddr $NAT_A_IP ip daddr $PROXY_IP tcp dport $PROXY_PORT counter name passed return
    iifname "$IF_SVC_A" counter name escaped
  }
}
EOF
}

packets() {
  local ns=$SVC_NS table=$RUN_TAG-observe
  if [[ $1 == direct_* ]]; then ns=$NAT_A_NS; table=$RUN_TAG-a; fi
  lab_ns_exec "$ns" nft list counter ip "$table" "$1" |
    awk '$1 == "packets" && $2 ~ /^[0-9]+$/ { print $2; n++ } END { exit n != 1 }'
}

assert_no_direct_dials() {
  local control relay
  control=$(packets direct_control)
  relay=$(packets direct_relay)
  ((control == BLOCKED_WITHOUT_PROXY && relay == 0)) ||
    proxy_fail "direct TCP after proxyFile: controller=$((control - BLOCKED_WITHOUT_PROXY)) relay=$relay"
}

start_capture() {
  CAP_FILE="$OUTPUT_DIR/$1.pcap"
  CAP_LOG="$OUTPUT_DIR/tcpdump-$1.log"
  # Ethernet + minimum IPv4 header + ports. Basic credentials must not reach disk.
  spawn CAP_PID "$SVC_NS" tcpdump -nn -Q in --immediate-mode -U -s 38 -i "$IF_SVC_A" -w - \
    'ip or (ip6 and (tcp or udp))' \
    > "$CAP_FILE" 2> "$CAP_LOG"
  relay_wait_for_log "$CAP_LOG" "$CAP_PID" 0 'listening on' 5 tcpdump
}

check_capture() {
  local total good escaped
  stop CAP_PID
  grep -Eq '^0 packets dropped by kernel$' "$CAP_LOG" || proxy_fail 'lossy or incomplete capture'
  total=$(wc -c < "$CAP_FILE")
  # A filtered pcap has the same 24-byte header and loses a record for every mismatch.
  good=$(lab_ns_exec "$SVC_NS" tcpdump -nn -r - -w - \
    "src host $NAT_A_IP and dst host $PROXY_IP and tcp dst port $PROXY_PORT" < "$CAP_FILE" 2>> "$CAP_LOG" | wc -c)
  escaped=$(packets escaped)
  ((total > 24 && total == good && escaped == 0)) || proxy_fail "egress bytes=$total allowed_bytes=$good escaped=$escaped"
}

admin() {
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin "$@" --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE"
}

field() {
  awk -v key="$1=" '{for (i=1; i<=NF; i++) if (index($i,key)==1) {print substr($i,length(key)+1); n++}} END {exit n != 1}'
}

start_controller() {
  local log="$OUTPUT_DIR/controller-$1.log"
  spawn CTRL_PID "$SVC_NS" "$BIN_DIR/zedhub-controller" serve --controller-id "$CTRL_ID" \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --relay-key-dir "$RELAY_KEY_DIR" \
    --tls-cert "$FIXTURE_DIR/controller.crt" --tls-key "$FIXTURE_DIR/controller.key" \
    --listen "$CTRL_ADDR" --source-attribution direct-tcp > "$log" 2>&1
  relay_wait_for_log "$log" "$CTRL_PID" 0 'zedhub-controller listening on' 15 controller
}

start_relay() {
  local log="$OUTPUT_DIR/relay-$1.log"
  spawn RELAY_PID "$SVC_NS" "$BIN_DIR/zedhub-relay" --config "$FIXTURE_DIR/relay.json" > "$log" 2>&1
  relay_wait_for_log "$log" "$RELAY_PID" 0 'event=start outcome=success reason=none' 15 relay
}

start_proxy() {
  local log="$OUTPUT_DIR/proxy-$1.err.log"
  PROXY_LOG="$OUTPUT_DIR/proxy-$1.log"
  shift
  spawn PROXY_PID "$PROXY_NS" python3 "$SCRIPT_DIR/lib/connectproxy.py" --listen "$PROXY_ADDR" \
    --allow "$CTRL_ADDR" --allow "$RELAY_ADDR" --credentials-file "$CREDENTIALS" "$@" \
    > "$PROXY_LOG" 2> "$log"
  relay_wait_for_log "$log" "$PROXY_PID" 0 'proxy listening' 5 proxy
}

start_agent() {
  local name=$1 ns=$2 sock=$3 pid_var=$4 proxy=${5:-} config="$FIXTURE_DIR/$1.json"
  relay_write_agent_config "$config" "$CTRL_URL" "$CTRL_ID" "$CA_CERT" "$CA_CERT" "$FIXTURE_DIR/state-$name" 51820 "zhlab-wg$name"
  python3 - "$config" "$proxy" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    cfg = json.load(f)
cfg.update(portMapping=False, dnsMode="none")
if sys.argv[2]:
    cfg["proxyFile"] = sys.argv[2]
with open(sys.argv[1], "w") as f:
    json.dump(cfg, f)
PY
  spawn "$pid_var" "$ns" "$BIN_DIR/zedhubd" --config "$config" --socket "$sock" >> "$OUTPUT_DIR/zedhubd-$name.log" 2>&1
  relay_wait_for_socket "$sock" "${!pid_var}" 10 "member-$name"
}

enroll() {
  lab_ns_exec "$1" "$BIN_DIR/zedhub" up --socket "$2" --controller "$CTRL_URL" --network "$NETWORK_ID" \
    --preauth-key-file "$3" --json
}

member_info() {
  python3 - "$1" "$NETWORK_ID" <<'PY'
import ipaddress, json, sys
with open(sys.argv[1]) as f:
    status = json.load(f)
if not (status["controllerConnected"] and status["gateOpen"] and status["nodeID"] and status["networkID"] == sys.argv[2]):
    sys.exit(1)
v4, = [ipaddress.ip_interface(addr).ip for addr in status["addresses"] if ":" not in addr]
print(status["nodeID"], v4, sep="\t")
PY
}

wait_a() {
  relay_wait_for_status "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" "$OUTPUT_DIR/status-a-$1.json" present "$2" "$3" "A $1"
}

wait_b() {
  relay_wait_for_status "$MEMBER_B_NS" "$SOCK_B" "$DAEMON_B_PID" "$OUTPUT_DIR/status-b-$1.json" present "$2" "$3" "B $1"
}

wait_ping() {
  local deadline=$((SECONDS + $1)) start finish
  start=$(relay_now_ms)
  while ((SECONDS < deadline)); do
    if lab_ns_exec "$MEMBER_A_NS" ping -n -c 1 -W 1 "$NODE_B_V4" >> "$OUTPUT_DIR/ping-$STEP.log" 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  finish=$(relay_now_ms)
  proxy_fail "no A to B reply elapsed_ms=$((finish - start)) limit_ms=$(($1 * 1000))"
}

expect_no_ping() {
  local rc=0 log="$OUTPUT_DIR/ping-$STEP-down.log"
  lab_ns_exec "$MEMBER_A_NS" ping -n -c 5 -i 0.5 -W 1 "$NODE_B_V4" > "$log" 2>&1 || rc=$?
  [[ $rc == 1 ]] && grep -Eq '^5 packets transmitted, 0 received,' "$log" || proxy_fail "expected five unanswered pings (exit=$rc)"
}

recover_proxy() {
  local start finish
  start=$(relay_now_ms)
  start_proxy "$1"
  wait_ping 120
  finish=$(relay_now_ms)
  RECOVERED_MS=$((finish - start))
  ((RECOVERED_MS <= 120000)) || proxy_fail "recovered_ms=$RECOVERED_MS limit_ms=120000"
  wait_a "$1" '"controllerConnected":true' 10
  grep -Fxq "target=$CTRL_ADDR result=200" "$PROXY_LOG" || proxy_fail 'no new controller tunnel'
  grep -Fxq "target=$RELAY_ADDR result=200" "$PROXY_LOG" || proxy_fail 'no new relay tunnel'
  assert_no_direct_dials
}

flow_reply() {
  local lines
  lines=$(awk 'END { print NR }' "$FLOW_LOG")
  relay_wait_for_log "$FLOW_LOG" "$FLOW_PID" "$lines" " bytes from $NODE_B_V4:" "$1" 'running A to B ping'
}
