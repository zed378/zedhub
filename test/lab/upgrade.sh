#!/usr/bin/env bash
# P2-07 unit U6 privileged Linux NAT-lab check of path selection (ADR-185).
# Reuses the setup of test/lab/relay.sh with NATs of A and B that can open a
# direct path, and removes all zhlab- resources on exit, error or signal.
set +x
set -Eeuo pipefail
IFS=$'\n\t'
if [[ "${1:-}" == -h || "${1:-}" == --help ]]; then
  cat <<'EOF'
Usage: test/lab/upgrade.sh [--output DIR]
Checks first traffic over a relay, the change to a direct path, forged packets,
the loss of the direct path, the wait before the next try, and that nothing is
sent without a path. ZHLAB_BIN_DIR works as in test/lab/relay.sh.
EOF
  exit 0
fi

UPGRADE_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/upgrade.sh
source "$UPGRADE_DIR/lib/upgrade.sh"
ZHLAB_RELAY_SETUP_ONLY=1
ZHLAB_RELAY_BUDGET=290
ZHLAB_RESULT_PREFIX=upgrade
# shellcheck source=relay.sh
source "$UPGRADE_DIR/relay.sh"

CANARY_HEX="5a484c41422d43414e41525930303031"
LOG_A="$OUTPUT_DIR/zedhubd-a.log"
LOG_B="$OUTPUT_DIR/zedhubd-b.log"

NODE_C_ID=$(extract_node_id "$(lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_C" --json)")
NODE_C_V4=$(extract_kv "$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$NODE_C_ID" --db "$CTRL_DB_PATH" --network "$NETWORK_ID")" ipv4)
lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
  --db "$CTRL_DB_PATH" --network "$NETWORK_ID" --source "$NODE_A_ID" --dest "$NODE_C_ID" >/dev/null
# Installing a view interrupts traffic for a moment, which is not measured here.
relay_wait_for_status "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" "$OUTPUT_DIR/status-a2.json" present "\"nodeID\":\"$NODE_C_ID\"" 20 "member-a view of c"
relay_wait_for_status "$MEMBER_C_NS" "$SOCK_C" "$DAEMON_C_PID" "$OUTPUT_DIR/status-c.json" present "\"nodeID\":\"$NODE_A_ID\"" 20 "member-c view of a"

relay_start_capture "$MEMBER_A_NS" "$IF_MA" "$OUTPUT_DIR/member-a.pcap" "$OUTPUT_DIR/tcpdump-a.log"
CAP_A_PID=$LAST_CAPTURE_PID
relay_start_capture "$MEMBER_B_NS" "$IF_MB" "$OUTPUT_DIR/member-b.pcap" "$OUTPUT_DIR/tcpdump-b.log"
CAP_B_PID=$LAST_CAPTURE_PID

# wait_ping NS ADDRESS SECONDS sets PING_MS.
wait_ping() {
  local ns=$1 address=$2 start deadline=$((SECONDS + $3))
  start=$(relay_now_ms)
  while ((SECONDS < deadline)); do
    if lab_ns_exec "$ns" ping -n -c 1 -W 1 -p "$CANARY_HEX" "$address" >/dev/null 2>&1; then
      PING_MS=$(($(relay_now_ms) - start))
      return 0
    fi
    sleep 0.1
  done
  PING_MS=$(($(relay_now_ms) - start))
  return 1
}

# Step 2: direct UDP between A and B is blocked, so the relay carries the traffic.
OK=1
wait_ping "$MEMBER_A_NS" "$NODE_B_V4" 30 || OK=0
FIRST_MS=$PING_MS
upgrade_burst
if ((OK == 1 && BURST_REPLIES == 20 && BURST_SENT == 0 && BURST_RELAY > 80000)); then
  relay_record step2_relay_first PASS "first_answer_ms=${FIRST_MS} direct_packets=0 relay_bytes=${BURST_RELAY}"
else
  relay_record step2_relay_first FAIL "answered=${OK} replies=${BURST_REPLIES} direct_packets=${BURST_SENT} relay_bytes=${BURST_RELAY}"
fi
check_budget step3

# Step 3: with the block gone, both agents change to the direct path by themselves.
upgrade_start_flow "$OUTPUT_DIR/ping-upgrade.txt"
sleep 1
T0=$(relay_now_ms)
upgrade_unblock_direct
OK=1
upgrade_wait_event upgraded 1 60 || OK=0
sleep 1
upgrade_stop_flow
UP_A=${EVENT_A_MS:-$T0} UP_B=${EVENT_B_MS:-$T0}
upgrade_burst
if ((OK == 1 && BURST_REPLIES == 20 && BURST_PASSED >= 40 && BURST_RELAY < 20000 && FLOW_LOST == 0)); then
  relay_record step3_upgrade PASS "unblock_to_direct_ms a=$((UP_A - T0)) b=$((UP_B - T0)) (includes the 5 s trial) lost_pings=0 relay_bytes=${BURST_RELAY}"
else
  relay_record step3_upgrade FAIL "upgraded=${OK} a_ms=$((UP_A - T0)) b_ms=$((UP_B - T0)) lost_pings=${FLOW_LOST} replies=${BURST_REPLIES} direct_packets=${BURST_PASSED} relay_bytes=${BURST_RELAY}"
fi
check_budget step4

# Step 4: forged packets from the address of B reach A and change nothing (AB-06).
lab_ns_exec "$MEMBER_A_NS" nft -f - <<EOF
table ip zhlab-${RUN_ID}-forged {
  counter arrived { }
  chain input {
    type filter hook input priority 0; policy accept;
    ip saddr ${UPGRADE_B_IP} udp length 308 counter name arrived
  }
}
EOF
EVENTS_BEFORE=$(awk '/path_select/ { n++ } END { print n + 0 }' "$LOG_A" "$LOG_B")
upgrade_forge
sleep 15 # a flap would show in this time
upgrade_burst
EVENTS_AFTER=$(awk '/path_select/ { n++ } END { print n + 0 }' "$LOG_A" "$LOG_B")
FORGED=$(lab_ns_exec "$MEMBER_A_NS" nft list counter ip "zhlab-${RUN_ID}-forged" arrived | awk '$1 == "packets" { print $2 }')
if ((FORGED > 0 && EVENTS_AFTER == EVENTS_BEFORE && BURST_REPLIES == 20 && BURST_PASSED >= 40)); then
  relay_record step4_forged_packets PASS "arrived=${FORGED} path_changes=0 in 15 s"
else
  relay_record step4_forged_packets FAIL "arrived=${FORGED} path_changes=$((EVENTS_AFTER - EVENTS_BEFORE)) replies=${BURST_REPLIES} direct_packets=${BURST_PASSED}"
fi
check_budget step5

# Step 5: the direct path dies under traffic and the relay takes over.
upgrade_start_flow "$OUTPUT_DIR/ping-fallback.txt"
sleep 1
T0=$(relay_now_ms)
upgrade_block_direct
OK=1
upgrade_wait_event fallback 1 40 || OK=0
FALL_A=${EVENT_A_MS:-$T0} FALL_B=${EVENT_B_MS:-$T0}
sleep 2
upgrade_stop_flow
upgrade_burst
if ((OK == 1 && FLOW_GAP_MS <= 15000 && BURST_REPLIES == 20 && BURST_SENT == 0)); then
  relay_record step5_fallback PASS "longest_gap_ms=${FLOW_GAP_MS} a_ms=$((FALL_A - T0)) b_ms=$((FALL_B - T0)) direct_packets_after=0"
else
  relay_record step5_fallback FAIL "fallback=${OK} longest_gap_ms=${FLOW_GAP_MS} a_ms=$((FALL_A - T0)) b_ms=$((FALL_B - T0)) replies=${BURST_REPLIES} direct_packets_after=${BURST_SENT}"
fi
check_budget step6

# Step 6: C is behind a symmetric NAT, so A reaches it only through the relay
# (ADR-184). This runs while the lost path of B waits.
upgrade_unblock_direct
OK=1
wait_ping "$MEMBER_A_NS" "$NODE_C_V4" 20 || OK=0
lab_ns_exec "$MEMBER_A_NS" ping -n -c 10 -i 0.1 -W 2 -s 1000 "$NODE_C_V4" >/dev/null 2>&1 || OK=0
AC_SENT=$(upgrade_counter ac_sent)
AC_PORTS=$(lab_ns_exec "$SVC_NS" nft -j list set ip "zhlab-${RUN_ID}-count" ac_ports |
  python3 -c 'import json, sys; print(sum(len(o["set"].get("elem", [])) for o in json.load(sys.stdin)["nftables"] if "set" in o))')
if ((OK == 1 && AC_SENT == 0 && AC_PORTS <= 8)); then
  relay_record step6_symmetric_stays_on_relay PASS "direct_packets=0 probed_ports=${AC_PORTS}"
else
  relay_record step6_symmetric_stays_on_relay FAIL "answered=${OK} direct_packets=${AC_SENT} probed_ports=${AC_PORTS}"
fi

# Step 7: a lost path waits 30 s and then passes a new trial of 5 s (ADR-185).
OK=1
upgrade_wait_event upgraded 2 70 || OK=0
WAIT_A=$((${EVENT_A_MS:-$FALL_A} - FALL_A)) WAIT_B=$((${EVENT_B_MS:-$FALL_B} - FALL_B))
if ((OK == 1 && WAIT_A >= 34000 && WAIT_B >= 34000)); then
  relay_record step7_cooldown PASS "fallback_to_direct_ms a=${WAIT_A} b=${WAIT_B}"
else
  relay_record step7_cooldown FAIL "upgraded=${OK} a_ms=${WAIT_A} b_ms=${WAIT_B}"
fi
check_budget step8

# Step 8: without relays and without a direct path nothing is sent (AB-10).
relay_stop_pid "$RELAY1_PID" 10 || true
relay_stop_pid "$RELAY2_PID" 10 || true
RELAY1_PID=
RELAY2_PID=
upgrade_start_flow "$OUTPUT_DIR/ping-down.txt"
# B has to send too, or it would not notice the dead path.
lab_ns_spawn "$MEMBER_B_NS" ping -n -i 0.5 "$NODE_A_V4" >/dev/null 2>&1 &
PING_B_PID=$!
upgrade_block_direct
OK=1
upgrade_wait_event fallback 2 40 || OK=0
upgrade_stop_flow
relay_stop_pid "$PING_B_PID" 2 || true
relay_stop_capture "$CAP_A_PID"; CAP_A_PID=
relay_stop_capture "$CAP_B_PID"; CAP_B_PID=
relay_start_capture "$MEMBER_A_NS" "$IF_MA" "$OUTPUT_DIR/member-a-down.pcap" "$OUTPUT_DIR/tcpdump-a-down.log"
CAP_A_DOWN_PID=$LAST_CAPTURE_PID
relay_start_capture "$MEMBER_B_NS" "$IF_MB" "$OUTPUT_DIR/member-b-down.pcap" "$OUTPUT_DIR/tcpdump-b-down.log"
CAP_B_DOWN_PID=$LAST_CAPTURE_PID
PING_FAILED=0
lab_ns_exec "$MEMBER_A_NS" ping -n -c 5 -i 0.5 -W 1 "$NODE_B_V4" >/dev/null 2>&1 || PING_FAILED=1
relay_stop_capture "$CAP_A_DOWN_PID"; CAP_A_DOWN_PID=
relay_stop_capture "$CAP_B_DOWN_PID"; CAP_B_DOWN_PID=
# Probes to the peer continue, so only WireGuard packets are a violation. The
# address is a placeholder that no packet has.
WG_A=$(relay_check_uplink_no_peer_or_wg 192.0.2.255 "$OUTPUT_DIR/member-a-down.pcap" 2>&1) || true
WG_B=$(relay_check_uplink_no_peer_or_wg 192.0.2.255 "$OUTPUT_DIR/member-b-down.pcap" 2>&1) || true
if ((OK == 1 && PING_FAILED == 1)) && [[ "$WG_A" == clean* && "$WG_B" == clean* ]]; then
  relay_record step8_no_path_sends_nothing PASS "ping failed; no WireGuard packet on either uplink"
else
  relay_record step8_no_path_sends_nothing FAIL "fallback=${OK} ping_failed=${PING_FAILED} a=${WG_A} b=${WG_B}"
fi

# Step 9: no plaintext on the uplinks and no identifiers in the events.
SCAN_OK=1
SCAN=$(relay_scan_pcap_canary ZHLAB-CANARY0001 ZHLAB-CANARY "$CANARY_HEX" "$OUTPUT_DIR/member-a.pcap" "$OUTPUT_DIR/member-b.pcap" 2>&1) || SCAN_OK=0
if ((SCAN_OK == 1)); then
  relay_record step9_no_plaintext PASS "$SCAN"
else
  relay_record step9_no_plaintext FAIL "$SCAN"
fi
LEAKS=$(awk -v ids="$NODE_A_ID $NODE_B_ID $NODE_C_ID $RELAY1_ID $RELAY2_ID 198.18. 10.77. 100.64." '
  BEGIN { n = split(ids, id, " ") }
  /path_select/ { for (i = 1; i <= n; i++) if (index($0, id[i])) { leaks++; break } }
  END { print leaks + 0 }' "$LOG_A" "$LOG_B")
if ((LEAKS == 0)) && relay_assert_no_secrets; then
  relay_record ab21_logs PASS "no key, address or identifier in the path events"
else
  relay_record ab21_logs FAIL "events_with_identifiers=${LEAKS}"
fi

((STEP_FAILURES == 0)) || exit 1
