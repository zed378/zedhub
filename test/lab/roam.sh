#!/usr/bin/env bash
# P2-09 privileged Linux NAT-lab check of recovery after a network change
# (ADR-189). Uses the setup of test/lab/relay.sh with NATs of A and B that can
# open a direct path. C stays behind a symmetric NAT and has only the relay.
set +x
set -Eeuo pipefail
IFS=$'\n\t'
if [[ "${1:-}" == -h || "${1:-}" == --help ]]; then
  cat <<'EOF'
Usage: test/lab/roam.sh [--output DIR]
Moves node A: another address in the same network, another router and NAT, back
while the controller is down, and an address that is removed and returns. Each
move measures the time until traffic works and until it is direct again.
ZHLAB_BIN_DIR works as in test/lab/relay.sh.
EOF
  exit 0
fi

ROAM_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/upgrade.sh
source "$ROAM_DIR/lib/upgrade.sh"
# shellcheck source=lib/roam.sh
source "$ROAM_DIR/lib/roam.sh"
ZHLAB_RELAY_SETUP_ONLY=1
ZHLAB_RELAY_BUDGET=330
ZHLAB_RESULT_PREFIX=roam
# shellcheck source=relay.sh
source "$ROAM_DIR/relay.sh"
# Without set +e the restored status would end the trap before the cleanup.
trap 'rc=$?; set +e; roam_stop_flow; (exit "$rc"); relay_cleanup' EXIT

CANARY_HEX="5a484c41422d43414e41525930303031"
LOG_A="$OUTPUT_DIR/zedhubd-a.log"
NODE_C_ID=$(extract_node_id "$(lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_C" --json)")
NODE_C_V4=$(extract_kv "$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$NODE_C_ID" --db "$CTRL_DB_PATH" --network "$NETWORK_ID")" ipv4)
lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
  --db "$CTRL_DB_PATH" --network "$NETWORK_ID" --source "$NODE_A_ID" --dest "$NODE_C_ID" >/dev/null
relay_wait_for_status "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" "$OUTPUT_DIR/status-a2.json" present "\"nodeID\":\"$NODE_C_ID\"" 20 "member-a view of c"
relay_wait_for_status "$MEMBER_C_NS" "$SOCK_C" "$DAEMON_C_PID" "$OUTPUT_DIR/status-c.json" present "\"nodeID\":\"$NODE_A_ID\"" 20 "member-c view of a"
roam_setup
relay_start_capture "$MEMBER_A_NS" "$IF_MA" "$OUTPUT_DIR/member-a-home.pcap" "$OUTPUT_DIR/tcpdump-a-home.log"
relay_start_capture "$MEMBER_A_NS" "$IF_MR" "$OUTPUT_DIR/member-a-away.pcap" "$OUTPUT_DIR/tcpdump-a-away.log"
relay_start_capture "$MEMBER_B_NS" "$IF_MB" "$OUTPUT_DIR/member-b.pcap" "$OUTPUT_DIR/tcpdump-b.log"

# Step 2: the starting point is a direct path to B and the relay to C.
T0=$(roam_epoch_ms)
T1=$T0
upgrade_unblock_direct
roam_start_flow start
if roam_wait_direct home 90 && roam_wait_answers 20 && (($(roam_changes) == 0)); then
  relay_record step2_direct_at_home PASS "direct_after_ms=${DIRECT_MS} changes_seen=0"
else
  relay_record step2_direct_at_home FAIL "changes_seen=$(roam_changes)"
  exit 1
fi
roam_stop_flow

# Step 3: another address from the same router.
CHANGES_BEFORE=$(roam_changes)
roam_start_flow address
sleep 1
roam_move "$IF_MA" "$ROAM_HOME2_ADDR" "$ROAM_HOME_GW"
roam_check step3_new_address home2
roam_stop_flow
check_budget step4

# Step 4: another router with another NAT and another public address.
CHANGES_BEFORE=$(roam_changes)
roam_start_flow router
sleep 1
roam_move "$IF_MR" "$ROAM_AWAY_ADDR" "$ROAM_AWAY_GW"
roam_check step4_new_router away
roam_stop_flow
check_budget step5

# Step 5: the way back without a controller. A relay token works once and only the
# controller issues new ones, so traffic may stop until it is back (ADR-190).
relay_stop_pid "$CTRL_PID" 10 || true
CTRL_PID=
CHANGES_BEFORE=$(roam_changes)
roam_start_flow no-controller
sleep 1
roam_move "$IF_MA" "$ROAM_HOME_ADDR" "$ROAM_HOME_GW"
sleep 15
start_controller
DOWN_B=$(roam_first_answer "$FLOW_B")
T0=$(roam_epoch_ms)
T1=$T0
# The agent may wait up to 60 s before it tries the controller again (ADR-046).
if roam_wait_answers 75 && roam_wait_direct home 75 && (($(roam_changes) > CHANGES_BEFORE)); then
  relay_record step5_controller_back PASS "first_answer_without_controller_ms=${DOWN_B} after_start_ms: any_path=${ANY_B_MS} direct=${DIRECT_MS} relay_only_peer=${ANY_C_MS}"
else
  relay_record step5_controller_back FAIL "after_start_ms: any_path=${ANY_B_MS} direct=${DIRECT_MS} relay_only_peer=${ANY_C_MS}"
fi
roam_stop_flow
check_budget step6

# Step 6: the same address goes away and is back before the quiet time ends.
CHANGES_BEFORE=$(roam_changes)
roam_start_flow returned
sleep 1
roam_move "$IF_MA" "$ROAM_HOME_ADDR" "$ROAM_HOME_GW"
roam_check step6_returned_address home
roam_stop_flow

# Step 7: C was never reached directly, and nothing left without encryption.
C_DIRECT=$(roam_counter c_direct)
if ((C_DIRECT == 0)); then
  relay_record step7_symmetric_stays_on_relay PASS "direct_packets=0"
else
  relay_record step7_symmetric_stays_on_relay FAIL "direct_packets=${C_DIRECT}"
fi
for PID in ${CAPTURE_PIDS[@]+"${CAPTURE_PIDS[@]}"}; do
  relay_stop_capture "$PID"
done
SCAN_OK=1
SCAN=$(relay_scan_pcap_canary ZHLAB-CANARY0001 ZHLAB-CANARY "$CANARY_HEX" "$OUTPUT_DIR"/member-a-home.pcap "$OUTPUT_DIR"/member-a-away.pcap "$OUTPUT_DIR"/member-b.pcap 2>&1) || SCAN_OK=0
if ((SCAN_OK == 1)); then
  relay_record step8_no_plaintext PASS "$SCAN"
else
  relay_record step8_no_plaintext FAIL "$SCAN"
fi
LEAKS=$(awk '/event=network/ && /198\.18\.|10\.7[78]\.|100\.64\.|zhlab-/ { n++ } END { print n + 0 }' "$LOG_A")
DEGRADED=$(awk '/reason=monitor_degraded/ { n++ } END { print n + 0 }' "$LOG_A")
if ((LEAKS == 0 && DEGRADED == 0)) && relay_assert_no_secrets; then
  relay_record ab21_logs PASS "no key, address or interface in the network events"
else
  relay_record ab21_logs FAIL "events_with_addresses=${LEAKS} monitor_degraded=${DEGRADED}"
fi

((STEP_FAILURES == 0)) || exit 1
