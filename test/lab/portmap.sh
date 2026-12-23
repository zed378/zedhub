#!/usr/bin/env bash
# P2-08 privileged Linux NAT-lab check of router port mappings (ADR-187). Uses
# the setup of test/lab/relay.sh: A is behind a port-restricted NAT and C behind
# a symmetric one, so without a mapping they always need the relay (ADR-184).
set +x
set -Eeuo pipefail
IFS=$'\n\t'
if [[ "${1:-}" == -h || "${1:-}" == --help ]]; then
  cat <<'EOF'
Usage: test/lab/portmap.sh [--output DIR]
Checks a refused mapping, and a mapping with PCP, NAT-PMP and UPnP-IGD: direct
traffic, renewal and deletion. ZHLAB_BIN_DIR works as in test/lab/relay.sh and
may also hold portmapd.
EOF
  exit 0
fi

PORTMAP_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/upgrade.sh
source "$PORTMAP_DIR/lib/upgrade.sh"
# shellcheck source=lib/portmap.sh
source "$PORTMAP_DIR/lib/portmap.sh"
ZHLAB_RELAY_SETUP_ONLY=1
ZHLAB_RELAY_BUDGET=300
ZHLAB_RESULT_PREFIX=portmap
# shellcheck source=relay.sh
source "$PORTMAP_DIR/relay.sh"
# Without set +e the restored status would end the trap before the cleanup.
trap 'rc=$?; set +e; portmap_stop_router; (exit "$rc"); relay_cleanup' EXIT

CANARY_HEX="5a484c41422d43414e41525930303031"
PORTMAPD="$BIN_DIR/portmapd"
if [[ ! -x "$PORTMAPD" ]]; then
  PORTMAPD="$OUTPUT_DIR/portmapd"
  (cd -- "$PORTMAP_DIR/../.." && CGO_ENABLED=0 go build -trimpath -o "$PORTMAPD" ./test/lab/cmd/portmapd)
fi

NODE_C_ID=$(extract_node_id "$(lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_C" --json)")
NODE_C_V4=$(extract_kv "$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$NODE_C_ID" --db "$CTRL_DB_PATH" --network "$NETWORK_ID")" ipv4)
lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
  --db "$CTRL_DB_PATH" --network "$NETWORK_ID" --source "$NODE_A_ID" --dest "$NODE_C_ID" >/dev/null
relay_wait_for_status "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" "$OUTPUT_DIR/status-a2.json" present "\"nodeID\":\"$NODE_C_ID\"" 20 "member-a view of c"
upgrade_unblock_direct
# The router of C must accept what a mapping forwards.
lab_ns_exec "$NAT_C_NS" nft insert rule ip "zhlab-${RUN_ID}-nat-c" forward ct status dnat accept
relay_stop_pid "$DAEMON_C_PID" 10 || true
DAEMON_C_PID=

# Step 1: the router refuses, and the relay carries everything (AB-10).
portmap_start refuse 3600
OK=1
relay_wait_for_log "$LOG_C" "$DAEMON_C_PID" 0 "reason=refused protocol=pcp" 15 "refused mapping" || OK=0
sleep 12 # a direct path would pass its trial in this time
portmap_burst 20
if ((OK == 1 && BURST_REPLIES == 20 && BURST_SENT == 0 && $(portmap_events add) == 0)); then
  relay_record step1_refused_uses_relay PASS "replies=20 direct_packets=0 relay_bytes=${BURST_RELAY}"
else
  relay_record step1_refused_uses_relay FAIL "refused=${OK} replies=${BURST_REPLIES} direct_packets=${BURST_SENT}"
fi
portmap_stop
check_budget pcp

# old_flow: the router already has a flow from C to A on another port when the
# mapping arrives, so A sees the mapped port but C sees A at a rewritten one. C
# must learn that address from the ping of A (ADR-188).
old_flow_step() {
  local ok=1
  portmap_fresh_nat
  portmap_old_flow
  portmap_start pcp 3600 old-flow
  portmap_wait_event add 20 || ok=0
  portmap_wait_direct 60 || ok=0
  portmap_burst 20
  if ((ok == 1 && BURST_REPLIES == 20 && BURST_SENT == 40)); then
    relay_record old_flow_direct PASS "direct_after_ms=${DIRECT_MS} relay_bytes=${BURST_RELAY}"
  else
    relay_record old_flow_direct FAIL "direct=${ok} replies=${BURST_REPLIES} direct_packets=${BURST_SENT}"
  fi
  portmap_stop
  check_budget after_old_flow
}

# Steps 2 to 4: each protocol opens the direct path and cleans up. The controller
# accepts 4 challenges a minute from one machine (ADR-040), so the restarts of
# old_flow come after the renewal wait of the PCP step.
for MODE in pcp natpmp upnp; do
  portmap_fresh_nat
  LEASE=3600
  [[ "$MODE" == pcp ]] && LEASE=120
  portmap_start "$MODE" "$LEASE"
  OK=1
  portmap_wait_event add 20 || OK=0
  GRANT=$(awk '$1 == "add" { print $3 ":" $4 " lease " $5; exit }' "$PORTMAP_EVENTS")
  portmap_wait_direct 60 || OK=0
  portmap_burst 20
  if ((OK == 1 && BURST_REPLIES == 20 && BURST_SENT == 40 && BURST_RELAY < 20000)) &&
    [[ "$GRANT" == "${PORTMAP_C_IP}:51820 lease ${LEASE}" ]]; then
    relay_record "${MODE}_direct" PASS "direct_after_ms=${DIRECT_MS} relay_bytes=${BURST_RELAY}"
  else
    relay_record "${MODE}_direct" FAIL "direct=${OK} grant=${GRANT} replies=${BURST_REPLIES} direct_packets=${BURST_SENT} relay_bytes=${BURST_RELAY}"
  fi
  if [[ "$MODE" == pcp ]]; then
    if portmap_wait_event renew 65 && portmap_burst 20 && ((BURST_REPLIES == 20 && BURST_SENT == 40)); then
      relay_record pcp_renewal PASS "renewed at half of the 120 s lease, still direct"
    else
      relay_record pcp_renewal FAIL "renewals=$(portmap_events renew) replies=${BURST_REPLIES} direct_packets=${BURST_SENT}"
    fi
  fi
  portmap_stop
  if (($(portmap_events delete) == 1)) && grep -Fq 'reason=removed' "$LOG_C"; then
    relay_record "${MODE}_deleted" PASS "agent_stop_ms=${STOP_MS}"
  else
    relay_record "${MODE}_deleted" FAIL "deletions=$(portmap_events delete) agent_stop_ms=${STOP_MS}"
  fi
  check_budget "after_${MODE}"
  [[ "$MODE" != pcp ]] || old_flow_step
done

LEAKS=$(awk '/port_mapping/ && /198\.18\.|10\.77\.|100\.64\.|47000|51820/ { n++ } END { print n + 0 }' "$OUTPUT_DIR"/zedhubd-c-*.log)
if ((LEAKS == 0)) && relay_assert_no_secrets; then
  relay_record ab21_logs PASS "no key, address or port in the mapping events"
else
  relay_record ab21_logs FAIL "events_with_addresses=${LEAKS}"
fi

((STEP_FAILURES == 0)) || exit 1
