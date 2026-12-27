#!/usr/bin/env bash
set +x
set -Eeuo pipefail
IFS=$'\n\t'
if [[ "${1:-}" == -h || "${1:-}" == --help ]]; then
  cat <<'EOF'
Usage: test/lab/netcheck.sh [--output DIR]
Checks NAT observations, direct and relayed ping and status, and netcheck with
UDP blocked. ZHLAB_BIN_DIR works as in test/lab/relay.sh.
EOF
  exit 0
fi

NETCHECK_START="$SECONDS"
NETCHECK_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$NETCHECK_DIR/lib/upgrade.sh"
source "$NETCHECK_DIR/lib/netcheck.sh"
ZHLAB_RELAY_SETUP_ONLY=1
ZHLAB_RELAY_BUDGET=165
ZHLAB_RESULT_PREFIX=netcheck
FLOW_PID=
NETCHECK_STEP=step1_setup
source "$NETCHECK_DIR/relay.sh"

NETCHECK_STEP=step2_full_cone
printf 'netcheck_budget_seconds=%s\n' "$ZHLAB_RELAY_BUDGET" >> "$OUTPUT_DIR/manifest.txt"
check_budget "$NETCHECK_STEP"
CANARY_HEX=5a484c41422d43414e41525930303031
relay_start_capture "$MEMBER_A_NS" "$IF_MA" "$OUTPUT_DIR/member-a.pcap" "$OUTPUT_DIR/tcpdump-a.log"
relay_start_capture "$MEMBER_B_NS" "$IF_MB" "$OUTPUT_DIR/member-b.pcap" "$OUTPUT_DIR/tcpdump-b.log"
relay_start_capture "$RELAY1_NS" "$IF_R1" "$OUTPUT_DIR/relay-1.pcap" "$OUTPUT_DIR/tcpdump-r1.log"
relay_start_capture "$RELAY2_NS" "$IF_R2" "$OUTPUT_DIR/relay-2.pcap" "$OUTPUT_DIR/tcpdump-r2.log"
relay_wait_for_log "$OUTPUT_DIR/zedhubd-a.log" "$DAEMON_A_PID" 0 'event=relay_path outcome=success reason=up' 20 'initial relay path' ||
  netcheck_fail 'relay path did not come up'
netcheck_round "$MEMBER_A_NS" "$SOCK_A" full-cone "$UPGRADE_A_IP"

NETCHECK_STEP=step3_symmetric
check_budget "$NETCHECK_STEP"
netcheck_round "$MEMBER_B_NS" "$SOCK_B" symmetric "$UPGRADE_B_IP"

NETCHECK_STEP=step4_direct
check_budget "$NETCHECK_STEP"
upgrade_start_flow /dev/null
upgrade_unblock_direct
netcheck_path upgraded direct 60

NETCHECK_STEP=step5_fallback
check_budget "$NETCHECK_STEP"
upgrade_block_direct
netcheck_path fallback relay 40
relay_stop_pid "$FLOW_PID" 2 || true
FLOW_PID=

NETCHECK_STEP=step6_udp_blocked
check_budget "$NETCHECK_STEP"
netcheck_block_relay_udp
netcheck_round "$MEMBER_A_NS" "$SOCK_A" blocked "$UPGRADE_A_IP"

NETCHECK_STEP=step7_hygiene
check_budget "$NETCHECK_STEP"
for PID in "${CAPTURE_PIDS[@]}"; do
  relay_stop_capture "$PID"
done
CAPTURE_PIDS=()
netcheck_hygiene
check_budget "$NETCHECK_STEP"
relay_record "$NETCHECK_STEP" PASS 'agent logs and peer diagnostics clean; no plaintext canary on either uplink or relay'
