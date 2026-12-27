#!/usr/bin/env bash
# P2-11 M1: ordered, real-agent NAT matrix (AC-09, ADR-184).
set +x
set -Eeuo pipefail
IFS=$'\n\t'
export LC_ALL=C
umask 077

MATRIX_START=$SECONDS
RUN_DEADLINE=$((MATRIX_START + 350)) # Reserve the last 10 s for teardown.
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
source "$SCRIPT_DIR/lib/common.sh"
source "$SCRIPT_DIR/lib/relay.sh"
source "$SCRIPT_DIR/lib/candidates.sh"
source "$SCRIPT_DIR/lib/upgrade.sh"
source "$SCRIPT_DIR/lib/matrix.sh"

case "${1:-}" in
  -h|--help)
    echo 'Usage: bash test/lab/matrix.sh [--output NEW_DIR] (ZHLAB_BIN_DIR reuses the four relay lab binaries)'
    exit 0 ;;
  --output) [[ $# == 2 && -n "$2" ]] || lab_die 'expected --output NEW_DIR' ;;
  *) (($# == 0)) || lab_die 'expected --output NEW_DIR' ;;
esac
[[ $(uname -s) == Linux && $EUID == 0 ]] || lab_die 'requires root on the dedicated Linux lab VM'
lab_require_commands ip nft go openssl python3 tcpdump ping awk grep cmp sha256sum wc tc
if [[ -n "${ZHLAB_BIN_DIR:-}" ]]; then relay_valid_bin_dir "$ZHLAB_BIN_DIR"; fi
if (($#)); then
  mkdir -m 0700 -- "$2" 2>/dev/null || lab_die 'use a fresh output directory'
fi
ZHLAB_TOPOLOGY_ONLY=1
source "$SCRIPT_DIR/run.sh"
OUTPUT_DIR=$(cd -P -- "$OUTPUT_DIR" && pwd)
cand_validate_output_dir "$OUTPUT_DIR"
ZHLAB_RESULT_PREFIX=matrix
STEP_FAILURES=0
MATRIX_STEP=step1_setup
CTRL_PID= FIXTURE_DIR=
RELAY_PIDS=() DAEMON_PIDS=() CAPTURE_PIDS=() WORKERS=()
trap matrix_cleanup EXIT
ip -o link show > "$OUTPUT_DIR/root-links.before.txt"
nft --stateless list ruleset | sha256sum > "$OUTPUT_DIR/root-nft.before.sha256"
: > "$OUTPUT_DIR/result.txt"
mkdir -m 0700 -- "$OUTPUT_DIR/fixtures"
FIXTURE_DIR="$OUTPUT_DIR/fixtures"

SHORT_ID=${RUN_ID:0:5}
CTRL_IP=198.18.4.1 CTRL_ID=controller.zhlab.test
CTRL_URL="https://${CTRL_IP}:443"
RELAY_IPS=(198.18.31.2 198.18.32.2)
PROFILES=(full-cone restricted-cone port-restricted symmetric cgnat)
MEMBER_NAMES=(fc1 rc1 pr1 sy1 cg1 fc2 rc2 pr2 sy2 cg2)
CANARY_HEX=5a484c41422d43414e41525930303031
matrix_topology 2>/dev/null
matrix_router_rules > "$OUTPUT_DIR/routers.before.txt"
matrix_counters 2>/dev/null
matrix_binaries
{
  echo "run_id=$RUN_ID"
  echo "kernel=$(uname -srm)"
  echo "nft=$(nft --version)"
  echo "toolchain=$(go version)"
  echo 'synthetic_only=true networks=1 controller=1 relays=2 relay1_netem_delay=80ms agents=10 wireguard=userspace'
  echo 'cgnat=port-restricted-local,restricted-cone-provider portMapping=false'
  echo 'initial_values: five disjoint pairs per round; ICMP payload=1000 bytes interval=200ms; validation=10 packets'
  echo 'budget_seconds=360 path_window_seconds=60 clock=EPOCHREALTIME,ping-D,pcap origin=first_canary_ping'
  echo 'direct_ms=first_nonempty_wireguard_transport_either_direction percentiles=nearest_rank'
  echo 'relay_capture_metadata=outer addresses, timing and packet sizes (AB-09)'
} > "$OUTPUT_DIR/manifest.txt"
matrix_services
matrix_agents
matrix_capture
matrix_budget
relay_record "$MATRIX_STEP" PASS 'controller, two relays and ten enrolled agents behind separate NATs; no restarts'

MATRIX_STEP=step2_pairs
for round in {0..4}; do
  matrix_budget
  matrix_round "$round"
done
for i in "${!CAPTURE_PIDS[@]}"; do
  kill -0 "${CAPTURE_PIDS[i]}" 2>/dev/null || lab_die 'capture stopped early'
  relay_stop_capture "${CAPTURE_PIDS[i]}"
  unset 'CAPTURE_PIDS[i]'
done
matrix_report
matrix_budget

MATRIX_STEP=step3_no_openings
matrix_router_rules > "$OUTPUT_DIR/routers.after.txt"
if ((DIRECT_OK == 20)) && cmp -s "$OUTPUT_DIR/routers.before.txt" "$OUTPUT_DIR/routers.after.txt"; then
  relay_record "$MATRIX_STEP" PASS '20 direct pairs; all 12 router rulesets unchanged; portMapping=false'
else
  relay_record "$MATRIX_STEP" FAIL "direct_pairs=${DIRECT_OK}/20 or router rules changed"
fi

MATRIX_STEP=step4_no_plaintext
clean=0
for pcap in "${PCAPS[@]}"; do
  if relay_scan_pcap_canary ZHLAB-CANARY0001 ZHLAB-CANARY "$CANARY_HEX" "$pcap" >/dev/null; then
    clean=$((clean + 1))
  fi
done
if ((clean == 12)); then
  relay_record "$MATRIX_STEP" PASS 'ten uplink and two relay captures nonempty and canary-free'
else
  relay_record "$MATRIX_STEP" FAIL "clean_nonempty_captures=${clean}/12"
fi

MATRIX_STEP=step5_ab21_logs
for pid in "${DAEMON_PIDS[@]}" "${RELAY_PIDS[@]}" "$CTRL_PID"; do
  kill -0 "$pid" 2>/dev/null || lab_die 'lab service exited early'
done
matrix_stop_services
if matrix_logs_clean && relay_assert_no_secrets; then
  relay_record "$MATRIX_STEP" PASS 'no address, identifier or key detected in logs'
else
  relay_record "$MATRIX_STEP" FAIL 'sensitive data or unreadable evidence'
fi
matrix_budget
MATRIX_STEP=
((STEP_FAILURES == 0))
