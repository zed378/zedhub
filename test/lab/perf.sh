#!/usr/bin/env bash
# P2-11 M2 privileged Linux NAT-lab measurements for relay and path timing.
# Reuses the two-member topology of test/lab/upgrade.sh (via relay.sh) with
# portMapping disabled, and cleans up all zhlab- resources on exit or signal.
set +x
set -Eeuo pipefail
IFS=$'\n\t'

usage() {
  cat <<'EOF'
Usage: test/lab/perf.sh [--output DIR]
Measures TCP-only relay delivery, first secure traffic time, direct vs relay
latency (64 and 1200 bytes with 10 ms netem on member uplinks), relay byte/CPU/
memory overhead, relay-to-direct upgrade time, and direct-to-relay fallback
time. Writes every raw observation to samples.tsv. Refuses an existing output
directory. ZHLAB_BIN_DIR works as in test/lab/relay.sh.
EOF
}

PERF_OUT=
PERF_ARGS=("$@")
while (($#)); do
  case "$1" in
    --output)
      (($# >= 2)) || { echo "test-lab: --output requires a directory" >&2; exit 1; }
      PERF_OUT=$2
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "test-lab: unknown argument: $1" >&2
      exit 1
      ;;
  esac
  shift
done
if [[ -n "$PERF_OUT" && ( -e "$PERF_OUT" || -L "$PERF_OUT" ) ]]; then
  echo "test-lab: output directory already exists: use a fresh directory" >&2
  exit 1
fi
set -- ${PERF_ARGS[@]+"${PERF_ARGS[@]}"}

PERF_START="$SECONDS"
PERF_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/upgrade.sh
source "$PERF_DIR/lib/upgrade.sh"
# shellcheck source=lib/perf.sh
source "$PERF_DIR/lib/perf.sh"
ZHLAB_RELAY_SETUP_ONLY=1
ZHLAB_RELAY_BUDGET=350
ZHLAB_RESULT_PREFIX=perf
FLOW_PID=
PERF_STEP=step1_setup
# shellcheck source=relay.sh
source "$PERF_DIR/relay.sh"

CANARY_HEX="5a484c41422d43414e41525930303031"
LOG_A="$OUTPUT_DIR/zedhubd-a.log"
LOG_B="$OUTPUT_DIR/zedhubd-b.log"
SAMPLES_TSV="$OUTPUT_DIR/samples.tsv"
printf 'step\tsample\tpayload_bytes\tpath\tmetric\tvalue\tunit\n' > "$SAMPLES_TSV"
printf 'perf_budget_seconds=%s\n' "$ZHLAB_RELAY_BUDGET" >> "$OUTPUT_DIR/manifest.txt"
printf 'port_mapping=false\n' >> "$OUTPUT_DIR/manifest.txt"

relay_start_capture "$MEMBER_A_NS" "$IF_MA" "$OUTPUT_DIR/member-a.pcap" "$OUTPUT_DIR/tcpdump-a.log"
relay_start_capture "$MEMBER_B_NS" "$IF_MB" "$OUTPUT_DIR/member-b.pcap" "$OUTPUT_DIR/tcpdump-b.log"
relay_start_capture "$RELAY1_NS" "$IF_R1" "$OUTPUT_DIR/relay-1.pcap" "$OUTPUT_DIR/tcpdump-r1.log"
relay_start_capture "$RELAY2_NS" "$IF_R2" "$OUTPUT_DIR/relay-2.pcap" "$OUTPUT_DIR/tcpdump-r2.log"

# Step 2: relay over TCP only. Drop all outbound UDP from A and B except to
# their own NAT gateway (also dropping UDP to the relays), then send 50 pings
# after the first answer and require 0 lost.
PERF_STEP=step2_tcp_only
check_budget "$PERF_STEP"
perf_block_direct
perf_drop_all_udp "$MEMBER_A_NS" "10.77.4.1"
perf_drop_all_udp "$MEMBER_B_NS" "10.77.21.1"
S2_OK=1
perf_wait_ping "$MEMBER_A_NS" "$NODE_B_V4" 30 || S2_OK=0
S2_FIRST_MS=$PING_MS
S2_SENT0=$(upgrade_counter ab_sent)
S2_RELAY0=$(upgrade_relay_bytes)
S2_LOG="$OUTPUT_DIR/ping-step2-tcp-only.txt"
lab_ns_exec "$MEMBER_A_NS" ping -n -D -c 50 -i 0.05 -W 2 -s 1000 -p "$CANARY_HEX" "$NODE_B_V4" > "$S2_LOG" 2>&1 || true
read -r S2_TX S2_RX S2_LOST S2_P50 S2_P95 S2_MIN S2_MAX < <(
  perf_parse_ping_rtts "$S2_LOG" "tcp_only" "1000" "relay_tcp" "rtt"
)
S2_DIRECT_PKTS=$(($(upgrade_counter ab_sent) - S2_SENT0))
S2_RELAY_BYTES=$(($(upgrade_relay_bytes) - S2_RELAY0))
S2_DROPS_A=$(perf_udp_drop_count "$MEMBER_A_NS")
S2_DROPS_B=$(perf_udp_drop_count "$MEMBER_B_NS")
perf_allow_udp "$MEMBER_A_NS"
perf_allow_udp "$MEMBER_B_NS"
if ((S2_OK == 1 && S2_TX == 50 && S2_RX == 50 && S2_LOST == 0 && S2_DIRECT_PKTS == 0 && S2_RELAY_BYTES > 0)); then
  relay_record "$PERF_STEP" PASS \
    "first_answer_ms=${S2_FIRST_MS} tx=${S2_TX} rx=${S2_RX} lost=${S2_LOST} direct_packets=${S2_DIRECT_PKTS} relay_bytes=${S2_RELAY_BYTES} udp_drops_a=${S2_DROPS_A} udp_drops_b=${S2_DROPS_B} p50_ms=${S2_P50} p95_ms=${S2_P95}"
else
  relay_record "$PERF_STEP" FAIL \
    "answered=${S2_OK} first_answer_ms=${S2_FIRST_MS} tx=${S2_TX} rx=${S2_RX} lost=${S2_LOST} direct_packets=${S2_DIRECT_PKTS} relay_bytes=${S2_RELAY_BYTES} udp_drops_a=${S2_DROPS_A} udp_drops_b=${S2_DROPS_B}"
fi

# Step 3: first secure traffic time (10 samples). Control session stays
# established; revoking and recreating the grant removes peer state in
# path.Manager, prober, and WireGuard without restarting either agent.
PERF_STEP=step3_first_secure_traffic
check_budget "$PERF_STEP"
perf_block_direct
S3_VALS=()
for i in $(seq 1 10); do
  perf_reset_peer
  S3_OK=0
  if perf_wait_ping "$MEMBER_A_NS" "$NODE_B_V4" 30; then
    S3_OK=1
    S3_VALS+=("$PING_MS")
    perf_sample "first_secure_traffic" "$i" "56" "relay" "elapsed" "$PING_MS" "ms"
  else
    perf_sample "first_secure_traffic" "$i" "56" "relay" "elapsed" "-1" "ms"
  fi
  ((S3_OK == 1)) || break
  # Each new peer costs one relay token request, and an agent may send 10 in 65 s
  # (ADR-164). Faster samples would measure that limit.
  sleep 6
  check_budget "$PERF_STEP"
done
if ((${#S3_VALS[@]} == 10)); then
  read -r S3_MIN S3_P50 S3_P95 S3_MAX < <(perf_summary_ms "${S3_VALS[@]}")
  S3_JOINED=$(IFS=,; echo "${S3_VALS[*]}")
  relay_record "$PERF_STEP" PASS \
    "samples=10 method=grant_revoke_create agent_restarts=0 min_ms=${S3_MIN} p50_ms=${S3_P50} p95_ms=${S3_P95} max_ms=${S3_MAX} raw_ms=${S3_JOINED}"
else
  relay_record "$PERF_STEP" FAIL "samples=${#S3_VALS[@]}/10 method=grant_revoke_create agent_restarts=0"
fi

# Step 4: relay vs direct latency with 10 ms netem on both member uplinks.
# Run relay first (already on relay with block-direct active), then unblock
# for direct. Same host, payload pattern, and ping parameters for both paths.
PERF_STEP=step4_relay_latency
check_budget "$PERF_STEP"
perf_block_direct
perf_add_netem "$MEMBER_A_NS" "$IF_MA" 10ms
perf_add_netem "$MEMBER_B_NS" "$IF_MB" 10ms

perf_wait_ping "$MEMBER_A_NS" "$NODE_B_V4" 20 || true
read -r S4_R1_RX0 S4_R1_TX0 < <(relay_iface_bytes "$RELAY1_NS" "$IF_R1")
read -r S4_R2_RX0 S4_R2_TX0 < <(relay_iface_bytes "$RELAY2_NS" "$IF_R2")
lab_ns_exec "$MEMBER_A_NS" ping -n -D -c 200 -i 0.02 -W 2 -s 64 -p "$CANARY_HEX" "$NODE_B_V4" > "$OUTPUT_DIR/ping-s4-relay-64.txt" 2>&1 || true
S4_R1200_P0=$(upgrade_counter ab_passed)
lab_ns_exec "$MEMBER_A_NS" ping -n -D -c 200 -i 0.02 -W 2 -s 1200 -p "$CANARY_HEX" "$NODE_B_V4" > "$OUTPUT_DIR/ping-s4-relay-1200.txt" 2>&1 || true
S4_R1200_PASSED=$(($(upgrade_counter ab_passed) - S4_R1200_P0))
read -r S4_R1_RX1 S4_R1_TX1 < <(relay_iface_bytes "$RELAY1_NS" "$IF_R1")
read -r S4_R2_RX1 S4_R2_TX1 < <(relay_iface_bytes "$RELAY2_NS" "$IF_R2")
S4_R1_BYTES=$(((S4_R1_RX1 - S4_R1_RX0) + (S4_R1_TX1 - S4_R1_TX0)))
S4_R2_BYTES=$(((S4_R2_RX1 - S4_R2_RX0) + (S4_R2_TX1 - S4_R2_TX0)))
S4_RELAY_TOTAL=$((S4_R1_BYTES + S4_R2_BYTES))

UP_A0=$(upgrade_events "$LOG_A" upgraded)
UP_B0=$(upgrade_events "$LOG_B" upgraded)
perf_start_flow "$OUTPUT_DIR/ping-s4-warmup-direct.txt"
sleep 0.5
perf_unblock_direct
S4_UP_OK=1
perf_wait_event_delta upgraded "$((UP_A0 + 1))" "$((UP_B0 + 1))" 35 || S4_UP_OK=0
perf_stop_flow

lab_ns_exec "$MEMBER_A_NS" ping -n -D -c 200 -i 0.02 -W 2 -s 64 -p "$CANARY_HEX" "$NODE_B_V4" > "$OUTPUT_DIR/ping-s4-direct-64.txt" 2>&1 || true
S4_D1200_P0=$(upgrade_counter ab_passed)
lab_ns_exec "$MEMBER_A_NS" ping -n -D -c 200 -i 0.02 -W 2 -s 1200 -p "$CANARY_HEX" "$NODE_B_V4" > "$OUTPUT_DIR/ping-s4-direct-1200.txt" 2>&1 || true
S4_D1200_PASSED=$(($(upgrade_counter ab_passed) - S4_D1200_P0))

perf_clear_netem "$MEMBER_A_NS" "$IF_MA"
perf_clear_netem "$MEMBER_B_NS" "$IF_MB"

read -r S4_R64_TX S4_R64_RX S4_R64_LOST S4_R64_P50 S4_R64_P95 S4_R64_MIN S4_R64_MAX < <(
  perf_parse_ping_rtts "$OUTPUT_DIR/ping-s4-relay-64.txt" "relay_latency" "64" "relay" "rtt"
)
read -r S4_R1200_TX S4_R1200_RX S4_R1200_LOST S4_R1200_P50 S4_R1200_P95 S4_R1200_MIN S4_R1200_MAX < <(
  perf_parse_ping_rtts "$OUTPUT_DIR/ping-s4-relay-1200.txt" "relay_latency" "1200" "relay" "rtt"
)
read -r S4_D64_TX S4_D64_RX S4_D64_LOST S4_D64_P50 S4_D64_P95 S4_D64_MIN S4_D64_MAX < <(
  perf_parse_ping_rtts "$OUTPUT_DIR/ping-s4-direct-64.txt" "relay_latency" "64" "direct" "rtt"
)
read -r S4_D1200_TX S4_D1200_RX S4_D1200_LOST S4_D1200_P50 S4_D1200_P95 S4_D1200_MIN S4_D1200_MAX < <(
  perf_parse_ping_rtts "$OUTPUT_DIR/ping-s4-direct-1200.txt" "relay_latency" "1200" "direct" "rtt"
)
S4_DIFF_P50_64=$(perf_diff_ms "$S4_D64_P50" "$S4_R64_P50")
S4_DIFF_P95_64=$(perf_diff_ms "$S4_D64_P95" "$S4_R64_P95")
S4_DIFF_P50_1200=$(perf_diff_ms "$S4_D1200_P50" "$S4_R1200_P50")
S4_DIFF_P95_1200=$(perf_diff_ms "$S4_D1200_P95" "$S4_R1200_P95")
if ((S4_UP_OK == 1 && S4_R64_RX == 200 && S4_R1200_RX == 200 && S4_D64_RX == 200 && S4_D1200_RX == 200 && S4_R1200_PASSED == 0 && S4_D1200_PASSED >= 380 && S4_RELAY_TOTAL > 0)); then
  relay_record "$PERF_STEP" PASS \
    "netem=10ms_each_uplink 64B: direct_p50=${S4_D64_P50}ms relay_p50=${S4_R64_P50}ms diff_p50=${S4_DIFF_P50_64}ms direct_p95=${S4_D64_P95}ms relay_p95=${S4_R64_P95}ms diff_p95=${S4_DIFF_P95_64}ms 1200B: direct_p50=${S4_D1200_P50}ms relay_p50=${S4_R1200_P50}ms diff_p50=${S4_DIFF_P50_1200}ms direct_p95=${S4_D1200_P95}ms relay_p95=${S4_R1200_P95}ms diff_p95=${S4_DIFF_P95_1200}ms r1_bytes=${S4_R1_BYTES} r2_bytes=${S4_R2_BYTES} relay1200_direct_pkts=${S4_R1200_PASSED} direct1200_direct_pkts=${S4_D1200_PASSED}"
else
  relay_record "$PERF_STEP" FAIL \
    "upgraded=${S4_UP_OK} rx_r64=${S4_R64_RX}/200 rx_r1200=${S4_R1200_RX}/200 rx_d64=${S4_D64_RX}/200 rx_d1200=${S4_D1200_RX}/200 relay1200_direct_pkts=${S4_R1200_PASSED} direct1200_direct_pkts=${S4_D1200_PASSED} r1_bytes=${S4_R1_BYTES} r2_bytes=${S4_R2_BYTES}"
fi

# Step 5: relay byte overhead plus relay process CPU time and RSS from /proc.
# Uses ICMP echo because the agent packet filter permits echo traffic only
# (S4(c)); each answered 1200-byte ping delivers 2400 ICMP payload bytes.
PERF_STEP=step5_relay_overhead
check_budget "$PERF_STEP"
perf_block_direct
perf_reset_peer
perf_wait_ping "$MEMBER_A_NS" "$NODE_B_V4" 20 || true

read -r MA_RX0 MA_TX0 < <(relay_iface_bytes "$MEMBER_A_NS" "$IF_MA")
read -r MB_RX0 MB_TX0 < <(relay_iface_bytes "$MEMBER_B_NS" "$IF_MB")
read -r R1_RX0 R1_TX0 < <(relay_iface_bytes "$RELAY1_NS" "$IF_R1")
read -r R2_RX0 R2_TX0 < <(relay_iface_bytes "$RELAY2_NS" "$IF_R2")
S5_PASSED0=$(upgrade_counter ab_passed)
read -r R1_U0 R1_S0 R1_RSS0 R1_CLK < <(perf_proc_stats "$RELAY1_PID")
read -r R2_U0 R2_S0 R2_RSS0 R2_CLK < <(perf_proc_stats "$RELAY2_PID")

S5_LOG="$OUTPUT_DIR/ping-step5-overhead.txt"
lab_ns_exec "$MEMBER_A_NS" ping -n -D -c 500 -i 0.01 -W 2 -s 1200 -p "$CANARY_HEX" "$NODE_B_V4" > "$S5_LOG" 2>&1 || true

read -r R1_U1 R1_S1 R1_RSS1 _ < <(perf_proc_stats "$RELAY1_PID")
read -r R2_U1 R2_S1 R2_RSS1 _ < <(perf_proc_stats "$RELAY2_PID")
S5_PASSED=$(($(upgrade_counter ab_passed) - S5_PASSED0))
read -r MA_RX1 MA_TX1 < <(relay_iface_bytes "$MEMBER_A_NS" "$IF_MA")
read -r MB_RX1 MB_TX1 < <(relay_iface_bytes "$MEMBER_B_NS" "$IF_MB")
read -r R1_RX1 R1_TX1 < <(relay_iface_bytes "$RELAY1_NS" "$IF_R1")
read -r R2_RX1 R2_TX1 < <(relay_iface_bytes "$RELAY2_NS" "$IF_R2")

read -r S5_TX S5_RX S5_LOST S5_P50 S5_P95 S5_MIN S5_MAX < <(
  perf_parse_ping_rtts "$S5_LOG" "relay_overhead" "1200" "relay" "rtt"
)
S5_PAYLOAD_BOTH=$((S5_RX * 1200 * 2))
S5_MA_TOTAL=$(((MA_RX1 - MA_RX0) + (MA_TX1 - MA_TX0)))
S5_MB_TOTAL=$(((MB_RX1 - MB_RX0) + (MB_TX1 - MB_TX0)))
S5_R1_TOTAL=$(((R1_RX1 - R1_RX0) + (R1_TX1 - R1_TX0)))
S5_R2_TOTAL=$(((R2_RX1 - R2_RX0) + (R2_TX1 - R2_TX0)))
S5_MA_RATIO=$(perf_ratio "$S5_MA_TOTAL" "$S5_PAYLOAD_BOTH")
S5_MB_RATIO=$(perf_ratio "$S5_MB_TOTAL" "$S5_PAYLOAD_BOTH")

if ((S5_R2_TOTAL >= S5_R1_TOTAL)); then
  S5_ACTIVE=relay2
  S5_CPU_BEFORE=$((R2_U0 + R2_S0))
  S5_CPU_AFTER=$((R2_U1 + R2_S1))
  S5_CPU_MS=$(perf_ticks_ms $((S5_CPU_AFTER - S5_CPU_BEFORE)) "$R2_CLK")
  S5_RSS_BEFORE=$R2_RSS0
  S5_RSS_AFTER=$R2_RSS1
  S5_ACTIVE_BYTES=$S5_R2_TOTAL
else
  S5_ACTIVE=relay1
  S5_CPU_BEFORE=$((R1_U0 + R1_S0))
  S5_CPU_AFTER=$((R1_U1 + R1_S1))
  S5_CPU_MS=$(perf_ticks_ms $((S5_CPU_AFTER - S5_CPU_BEFORE)) "$R1_CLK")
  S5_RSS_BEFORE=$R1_RSS0
  S5_RSS_AFTER=$R1_RSS1
  S5_ACTIVE_BYTES=$S5_R1_TOTAL
fi
perf_sample "relay_overhead" "1" "1200" "relay" "delivered_payload_bytes_both" "$S5_PAYLOAD_BOTH" "bytes"
perf_sample "relay_overhead" "1" "1200" "relay" "member_a_uplink_bytes" "$S5_MA_TOTAL" "bytes"
perf_sample "relay_overhead" "1" "1200" "relay" "member_a_bytes_per_payload_byte" "$S5_MA_RATIO" "ratio"
perf_sample "relay_overhead" "1" "1200" "relay" "member_b_uplink_bytes" "$S5_MB_TOTAL" "bytes"
perf_sample "relay_overhead" "1" "1200" "relay" "member_b_bytes_per_payload_byte" "$S5_MB_RATIO" "ratio"
perf_sample "relay_overhead" "1" "1200" "$S5_ACTIVE" "relay_bytes" "$S5_ACTIVE_BYTES" "bytes"
perf_sample "relay_overhead" "1" "1200" "$S5_ACTIVE" "cpu_before_ticks" "$S5_CPU_BEFORE" "ticks"
perf_sample "relay_overhead" "1" "1200" "$S5_ACTIVE" "cpu_after_ticks" "$S5_CPU_AFTER" "ticks"
perf_sample "relay_overhead" "1" "1200" "$S5_ACTIVE" "cpu_delta_ms" "$S5_CPU_MS" "ms"
perf_sample "relay_overhead" "1" "1200" "$S5_ACTIVE" "rss_before_kib" "$S5_RSS_BEFORE" "kib"
perf_sample "relay_overhead" "1" "1200" "$S5_ACTIVE" "rss_after_kib" "$S5_RSS_AFTER" "kib"

if ((S5_TX == 500 && S5_RX > 0 && S5_PASSED == 0 && S5_ACTIVE_BYTES > 0)); then
  relay_record "$PERF_STEP" PASS \
    "tx=${S5_TX} rx=${S5_RX} lost=${S5_LOST} payload_bytes_both=${S5_PAYLOAD_BOTH} member_a_bytes=${S5_MA_TOTAL} member_a_bytes_per_payload_byte=${S5_MA_RATIO} member_b_bytes=${S5_MB_TOTAL} member_b_bytes_per_payload_byte=${S5_MB_RATIO} active_relay=${S5_ACTIVE} relay_bytes=${S5_ACTIVE_BYTES} relay_cpu_ms=${S5_CPU_MS} relay_rss_kib=${S5_RSS_BEFORE}->${S5_RSS_AFTER} direct_packets=${S5_PASSED}"
else
  relay_record "$PERF_STEP" FAIL \
    "tx=${S5_TX} rx=${S5_RX} lost=${S5_LOST} payload_bytes_both=${S5_PAYLOAD_BOTH} active_relay=${S5_ACTIVE} relay_bytes=${S5_ACTIVE_BYTES} direct_packets=${S5_PASSED}"
fi

# Steps 6 and 7: 5 alternating samples of relay-to-direct (time from unblock
# to first direct data packet) and direct-to-relay (time from block to first
# answer over the relay). Each pair resets peer state via grant revoke/create
# so the 30 s lost-path cooldown (ADR-185) does not contaminate step 6.
R2D_VALS=()
D2R_VALS=()
for i in $(seq 1 5); do
  PERF_STEP=step6_relay_to_direct
  check_budget "$PERF_STEP"
  perf_block_direct
  perf_reset_peer
  perf_wait_ping "$MEMBER_A_NS" "$NODE_B_V4" 20 || true

  UP_A0=$(upgrade_events "$LOG_A" upgraded)
  UP_B0=$(upgrade_events "$LOG_B" upgraded)
  S6_PASSED0=$(upgrade_counter ab_passed)
  perf_start_flow "$OUTPUT_DIR/ping-s6-${i}.txt"
  sleep 0.5
  perf_unblock_direct
  S6_T0=$(relay_now_ms)
  S6_DEADLINE=$((SECONDS + 45))
  S6_OK=0
  S6_MS=-1
  while ((SECONDS < S6_DEADLINE)); do
    if (($(upgrade_counter ab_passed) > S6_PASSED0)); then
      S6_MS=$(($(relay_now_ms) - S6_T0))
      S6_OK=1
      break
    fi
    sleep 0.05
  done
  if ((S6_OK == 1)); then
    R2D_VALS+=("$S6_MS")
  fi
  perf_sample "relay_to_direct" "$i" "1000" "direct" "first_direct_data_packet" "$S6_MS" "ms"
  S6_UP_OK=1
  perf_wait_event_delta upgraded "$((UP_A0 + 1))" "$((UP_B0 + 1))" 25 || S6_UP_OK=0
  perf_stop_flow

  PERF_STEP=step7_direct_to_relay
  check_budget "$PERF_STEP"
  if ((S6_UP_OK == 1)); then
    FB_A0=$(upgrade_events "$LOG_A" fallback)
    FB_B0=$(upgrade_events "$LOG_B" fallback)
    S7_RELAY0=$(upgrade_relay_bytes)
    S7_LOG="$OUTPUT_DIR/ping-s7-${i}.txt"
    perf_start_flow "$S7_LOG"
    sleep 0.5
    perf_block_direct
    S7_T0_EPOCH=$(perf_epoch_ms)
    # Ignore any direct reply still in flight for 100 ms after block-direct.
    S7_MIN_MS=$((S7_T0_EPOCH + 100))
    S7_DEADLINE=$((SECONDS + 30))
    S7_OK=0
    S7_MS=-1
    while ((SECONDS < S7_DEADLINE)); do
      S7_CAND=$(perf_first_reply_after_ms "$S7_LOG" "$S7_T0_EPOCH" "$S7_MIN_MS")
      if ((S7_CAND >= 0)); then
        S7_MS=$S7_CAND
        S7_OK=1
        break
      fi
      sleep 0.05
    done
    S7_FB_OK=1
    perf_wait_event_delta fallback "$((FB_A0 + 1))" "$((FB_B0 + 1))" 25 || S7_FB_OK=0
    S7_RELAY_DELTA=$(($(upgrade_relay_bytes) - S7_RELAY0))
    perf_stop_flow
    if ((S7_OK == 1 && S7_FB_OK == 1 && S7_RELAY_DELTA > 0)); then
      D2R_VALS+=("$S7_MS")
    fi
    perf_sample "direct_to_relay" "$i" "1000" "relay" "first_relay_answer" "$S7_MS" "ms"
  else
    perf_sample "direct_to_relay" "$i" "1000" "relay" "first_relay_answer" "-1" "ms"
  fi
done

PERF_STEP=step6_relay_to_direct
if ((${#R2D_VALS[@]} == 5)); then
  read -r R2D_MIN R2D_P50 R2D_P95 R2D_MAX < <(perf_summary_ms "${R2D_VALS[@]}")
  R2D_JOINED=$(IFS=,; echo "${R2D_VALS[*]}")
  relay_record "$PERF_STEP" PASS \
    "samples=5 min_ms=${R2D_MIN} p50_ms=${R2D_P50} p95_ms=${R2D_P95} max_ms=${R2D_MAX} raw_ms=${R2D_JOINED}"
else
  relay_record "$PERF_STEP" FAIL "samples=${#R2D_VALS[@]}/5"
fi

PERF_STEP=step7_direct_to_relay
if ((${#D2R_VALS[@]} == 5)); then
  read -r D2R_MIN D2R_P50 D2R_P95 D2R_MAX < <(perf_summary_ms "${D2R_VALS[@]}")
  D2R_JOINED=$(IFS=,; echo "${D2R_VALS[*]}")
  relay_record "$PERF_STEP" PASS \
    "samples=5 min_ms=${D2R_MIN} p50_ms=${D2R_P50} p95_ms=${D2R_P95} max_ms=${D2R_MAX} raw_ms=${D2R_JOINED}"
else
  relay_record "$PERF_STEP" FAIL "samples=${#D2R_VALS[@]}/5"
fi

# Step 8: hygiene as in the other labs.
PERF_STEP=step8_hygiene
check_budget "$PERF_STEP"
for PID in ${CAPTURE_PIDS[@]+"${CAPTURE_PIDS[@]}"}; do
  relay_stop_capture "$PID"
done
CAPTURE_PIDS=()
HYGIENE_RC=0
HYGIENE_MSG=$(perf_hygiene 2>&1) || HYGIENE_RC=$?
if ((HYGIENE_RC == 0)); then
  relay_record "$PERF_STEP" PASS "no plaintext canary, no identifiers in agent/path logs or samples, portMapping=false, no secrets"
else
  relay_record "$PERF_STEP" FAIL "$HYGIENE_MSG"
fi

((STEP_FAILURES == 0)) || exit 1
