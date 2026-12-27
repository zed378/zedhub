#!/usr/bin/env bash
# P3-07 privileged Linux NAT-lab check of TCP and UDP rules (ADR-204).
# Reuses the setup of test/lab/relay.sh and the NATs of test/lab/upgrade.sh, and
# removes all zhlab- resources on exit, error or signal.
set +x
set -Eeuo pipefail
IFS=$'\n\t'
if [[ "${1:-}" == -h || "${1:-}" == --help ]]; then
  cat <<'EOF'
Usage: test/lab/acl.sh [--output DIR]
Publishes a policy with TCP and UDP rules from A to B. Checks allowed traffic,
denied ports, packets that bypass the filter of the sender, the closed other
direction and a policy change under open connections, over a relay and over the
direct path, with IPv4 and IPv6. ZHLAB_BIN_DIR works as in test/lab/relay.sh and
must also hold labinject.
EOF
  exit 0
fi

ACL_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/upgrade.sh
source "$ACL_DIR/lib/upgrade.sh"
ZHLAB_RELAY_SETUP_ONLY=1
ZHLAB_RELAY_BUDGET=240
ZHLAB_RESULT_PREFIX=acl
# shellcheck source=relay.sh
source "$ACL_DIR/relay.sh"

CANARY_HEX="5a484c41422d43414e41525930303031"
PEER="$ACL_DIR/lib/aclpeer.py"
IF_A=zhlab-wga
IF_B=zhlab-wgb
if [[ ! -x "$BIN_DIR/labinject" ]]; then
  [[ -z "${ZHLAB_BIN_DIR:-}" ]] || lab_die "ZHLAB_BIN_DIR has no labinject"
  (cd -- "$REPO_ROOT" && go build -trimpath -o "$BIN_DIR/labinject" ./test/lab/overlay/inject)
fi

NODE_A_V6=$(extract_kv "$NODE_A_INFO" ipv6)
NODE_B_V6=$(extract_kv "$NODE_B_INFO" ipv6)
NODE_C_ID=$(extract_node_id "$(lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_C" --json)")
NODE_C_INFO=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$NODE_C_ID" --db "$CTRL_DB_PATH" --network "$NETWORK_ID")
NODE_C_V4=$(extract_kv "$NODE_C_INFO" ipv4)
NODE_C_V6=$(extract_kv "$NODE_C_INFO" ipv6)

# publish [TCP_PORTS] replaces the policy, always from A to B only: ping alone, or
# also these TCP ports and UDP 5300.
publish() {
  local file="$OUTPUT_DIR/policy.json" rules rule
  local ends="\"sources\":[\"node:$NODE_A_ID\"],\"destinations\":[\"node:$NODE_B_ID\"]"
  rules="{$ends,\"protocol\":\"echo\",\"destinationPorts\":[]}"
  if (($#)); then
    for rule in "\"tcp\",\"destinationPorts\":$1" '"udp","destinationPorts":[5300]'; do
      rules+=",{$ends,\"protocol\":$rule}"
    done
  fi
  printf '{"version":1,"groups":[],"tests":[],"allow":[%s]}\n' "$rules" > "$file"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/labinject" -mode=publish-policy -db="$CTRL_DB_PATH" -network="$NETWORK_ID" -policy-file="$file"
}

# count NS CHAIN VERDICT prints the packets that this chain accepted or dropped.
count() {
  lab_ns_exec "$1" nft -j list chain inet zedhub_filter "$2" | python3 -c '
import json, sys
total = 0
for entry in json.load(sys.stdin)["nftables"]:
    expr = entry.get("rule", {}).get("expr", [])
    if any(sys.argv[1] in e for e in expr):
        total += sum(e["counter"]["packets"] for e in expr if "counter" in e)
print(total)' "$3"
}

peer() {
  local ns=$1
  shift
  lab_ns_exec "$ns" python3 "$PEER" "$@" >/dev/null 2>&1
}

arrived() { awk -v want="arrived $1 $2" 'index($0, want) { n++ } END { print n + 0 }' "$OUTPUT_DIR/serve-$3.log"; }

# inject NS IF SRC DST KIND SPORT DPORT writes 10 packets into the tunnel
# interface, past the filter of the sending agent. The port from 40000 up changes
# with each packet: WireGuard joins UDP packets of one flow, and the filter would
# count them as one.
inject() {
  local sport=$6 dport=$7 i
  for ((i = 0; i < 10; i++)); do
    lab_ns_exec "$1" "$BIN_DIR/labinject" -mode=send-tun -ifname="$2" -src="$3" -dst="$4" \
      -kind="$5" -sport="$sport" -dport="$dport"
    ((sport < 40000)) || sport=$((sport + 1))
    ((dport < 40000)) || dport=$((dport + 1))
  done
}

# expect_drop LABEL RX_NS CHAIN inject-arguments: the receiver drops all 10
# packets in CHAIN and accepts none there.
expect_drop() {
  local label=$1 rx=$2 chain=$3 drops accepts got=0 i
  shift 3
  drops=$(count "$rx" "$chain" drop)
  accepts=$(count "$rx" "$chain" accept)
  inject "$@"
  for ((i = 0; i < 30; i++)); do
    got=$(($(count "$rx" "$chain" drop) - drops))
    ((got < 10)) || break
    sleep 0.1
  done
  accepts=$(($(count "$rx" "$chain" accept) - accepts))
  if ((got != 10 || accepts != 0)); then
    PROBLEMS+=" $label(dropped=$got,accepted=$accepts)"
  fi
}

# Both nodes listen on allowed and denied ports, so silence proves the filter.
lab_ns_spawn "$MEMBER_A_NS" python3 "$PEER" serve 8080,8081,9090 5300,5301 > "$OUTPUT_DIR/serve-a.log" 2>&1 &
SERVE_A_PID=$!
CAPTURE_PIDS+=("$SERVE_A_PID")
lab_ns_spawn "$MEMBER_B_NS" python3 "$PEER" serve 8080,8081,9090 5300,5301 > "$OUTPUT_DIR/serve-b.log" 2>&1 &
SERVE_B_PID=$!
CAPTURE_PIDS+=("$SERVE_B_PID")
relay_wait_for_log "$OUTPUT_DIR/serve-a.log" "$SERVE_A_PID" 0 ready 5 "listener a"
relay_wait_for_log "$OUTPUT_DIR/serve-b.log" "$SERVE_B_PID" 0 ready 5 "listener b"

# wait_tcp ADDRESS PORT SECONDS
wait_tcp() {
  local deadline=$((SECONDS + $3))
  while ((SECONDS < deadline)); do
    peer "$MEMBER_A_NS" tcp "$1" "$2" 16 && return 0
    sleep 0.2
  done
  return 1
}

# check_path PATH runs every check for both address families.
check_path() {
  local path=$1 family a b c denied before after control
  for family in v4 v6; do
    if [[ $family == v4 ]]; then
      a=$NODE_A_V4 b=$NODE_B_V4 c=$NODE_C_V4
    else
      a=$NODE_A_V6 b=$NODE_B_V6 c=$NODE_C_V6
    fi
    PROBLEMS=
    peer "$MEMBER_A_NS" tcp "$b" 8080 1000000 || PROBLEMS+=" tcp8080"
    peer "$MEMBER_A_NS" tcp "$b" 8081 1000 || PROBLEMS+=" tcp8081"
    peer "$MEMBER_A_NS" udp "$b" 5300 || PROBLEMS+=" udp5300"
    if [[ -z "$PROBLEMS" ]]; then
      relay_record "${path}_${family}_allowed" PASS "1 MB over TCP and a UDP answer"
    else
      relay_record "${path}_${family}_allowed" FAIL "failed:${PROBLEMS}"
    fi

    PROBLEMS=
    denied=$(($(arrived tcp 9090 b) + $(arrived udp 5301 b) + $(arrived tcp 8080 a) + $(arrived udp 5300 a)))
    ! peer "$MEMBER_A_NS" tcp "$b" 9090 16 || PROBLEMS+=" tcp9090-open"
    ! peer "$MEMBER_A_NS" udp "$b" 5301 || PROBLEMS+=" udp5301-open"
    ! peer "$MEMBER_B_NS" tcp "$a" 8080 16 || PROBLEMS+=" reverse-tcp-open"
    ! peer "$MEMBER_B_NS" udp "$a" 5300 || PROBLEMS+=" reverse-udp-open"
    # Packets that a changed agent would send: they skip the filter of the sender.
    expect_drop denied-tcp "$MEMBER_B_NS" tcp_in "$MEMBER_A_NS" "$IF_A" "$a" "$b" tcp-syn 40001 9090
    expect_drop denied-tcp-ack "$MEMBER_B_NS" tcp_in "$MEMBER_A_NS" "$IF_A" "$a" "$b" tcp-ack 40001 9090
    expect_drop denied-udp "$MEMBER_B_NS" udp_in "$MEMBER_A_NS" "$IF_A" "$a" "$b" udp 40001 5301
    expect_drop reverse-tcp "$MEMBER_A_NS" tcp_in "$MEMBER_B_NS" "$IF_B" "$b" "$a" tcp-syn 40001 8080
    expect_drop reverse-from-allowed-port "$MEMBER_A_NS" tcp_in "$MEMBER_B_NS" "$IF_B" "$b" "$a" tcp-syn 8080 40002
    expect_drop answer-without-question "$MEMBER_A_NS" tcp_in "$MEMBER_B_NS" "$IF_B" "$b" "$a" tcp-synack 8080 40002
    expect_drop udp-answer-without-question "$MEMBER_A_NS" udp_in "$MEMBER_B_NS" "$IF_B" "$b" "$a" udp 5300 40002
    denied=$(($(arrived tcp 9090 b) + $(arrived udp 5301 b) + $(arrived tcp 8080 a) + $(arrived udp 5300 a) - denied))
    if [[ -z "$PROBLEMS" ]] && ((denied == 0)); then
      relay_record "${path}_${family}_denied" PASS "70 packets past the sender filter dropped, nothing reached a listener"
    else
      relay_record "${path}_${family}_denied" FAIL "reached_listener=${denied} problems:${PROBLEMS}"
    fi

    # WireGuard refuses the address of C from A. The UDP exchange afterwards
    # proves that the forged packets had their time to arrive.
    before="$(count "$MEMBER_B_NS" tcp_in accept) $(count "$MEMBER_B_NS" tcp_in drop) $(count "$MEMBER_B_NS" in_filter drop)"
    inject "$MEMBER_A_NS" "$IF_A" "$c" "$b" tcp-syn 40003 8080
    peer "$MEMBER_A_NS" udp "$b" 5300 || before=failed
    after="$(count "$MEMBER_B_NS" tcp_in accept) $(count "$MEMBER_B_NS" tcp_in drop) $(count "$MEMBER_B_NS" in_filter drop)"
    # The same packets with the address of A arrive, so the injection works.
    control=$(count "$MEMBER_B_NS" tcp_in accept)
    inject "$MEMBER_A_NS" "$IF_A" "$a" "$b" tcp-syn 40003 8080
    sleep 0.5
    control=$(($(count "$MEMBER_B_NS" tcp_in accept) - control))
    if [[ "$before" == "$after" ]] && ((control >= 10)); then
      relay_record "${path}_${family}_forged_source" PASS "0 of 10 forged packets reached the filter, control accepted=${control}"
    else
      relay_record "${path}_${family}_forged_source" FAIL "before=${before} after=${after} control=${control}"
    fi
    check_budget "${path}_${family}"
  done
}

# The first policy has to repeat the echo grant of the setup (ADR-201).
publish
publish '[8080,8081]'
if wait_tcp "$NODE_B_V4" 8081 30; then
  relay_record policy_active PASS "TCP and UDP rules in force on both agents"
else
  relay_record policy_active FAIL "no TCP connection within 30 s"
  exit 1
fi

# Direct UDP is blocked, so the relay carries everything.
upgrade_burst
if ((BURST_REPLIES == 20 && BURST_SENT == 0)); then
  relay_record relay_path PASS "direct_packets=0 relay_bytes=${BURST_RELAY}"
else
  relay_record relay_path FAIL "replies=${BURST_REPLIES} direct_packets=${BURST_SENT}"
fi
check_path relay

upgrade_start_flow "$OUTPUT_DIR/ping-upgrade.txt"
upgrade_unblock_direct
OK=1
upgrade_wait_event upgraded 1 60 || OK=0
sleep 1
upgrade_stop_flow
upgrade_burst
if ((OK == 1 && BURST_REPLIES == 20 && BURST_PASSED >= 40 && BURST_RELAY < 20000)); then
  relay_record direct_path PASS "direct_packets=${BURST_PASSED} relay_bytes=${BURST_RELAY}"
else
  relay_record direct_path FAIL "upgraded=${OK} replies=${BURST_REPLIES} direct_packets=${BURST_PASSED}"
fi
check_path direct

# A policy change stops the connection that lost its rule and keeps the other.
STREAMS=()
for spec in "v4 8080 $NODE_B_V4" "v4 8081 $NODE_B_V4" "v6 8080 $NODE_B_V6" "v6 8081 $NODE_B_V6"; do
  IFS=' ' read -r family port address <<< "$spec"
  lab_ns_spawn "$MEMBER_A_NS" python3 "$PEER" stream "$address" "$port" > "$OUTPUT_DIR/stream-$family-$port.log" 2>&1 &
  CAPTURE_PIDS+=("$!")
  STREAMS+=("$!")
done
sleep 2
publish '[8080]'
sleep 8
CUT=$(python3 -c 'import time; print(time.monotonic() - 3)')
sleep 1
for pid in "${STREAMS[@]}"; do relay_stop_pid "$pid" 2 || true; done
PROBLEMS=
GAPS=
for family in v4 v6; do
  for port in 8080 8081; do
    IFS=' ' read -r total late gap < <(awk -v cut="$CUT" '
      $2 == "answer" { n++; if ($1 > cut) late++; if (last && $1 - last > gap) gap = $1 - last; last = $1 }
      END { printf "%d %d %d\n", n, late, gap * 1000 }' "$OUTPUT_DIR/stream-$family-$port.log")
    ((total >= 5)) || PROBLEMS+=" $family-$port-never-ran"
    if [[ $port == 8080 ]]; then
      ((late > 0)) || PROBLEMS+=" $family-8080-stopped"
      GAPS+=" ${family}=${gap}"
    else
      ((late == 0)) || PROBLEMS+=" $family-8081-still-open"
    fi
  done
done
! peer "$MEMBER_A_NS" tcp "$NODE_B_V4" 8081 16 || PROBLEMS+=" new-8081-open"
expect_drop removed-rule "$MEMBER_B_NS" tcp_in "$MEMBER_A_NS" "$IF_A" "$NODE_A_V4" "$NODE_B_V4" tcp-ack 40005 8081
if [[ -z "$PROBLEMS" ]]; then
  relay_record policy_change PASS "removed port closed, other connections stayed open, longest_gap_ms:${GAPS}"
else
  relay_record policy_change FAIL "problems:${PROBLEMS}"
fi

if relay_assert_no_secrets; then
  relay_record ab21_no_secrets_in_evidence PASS "no pre-auth key or private key headers in output"
else
  relay_record ab21_no_secrets_in_evidence FAIL "secret pattern detected in output"
fi
((STEP_FAILURES == 0)) || exit 1
