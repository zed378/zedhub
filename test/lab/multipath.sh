#!/usr/bin/env bash
# PG-53(c): exercise the P2-07 selector with two real direct paths.
set +x
set -Eeuo pipefail
IFS=$'\n\t'
umask 077
export LC_ALL=C
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
source "$SCRIPT_DIR/lib/common.sh"
source "$SCRIPT_DIR/lib/relay.sh"
source "$SCRIPT_DIR/lib/proxy.sh"
source "$SCRIPT_DIR/lib/multipath.sh"

OUTPUT_DIR=
while (($#)); do
  case "$1" in
    --output) (($# >= 2)) || lab_die '--output requires a directory'; OUTPUT_DIR=$2; shift ;;
    -h|--help)
      echo 'Usage: test/lab/multipath.sh [--output DIR]'
      echo 'Run as root on the dedicated Linux lab VM. ZHLAB_BIN_DIR selects prebuilt binaries.'
      exit 0 ;;
    *) lab_die "unknown argument: $1" ;;
  esac
  shift
done

[[ $(uname -s) == Linux && $(id -u) == 0 ]] || lab_die 'requires root on the dedicated Linux lab VM'
[[ -n ${EPOCHREALTIME:-} ]] || lab_die 'requires Bash 5 or newer'
lab_require_commands ip nft tc openssl python3 tcpdump ping curl awk grep tee stdbuf
if [[ -n ${ZHLAB_BIN_DIR:-} ]]; then
  relay_valid_bin_dir "$ZHLAB_BIN_DIR"
else
  lab_require_commands go
fi
RUN_ID=${ZHLAB_RUN_ID:-$(date -u +%Y%m%d%H%M%S)$$}
[[ $RUN_ID =~ ^[A-Za-z0-9]+$ ]] || lab_die 'invalid ZHLAB_RUN_ID'
RUN_TAG=zhlab-$RUN_ID
if [[ -z $OUTPUT_DIR ]]; then
  OUTPUT_DIR=$(mktemp -d "/tmp/$RUN_TAG-multipath.XXXXXX")
else
  relay_validate_output_dir "$OUTPUT_DIR"
  mkdir -p -- "$OUTPUT_DIR"
  OUTPUT_DIR=$(CDPATH= cd -P -- "$OUTPUT_DIR" && pwd)
  shopt -s nullglob dotglob
  existing=("$OUTPUT_DIR"/*)
  shopt -u nullglob dotglob
  ((${#existing[@]} == 0)) || lab_die 'use an empty evidence directory'
  chmod 700 -- "$OUTPUT_DIR"
fi
: > "$OUTPUT_DIR/result.txt"
ZHLAB_RESULT_PREFIX=multipath
STEP=setup STEP_FAILURES=0
FIXTURE_DIR= CTRL_PID= RELAY_PID= DAEMON_A_PID= DAEMON_B_PID= FLOW_PID=
NAMESPACES=() CAPTURE_PIDS=()
trap multipath_cleanup EXIT
proxy_traps

SVC_NS=$RUN_TAG-svc MEMBER_A_NS=$RUN_TAG-a-member MEMBER_B_NS=$RUN_TAG-b-member
SERVER_IP=198.18.4.1
CTRL_ID=controller.zhlab.test CTRL_ADDR=$SERVER_IP:443 CTRL_URL=https://$SERVER_IP:443
RELAY_TLS_NAME=relay.zhlab.test RELAY_PORT=8443
RELAY_ADDR=$SERVER_IP:$RELAY_PORT RELAY_METRICS=127.0.0.1:9101
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
multipath_topology

# As in proxy.sh, keep all private state under one short, trap-owned path.
FIXTURE_DIR=$(mktemp -d /tmp/zhlab-multipath.XXXXXX)
BIN_DIR=${ZHLAB_BIN_DIR:-$FIXTURE_DIR/bin}
if [[ -z ${ZHLAB_BIN_DIR:-} ]]; then
  mkdir -- "$BIN_DIR"
  (cd -- "$REPO_ROOT" && lab_ns_exec "$SVC_NS" env GOPROXY=off go build -trimpath -o "$BIN_DIR/" \
    ./cmd/zedhub-controller ./cmd/zedhub-relay ./cmd/zedhubd ./cmd/zedhub)
fi
CTRL_DB_PATH=$FIXTURE_DIR/db/controller.db RELAY_KEY_DIR=$FIXTURE_DIR/relay-keys
PEPPER_FILE=$FIXTURE_DIR/pepper.key CA_CERT=$FIXTURE_DIR/ca.crt
SOCK_A=$FIXTURE_DIR/run-a/agent.sock SOCK_B=$FIXTURE_DIR/run-b/agent.sock
mkdir -- "$FIXTURE_DIR/db" "$RELAY_KEY_DIR"
openssl rand -out "$PEPPER_FILE" 32
relay_make_ca "$CA_CERT" "$FIXTURE_DIR/ca.key" "$FIXTURE_DIR/ca.ext"
for role in controller relay; do
  relay_issue_leaf_cert "$CA_CERT" "$FIXTURE_DIR/ca.key" "$FIXTURE_DIR/ca.srl" \
    "$FIXTURE_DIR/$role.crt" "$FIXTURE_DIR/$role.key" "$SERVER_IP" "$role.zhlab.test"
done
rm -f -- "$FIXTURE_DIR/ca.key"
start_controller initial
admin bootstrap >/dev/null
admin relay-key generate --relay-key-dir "$RELAY_KEY_DIR" >/dev/null
NETWORK_ID=$(admin network create --name net1 --ipv4-prefix 100.64.10.0/24 | field id)
relay_write_init_config "$FIXTURE_DIR/init.json" "$SERVER_IP:3478" "$FIXTURE_DIR/relay-id"
RELAY_PUB=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-relay" --config "$FIXTURE_DIR/init.json" --print-identity)
RELAY_ID=$(admin relay add --name relay1 --hostname "$SERVER_IP" --tls-name "$RELAY_TLS_NAME" \
  --tcp-port "$RELAY_PORT" --udp-stun-port 3478 --ipv4 "$SERVER_IP" --identity-key "$RELAY_PUB" | field relay_id)
relay_write_config "$FIXTURE_DIR/relay.json" "$SERVER_IP:3478" "$FIXTURE_DIR/relay-id" "$RELAY_ID" \
  "$CTRL_ID" "$CTRL_URL" "$CA_CERT" "$RELAY_ADDR" "$FIXTURE_DIR/relay.crt" "$FIXTURE_DIR/relay.key" "$RELAY_METRICS"
start_relay initial
for name in a b; do
  admin preauth-key create --network "$NETWORK_ID" | field key > "$FIXTURE_DIR/$name.preauth"
done

for iface in zhlab-a1 zhlab-a2 zhlab-as zhlab-bs; do
  capture_link "$iface"
done
# lib/proxy.sh:201-216 sets portMapping=false and dnsMode=none for both agents.
start_agent a "$MEMBER_A_NS" "$SOCK_A" DAEMON_A_PID
start_agent b "$MEMBER_B_NS" "$SOCK_B" DAEMON_B_PID
enroll "$MEMBER_A_NS" "$SOCK_A" "$FIXTURE_DIR/a.preauth" > "$OUTPUT_DIR/up-a.json"
enroll "$MEMBER_B_NS" "$SOCK_B" "$FIXTURE_DIR/b.preauth" > "$OUTPUT_DIR/up-b.json"
rm -f -- "$FIXTURE_DIR/a.preauth" "$FIXTURE_DIR/b.preauth"
# Status, relay and ping readiness budgets follow proxy.sh steps 2, 3 and 7.
wait_a initial '"state":"connected"' 20
wait_b initial '"state":"connected"' 20
info_a=$(member_info "$OUTPUT_DIR/status-a-initial.json")
info_b=$(member_info "$OUTPUT_DIR/status-b-initial.json")
read -r NODE_A_ID NODE_A_V4 <<< "$info_a"
read -r NODE_B_ID NODE_B_V4 <<< "$info_b"
admin grant create --network "$NETWORK_ID" --source "$NODE_A_ID" --dest "$NODE_B_ID" >/dev/null
admin grant create --network "$NETWORK_ID" --source "$NODE_B_ID" --dest "$NODE_A_ID" >/dev/null
wait_a peer "\"nodeID\":\"$NODE_B_ID\"" 20
wait_b peer "\"nodeID\":\"$NODE_A_ID\"" 20
for name in a b; do
  pid_var=DAEMON_${name^^}_PID
  relay_wait_for_log "$OUTPUT_DIR/zedhubd-$name.log" "${!pid_var}" 0 'event=relay_path outcome=success reason=up' 30 'standby relay'
done
wait_ping 30
relay_record "$STEP" PASS 'both members connected, gates open, peer views and standby relay ready'

STEP=step1_faster
# One uninterrupted flow, with the payload and cadence of lib/roam.sh:94-102.
CANARY_HEX=5a484c41422d43414e41525930303031
FLOW_LOG=$OUTPUT_DIR/ping-a-b.log
spawn FLOW_PID "$MEMBER_A_NS" stdbuf -oL ping -n -D -i 0.2 -s 1000 -p "$CANARY_HEX" "$NODE_B_V4" > "$FLOW_LOG" 2>&1
flow_reply 5
wait_direct_link 1 "$DIRECT_LIMIT_MS"
wait_a direct '"path":"direct"' 10
wait_b direct '"path":"direct"' 10
baseline=$(forwarded_bytes)
mark initial
relay_record "$STEP" PASS "link=1 netem_rtt_ms=100/200 $SAMPLE"

STEP=step2_small_gain
# Half the 20% threshold still beats the 5 ms floor (select.go:176-177).
begin_flow_window
delay_link 2 90
mark small
wait_probes 1 "$MARK"
wait_probes 2 "$MARK"
sleep $((HOLD + 2 * TICK))
wait_direct_link 1 "$DIRECT_LIMIT_MS"
finish_flow_window
relay_record "$STEP" PASS "link=1 netem_rtt_ms=100/90 $SAMPLE $FLOW_RESULT"

STEP=step3_interrupted_trial
# A missed check evicts this confirmation (prober.go:1127-1172). Stagger the
# 25 s keepalives so link 1 can challenge during cooldown (prober.go:933-940).
begin_flow_window
delay_link 2 50
mark challenge
CHALLENGE=$MARK
wait_probes 2 "$MARK"
interrupt_trial
mark interrupted
# Cover the failed trial, then a hold and timeout of retries on the idle link.
sleep $((2 * HOLD + PROBE_TIMEOUT))
pause=$(trial_pause) || proxy_fail 'no time to restore link 2 that shows the cooldown'
sleep "$pause"
finish_flow_window
relay_record "$STEP" PASS "link=1 challenger interrupted before recheck extra_block_s=$pause $FLOW_RESULT"

STEP=step4_switch
begin_flow_window
mark restored
for ns in "$MEMBER_A_NS" "$MEMBER_B_NS"; do
  lab_ns_exec "$ns" nft delete table ip "$RUN_TAG-trial"
done
wait_direct_link 2 "$DIRECT_LIMIT_MS"
finish_flow_window
relay_record "$STEP" PASS "link=2 netem_rtt_ms=100/50 $SAMPLE $FLOW_RESULT"

STEP=step5_cooldown
begin_flow_window
delay_link 1 10
mark reverse
wait_direct_link 1 "$DIRECT_LIMIT_MS"
finish_flow_window
after=$(forwarded_bytes)
((after == baseline)) || proxy_fail 'relay forwarded traffic during direct selection'
relay_record "$STEP" PASS "link=1 netem_rtt_ms=10/50 $SAMPLE $FLOW_RESULT"

STEP=step6_hard_loss
begin_flow_window
mark failure
lab_ns_exec "$MEMBER_A_NS" tc qdisc replace dev zhlab-a1 root netem loss 100%
lab_ns_exec "$MEMBER_B_NS" tc qdisc replace dev zhlab-b1 root netem loss 100%
mark blocked
# Exclude the last in-flight reply before waiting for a fresh one (one ping interval).
sleep 0.2
flow_reply $((ANY_LIMIT_MS / 1000))
reply_seen=$(relay_now_ms)
any_ms=$((reply_seen - WINDOW_START))
((any_ms <= ANY_LIMIT_MS)) || proxy_fail "any_path_ms=$any_ms limit_ms=$ANY_LIMIT_MS"
wait_direct_link 2 "$DIRECT_LIMIT_MS" "$WINDOW_START"
finish_flow_window allow-loss
wait_a recovered '"path":"direct"' 10
wait_b recovered '"path":"direct"' 10
recovered=$(forwarded_bytes)
lab_ns_exec "$MEMBER_A_NS" tc -s qdisc show dev zhlab-a1 > "$OUTPUT_DIR/drop-a.txt"
grep -Eq 'dropped [1-9][0-9]*,' "$OUTPUT_DIR/drop-a.txt" || proxy_fail 'no observed drops on the failed egress'
lab_ns_exec "$MEMBER_A_NS" ip -4 addr show dev zhlab-a1 | grep -F 'inet 10.77.1.1/30 ' >/dev/null
lab_ns_exec "$MEMBER_B_NS" ip -4 addr show dev zhlab-b1 | grep -F 'inet 10.77.1.2/30 ' >/dev/null
relay_record "$STEP" PASS "link=2 any_path_ms=$any_ms direct_ms=$DIRECT_MS relay_bytes=$((recovered - after)) $SAMPLE $FLOW_RESULT"

STEP=step7_wire_evidence
stop FLOW_PID
stop DAEMON_A_PID
stop DAEMON_B_PID
check_captures
check_selections
relay_assert_no_secrets
relay_record "$STEP" PASS 'both switch timelines verified, four complete captures, no overlay packets or plaintext canary'
