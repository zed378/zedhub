#!/usr/bin/env bash
# PG-53(a): CONNECT-only egress and a controller and relay on one IP.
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

OUTPUT_DIR=
while (($#)); do
  case "$1" in
    --output) (($# >= 2)) || lab_die '--output requires a directory'; OUTPUT_DIR=$2; shift ;;
    -h|--help)
      echo 'Usage: test/lab/proxy.sh [--output DIR]'
      echo 'Run as root on the dedicated Linux lab VM. Set ZHLAB_BIN_DIR to reuse the four Zedhub binaries.'
      exit 0 ;;
    *) lab_die "unknown argument: $1" ;;
  esac
  shift
done

[[ $(uname -s) == Linux && $(id -u) == 0 ]] || lab_die 'requires root on the dedicated Linux lab VM'
lab_require_commands ip nft sysctl openssl python3 tcpdump ping curl awk grep tee wc stdbuf
if [[ -n ${ZHLAB_BIN_DIR:-} ]]; then
  relay_valid_bin_dir "$ZHLAB_BIN_DIR"
else
  lab_require_commands go
fi
RUN_ID=${ZHLAB_RUN_ID:-$(date -u +%Y%m%d%H%M%S)$$}
[[ $RUN_ID =~ ^[A-Za-z0-9]+$ ]] || lab_die 'invalid ZHLAB_RUN_ID'
RUN_TAG=zhlab-$RUN_ID
if [[ -z "$OUTPUT_DIR" ]]; then
  OUTPUT_DIR=$(mktemp -d "/tmp/$RUN_TAG-proxy.XXXXXX")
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
ZHLAB_RESULT_PREFIX=proxy
STEP=setup STEP_FAILURES=0
FIXTURE_DIR= CTRL_PID= RELAY_PID= DAEMON_A_PID= DAEMON_B_PID= PROXY_PID= CAP_PID= FLOW_PID=
NAMESPACES=()
trap proxy_cleanup EXIT
proxy_traps

SVC_NS=$RUN_TAG-svc
PROXY_NS=$RUN_TAG-proxy
MEMBER_A_NS=$RUN_TAG-a-member NAT_A_NS=$RUN_TAG-a-nat
MEMBER_B_NS=$RUN_TAG-b-member NAT_B_NS=$RUN_TAG-b-nat
IF_NA_IN=zhlab-na-${RUN_ID:0:5} IF_NA_EXT=zhlab-ea-${RUN_ID:0:5} IF_SVC_A=zhlab-sa-${RUN_ID:0:5}
NAT_A_IP=198.18.4.2
SERVER_IP=198.18.4.1
CTRL_ID=controller.zhlab.test CTRL_ADDR=$SERVER_IP:443
CTRL_URL=https://$CTRL_ADDR
RELAY_TLS_NAME=relay.zhlab.test RELAY_PORT=8443
RELAY_ADDR=$SERVER_IP:$RELAY_PORT RELAY_METRICS=127.0.0.1:9101
PROXY_IP=198.18.31.2 PROXY_PORT=3128
PROXY_ADDR=$PROXY_IP:$PROXY_PORT
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
proxy_topology

# Keep socket paths short and delete the database, identities and secrets together.
FIXTURE_DIR=$(mktemp -d /tmp/zhlab-proxy.XXXXXX)
BIN_DIR=${ZHLAB_BIN_DIR:-$FIXTURE_DIR/bin}
if [[ -z ${ZHLAB_BIN_DIR:-} ]]; then
  mkdir -- "$BIN_DIR"
  (cd -- "$REPO_ROOT" && lab_ns_exec "$SVC_NS" env GOPROXY=off go build -trimpath -o "$BIN_DIR/" \
    ./cmd/zedhub-controller ./cmd/zedhub-relay ./cmd/zedhubd ./cmd/zedhub)
fi
CTRL_DB_PATH=$FIXTURE_DIR/db/controller.db
RELAY_KEY_DIR=$FIXTURE_DIR/relay-keys
PEPPER_FILE=$FIXTURE_DIR/pepper.key
CA_CERT=$FIXTURE_DIR/ca.crt
# The agent creates the directory of its socket and refuses a parent like /tmp.
SOCK_A=$FIXTURE_DIR/run-a/agent.sock SOCK_B=$FIXTURE_DIR/run-b/agent.sock
CREDENTIALS=$FIXTURE_DIR/credentials
mkdir -- "$FIXTURE_DIR/db" "$RELAY_KEY_DIR"
openssl rand -out "$PEPPER_FILE" 32
{ printf 'zhlab:'; openssl rand -hex 24; } > "$CREDENTIALS"
printf '{"url":"http://%s","credentialsFile":"%s"}\n' "$PROXY_ADDR" "$CREDENTIALS" > "$FIXTURE_DIR/proxy.json"
relay_make_ca "$CA_CERT" "$FIXTURE_DIR/ca.key" "$FIXTURE_DIR/ca.ext"
for role in controller relay; do
  relay_issue_leaf_cert "$CA_CERT" "$FIXTURE_DIR/ca.key" "$FIXTURE_DIR/ca.srl" \
    "$FIXTURE_DIR/$role.crt" "$FIXTURE_DIR/$role.key" "$SERVER_IP" "$role.zhlab.test"
done
# The inspection certificate has the right IP SAN but a different issuer (AB-10).
relay_make_ca "$FIXTURE_DIR/other.crt" "$FIXTURE_DIR/other.key" "$FIXTURE_DIR/other.ext"
relay_issue_leaf_cert "$FIXTURE_DIR/other.crt" "$FIXTURE_DIR/other.key" "$FIXTURE_DIR/other.srl" \
  "$FIXTURE_DIR/inspect.crt" "$FIXTURE_DIR/inspect.key" "$SERVER_IP" "$RELAY_TLS_NAME"
rm -f -- "$FIXTURE_DIR/ca.key" "$FIXTURE_DIR/other.key"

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
start_proxy initial
for name in a b; do
  admin preauth-key create --network "$NETWORK_ID" | field key > "$FIXTURE_DIR/$name.preauth"
done
relay_record "$STEP" PASS "controller=$CTRL_ADDR relay=$RELAY_ADDR proxy=$PROXY_ADDR"

STEP=step1_no_proxy
start_capture a-egress
start_agent a "$MEMBER_A_NS" "$SOCK_A" DAEMON_A_PID
rc=0
enroll "$MEMBER_A_NS" "$SOCK_A" "$FIXTURE_DIR/a.preauth" > "$OUTPUT_DIR/up-no-proxy.log" 2>&1 || rc=$?
[[ $rc == 4 || $rc == 5 ]] || proxy_fail "expected failed enrollment, exit=$rc"
wait_a no-proxy '"nodeID":""' 5
grep -Fq '"controllerConnected":false' "$OUTPUT_DIR/status-a-no-proxy.json" || proxy_fail 'A reports a controller connection'
stop DAEMON_A_PID
nodes=$(admin node list --network "$NETWORK_ID")
BLOCKED_WITHOUT_PROXY=$(packets direct_control)
passed=$(packets passed)
escaped=$(packets escaped)
[[ -z $nodes && -f $PROXY_LOG && ! -s $PROXY_LOG ]] && ((BLOCKED_WITHOUT_PROXY > 0 && passed == 0 && escaped == 0)) ||
  proxy_fail "expected no enrollment or egress: blocked=$BLOCKED_WITHOUT_PROXY passed=$passed escaped=$escaped"
relay_record "$STEP" PASS "up_exit=$rc controller_packets_blocked=$BLOCKED_WITHOUT_PROXY controller_packets_received=0 nodes=0"

STEP=step2_connect
# Retry with the same pending identity and key. Only A receives proxyFile.
start_agent a "$MEMBER_A_NS" "$SOCK_A" DAEMON_A_PID "$FIXTURE_DIR/proxy.json"
start_agent b "$MEMBER_B_NS" "$SOCK_B" DAEMON_B_PID
enroll "$MEMBER_A_NS" "$SOCK_A" "$FIXTURE_DIR/a.preauth" > "$OUTPUT_DIR/up-a.json"
enroll "$MEMBER_B_NS" "$SOCK_B" "$FIXTURE_DIR/b.preauth" > "$OUTPUT_DIR/up-b.json"
rm -f -- "$FIXTURE_DIR/a.preauth" "$FIXTURE_DIR/b.preauth"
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
relay_wait_for_log "$PROXY_LOG" "$PROXY_PID" 0 "target=$RELAY_ADDR result=200" 30 'relay CONNECT'
control_tunnels=$(lab_count_matches -Fx "target=$CTRL_ADDR result=200" "$PROXY_LOG")
((control_tunnels >= 2)) || proxy_fail 'missing enrollment or runtime controller CONNECT'
assert_no_direct_dials
relay_record "$STEP" PASS "controller_connected=true Basic CONNECT $CTRL_ADDR and $RELAY_ADDR"

STEP=step3_relay_path
wait_ping 30
sent='zedhub_relay_forwarded_bytes_total{reason="sent"}'
before=$(relay_metric "$SVC_NS" "$RELAY_METRICS" "$sent")
lab_ns_exec "$MEMBER_A_NS" ping -n -c 5 -i 0.2 -W 1 -s 512 "$NODE_B_V4" > "$OUTPUT_DIR/ping-a-b.log"
lab_ns_exec "$MEMBER_B_NS" ping -n -c 5 -i 0.2 -W 1 -s 512 "$NODE_A_V4" > "$OUTPUT_DIR/ping-b-a.log"
after=$(relay_metric "$SVC_NS" "$RELAY_METRICS" "$sent")
((after > before)) || proxy_fail 'relay forwarded no bytes during the ping bursts'
wait_a relay '"path":"relay"' 10
python3 - "$OUTPUT_DIR/status-a-relay.json" "$NODE_B_ID" <<'PY' || proxy_fail 'A did not report relay for B'
import json, sys
with open(sys.argv[1]) as f:
    peers = json.load(f)["peers"]
sys.exit([p["path"] for p in peers if p["nodeID"] == sys.argv[2]] != ["relay"])
PY
relay_record "$STEP" PASS "pings in both directions path=relay forwarded_bytes=$((after - before))"

STEP=step4_egress
check_capture
passed=$(packets passed)
((passed > 0)) || proxy_fail 'no packets seen beyond A firewall'
relay_record "$STEP" PASS "tcp_to_proxy=$passed udp=0 other_tcp=0"

STEP=step5_proxy_restart
start_capture a-outage
lines=$(awk 'END {print NR}' "$OUTPUT_DIR/zedhubd-a.log")
stop PROXY_PID
wait_a outage '"controllerConnected":false' 15
relay_wait_for_log "$OUTPUT_DIR/zedhubd-a.log" "$DAEMON_A_PID" "$lines" 'event=control_attempt outcome=failure reason=dial_failed' 30 'proxy retry'
expect_no_ping
assert_no_direct_dials
recover_proxy restored
check_capture
relay_record "$STEP" PASS "outage_replies=0 direct_dials=0 recovered_ms=$RECOVERED_MS limit_ms=120000"

STEP=step6_tls_refusal
lines=$(awk 'END {print NR}' "$OUTPUT_DIR/zedhubd-a.log")
stop PROXY_PID
start_proxy inspect --cert "$FIXTURE_DIR/inspect.crt" --key "$FIXTURE_DIR/inspect.key"
relay_wait_for_log "$PROXY_LOG" "$PROXY_PID" 0 "target=$CTRL_ADDR result=cert_refused" 60 'certificate alert'
relay_wait_for_log "$OUTPUT_DIR/zedhubd-a.log" "$DAEMON_A_PID" "$lines" 'event=control_attempt outcome=failure reason=tls_error' 10 'agent TLS refusal'
wait_a inspection '"controllerConnected":false' 5
expect_no_ping
stop PROXY_PID
lab_grep_absent -F 'result=tls_accepted' "$PROXY_LOG" || proxy_fail 'inspection TLS accepted or proxy log unreadable'
recover_proxy genuine
relay_record "$STEP" PASS 'A rejected the proxy certificate and recovered through a genuine tunnel'

STEP=step7_controller_restart
FLOW_LOG=$OUTPUT_DIR/ping-controller-restart.log
spawn FLOW_PID "$MEMBER_A_NS" stdbuf -oL ping -n -D -i 0.2 -W 1 "$NODE_B_V4" > "$FLOW_LOG" 2>&1
flow_reply 5
stop CTRL_PID
wait_a controller-down '"controllerConnected":false' 15
wait_b controller-down '"controllerConnected":false' 15
flow_reply 60
kill -0 "$RELAY_PID" || proxy_fail 'relay stopped with controller'
start_controller restarted
wait_a controller-back '"state":"connected"' 90
wait_b controller-back '"state":"connected"' 90
flow_reply 60
stop FLOW_PID
gap_ms=$(awk '/ bytes from / {
  t = substr($1, 2, length($1)-2) + 0
  if (!t || t < last) bad=1
  if (n++ && t-last > gap) gap=t-last
  last=t
} END {if (bad || n<3) exit 1; printf "%.0f\n", gap*1000}' "$FLOW_LOG")
((gap_ms <= 60000)) || proxy_fail "longest_reply_gap_ms=$gap_ms limit_ms=60000"
relay_record "$STEP" PASS "relay stayed up longest_reply_gap_ms=$gap_ms limit_ms=60000"

STEP=step8_relay_restart
control_tunnels=$(lab_count_matches -Fx "target=$CTRL_ADDR result=200" "$PROXY_LOG")
b_auth=$(lab_count_matches -F 'state=authenticating' "$OUTPUT_DIR/zedhubd-b.log")
stop RELAY_PID
expect_no_ping
kill -0 "$CTRL_PID" || proxy_fail 'controller stopped with relay'
wait_a relay-down '"controllerConnected":true' 5
wait_b relay-down '"controllerConnected":true' 5
lines=$(awk 'END {print NR}' "$PROXY_LOG")
start_relay restarted
wait_ping 60
relay_wait_for_log "$PROXY_LOG" "$PROXY_PID" "$lines" "target=$RELAY_ADDR result=200" 5 'new relay CONNECT'
wait_a relay-back '"path":"relay"' 10
grep -Fq '"controllerConnected":true' "$OUTPUT_DIR/status-a-relay-back.json" || proxy_fail 'A lost control during relay recovery'
wait_b relay-back '"controllerConnected":true' 5
new_control_tunnels=$(lab_count_matches -Fx "target=$CTRL_ADDR result=200" "$PROXY_LOG")
((new_control_tunnels == control_tunnels)) || proxy_fail 'A had to reconnect to the controller'
new_b_auth=$(lab_count_matches -F 'state=authenticating' "$OUTPUT_DIR/zedhubd-b.log")
((b_auth > 0 && new_b_auth == b_auth)) || proxy_fail 'could not confirm uninterrupted control for B'
assert_no_direct_dials
escaped=$(packets escaped)
((escaped == 0)) || proxy_fail 'unexpected A egress after recovery'
relay_assert_no_secrets
relay_record "$STEP" PASS 'controller stayed connected, relay CONNECT and pings returned'
