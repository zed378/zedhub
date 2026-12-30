#!/usr/bin/env bash
# PG-57(e), AB-21: scan live telemetry against this run's credentials.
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

EVIDENCE_DIR=
case $# in
  0) ;;
  1) [[ $1 == --help || $1 == -h ]] || lab_die 'expected --output DIR'
     echo 'Usage: test/lab/redaction.sh [--output DIR]'
     echo 'Run alone as root on the Linux lab VM. ZHLAB_BIN_DIR selects prebuilt binaries.'; exit 0 ;;
  2) [[ $1 == --output && -n $2 ]] || lab_die 'expected --output DIR'; EVIDENCE_DIR=$2 ;;
  *) lab_die 'expected --output DIR' ;;
esac
[[ $(uname -s) == Linux && $(id -u) == 0 ]] || lab_die 'requires root on the dedicated Linux lab VM'
lab_require_commands ip nft tc openssl python3 ping curl awk grep tee stdbuf
if [[ -n ${ZHLAB_BIN_DIR:-} ]]; then relay_valid_bin_dir "$ZHLAB_BIN_DIR"; else lab_require_commands go; fi
RUN_ID=${ZHLAB_RUN_ID:-$(date -u +%Y%m%d%H%M%S)$$}
[[ $RUN_ID =~ ^[A-Za-z0-9]+$ ]] || lab_die 'invalid ZHLAB_RUN_ID'
RUN_TAG=zhlab-$RUN_ID
if [[ -z $EVIDENCE_DIR ]]; then
  EVIDENCE_DIR=$(mktemp -d "/tmp/$RUN_TAG-redaction.XXXXXX")
else
  relay_validate_output_dir "$EVIDENCE_DIR"
  mkdir -p -- "$EVIDENCE_DIR"
  EVIDENCE_DIR=$(CDPATH= cd -P -- "$EVIDENCE_DIR" && pwd)
  shopt -s nullglob dotglob
  existing=("$EVIDENCE_DIR"/*)
  shopt -u nullglob dotglob
  ((${#existing[@]} == 0)) || lab_die 'use an empty evidence directory'
  chmod 700 -- "$EVIDENCE_DIR"
fi

STEP=setup STEP_FAILURES=0 ZHLAB_RESULT_PREFIX=redaction
FIXTURE_DIR= CTRL_PID= RELAY_PID= DAEMON_A_PID= DAEMON_B_PID= FLOW_PID=
NAMESPACES=() CAPTURE_PIDS=()
trap 'OUTPUT_DIR=$EVIDENCE_DIR multipath_cleanup' EXIT
proxy_traps
# Even on a leak, only relay_record's summaries may survive cleanup.
FIXTURE_DIR=$(mktemp -d /tmp/zhlab-redaction.XXXXXX)
OUTPUT_DIR=$FIXTURE_DIR/captures
mkdir -- "$OUTPUT_DIR"
ln -s -- "$EVIDENCE_DIR/result.txt" "$OUTPUT_DIR/result.txt"

SVC_NS=$RUN_TAG-svc MEMBER_A_NS=$RUN_TAG-a-member MEMBER_B_NS=$RUN_TAG-b-member
SERVER_IP=198.18.4.1 CTRL_ID=controller.zhlab.test CTRL_URL=https://$SERVER_IP:443
CTRL_METRICS=127.0.0.1:9100 RELAY_METRICS=127.0.0.1:9101
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
multipath_topology
BIN_DIR=${ZHLAB_BIN_DIR:-$FIXTURE_DIR/bin}
if [[ -z ${ZHLAB_BIN_DIR:-} ]]; then
  mkdir -- "$BIN_DIR"
  (cd -- "$REPO_ROOT" && lab_ns_exec "$SVC_NS" env GOTOOLCHAIN=local GOPROXY=off go build -trimpath -o "$BIN_DIR/" \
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

# The proxy lab's controller runs without a metrics listener.
spawn CTRL_PID "$SVC_NS" "$BIN_DIR/zedhub-controller" serve --controller-id "$CTRL_ID" \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --relay-key-dir "$RELAY_KEY_DIR" \
  --tls-cert "$FIXTURE_DIR/controller.crt" --tls-key "$FIXTURE_DIR/controller.key" \
  --listen "$SERVER_IP:443" --source-attribution direct-tcp --metrics-listen "$CTRL_METRICS" \
  > "$OUTPUT_DIR/controller.log" 2>&1
relay_wait_for_log "$OUTPUT_DIR/controller.log" "$CTRL_PID" 0 'zedhub-controller listening on' 15 controller
{
  admin bootstrap >/dev/null
  admin relay-key generate --relay-key-dir "$RELAY_KEY_DIR" >/dev/null
  NETWORK_ID=$(admin network create --name net1 --ipv4-prefix 100.64.10.0/24 | field id)
  relay_write_init_config "$FIXTURE_DIR/init.json" "$SERVER_IP:3478" "$FIXTURE_DIR/relay-id"
  RELAY_PUB=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-relay" --config "$FIXTURE_DIR/init.json" --print-identity)
  RELAY_ID=$(admin relay add --name relay1 --hostname "$SERVER_IP" --tls-name relay.zhlab.test \
    --tcp-port 8443 --udp-stun-port 3478 --ipv4 "$SERVER_IP" --identity-key "$RELAY_PUB" | field relay_id)
  for name in a b; do
    admin preauth-key create --network "$NETWORK_ID" | field key > "$FIXTURE_DIR/$name.preauth"
  done
} 2> "$OUTPUT_DIR/admin.err"
relay_write_config "$FIXTURE_DIR/relay.json" "$SERVER_IP:3478" "$FIXTURE_DIR/relay-id" "$RELAY_ID" \
  "$CTRL_ID" "$CTRL_URL" "$CA_CERT" "$SERVER_IP:8443" "$FIXTURE_DIR/relay.crt" "$FIXTURE_DIR/relay.key" "$RELAY_METRICS"
start_relay initial

scrape() {
  lab_ns_exec "$SVC_NS" curl -qfsS --max-time 5 "http://$1/metrics" > "$OUTPUT_DIR/$2.metrics"
}

block_direct() {
  local i
  for i in 1 2; do
    lab_ns_exec "$MEMBER_A_NS" tc qdisc replace dev "zhlab-a$i" root netem loss 100%
    lab_ns_exec "$MEMBER_B_NS" tc qdisc replace dev "zhlab-b$i" root netem loss 100%
  done
}
block_direct
# lib/proxy.sh sets portMapping=false and dnsMode=none on both members.
start_agent a "$MEMBER_A_NS" "$SOCK_A" DAEMON_A_PID
start_agent b "$MEMBER_B_NS" "$SOCK_B" DAEMON_B_PID
relay_record "$STEP" PASS 'two agents, one controller and one relay, direct links blocked'

STEP=step1_refused
# A is still unenrolled. The first two bytes distinguish both base64 alphabets in the self-check.
python3 -c 'import base64, os; print("zhpa_" + base64.urlsafe_b64encode(b"\xfb\xff" + os.urandom(30)).decode().rstrip("="))' \
  > "$FIXTURE_DIR/refused.preauth"
rc=0
enroll "$MEMBER_A_NS" "$SOCK_A" "$FIXTURE_DIR/refused.preauth" > "$OUTPUT_DIR/refused.txt" 2>&1 || rc=$?
((rc == 5)) || proxy_fail 'expected enrollment refusal (exit 5)'
relay_wait_for_log "$OUTPUT_DIR/controller.log" "$CTRL_PID" 0 'event=auth_rejected outcome=failure reason=unauthenticated' 5 refusal
wait_a refused '"nodeID":""' 5
scrape "$CTRL_METRICS" controller-refused
lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" metrics --socket "$SOCK_A" > "$OUTPUT_DIR/agent-a-refused.metrics" 2>&1
relay_record "$STEP" PASS 'controller refused an unissued key, A has no node ID'

STEP=step2_enroll
enroll "$MEMBER_A_NS" "$SOCK_A" "$FIXTURE_DIR/a.preauth" > "$OUTPUT_DIR/up-a.json" 2>&1
enroll "$MEMBER_B_NS" "$SOCK_B" "$FIXTURE_DIR/b.preauth" > "$OUTPUT_DIR/up-b.json" 2>&1
wait_a initial '"state":"connected"' 20
wait_b initial '"state":"connected"' 20
info_a=$(member_info "$OUTPUT_DIR/status-a-initial.json" 2>> "$OUTPUT_DIR/admin.err")
info_b=$(member_info "$OUTPUT_DIR/status-b-initial.json" 2>> "$OUTPUT_DIR/admin.err")
read -r NODE_A_ID NODE_A_V4 <<< "$info_a"
read -r NODE_B_ID NODE_B_V4 <<< "$info_b"
admin grant create --network "$NETWORK_ID" --source "$NODE_A_ID" --dest "$NODE_B_ID" >/dev/null 2>> "$OUTPUT_DIR/admin.err"
wait_a peer "\"nodeID\":\"$NODE_B_ID\"" 20
wait_b peer "\"nodeID\":\"$NODE_A_ID\"" 20
relay_record "$STEP" PASS 'both gates open, A to B ping granted'

sample_agent() {
  local ns=$1 sock=$2 tag=$3
  lab_ns_exec "$ns" "$BIN_DIR/zedhub" status --socket "$sock" --json > "$OUTPUT_DIR/status-$tag.json" 2>&1
  lab_ns_exec "$ns" "$BIN_DIR/zedhub" netcheck --socket "$sock" --json > "$OUTPUT_DIR/netcheck-$tag.json" 2>&1
  lab_ns_exec "$ns" "$BIN_DIR/zedhub" metrics --socket "$sock" > "$OUTPUT_DIR/agent-$tag.metrics" 2>&1
}

sample_path() {
  local phase=$1 path=$2 before after
  # Keep the ping transcript (which names B and the payload) outside the telemetry set.
  FLOW_LOG=$FIXTURE_DIR/ping.log
  spawn FLOW_PID "$MEMBER_A_NS" stdbuf -oL ping -n -D -i 0.2 -s 1000 -p 5a484c41422d43414e41525930303031 "$NODE_B_V4" > "$FLOW_LOG" 2>&1
  wait_a "$phase-ready" "\"path\":\"$path\"" 60
  wait_b "$phase-ready" "\"path\":\"$path\"" 60
  flow_reply 30
  before=$(forwarded_bytes)
  sample_agent "$MEMBER_A_NS" "$SOCK_A" "a-$phase"
  sample_agent "$MEMBER_B_NS" "$SOCK_B" "b-$phase"
  scrape "$CTRL_METRICS" "controller-$phase"
  scrape "$RELAY_METRICS" "relay-$phase"
  flow_reply 5
  after=$(forwarded_bytes)
  stop FLOW_PID
  if [[ $path == relay ]]; then
    ((after > before)) || proxy_fail 'no relay forwarding during ping'
  else
    ((after == before)) || proxy_fail 'relay forwarded traffic during direct ping'
  fi
  relay_record "$STEP" PASS "ping path=$path relay_bytes=$((after - before))"
}

STEP=step3_relay
sample_path relay relay
STEP=step4_direct
delay_link 1 10
lab_ns_exec "$MEMBER_B_NS" tc qdisc del dev zhlab-b1 root
sample_path direct direct

STEP=step5_rotate
(
  cd -- "$FIXTURE_DIR"
  mkdir before
  cp --parents state-{a,b}/*.key relay-id/*.key relay-keys/*.key before/
)
# Force fresh pairs with the new identity before restarting the relay.
block_direct
lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" up --socket "$SOCK_A" --rotate-key --json > "$OUTPUT_DIR/rotate.json" 2>&1
grep -Fq '"restarting":true' "$OUTPUT_DIR/rotate.json" || proxy_fail 'missing restart after rotation'
wait_a rotated '"path":"relay"' 90
wait_b rotated '"path":"relay"' 60
relay_record "$STEP" PASS 'rotation requested a restart, both peers report relay again'

STEP=step6_restart
stop RELAY_PID
start_relay restarted
sample_path restarted relay

STEP=step7_self_check
# Include teardown lines from every writer before reading the logs.
stop DAEMON_A_PID
stop DAEMON_B_PID
stop RELAY_PID
stop CTRL_PID
summary=$(python3 "$SCRIPT_DIR/lib/redaction.py" "$FIXTURE_DIR" --self-check)
relay_record "$STEP" PASS "$summary"
STEP=step8_ab21
summary=$(python3 "$SCRIPT_DIR/lib/redaction.py" "$FIXTURE_DIR") || proxy_fail "${summary:-incomplete telemetry or key inventory}"
relay_assert_no_secrets
relay_record "$STEP" PASS "$summary"
