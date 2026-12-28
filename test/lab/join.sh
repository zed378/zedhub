#!/usr/bin/env bash
# P3-08 privileged Linux NAT-lab check of manual approval, rejection, expiry and
# new keys (ADR-205, ADR-206, ADR-208). Reuses test/lab/run.sh (ZHLAB_TOPOLOGY_ONLY=1) and the
# helpers of test/lab/lib/relay.sh; removes all zhlab- resources on exit, error
# or signal.
set +x
set -Eeuo pipefail
IFS=$'\n\t'
if [[ "${1:-}" == -h || "${1:-}" == --help ]]; then
  cat <<'EOF'
Usage: test/lab/join.sh [--output DIR]
Runs one controller, one relay, and agents A and B in zhlab- namespaces on a
network with --require-approval. Checks that A waits without an address until
approved on the host command line, that B waits and exits 5 without an address
when rejected, that A keeps its ID, addresses and expiry when it changes its
keys, that expiring active node A stops its traffic to B, and that A comes back
in place with a new pre-auth key.
Set ZHLAB_BIN_DIR to reuse prebuilt binaries (zedhub-controller, zedhubd,
zedhub, zedhub-relay); otherwise they are built.
EOF
  exit 0
fi

JOIN_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$JOIN_DIR/../.." && pwd)
# shellcheck source=lib/common.sh
source "$JOIN_DIR/lib/common.sh"
# shellcheck source=lib/relay.sh
source "$JOIN_DIR/lib/relay.sh"

OUTPUT_DIR=
while (($#)); do
  case "$1" in
    --output) (($# >= 2)) || lab_die "--output requires a directory"; OUTPUT_DIR=$2; shift ;;
    -h|--help) exit 0 ;;
    *) lab_die "unknown argument: $1" ;;
  esac
  shift
done

[[ $(uname -s) == Linux ]] || lab_die "requires Linux on the dedicated lab VM"
lab_require_commands ip nft go openssl python3 tcpdump tc ss ping awk grep cmp sha256sum wc
[[ $(id -u) -eq 0 ]] || lab_die "requires root on the dedicated lab VM"
[[ -r /proc/self/ns/net ]] || lab_die "kernel network namespace support is unavailable"

if [[ -n "${ZHLAB_BIN_DIR:-}" ]]; then
  relay_valid_bin_dir "$ZHLAB_BIN_DIR"
fi

if [[ -n "$OUTPUT_DIR" ]]; then
  relay_validate_output_dir "$OUTPUT_DIR"
  for existing in "$OUTPUT_DIR"/join-*.txt "$OUTPUT_DIR"/result.txt "$OUTPUT_DIR"/manifest.txt; do
    if [[ -e "$existing" || -L "$existing" ]]; then
      lab_die "existing join lab evidence: use a fresh output directory"
    fi
  done
  (umask 077; mkdir -p -- "$OUTPUT_DIR")
  OUTPUT_DIR=$(cd -P -- "$OUTPUT_DIR" && pwd)
fi

ZHLAB_RESULT_PREFIX=join
FIXTURE_DIR=
FIXTURE_DIR_OWNED=0
CTRL_PID=
RELAY1_PID=
DAEMON_A_PID=
DAEMON_B_PID=
UP_A_PID=
UP_B_PID=
UP_B2_PID=
STEP_FAILURES=0
JOIN_CLEANED=0
ROOT_LINKS_OK=false
ROOT_NFT_OK=false

join_cleanup() {
  local status=$?
  trap '' INT TERM
  [[ $JOIN_CLEANED -eq 1 ]] && return "$status"
  JOIN_CLEANED=1
  set +e

  local pid
  for pid in "$UP_A_PID" "$UP_B_PID" "$UP_B2_PID"; do
    relay_stop_pid "$pid" 5 || true
  done
  for pid in "$DAEMON_A_PID" "$DAEMON_B_PID"; do
    relay_stop_pid "$pid" 10 || true
  done
  relay_stop_pid "$RELAY1_PID" 10 || true
  relay_stop_pid "$CTRL_PID" 10 || true

  if [[ "$FIXTURE_DIR_OWNED" == 1 && -n "$FIXTURE_DIR" && -d "$FIXTURE_DIR" ]]; then
    rm -rf -- "$FIXTURE_DIR" || { ((status != 0)) || status=1; }
  fi

  if [[ -n "${OUTPUT_DIR:-}" && -f "$OUTPUT_DIR/root-links.before.txt" ]]; then
    ip -o link show > "$OUTPUT_DIR/root-links.after.txt" || { ((status != 0)) || status=1; }
    nft --stateless list ruleset | sha256sum > "$OUTPUT_DIR/root-nft.after.sha256" || { ((status != 0)) || status=1; }
    if cmp -s "$OUTPUT_DIR/root-links.before.txt" "$OUTPUT_DIR/root-links.after.txt"; then
      ROOT_LINKS_OK=true
    else
      echo "test-lab-join: root links changed during run" >&2
      ((status != 0)) || status=1
    fi
    if cmp -s "$OUTPUT_DIR/root-nft.before.sha256" "$OUTPUT_DIR/root-nft.after.sha256"; then
      ROOT_NFT_OK=true
    else
      echo "test-lab-join: root nftables ruleset changed during run" >&2
      ((status != 0)) || status=1
    fi
    printf 'root_links_unchanged=%s\nroot_nft_unchanged=%s\nstep_failures=%d\n' \
      "$ROOT_LINKS_OK" "$ROOT_NFT_OK" "$STEP_FAILURES" > "$OUTPUT_DIR/join-summary.txt" || true
  fi

  if ((STEP_FAILURES > 0 && status == 0)); then
    status=1
  fi
  if declare -F cleanup >/dev/null 2>&1; then
    (exit "$status")
    cleanup
  fi
  exit "$status"
}

trap join_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ -n "$OUTPUT_DIR" ]]; then
  set -- --output "$OUTPUT_DIR"
else
  set --
fi
ZHLAB_TOPOLOGY_ONLY=1
# shellcheck source=run.sh
source "$JOIN_DIR/run.sh"
[[ -n "${RUN_ID:-}" && -n "${SVC_NS:-}" && -n "${OUTPUT_DIR:-}" ]] || lab_die "topology setup did not initialize run state"
trap join_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

relay_validate_output_dir "$OUTPUT_DIR"
chmod 700 -- "$OUTPUT_DIR"
OUTPUT_DIR=$(cd -P -- "$OUTPUT_DIR" && pwd)
ip -o link show > "$OUTPUT_DIR/root-links.before.txt"
nft --stateless list ruleset | sha256sum > "$OUTPUT_DIR/root-nft.before.sha256"
: > "$OUTPUT_DIR/result.txt"

RUN_DEADLINE=$((SECONDS + ${ZHLAB_JOIN_BUDGET:-480}))
check_budget() {
  local label=$1
  ((SECONDS < RUN_DEADLINE)) || { relay_record "$label" "FAIL" "run exceeded its time budget"; exit 1; }
}

SHORT_ID=${RUN_ID:0:5}
MEMBER_A_NS="zhlab-$RUN_ID-symmetric-member"
NAT_A_NS="zhlab-$RUN_ID-symmetric-nat"
IF_NA_IN="zhlab-n4-$SHORT_ID"
IF_NA_EXT="zhlab-e4-$SHORT_ID"
lab_ns_exec "$NAT_A_NS" nft -f - <<EOF
insert rule ip zhlab-${RUN_ID}-4 postrouting oifname "${IF_NA_EXT}" ip saddr 10.77.4.0/24 ip daddr 198.18.31.2 udp dport 3478 snat to 198.18.4.2:42001
add rule ip zhlab-${RUN_ID}-4 postrouting oifname "${IF_NA_EXT}" ip saddr 10.77.4.0/24 meta l4proto { tcp, udp } snat to 198.18.4.2
insert rule ip zhlab-${RUN_ID}-4 forward iifname "${IF_NA_IN}" oifname "${IF_NA_EXT}" ip saddr 10.77.4.0/24 meta l4proto tcp accept
EOF

MEMBER_B_NS="zhlab-$RUN_ID-sym-b-member"
NAT_B_NS="zhlab-$RUN_ID-sym-b-nat"
RELAY1_NS="zhlab-$RUN_ID-relay1"
new_namespace "$MEMBER_B_NS"
new_namespace "$NAT_B_NS"
new_namespace "$RELAY1_NS"
for ns in "$MEMBER_A_NS" "$NAT_A_NS" "$MEMBER_B_NS" "$NAT_B_NS" "$RELAY1_NS" "$SVC_NS"; do
  lab_ns_exec "$ns" ip link set lo up
done

IF_MB="zhlab-mb-$SHORT_ID"
IF_NB_IN="zhlab-nb-$SHORT_ID"
IF_NB_EXT="zhlab-eb-$SHORT_ID"
IF_SVC_B="zhlab-sb-$SHORT_ID"
relay_setup_symmetric_nat "nat-b" "$NAT_B_NS" "$MEMBER_B_NS" "$SVC_NS" \
  "$IF_MB" "$IF_NB_IN" "$IF_NB_EXT" "$IF_SVC_B" \
  "10.77.21.2" "10.77.21.0/24" "10.77.21.1" "198.18.21.2" "198.18.21.1"

IF_R1="zhlab-r1-$SHORT_ID"
IF_SVC_R1="zhlab-t1-$SHORT_ID"
new_veth_pair "$IF_R1" "$IF_SVC_R1" "$RELAY1_NS" "$SVC_NS"
lab_ns_exec "$RELAY1_NS" ip addr add 198.18.31.2/24 dev "$IF_R1"
lab_ns_exec "$RELAY1_NS" ip route add 198.18.0.0/16 via 198.18.31.1 dev "$IF_R1"
lab_ns_exec "$SVC_NS" ip addr add 198.18.31.1/24 dev "$IF_SVC_R1"

FIXTURE_DIR="$OUTPUT_DIR/fixtures"
mkdir -m 0700 -- "$FIXTURE_DIR"
FIXTURE_DIR_OWNED=1

if [[ -n "${ZHLAB_BIN_DIR:-}" ]]; then
  BIN_DIR="$ZHLAB_BIN_DIR"
else
  BIN_DIR="$FIXTURE_DIR/bin"
  mkdir -m 0700 -- "$BIN_DIR"
  (
    cd -- "$REPO_ROOT"
    go build -trimpath -o "$BIN_DIR/zedhub-controller" ./cmd/zedhub-controller
    go build -trimpath -o "$BIN_DIR/zedhubd" ./cmd/zedhubd
    go build -trimpath -o "$BIN_DIR/zedhub" ./cmd/zedhub
    go build -trimpath -o "$BIN_DIR/zedhub-relay" ./cmd/zedhub-relay
  )
fi

CTRL_IP="198.18.4.1"
CTRL_ID="controller.zhlab.test"
CTRL_URL="https://${CTRL_IP}:443"
RELAY1_IP="198.18.31.2"
RELAY1_TLS_NAME="relay1.zhlab.test"

CA_CERT="$FIXTURE_DIR/ca.crt"
CA_KEY="$FIXTURE_DIR/ca.key"
CA_EXT="$FIXTURE_DIR/ca.ext"
CA_SRL="$FIXTURE_DIR/ca.srl"
CTRL_CERT="$FIXTURE_DIR/controller.crt"
CTRL_KEY="$FIXTURE_DIR/controller.key"
R1_CERT="$FIXTURE_DIR/relay1.crt"
R1_KEY="$FIXTURE_DIR/relay1.key"
PEPPER_FILE="$FIXTURE_DIR/pepper.key"

relay_make_ca "$CA_CERT" "$CA_KEY" "$CA_EXT"
relay_issue_leaf_cert "$CA_CERT" "$CA_KEY" "$CA_SRL" "$CTRL_CERT" "$CTRL_KEY" "$CTRL_IP" "$CTRL_ID"
relay_issue_leaf_cert "$CA_CERT" "$CA_KEY" "$CA_SRL" "$R1_CERT" "$R1_KEY" "$RELAY1_IP" "$RELAY1_TLS_NAME"
rm -f -- "$CA_KEY" "$CA_EXT" "$CA_SRL"
(umask 077; openssl rand -out "$PEPPER_FILE" 32 >/dev/null 2>&1; chmod 600 -- "$PEPPER_FILE")

CTRL_DB_DIR="$OUTPUT_DIR/controller-db"
CTRL_DB_PATH="$CTRL_DB_DIR/controller.db"
RELAY_KEY_DIR="$FIXTURE_DIR/relay-keys"
AGENT_A_DIR="$OUTPUT_DIR/agent-a"
AGENT_B_DIR="$OUTPUT_DIR/agent-b"
mkdir -m 0700 -- "$CTRL_DB_DIR" "$RELAY_KEY_DIR" "$AGENT_A_DIR" "$AGENT_B_DIR"

{
  echo "run_id=$RUN_ID"
  echo "kernel=$(uname -sr)"
  echo "nft=$(nft --version 2>&1)"
  echo "synthetic_only=true"
  echo "portMapping=false"
  echo "budget_seconds=360"
} > "$OUTPUT_DIR/manifest.txt"

join_write_agent_config() {
  local path=$1 state_dir=$2 ifname=$3
  (
    umask 077
    mkdir -m 0700 -p -- "$state_dir"
    # Keep router port mapping off as in the other NAT-lab scripts (ADR-187).
    printf '{"controllerURL":"%s","controllerID":"%s","caFile":"%s","relayCAFile":"%s","stateDir":"%s","listenPort":51820,"interfaceName":"%s","portMapping":false}\n' \
      "$CTRL_URL" "$CTRL_ID" "$CA_CERT" "$CA_CERT" "$state_dir" "$ifname" > "$path"
    chmod 600 -- "$path"
  )
}

extract_uuid_field() {
  local text=$1 key=$2 pat
  pat="(^|[[:space:]])${key}=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})([[:space:]]|$)"
  [[ $text =~ $pat ]] || { lab_die "could not parse $key"; return 1; }
  printf '%s\n' "${BASH_REMATCH[2]}"
}

extract_kv() {
  local text=$1 key=$2 pat
  pat="(^|[[:space:]])${key}=([^[:space:]]+)"
  [[ $text =~ $pat ]] || { lab_die "could not parse $key"; return 1; }
  printf '%s\n' "${BASH_REMATCH[2]}"
}

extract_node_id() {
  local text=$1 pat='"nodeID":"([0-9a-f-]+)"'
  [[ $text =~ $pat ]] || { lab_die "could not parse nodeID"; return 1; }
  printf '%s\n' "${BASH_REMATCH[1]}"
}

issue_preauth_key() {
  local out_file=$1 raw line
  (
    umask 077
    line=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin preauth-key create \
      --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --network "$NETWORK_ID") || lab_die "preauth-key create failed"
    raw=${line#*key=}; raw=${raw%% *}
    [[ "$raw" == zhpa_* ]] || lab_die "unexpected preauth-key format"
    printf '%s\n' "$raw" > "$out_file"
    chmod 600 -- "$out_file"
  )
}

join_wait_pid_exit() {
  local pid=$1 deadline=$((SECONDS + $2)) rc=0
  while ((SECONDS < deadline)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" || rc=$?
      JOIN_EXIT=$rc
      return 0
    fi
    sleep 0.1
  done
  return 1
}

a_reaches_b() {
  local deadline=$((SECONDS + $1))
  while ((SECONDS < deadline)); do
    if lab_ns_exec "$MEMBER_A_NS" ping -n -c 1 -W 1 "$NODE_B_V4" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  return 1
}

# node_keys prints "node-key disco-key expiry" of the active key of a node.
node_keys() {
  python3 - "$CTRL_DB_PATH" "$1" <<'PY'
import sqlite3, sys, uuid
db = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True, timeout=5)
row = db.execute(
    "SELECT hex(node_pubkey), hex(disco_pubkey), expires_at FROM node_public_keys"
    " WHERE node_id = ? AND superseded_at IS NULL", (uuid.UUID(sys.argv[2]).bytes,)).fetchone()
print(*row)
PY
}

# rekeyed_a waits until A works again and compares it with its old keys.
# The second argument tells whether the expiry must stay the same or be later.
rekeyed_a() {
  local before=$1 expiry=$2 after info
  local -a old new
  REKEY_REASON="A->B traffic did not come back"
  a_reaches_b 90 || return 1
  after=$(node_keys "$NODE_A_ID")
  IFS=' ' read -r -a old <<<"$before"
  IFS=' ' read -r -a new <<<"$after"
  REKEY_REASON="a key did not change"
  [[ "${old[0]}" != "${new[0]}" && "${old[1]}" != "${new[1]}" ]] || return 1
  REKEY_REASON="wrong expiry: ${old[2]} then ${new[2]}"
  if [[ "$expiry" == same ]]; then
    ((new[2] == old[2])) || return 1
  else
    ((new[2] > old[2])) || return 1
  fi
  REKEY_REASON="the node lost its addresses"
  info=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$NODE_A_ID" --db "$CTRL_DB_PATH" --network "$NETWORK_ID")
  [[ "$(extract_kv "$info" ipv4)" == "$NODE_A_V4" && "$(extract_kv "$info" ipv6)" == "$NODE_A_V6" ]] || return 1
  lab_ns_exec "$MEMBER_A_NS" ip -4 addr show | grep -Fq "$NODE_A_V4" || return 1
  REKEY_REASON="staged keys are left on disk"
  [[ ! -e "$AGENT_A_DIR/state/keys.next" && ! -e "$AGENT_A_DIR/state/keys.commit" ]] || return 1
  REKEY_REASON=
}

has_overlay_addr() {
  local ns=$1
  lab_ns_exec "$ns" ip -4 addr show | grep -Fq '100.64.10.'
}

start_controller() {
  local start_line=0
  [[ -f "$OUTPUT_DIR/controller-serve.log" ]] && start_line=$(awk 'END{print NR}' "$OUTPUT_DIR/controller-serve.log")
  lab_ns_spawn "$SVC_NS" "$BIN_DIR/zedhub-controller" serve \
    --controller-id "$CTRL_ID" \
    --db "$CTRL_DB_PATH" \
    --pepper-file "$PEPPER_FILE" \
    --relay-key-dir "$RELAY_KEY_DIR" \
    --tls-cert "$CTRL_CERT" \
    --tls-key "$CTRL_KEY" \
    --listen "${CTRL_IP}:443" \
    --source-attribution direct-tcp \
    >> "$OUTPUT_DIR/controller-serve.log" 2>&1 &
  CTRL_PID=$!
  relay_wait_for_log "$OUTPUT_DIR/controller-serve.log" "$CTRL_PID" "$start_line" "zedhub-controller listening on" 15 "controller"
}

# Step 1: start controller, one relay, create network with --require-approval, start A and B.
start_controller
lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin bootstrap \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" >/dev/null
lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin relay-key generate \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --relay-key-dir "$RELAY_KEY_DIR" >/dev/null
NET_OUT=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin network create \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" \
  --name net1 --ipv4-prefix 100.64.10.0/24 --require-approval)
if [[ "$NET_OUT" != *require_approval=true* ]]; then
  relay_record step1_setup FAIL "network create did not report require_approval=true"
  exit 1
fi
NETWORK_ID=$(extract_uuid_field "$NET_OUT" "id")

R1_ID_DIR="$FIXTURE_DIR/relay1-id"
R1_INIT_CFG="$FIXTURE_DIR/relay1-init.json"
R1_CFG="$FIXTURE_DIR/relay1.json"
relay_write_init_config "$R1_INIT_CFG" "${RELAY1_IP}:3478" "$R1_ID_DIR"
R1_PUB=$(lab_ns_exec "$RELAY1_NS" "$BIN_DIR/zedhub-relay" --config "$R1_INIT_CFG" --print-identity)
R1_ADD=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin relay add \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" \
  --name relay1 --hostname "$RELAY1_IP" --tls-name "$RELAY1_TLS_NAME" \
  --tcp-port 443 --udp-stun-port 3478 --ipv4 "$RELAY1_IP" --identity-key "$R1_PUB")
RELAY1_ID=$(extract_uuid_field "$R1_ADD" "relay_id")
unset R1_PUB R1_ADD
relay_write_config "$R1_CFG" "${RELAY1_IP}:3478" "$R1_ID_DIR" "$RELAY1_ID" "$CTRL_ID" "$CTRL_URL" "$CA_CERT" "${RELAY1_IP}:443" "$R1_CERT" "$R1_KEY"
lab_ns_spawn "$RELAY1_NS" "$BIN_DIR/zedhub-relay" --config "$R1_CFG" >> "$OUTPUT_DIR/relay-1.log" 2>&1 &
RELAY1_PID=$!
relay_wait_for_log "$OUTPUT_DIR/relay-1.log" "$RELAY1_PID" 0 "event=start outcome=success reason=none" 15 "relay1"

SOCK_A="$AGENT_A_DIR/agent.sock"
SOCK_B="$AGENT_B_DIR/agent.sock"
CFG_A="$AGENT_A_DIR/agent.json"
CFG_B="$AGENT_B_DIR/agent.json"
join_write_agent_config "$CFG_A" "$AGENT_A_DIR/state" zhlab-wga
join_write_agent_config "$CFG_B" "$AGENT_B_DIR/state" zhlab-wgb

lab_ns_spawn "$MEMBER_A_NS" "$BIN_DIR/zedhubd" --config "$CFG_A" --socket "$SOCK_A" > "$OUTPUT_DIR/zedhubd-a.log" 2>&1 &
DAEMON_A_PID=$!
lab_ns_spawn "$MEMBER_B_NS" "$BIN_DIR/zedhubd" --config "$CFG_B" --socket "$SOCK_B" > "$OUTPUT_DIR/zedhubd-b.log" 2>&1 &
DAEMON_B_PID=$!
relay_wait_for_socket "$SOCK_A" "$DAEMON_A_PID" 10 "member-a"
relay_wait_for_socket "$SOCK_B" "$DAEMON_B_PID" 10 "member-b"
relay_record step1_setup PASS "controller, relay, require_approval network, and agents A/B started"

# Step 2: agent A waits for approval without an address, then is approved and gets its address.
check_budget step2_approve_a
KEY_A_FILE="$FIXTURE_DIR/k_a.key"
issue_preauth_key "$KEY_A_FILE"
lab_ns_spawn "$MEMBER_A_NS" "$BIN_DIR/zedhub" up \
  --socket "$SOCK_A" --controller "$CTRL_URL" --network "$NETWORK_ID" \
  --preauth-key-file "$KEY_A_FILE" --json > "$OUTPUT_DIR/up-a.json" 2> "$OUTPUT_DIR/up-a.err.log" &
UP_A_PID=$!
relay_wait_for_log "$OUTPUT_DIR/up-a.json" "$UP_A_PID" 0 '"reason":"approval"' 20 "agent A approval wait"

PENDING_A=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node pending --db "$CTRL_DB_PATH" --network "$NETWORK_ID")
printf '%s\n' "$PENDING_A" > "$OUTPUT_DIR/pending-a.txt"
PENDING_A_COUNT=$(lab_count_matches 'state=pending' "$OUTPUT_DIR/pending-a.txt")
NODE_A_LIST_BEFORE=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node list --db "$CTRL_DB_PATH" --network "$NETWORK_ID")
NODE_A_LIST_NONEMPTY=false
[[ -z "$NODE_A_LIST_BEFORE" ]] || NODE_A_LIST_NONEMPTY=true
if has_overlay_addr "$MEMBER_A_NS" || [[ "$NODE_A_LIST_NONEMPTY" == true ]] || ((PENDING_A_COUNT != 1)); then
  relay_record step2_approve_a FAIL "before approval: pending_count=${PENDING_A_COUNT} node_list_nonempty=${NODE_A_LIST_NONEMPTY}"
  exit 1
fi
REQ_A_ID=$(extract_uuid_field "$PENDING_A" "request_id")
APPROVE_A_OUT=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node approve "$REQ_A_ID" --db "$CTRL_DB_PATH" --network "$NETWORK_ID")
printf '%s\n' "$APPROVE_A_OUT" > "$OUTPUT_DIR/approve-a.txt"

JOIN_EXIT=99
join_wait_pid_exit "$UP_A_PID" 60 || { relay_record step2_approve_a FAIL "agent A up did not exit after approval"; exit 1; }
UP_A_PID=
rm -f -- "$KEY_A_FILE"
STATUS_A=$(lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_A" --json)
printf '%s\n' "$STATUS_A" > "$OUTPUT_DIR/status-a.json"
NODE_A_ID=$(extract_node_id "$STATUS_A")
NODE_A_INFO=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$NODE_A_ID" --db "$CTRL_DB_PATH" --network "$NETWORK_ID")
NODE_A_V4=$(extract_kv "$NODE_A_INFO" "ipv4")
NODE_A_V6=$(extract_kv "$NODE_A_INFO" "ipv6")
ID_MATCH_A=false
[[ "$NODE_A_ID" != "$REQ_A_ID" ]] || ID_MATCH_A=true
if ((JOIN_EXIT == 0)) && [[ "$ID_MATCH_A" == true ]] && has_overlay_addr "$MEMBER_A_NS"; then
  relay_record step2_approve_a PASS "waited with 1 pending request and no address, approved, exited 0 with address"
else
  relay_record step2_approve_a FAIL "exit=${JOIN_EXIT} id_match=${ID_MATCH_A} v4=${NODE_A_V4}"
fi

# Step 3: agent B waits for approval without an address, is rejected, exits 5 with no address.
check_budget step3_reject_b
KEY_B_FILE="$FIXTURE_DIR/k_b.key"
issue_preauth_key "$KEY_B_FILE"
lab_ns_spawn "$MEMBER_B_NS" "$BIN_DIR/zedhub" up \
  --socket "$SOCK_B" --controller "$CTRL_URL" --network "$NETWORK_ID" \
  --preauth-key-file "$KEY_B_FILE" --json > "$OUTPUT_DIR/up-b.json" 2> "$OUTPUT_DIR/up-b.err.log" &
UP_B_PID=$!
relay_wait_for_log "$OUTPUT_DIR/up-b.json" "$UP_B_PID" 0 '"reason":"approval"' 20 "agent B approval wait"

PENDING_B=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node pending --db "$CTRL_DB_PATH" --network "$NETWORK_ID")
printf '%s\n' "$PENDING_B" > "$OUTPUT_DIR/pending-b.txt"
PENDING_B_COUNT=$(lab_count_matches 'state=pending' "$OUTPUT_DIR/pending-b.txt")
if has_overlay_addr "$MEMBER_B_NS" || ((PENDING_B_COUNT != 1)); then
  relay_record step3_reject_b FAIL "before rejection: pending_count=${PENDING_B_COUNT}"
  exit 1
fi
REQ_B_ID=$(extract_uuid_field "$PENDING_B" "request_id")
REJECT_B_OUT=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node reject "$REQ_B_ID" --db "$CTRL_DB_PATH" --network "$NETWORK_ID")
printf '%s\n' "$REJECT_B_OUT" > "$OUTPUT_DIR/reject-b.txt"

JOIN_EXIT=99
join_wait_pid_exit "$UP_B_PID" 45 || { relay_record step3_reject_b FAIL "agent B up did not exit after rejection"; exit 1; }
UP_B_PID=
rm -f -- "$KEY_B_FILE"
PENDING_B_FILE_GONE=true
[[ ! -e "$AGENT_B_DIR/state/enrollment-pending.json" ]] || PENDING_B_FILE_GONE=false
if ((JOIN_EXIT == 5)) && grep -Fq '"reason":"rejected"' "$OUTPUT_DIR/up-b.json" && ! has_overlay_addr "$MEMBER_B_NS" && [[ "$PENDING_B_FILE_GONE" == true ]]; then
  relay_record step3_reject_b PASS "waited with 1 pending request and no address, rejected, exited 5 with no address or pending file"
else
  relay_record step3_reject_b FAIL "exit=${JOIN_EXIT} pending_file_gone=${PENDING_B_FILE_GONE}"
fi

# Step 4: enroll B with a new key, confirm A->B traffic works, then expire A and confirm traffic stops.
check_budget step4_expire_a
KEY_B2_FILE="$FIXTURE_DIR/k_b2.key"
issue_preauth_key "$KEY_B2_FILE"
lab_ns_spawn "$MEMBER_B_NS" "$BIN_DIR/zedhub" up \
  --socket "$SOCK_B" --controller "$CTRL_URL" --network "$NETWORK_ID" \
  --preauth-key-file "$KEY_B2_FILE" --json > "$OUTPUT_DIR/up-b2.json" 2> "$OUTPUT_DIR/up-b2.err.log" &
UP_B2_PID=$!
relay_wait_for_log "$OUTPUT_DIR/up-b2.json" "$UP_B2_PID" 0 '"reason":"approval"' 20 "agent B second approval wait"
PENDING_B2=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node pending --db "$CTRL_DB_PATH" --network "$NETWORK_ID")
REQ_B2_ID=$(extract_uuid_field "$PENDING_B2" "request_id")
lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node approve "$REQ_B2_ID" --db "$CTRL_DB_PATH" --network "$NETWORK_ID" >/dev/null

JOIN_EXIT=99
# B has used most of its 4 challenge attempts per 60 s by now (ADR-040), and the
# retry backoff can add up to 60 s.
join_wait_pid_exit "$UP_B2_PID" 150 || { relay_record step4_expire_a FAIL "agent B second up did not exit after approval"; exit 1; }
UP_B2_PID=
rm -f -- "$KEY_B2_FILE"
if ((JOIN_EXIT != 0)); then
  relay_record step4_expire_a FAIL "agent B second enrollment exited ${JOIN_EXIT}"
  exit 1
fi
STATUS_B=$(lab_ns_exec "$MEMBER_B_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_B" --json)
printf '%s\n' "$STATUS_B" > "$OUTPUT_DIR/status-b.json"
NODE_B_ID=$(extract_node_id "$STATUS_B")
NODE_B_INFO=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$NODE_B_ID" --db "$CTRL_DB_PATH" --network "$NETWORK_ID")
NODE_B_V4=$(extract_kv "$NODE_B_INFO" "ipv4")

lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
  --db "$CTRL_DB_PATH" --network "$NETWORK_ID" --source "$NODE_A_ID" --dest "$NODE_B_ID" >/dev/null
relay_wait_for_status "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" "$OUTPUT_DIR/status-a-peer.json" present "\"nodeID\":\"$NODE_B_ID\"" 20 "member-a peer view"
relay_wait_for_status "$MEMBER_B_NS" "$SOCK_B" "$DAEMON_B_PID" "$OUTPUT_DIR/status-b-peer.json" present "\"nodeID\":\"$NODE_A_ID\"" 20 "member-b peer view"

if ! a_reaches_b 30; then
  relay_record step4_expire_a FAIL "A->B ping never answered before expiry"
  exit 1
fi

# A name comes from the installed view, so it works although DNS is off (ADR-209).
NODE_B_NAME=$(extract_kv "$NODE_B_INFO" "name")
PING_EXIT=0
lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --count 3 "$NODE_B_NAME" > "$OUTPUT_DIR/ping-name.txt" 2>&1 || PING_EXIT=$?
if ((PING_EXIT == 0)); then
  relay_record step4_ping_name PASS "zedhub ping reached B by its name"
else
  relay_record step4_ping_name FAIL "exit=${PING_EXIT}"
fi

# Step 4a: A changes its keys. ID, addresses and expiry stay; traffic comes back.
check_budget step4a_rotate_a
KEYS_BEFORE=$(node_keys "$NODE_A_ID")
ROTATE_EXIT=0
lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" up --socket "$SOCK_A" --rotate-key --json \
  > "$OUTPUT_DIR/rotate-a.json" 2> "$OUTPUT_DIR/rotate-a.err.log" || ROTATE_EXIT=$?
if ! rekeyed_a "$KEYS_BEFORE" same; then
  relay_record step4a_rotate_a FAIL "exit=${ROTATE_EXIT} ${REKEY_REASON}"
  exit 1
fi
if ((ROTATE_EXIT == 0)) && grep -Fq '"restarting":true' "$OUTPUT_DIR/rotate-a.json"; then
  relay_record step4a_rotate_a PASS "new node and disco keys, same ID, addresses and expiry, traffic back"
else
  relay_record step4a_rotate_a FAIL "exit=${ROTATE_EXIT}"
fi

check_budget step4_expire_a
EXPIRE_OUT=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node expire "$NODE_A_ID" --db "$CTRL_DB_PATH" --network "$NETWORK_ID")
printf '%s\n' "$EXPIRE_OUT" > "$OUTPUT_DIR/expire-a.txt"
EXPIRE_OK=0
STOP_DEADLINE=$((SECONDS + 30))
while ((SECONDS < STOP_DEADLINE)); do
  if ! lab_ns_exec "$MEMBER_A_NS" ping -n -c 1 -W 1 "$NODE_B_V4" >/dev/null 2>&1; then
    if ! lab_ns_exec "$MEMBER_A_NS" ping -n -c 3 -i 0.5 -W 1 "$NODE_B_V4" >/dev/null 2>&1; then
      EXPIRE_OK=1
      break
    fi
  fi
  sleep 0.2
done
if ((EXPIRE_OK == 1)) && grep -Fq 'state=expired' "$OUTPUT_DIR/expire-a.txt"; then
  relay_record step4_expire_a PASS "active A->B traffic stopped after admin node expire"
else
  relay_record step4_expire_a FAIL "expire_ok=${EXPIRE_OK}"
fi

# The healthy node must not suffer from the expiry of its peer.
relay_wait_for_status "$MEMBER_B_NS" "$SOCK_B" "$DAEMON_B_PID" "$OUTPUT_DIR/status-b-after.json" present '"gateOpen":true' 20 "member-b gate"

# Step 4b: the expired A cannot change its keys, but a new pre-auth key renews it.
check_budget step4b_reauth_a
KEYS_BEFORE=$(node_keys "$NODE_A_ID")
ROTATE_EXIT=0
lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" up --socket "$SOCK_A" --rotate-key --json \
  > "$OUTPUT_DIR/rotate-expired-a.json" 2> "$OUTPUT_DIR/rotate-expired-a.err.log" || ROTATE_EXIT=$?
if ((ROTATE_EXIT == 0)) || [[ "$(node_keys "$NODE_A_ID")" != "$KEYS_BEFORE" ]]; then
  relay_record step4b_reauth_a FAIL "an expired node changed its keys, exit=${ROTATE_EXIT}"
  exit 1
fi
KEY_A2_FILE="$FIXTURE_DIR/k_a2.key"
issue_preauth_key "$KEY_A2_FILE"
REAUTH_EXIT=0
lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" up --socket "$SOCK_A" --reauth --preauth-key-file "$KEY_A2_FILE" --json \
  > "$OUTPUT_DIR/reauth-a.json" 2> "$OUTPUT_DIR/reauth-a.err.log" || REAUTH_EXIT=$?
rm -f -- "$KEY_A2_FILE"
if ((REAUTH_EXIT == 0)) && rekeyed_a "$KEYS_BEFORE" later; then
  relay_record step4b_reauth_a PASS "expired node refused a key change, then came back with the same ID and addresses"
else
  relay_record step4b_reauth_a FAIL "exit=${REAUTH_EXIT} ${REKEY_REASON:-}"
fi

# Step 5: AB-21 evidence scan.
if relay_assert_no_secrets; then
  relay_record ab21_no_secrets_in_evidence PASS "no pre-auth key or private key headers in output"
else
  relay_record ab21_no_secrets_in_evidence FAIL "secret pattern detected in output"
fi

((STEP_FAILURES == 0)) || exit 1
