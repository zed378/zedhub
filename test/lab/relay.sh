#!/usr/bin/env bash
# P2-06 unit U7 privileged Linux NAT-lab check for relay-first agents.
# Reuses test/lab/run.sh (ZHLAB_TOPOLOGY_ONLY=1) and test/lab/lib/common.sh;
# all namespaces, veths, and nftables tables are zhlab-scoped and cleaned up
# on exit, error, or signal.
set +x
set -Eeuo pipefail
IFS=$'\n\t'
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
# shellcheck source=lib/relay.sh
source "$SCRIPT_DIR/lib/relay.sh"

usage() {
  cat <<'EOF'
Usage: test/lab/relay.sh [--output DIR]
Runs one real controller, two real relays in separate zhlab- namespaces,
members A and B behind symmetric NATs, and ungranted member C behind symmetric
NAT. Uses a throw-away lab CA created with openssl (no host DNS, /etc/hosts,
or root-namespace changes). Set ZHLAB_BIN_DIR to reuse prebuilt binaries
(zedhub-controller, zedhubd, zedhub, zedhub-relay); otherwise they are built.
EOF
}

OUTPUT_DIR=
while (($#)); do
  case "$1" in
    --output) (($# >= 2)) || lab_die "--output requires a directory"; OUTPUT_DIR=$2; shift ;;
    -h|--help) usage; exit 0 ;;
    *) lab_die "unknown argument: $1" ;;
  esac
  shift
done

[[ $(uname -s) == Linux ]] || lab_die "requires Linux on the dedicated lab VM"
lab_require_commands ip nft go curl openssl python3 tcpdump tc ss ping awk grep cmp sha256sum wc
[[ $(id -u) -eq 0 ]] || lab_die "requires root on the dedicated lab VM"
[[ -r /proc/self/ns/net ]] || lab_die "kernel network namespace support is unavailable"

if [[ -n "${ZHLAB_BIN_DIR:-}" ]]; then
  relay_valid_bin_dir "$ZHLAB_BIN_DIR"
fi

if [[ -n "$OUTPUT_DIR" ]]; then
  relay_validate_output_dir "$OUTPUT_DIR"
  for existing in "$OUTPUT_DIR"/relay-*.log "$OUTPUT_DIR"/relay-*.pcap "$OUTPUT_DIR"/result.txt "$OUTPUT_DIR"/manifest.txt; do
    if [[ -e "$existing" || -L "$existing" ]]; then
      lab_die "existing relay lab evidence: use a fresh output directory"
    fi
  done
  (umask 077; mkdir -p -- "$OUTPUT_DIR")
  OUTPUT_DIR=$(cd -P -- "$OUTPUT_DIR" && pwd)
fi

FIXTURE_DIR=
FIXTURE_DIR_OWNED=0
CTRL_PID=
RELAY1_PID=
RELAY2_PID=
DAEMON_A_PID=
DAEMON_B_PID=
DAEMON_C_PID=
CAPTURE_PIDS=()
LAST_CAPTURE_PID=
CAP_R1_PID=
CAP_R2_PID=
CAP_A_PID=
CAP_B_PID=
CAP_A_DOWN_PID=
CAP_B_DOWN_PID=
STEP_FAILURES=0
RELAY_CLEANED=0
ROOT_LINKS_OK=false
ROOT_NFT_OK=false

relay_cleanup() {
  local status=$?
  trap '' INT TERM
  [[ $RELAY_CLEANED -eq 1 ]] && return "$status"
  RELAY_CLEANED=1
  set +e

  local pid
  for pid in ${CAPTURE_PIDS[@]+"${CAPTURE_PIDS[@]}"}; do
    relay_stop_pid "$pid" 5 || true
  done
  for pid in "$DAEMON_A_PID" "$DAEMON_B_PID" "$DAEMON_C_PID"; do
    relay_stop_pid "$pid" 10 || true
  done
  for pid in "$RELAY1_PID" "$RELAY2_PID"; do
    relay_stop_pid "$pid" 10 || true
  done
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
      echo "test-lab-relay: root links changed during run" >&2
      ((status != 0)) || status=1
    fi
    if cmp -s "$OUTPUT_DIR/root-nft.before.sha256" "$OUTPUT_DIR/root-nft.after.sha256"; then
      ROOT_NFT_OK=true
    else
      echo "test-lab-relay: root nftables ruleset changed during run" >&2
      ((status != 0)) || status=1
    fi
    printf 'root_links_unchanged=%s\nroot_nft_unchanged=%s\nstep_failures=%d\n' \
      "$ROOT_LINKS_OK" "$ROOT_NFT_OK" "$STEP_FAILURES" > "$OUTPUT_DIR/relay-summary.txt" || true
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

trap relay_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Source run.sh with only its supported flags so run.sh initializes zhlab-
# namespaces (including svc and symmetric-member/nat) and its cleanup function.
if [[ -n "$OUTPUT_DIR" ]]; then
  set -- --output "$OUTPUT_DIR"
else
  set --
fi
ZHLAB_TOPOLOGY_ONLY=1
# shellcheck source=run.sh
source "$SCRIPT_DIR/run.sh"
[[ -n "${RUN_ID:-}" && -n "${SVC_NS:-}" && -n "${OUTPUT_DIR:-}" ]] || lab_die "topology setup did not initialize run state"
trap relay_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

relay_validate_output_dir "$OUTPUT_DIR"
chmod 700 -- "$OUTPUT_DIR"
OUTPUT_DIR=$(cd -P -- "$OUTPUT_DIR" && pwd)
ip -o link show > "$OUTPUT_DIR/root-links.before.txt"
nft --stateless list ruleset | sha256sum > "$OUTPUT_DIR/root-nft.before.sha256"
: > "$OUTPUT_DIR/result.txt"

# Keep the whole run inside the 5-minute budget (initial value, P2-06 U7).
RUN_DEADLINE=$((SECONDS + ${ZHLAB_RELAY_BUDGET:-270}))
check_budget() {
  local label=$1
  ((SECONDS < RUN_DEADLINE)) || { relay_record "$label" "FAIL" "run exceeded its time budget"; exit 1; }
}

SHORT_ID=${RUN_ID:0:5}
# Reuse run.sh's symmetric profile for member A (idx=4: 10.77.4.2 <-> 198.18.4.2).
MEMBER_A_NS="zhlab-$RUN_ID-symmetric-member"
NAT_A_NS="zhlab-$RUN_ID-symmetric-nat"
IF_MA="zhlab-m4-$SHORT_ID"
IF_NA_IN="zhlab-n4-$SHORT_ID"
IF_NA_EXT="zhlab-e4-$SHORT_ID"
# run.sh's symmetric NAT forwards UDP only and SNATs only port 40000 plus echo ports.
# Add destination-keyed STUN SNAT (keeping symmetric behavior) and TCP/UDP SNAT/forward
# so zedhubd (port 51820) can reach the controller and relays over TLS and STUN.
lab_ns_exec "$NAT_A_NS" nft -f - <<EOF
insert rule ip zhlab-${RUN_ID}-4 postrouting oifname "${IF_NA_EXT}" ip saddr 10.77.4.0/24 ip daddr 198.18.32.2 udp dport 3478 snat to 198.18.4.2:42002
insert rule ip zhlab-${RUN_ID}-4 postrouting oifname "${IF_NA_EXT}" ip saddr 10.77.4.0/24 ip daddr 198.18.31.2 udp dport 3478 snat to 198.18.4.2:42001
add rule ip zhlab-${RUN_ID}-4 postrouting oifname "${IF_NA_EXT}" ip saddr 10.77.4.0/24 meta l4proto { tcp, udp } snat to 198.18.4.2
insert rule ip zhlab-${RUN_ID}-4 forward iifname "${IF_NA_IN}" oifname "${IF_NA_EXT}" ip saddr 10.77.4.0/24 meta l4proto tcp accept
EOF

MEMBER_B_NS="zhlab-$RUN_ID-sym-b-member"
NAT_B_NS="zhlab-$RUN_ID-sym-b-nat"
MEMBER_C_NS="zhlab-$RUN_ID-sym-c-member"
NAT_C_NS="zhlab-$RUN_ID-sym-c-nat"
RELAY1_NS="zhlab-$RUN_ID-relay1"
RELAY2_NS="zhlab-$RUN_ID-relay2"

new_namespace "$MEMBER_B_NS"
new_namespace "$NAT_B_NS"
new_namespace "$MEMBER_C_NS"
new_namespace "$NAT_C_NS"
new_namespace "$RELAY1_NS"
new_namespace "$RELAY2_NS"

for ns in "$MEMBER_A_NS" "$NAT_A_NS" "$MEMBER_B_NS" "$NAT_B_NS" "$MEMBER_C_NS" "$NAT_C_NS" "$RELAY1_NS" "$RELAY2_NS" "$SVC_NS"; do
  lab_ns_exec "$ns" ip link set lo up
done

IF_MB="zhlab-mb-$SHORT_ID"
IF_NB_IN="zhlab-nb-$SHORT_ID"
IF_NB_EXT="zhlab-eb-$SHORT_ID"
IF_SVC_B="zhlab-sb-$SHORT_ID"
relay_setup_symmetric_nat "nat-b" "$NAT_B_NS" "$MEMBER_B_NS" "$SVC_NS" \
  "$IF_MB" "$IF_NB_IN" "$IF_NB_EXT" "$IF_SVC_B" \
  "10.77.21.2" "10.77.21.0/24" "10.77.21.1" "198.18.21.2" "198.18.21.1"

IF_MC="zhlab-mc-$SHORT_ID"
IF_NC_IN="zhlab-nc-$SHORT_ID"
IF_NC_EXT="zhlab-ec-$SHORT_ID"
IF_SVC_C="zhlab-sc-$SHORT_ID"
relay_setup_symmetric_nat "nat-c" "$NAT_C_NS" "$MEMBER_C_NS" "$SVC_NS" \
  "$IF_MC" "$IF_NC_IN" "$IF_NC_EXT" "$IF_SVC_C" \
  "10.77.22.2" "10.77.22.0/24" "10.77.22.1" "198.18.22.2" "198.18.22.1"

# Block direct UDP between A and B in both directions so any reply must cross a relay.
lab_ns_exec "$SVC_NS" nft -f - <<EOF
table ip zhlab-${RUN_ID}-block-direct {
  chain forward {
    type filter hook forward priority -10; policy accept;
    ip saddr 198.18.4.2 ip daddr 198.18.21.2 ip protocol udp counter drop
    ip saddr 198.18.21.2 ip daddr 198.18.4.2 ip protocol udp counter drop
  }
}
EOF
# upgrade.sh changes the NATs here, before any agent creates a mapping.
if declare -F relay_topology_hook >/dev/null; then
  relay_topology_hook
fi

IF_R1="zhlab-r1-$SHORT_ID"
IF_SVC_R1="zhlab-t1-$SHORT_ID"
new_veth_pair "$IF_R1" "$IF_SVC_R1" "$RELAY1_NS" "$SVC_NS"
lab_ns_exec "$RELAY1_NS" ip addr add 198.18.31.2/24 dev "$IF_R1"
lab_ns_exec "$RELAY1_NS" ip route add 198.18.0.0/16 via 198.18.31.1 dev "$IF_R1"
lab_ns_exec "$SVC_NS" ip addr add 198.18.31.1/24 dev "$IF_SVC_R1"

IF_R2="zhlab-r2-$SHORT_ID"
IF_SVC_R2="zhlab-t2-$SHORT_ID"
new_veth_pair "$IF_R2" "$IF_SVC_R2" "$RELAY2_NS" "$SVC_NS"
lab_ns_exec "$RELAY2_NS" ip addr add 198.18.32.2/24 dev "$IF_R2"
lab_ns_exec "$RELAY2_NS" ip route add 198.18.0.0/16 via 198.18.32.1 dev "$IF_R2"
lab_ns_exec "$SVC_NS" ip addr add 198.18.32.1/24 dev "$IF_SVC_R2"

# Add delay to relay1 before agents start so initial home selection picks relay2
# within the first STUN round (<= 3.75s) rather than waiting 3 rounds + 5m cooldown (P2-06 §07).
lab_ns_exec "$RELAY1_NS" tc qdisc add dev "$IF_R1" root netem delay 80ms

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
CTRL_METRICS="127.0.0.1:9100"
RELAY_METRICS="127.0.0.1:9101"
RELAY1_IP="198.18.31.2"
RELAY1_TLS_NAME="relay1.zhlab.test"
RELAY2_IP="198.18.32.2"
RELAY2_TLS_NAME="relay2.zhlab.test"

CA_CERT="$FIXTURE_DIR/ca.crt"
CA_KEY="$FIXTURE_DIR/ca.key"
CA_EXT="$FIXTURE_DIR/ca.ext"
CA_SRL="$FIXTURE_DIR/ca.srl"
CTRL_CERT="$FIXTURE_DIR/controller.crt"
CTRL_KEY="$FIXTURE_DIR/controller.key"
R1_CERT="$FIXTURE_DIR/relay1.crt"
R1_KEY="$FIXTURE_DIR/relay1.key"
R2_CERT="$FIXTURE_DIR/relay2.crt"
R2_KEY="$FIXTURE_DIR/relay2.key"
PEPPER_FILE="$FIXTURE_DIR/pepper.key"

relay_make_ca "$CA_CERT" "$CA_KEY" "$CA_EXT"
relay_issue_leaf_cert "$CA_CERT" "$CA_KEY" "$CA_SRL" "$CTRL_CERT" "$CTRL_KEY" "$CTRL_IP" "$CTRL_ID"
relay_issue_leaf_cert "$CA_CERT" "$CA_KEY" "$CA_SRL" "$R1_CERT" "$R1_KEY" "$RELAY1_IP" "$RELAY1_TLS_NAME"
relay_issue_leaf_cert "$CA_CERT" "$CA_KEY" "$CA_SRL" "$R2_CERT" "$R2_KEY" "$RELAY2_IP" "$RELAY2_TLS_NAME"
# alerts.sh makes its short-lived certificate here, while the CA key exists.
if declare -F relay_fixture_hook >/dev/null; then
  relay_fixture_hook
fi
rm -f -- "$CA_KEY" "$CA_EXT" "$CA_SRL"
(umask 077; openssl rand -out "$PEPPER_FILE" 32 >/dev/null 2>&1; chmod 600 -- "$PEPPER_FILE")

# Keep relay-keys outside controller-db as required by internal/controller/relaykey.
CTRL_DB_DIR="$OUTPUT_DIR/controller-db"
CTRL_DB_PATH="$CTRL_DB_DIR/controller.db"
RELAY_KEY_DIR="$FIXTURE_DIR/relay-keys"
mkdir -m 0700 -- "$CTRL_DB_DIR" "$RELAY_KEY_DIR"

AGENT_A_DIR="$OUTPUT_DIR/agent-a"
AGENT_B_DIR="$OUTPUT_DIR/agent-b"
AGENT_C_DIR="$OUTPUT_DIR/agent-c"
mkdir -m 0700 -- "$AGENT_A_DIR" "$AGENT_B_DIR" "$AGENT_C_DIR"

{
  echo "run_id=$RUN_ID"
  echo "kernel=$(uname -sr)"
  echo "nft=$(nft --version 2>&1)"
  echo "synthetic_only=true"
  echo "relay1_netem_delay=80ms"
  echo "budget_seconds=270"
} > "$OUTPUT_DIR/manifest.txt"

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
    --metrics-listen "$CTRL_METRICS" \
    >> "$OUTPUT_DIR/controller-serve.log" 2>&1 &
  CTRL_PID=$!
  relay_wait_for_log "$OUTPUT_DIR/controller-serve.log" "$CTRL_PID" "$start_line" "zedhub-controller listening on" 15 "controller"
}

start_relay_proc() {
  local ns=$1 cfg=$2 log=$3 var_name=$4 label=$5 start_line=0 pid
  [[ -f "$log" ]] && start_line=$(awk 'END{print NR}' "$log")
  lab_ns_spawn "$ns" "$BIN_DIR/zedhub-relay" --config "$cfg" >> "$log" 2>&1 &
  pid=$!
  printf -v "$var_name" '%s' "$pid"
  relay_wait_for_log "$log" "$pid" "$start_line" "event=start outcome=success reason=none" 15 "$label"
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

# Step 1: start controller, register and start two relays, enroll A, B, C, grant A->B.
start_controller
lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin bootstrap \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" >/dev/null
lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin relay-key generate \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --relay-key-dir "$RELAY_KEY_DIR" >/dev/null
NET_OUT=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin network create \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --name net1 --ipv4-prefix 100.64.10.0/24)
NETWORK_ID=$(extract_uuid_field "$NET_OUT" "id")

R1_ID_DIR="$FIXTURE_DIR/relay1-id"
R2_ID_DIR="$FIXTURE_DIR/relay2-id"
R1_INIT_CFG="$FIXTURE_DIR/relay1-init.json"
R2_INIT_CFG="$FIXTURE_DIR/relay2-init.json"
R1_CFG="$FIXTURE_DIR/relay1.json"
R2_CFG="$FIXTURE_DIR/relay2.json"

relay_write_init_config "$R1_INIT_CFG" "${RELAY1_IP}:3478" "$R1_ID_DIR"
relay_write_init_config "$R2_INIT_CFG" "${RELAY2_IP}:3478" "$R2_ID_DIR"
R1_PUB=$(lab_ns_exec "$RELAY1_NS" "$BIN_DIR/zedhub-relay" --config "$R1_INIT_CFG" --print-identity)
R2_PUB=$(lab_ns_exec "$RELAY2_NS" "$BIN_DIR/zedhub-relay" --config "$R2_INIT_CFG" --print-identity)
# Use numeric IP for hostname so relayclient dials without DNS or /etc/hosts.
R1_ADD=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin relay add \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" \
  --name relay1 --hostname "$RELAY1_IP" --tls-name "$RELAY1_TLS_NAME" \
  --tcp-port 443 --udp-stun-port 3478 --ipv4 "$RELAY1_IP" --identity-key "$R1_PUB")
R2_ADD=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin relay add \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" \
  --name relay2 --hostname "$RELAY2_IP" --tls-name "$RELAY2_TLS_NAME" \
  --tcp-port 443 --udp-stun-port 3478 --ipv4 "$RELAY2_IP" --identity-key "$R2_PUB")
RELAY1_ID=$(extract_uuid_field "$R1_ADD" "relay_id")
RELAY2_ID=$(extract_uuid_field "$R2_ADD" "relay_id")
unset R1_PUB R2_PUB R1_ADD R2_ADD

relay_write_config "$R1_CFG" "${RELAY1_IP}:3478" "$R1_ID_DIR" "$RELAY1_ID" "$CTRL_ID" "$CTRL_URL" "$CA_CERT" "${RELAY1_IP}:443" "$R1_CERT" "$R1_KEY" "$RELAY_METRICS"
relay_write_config "$R2_CFG" "${RELAY2_IP}:3478" "$R2_ID_DIR" "$RELAY2_ID" "$CTRL_ID" "$CTRL_URL" "$CA_CERT" "${RELAY2_IP}:443" "$R2_CERT" "$R2_KEY" "$RELAY_METRICS"

start_relay_proc "$RELAY1_NS" "$R1_CFG" "$OUTPUT_DIR/relay-1.log" RELAY1_PID "relay1"
start_relay_proc "$RELAY2_NS" "$R2_CFG" "$OUTPUT_DIR/relay-2.log" RELAY2_PID "relay2"

SOCK_A="$AGENT_A_DIR/agent.sock"
SOCK_B="$AGENT_B_DIR/agent.sock"
SOCK_C="$AGENT_C_DIR/agent.sock"
CFG_A="$AGENT_A_DIR/agent.json"
CFG_B="$AGENT_B_DIR/agent.json"
CFG_C="$AGENT_C_DIR/agent.json"
KEY_A_FILE="$FIXTURE_DIR/k_a.key"
KEY_B_FILE="$FIXTURE_DIR/k_b.key"
KEY_C_FILE="$FIXTURE_DIR/k_c.key"

issue_preauth_key "$KEY_A_FILE"
issue_preauth_key "$KEY_B_FILE"
issue_preauth_key "$KEY_C_FILE"

relay_write_agent_config "$CFG_A" "$CTRL_URL" "$CTRL_ID" "$CA_CERT" "$CA_CERT" "$AGENT_A_DIR/state" 51820 zhlab-wga
relay_write_agent_config "$CFG_B" "$CTRL_URL" "$CTRL_ID" "$CA_CERT" "$CA_CERT" "$AGENT_B_DIR/state" 51820 zhlab-wgb
relay_write_agent_config "$CFG_C" "$CTRL_URL" "$CTRL_ID" "$CA_CERT" "$CA_CERT" "$AGENT_C_DIR/state" 51820 zhlab-wgc

lab_ns_spawn "$MEMBER_A_NS" "$BIN_DIR/zedhubd" --config "$CFG_A" --socket "$SOCK_A" > "$OUTPUT_DIR/zedhubd-a.log" 2>&1 &
DAEMON_A_PID=$!
lab_ns_spawn "$MEMBER_B_NS" "$BIN_DIR/zedhubd" --config "$CFG_B" --socket "$SOCK_B" > "$OUTPUT_DIR/zedhubd-b.log" 2>&1 &
DAEMON_B_PID=$!
lab_ns_spawn "$MEMBER_C_NS" "$BIN_DIR/zedhubd" --config "$CFG_C" --socket "$SOCK_C" > "$OUTPUT_DIR/zedhubd-c.log" 2>&1 &
DAEMON_C_PID=$!

relay_wait_for_socket "$SOCK_A" "$DAEMON_A_PID" 10 "member-a"
relay_wait_for_socket "$SOCK_B" "$DAEMON_B_PID" 10 "member-b"
relay_wait_for_socket "$SOCK_C" "$DAEMON_C_PID" 10 "member-c"

lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" up --socket "$SOCK_A" --controller "$CTRL_URL" --network "$NETWORK_ID" --preauth-key-file "$KEY_A_FILE" --json > "$OUTPUT_DIR/up-a.json"
lab_ns_exec "$MEMBER_B_NS" "$BIN_DIR/zedhub" up --socket "$SOCK_B" --controller "$CTRL_URL" --network "$NETWORK_ID" --preauth-key-file "$KEY_B_FILE" --json > "$OUTPUT_DIR/up-b.json"
lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" up --socket "$SOCK_C" --controller "$CTRL_URL" --network "$NETWORK_ID" --preauth-key-file "$KEY_C_FILE" --json > "$OUTPUT_DIR/up-c.json"
rm -f -- "$KEY_A_FILE" "$KEY_B_FILE" "$KEY_C_FILE"

STATUS_A=$(lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_A" --json)
STATUS_B=$(lab_ns_exec "$MEMBER_B_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_B" --json)
NODE_A_ID=$(extract_node_id "$STATUS_A")
NODE_B_ID=$(extract_node_id "$STATUS_B")

NODE_A_INFO=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$NODE_A_ID" --db "$CTRL_DB_PATH" --network "$NETWORK_ID")
NODE_B_INFO=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$NODE_B_ID" --db "$CTRL_DB_PATH" --network "$NETWORK_ID")
NODE_A_V4=$(extract_kv "$NODE_A_INFO" "ipv4")
NODE_B_V4=$(extract_kv "$NODE_B_INFO" "ipv4")

lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
  --db "$CTRL_DB_PATH" --network "$NETWORK_ID" --source "$NODE_A_ID" --dest "$NODE_B_ID" >/dev/null

relay_wait_for_status "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" "$OUTPUT_DIR/status-a.json" present "\"nodeID\":\"$NODE_B_ID\"" 20 "member-a peer view"
relay_wait_for_status "$MEMBER_B_NS" "$SOCK_B" "$DAEMON_B_PID" "$OUTPUT_DIR/status-b.json" present "\"nodeID\":\"$NODE_A_ID\"" 20 "member-b peer view"
relay_record "step1_setup" "PASS" "controller, two relays, A/B/C behind symmetric NAT enrolled, grant A->B active"
if [[ "${ZHLAB_RELAY_SETUP_ONLY:-0}" == 1 && "${BASH_SOURCE[0]}" != "$0" ]]; then
  return 0
fi

check_budget "step2_first_ping"

# Synthetic 16-byte ASCII canary ("ZHLAB-CANARY0001") repeated in ICMP payload.
CANARY_ASCII="ZHLAB-CANARY0001"
CANARY_PREFIX="ZHLAB-CANARY"
CANARY_HEX="5a484c41422d43414e41525930303031"

# Start captures on both relays and both members before the first overlay ping.
relay_start_capture "$RELAY1_NS" "$IF_R1" "$OUTPUT_DIR/relay-1.pcap" "$OUTPUT_DIR/tcpdump-r1.log"
CAP_R1_PID=$LAST_CAPTURE_PID
relay_start_capture "$RELAY2_NS" "$IF_R2" "$OUTPUT_DIR/relay-2.pcap" "$OUTPUT_DIR/tcpdump-r2.log"
CAP_R2_PID=$LAST_CAPTURE_PID
relay_start_capture "$MEMBER_A_NS" "$IF_MA" "$OUTPUT_DIR/member-a.pcap" "$OUTPUT_DIR/tcpdump-a.log"
CAP_A_PID=$LAST_CAPTURE_PID
relay_start_capture "$MEMBER_B_NS" "$IF_MB" "$OUTPUT_DIR/member-b.pcap" "$OUTPUT_DIR/tcpdump-b.log"
CAP_B_PID=$LAST_CAPTURE_PID

# Step 2: kernel ping A -> B overlay IPv4 with direct UDP blocked; measure time to first answer.
START_MS=$(relay_now_ms)
PING_DEADLINE=$((SECONDS + 30))
STEP2_OK=0
while ((SECONDS < PING_DEADLINE)); do
  if lab_ns_exec "$MEMBER_A_NS" ping -n -c 1 -W 1 -p "$CANARY_HEX" "$NODE_B_V4" >/dev/null 2>&1; then
    STEP2_OK=1
    break
  fi
  sleep 0.1
done
FIRST_ANSWER_MS=$(( $(relay_now_ms) - START_MS ))
if ((STEP2_OK == 1)); then
  relay_record "step2_first_ping" "PASS" "first_answer_ms=${FIRST_ANSWER_MS} direct UDP blocked"
else
  relay_record "step2_first_ping" "FAIL" "no reply within 30s (elapsed_ms=${FIRST_ANSWER_MS})"
fi

check_budget "step3_home_relay"

# Step 3: compare relay byte deltas and TCP counts while relay1 has 80ms netem delay.
read -r R1_RX0 R1_TX0 < <(relay_iface_bytes "$RELAY1_NS" "$IF_R1")
read -r R2_RX0 R2_TX0 < <(relay_iface_bytes "$RELAY2_NS" "$IF_R2")
SENT_BYTES='zedhub_relay_forwarded_bytes_total{reason="sent"}'
R1_SENT0=$(relay_metric "$RELAY1_NS" "$RELAY_METRICS" "$SENT_BYTES") || R1_SENT0=-1
R2_SENT0=$(relay_metric "$RELAY2_NS" "$RELAY_METRICS" "$SENT_BYTES") || R2_SENT0=-1
BURST_OK=0
if lab_ns_exec "$MEMBER_A_NS" ping -n -c 20 -i 0.1 -W 1 -s 512 -p "$CANARY_HEX" "$NODE_B_V4" >/dev/null 2>&1; then
  BURST_OK=1
fi
read -r R1_RX1 R1_TX1 < <(relay_iface_bytes "$RELAY1_NS" "$IF_R1")
read -r R2_RX1 R2_TX1 < <(relay_iface_bytes "$RELAY2_NS" "$IF_R2")
R1_DELTA=$(( (R1_RX1 - R1_RX0) + (R1_TX1 - R1_TX0) ))
R2_DELTA=$(( (R2_RX1 - R2_RX0) + (R2_TX1 - R2_TX0) ))
R1_CONNS=$(relay_tcp_established "$RELAY1_NS" || echo 0)
R2_CONNS=$(relay_tcp_established "$RELAY2_NS" || echo 0)

R1_SENT1=$(relay_metric "$RELAY1_NS" "$RELAY_METRICS" "$SENT_BYTES") || R1_SENT1=-1
R2_SENT1=$(relay_metric "$RELAY2_NS" "$RELAY_METRICS" "$SENT_BYTES") || R2_SENT1=-1
R2_PAIRS=$(relay_metric "$RELAY2_NS" "$RELAY_METRICS" zedhub_relay_pairs_active) || R2_PAIRS=-1
METRIC_DETAIL="r1_sent=$((R1_SENT1 - R1_SENT0)) r2_sent=$((R2_SENT1 - R2_SENT0)) r2_pairs=${R2_PAIRS}"
if ((R1_SENT0 >= 0 && R2_SENT0 >= 0 && R2_PAIRS >= 1 && R2_SENT1 - R2_SENT0 > R1_SENT1 - R1_SENT0)); then
  relay_record "step3_home_relay_metrics" "PASS" "$METRIC_DETAIL"
else
  relay_record "step3_home_relay_metrics" "FAIL" "$METRIC_DETAIL"
fi
if ((BURST_OK == 1 && R2_DELTA > R1_DELTA)); then
  relay_record "step3_home_relay_traffic" "PASS" "lower-delay relay2 carried traffic r1_bytes=${R1_DELTA} r2_bytes=${R2_DELTA} r1_tcp=${R1_CONNS} r2_tcp=${R2_CONNS}"
else
  relay_record "step3_home_relay_traffic" "FAIL" "burst_ok=${BURST_OK} r1_bytes=${R1_DELTA} r2_bytes=${R2_DELTA} r1_tcp=${R1_CONNS} r2_tcp=${R2_CONNS}"
fi

# Stop member A/B initial captures before failover.
relay_stop_capture "$CAP_A_PID"; CAP_A_PID=
relay_stop_capture "$CAP_B_PID"; CAP_B_PID=

check_budget "step4_failover"

# Step 4: stop the relay in use (relay2); traffic must return over relay1 within 60s.
read -r R1_FO_RX0 R1_FO_TX0 < <(relay_iface_bytes "$RELAY1_NS" "$IF_R1")
FAILOVER_START_MS=$(relay_now_ms)
relay_stop_pid "$RELAY2_PID" 10 || true
RELAY2_PID=

FAILOVER_DEADLINE=$((SECONDS + 60))
STEP4_OK=0
while ((SECONDS < FAILOVER_DEADLINE)); do
  if lab_ns_exec "$MEMBER_A_NS" ping -n -c 1 -W 1 -p "$CANARY_HEX" "$NODE_B_V4" >/dev/null 2>&1; then
    STEP4_OK=1
    break
  fi
  sleep 0.2
done
FAILOVER_MS=$(( $(relay_now_ms) - FAILOVER_START_MS ))
lab_ns_exec "$MEMBER_A_NS" ping -n -c 10 -i 0.1 -W 1 -s 512 -p "$CANARY_HEX" "$NODE_B_V4" >/dev/null 2>&1 || true
read -r R1_FO_RX1 R1_FO_TX1 < <(relay_iface_bytes "$RELAY1_NS" "$IF_R1")
R1_FO_DELTA=$(( (R1_FO_RX1 - R1_FO_RX0) + (R1_FO_TX1 - R1_FO_TX0) ))
if ((STEP4_OK == 1 && R1_FO_DELTA > 0)); then
  relay_record "step4_failover" "PASS" "recovered_ms=${FAILOVER_MS} limit_ms=60000 relay1_bytes=${R1_FO_DELTA}"
else
  relay_record "step4_failover" "FAIL" "recovered=${STEP4_OK} elapsed_ms=${FAILOVER_MS} relay1_bytes=${R1_FO_DELTA}"
fi

check_budget "step5_both_relays_down"

# Step 5: stop both relays; ping fails and uplink captures show no A<->B or WireGuard packets.
relay_stop_pid "$RELAY1_PID" 10 || true
RELAY1_PID=
relay_stop_capture "$CAP_R1_PID"; CAP_R1_PID=
relay_stop_capture "$CAP_R2_PID"; CAP_R2_PID=

relay_start_capture "$MEMBER_A_NS" "$IF_MA" "$OUTPUT_DIR/member-a-down.pcap" "$OUTPUT_DIR/tcpdump-a-down.log"
CAP_A_DOWN_PID=$LAST_CAPTURE_PID
relay_start_capture "$MEMBER_B_NS" "$IF_MB" "$OUTPUT_DIR/member-b-down.pcap" "$OUTPUT_DIR/tcpdump-b-down.log"
CAP_B_DOWN_PID=$LAST_CAPTURE_PID

STEP5_PING_FAILED=0
if ! lab_ns_exec "$MEMBER_A_NS" ping -n -c 5 -i 0.5 -W 1 "$NODE_B_V4" >/dev/null 2>&1; then
  STEP5_PING_FAILED=1
fi
relay_stop_capture "$CAP_A_DOWN_PID"; CAP_A_DOWN_PID=
relay_stop_capture "$CAP_B_DOWN_PID"; CAP_B_DOWN_PID=

UPLINK_A_CHECK=$(relay_check_uplink_no_peer_or_wg "10.77.21.2,198.18.21.2" "$OUTPUT_DIR/member-a-down.pcap" 2>&1) || true
UPLINK_B_CHECK=$(relay_check_uplink_no_peer_or_wg "10.77.4.2,198.18.4.2" "$OUTPUT_DIR/member-b-down.pcap" 2>&1) || true
if ((STEP5_PING_FAILED == 1)) && [[ "$UPLINK_A_CHECK" == clean* && "$UPLINK_B_CHECK" == clean* ]]; then
  relay_record "step5_both_relays_down" "PASS" "ping failed; no A<->B or WireGuard packets on either uplink"
else
  relay_record "step5_both_relays_down" "FAIL" "ping_failed=${STEP5_PING_FAILED} uplink_a=${UPLINK_A_CHECK} uplink_b=${UPLINK_B_CHECK}"
fi

# Step 6: relay captures must be non-empty and contain no canary text from the ping payload.
CANARY_RES=0
CANARY_MSG=$(relay_scan_pcap_canary "$CANARY_ASCII" "$CANARY_PREFIX" "$CANARY_HEX" "$OUTPUT_DIR/relay-1.pcap" "$OUTPUT_DIR/relay-2.pcap" 2>&1) || CANARY_RES=$?
if ((CANARY_RES == 0)); then
  relay_record "step6_no_canary_on_relay" "PASS" "$CANARY_MSG"
else
  relay_record "step6_no_canary_on_relay" "FAIL" "$CANARY_MSG"
fi

check_budget "step7_ungranted_c"

# Step 7: restart both relays so C's failure proves grant denial, not outage.
start_relay_proc "$RELAY1_NS" "$R1_CFG" "$OUTPUT_DIR/relay-1.log" RELAY1_PID "relay1"
start_relay_proc "$RELAY2_NS" "$R2_CFG" "$OUTPUT_DIR/relay-2.log" RELAY2_PID "relay2"

AB_UP=0
AB_DEADLINE=$((SECONDS + 30))
while ((SECONDS < AB_DEADLINE)); do
  if lab_ns_exec "$MEMBER_A_NS" ping -n -c 1 -W 1 "$NODE_B_V4" >/dev/null 2>&1; then
    AB_UP=1
    break
  fi
  sleep 0.2
done

STATUS_C=$(lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_C" --json)
printf '%s\n' "$STATUS_C" > "$OUTPUT_DIR/status-c.json"
C_EMPTY_PEERS=0
if grep -Fq '"peers":[]' "$OUTPUT_DIR/status-c.json"; then
  C_EMPTY_PEERS=1
fi
C_PING_A_FAIL=0
C_PING_B_FAIL=0
if ! lab_ns_exec "$MEMBER_C_NS" ping -n -c 3 -W 1 "$NODE_A_V4" >/dev/null 2>&1; then
  C_PING_A_FAIL=1
fi
if ! lab_ns_exec "$MEMBER_C_NS" ping -n -c 3 -W 1 "$NODE_B_V4" >/dev/null 2>&1; then
  C_PING_B_FAIL=1
fi

if ((AB_UP == 1 && C_EMPTY_PEERS == 1 && C_PING_A_FAIL == 1 && C_PING_B_FAIL == 1)); then
  relay_record "step7_ungranted_c_denied" "PASS" "A->B up while C has empty peers and no answer from A or B"
else
  relay_record "step7_ungranted_c_denied" "FAIL" "ab_up=${AB_UP} c_empty_peers=${C_EMPTY_PEERS} c_ping_a_fail=${C_PING_A_FAIL} c_ping_b_fail=${C_PING_B_FAIL}"
fi
# Pairs are directed, so A and B need at most two on one relay. The relay names
# no pair (AB-09), so a pair of C could only show as a third one.
R1_PAIRS=$(relay_metric "$RELAY1_NS" "$RELAY_METRICS" zedhub_relay_pairs_active) || R1_PAIRS=-1
R2_PAIRS=$(relay_metric "$RELAY2_NS" "$RELAY_METRICS" zedhub_relay_pairs_active) || R2_PAIRS=-1
if ((R1_PAIRS >= 0 && R1_PAIRS <= 2 && R2_PAIRS >= 0 && R2_PAIRS <= 2 && R1_PAIRS + R2_PAIRS >= 1)); then
  relay_record "step7_relay_no_pair_for_c" "PASS" "r1_pairs=${R1_PAIRS} r2_pairs=${R2_PAIRS}"
else
  relay_record "step7_relay_no_pair_for_c" "FAIL" "r1_pairs=${R1_PAIRS} r2_pairs=${R2_PAIRS}"
fi

# AB-21: verify saved logs/json/text do not contain keys or private PEM headers.
if relay_assert_no_secrets; then
  relay_record "ab21_no_secrets_in_evidence" "PASS" "no pre-auth key or private key headers in output"
else
  relay_record "ab21_no_secrets_in_evidence" "FAIL" "secret pattern detected in output"
fi

if ((STEP_FAILURES > 0)); then
  exit 1
fi
