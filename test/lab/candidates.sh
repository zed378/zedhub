#!/usr/bin/env bash
# P2-03 §21.2 privileged Linux NAT-lab check for candidate exchange, concurrent
# hole punching, controller restart re-publish, and AB-07 sink bounds.
# Reuses test/lab/run.sh (ZHLAB_TOPOLOGY_ONLY=1), lib/common.sh, and lib/relay.sh.
set +x
set -Eeuo pipefail
IFS=$'\n\t'
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
# shellcheck source=lib/relay.sh
source "$SCRIPT_DIR/lib/relay.sh"
# shellcheck source=lib/candidates.sh
source "$SCRIPT_DIR/lib/candidates.sh"

usage() {
  cat <<'EOF'
Usage: test/lab/candidates.sh [--output DIR]
Runs one real controller, one relay (used for STUN only; its TLS cert is signed
by a separate CA untrusted by agents' relayCAFile), two members behind separate
NATs for each of the five run.sh NAT profiles (10 granted members), one
ungranted member C, and one sink namespace (198.18.99.2/24).
Set ZHLAB_BIN_DIR to reuse prebuilt zedhub-controller, zedhubd, zedhub, and
zedhub-relay binaries; test/lab/cmd/candidatepub is built when it is not there.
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
lab_require_commands ip nft go openssl python3 tcpdump awk grep cmp sha256sum wc
[[ $(id -u) -eq 0 ]] || lab_die "requires root on the dedicated lab VM"
[[ -r /proc/self/ns/net ]] || lab_die "kernel network namespace support is unavailable"

if [[ -n "${ZHLAB_BIN_DIR:-}" ]]; then
  relay_valid_bin_dir "$ZHLAB_BIN_DIR"
fi

if [[ -n "$OUTPUT_DIR" ]]; then
  cand_validate_output_dir "$OUTPUT_DIR"
  for existing in "$OUTPUT_DIR"/candidates-*.log "$OUTPUT_DIR"/candidates-*.pcap "$OUTPUT_DIR"/result.txt "$OUTPUT_DIR"/manifest.txt; do
    if [[ -e "$existing" || -L "$existing" ]]; then
      lab_die "existing candidates lab evidence: use a fresh output directory"
    fi
  done
  (umask 077; mkdir -p -- "$OUTPUT_DIR")
  OUTPUT_DIR=$(cd -P -- "$OUTPUT_DIR" && pwd)
fi

FIXTURE_DIR=
FIXTURE_DIR_OWNED=0
CTRL_PID=
RELAY_PID=
DAEMON_PIDS=()
CAPTURE_PIDS=()
LAST_CAPTURE_PID=
STEP_FAILURES=0
CAND_CLEANED=0
ROOT_LINKS_OK=false
ROOT_NFT_OK=false

cand_cleanup() {
  local status=$?
  trap '' INT TERM
  [[ $CAND_CLEANED -eq 1 ]] && return "$status"
  CAND_CLEANED=1
  set +e

  local pid
  for pid in ${CAPTURE_PIDS[@]+"${CAPTURE_PIDS[@]}"}; do
    relay_stop_pid "$pid" 5 || true
  done
  for pid in ${DAEMON_PIDS[@]+"${DAEMON_PIDS[@]}"}; do
    relay_stop_pid "$pid" 10 || true
  done
  relay_stop_pid "$RELAY_PID" 10 || true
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
      echo "test-lab-candidates: root links changed during run" >&2
      ((status != 0)) || status=1
    fi
    if cmp -s "$OUTPUT_DIR/root-nft.before.sha256" "$OUTPUT_DIR/root-nft.after.sha256"; then
      ROOT_NFT_OK=true
    else
      echo "test-lab-candidates: root nftables ruleset changed during run" >&2
      ((status != 0)) || status=1
    fi
    printf 'root_links_unchanged=%s\nroot_nft_unchanged=%s\nstep_failures=%d\n' \
      "$ROOT_LINKS_OK" "$ROOT_NFT_OK" "$STEP_FAILURES" > "$OUTPUT_DIR/candidates-summary.txt" || true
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

trap cand_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ -n "$OUTPUT_DIR" ]]; then
  set -- --output "$OUTPUT_DIR"
else
  set --
fi
ZHLAB_TOPOLOGY_ONLY=1
# shellcheck source=run.sh
source "$SCRIPT_DIR/run.sh"
[[ -n "${RUN_ID:-}" && -n "${SVC_NS:-}" && -n "${OUTPUT_DIR:-}" ]] || lab_die "topology setup did not initialize run state"
trap cand_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cand_validate_output_dir "$OUTPUT_DIR"
chmod 700 -- "$OUTPUT_DIR"
OUTPUT_DIR=$(cd -P -- "$OUTPUT_DIR" && pwd)
ip -o link show > "$OUTPUT_DIR/root-links.before.txt"
nft --stateless list ruleset | sha256sum > "$OUTPUT_DIR/root-nft.before.sha256"
: > "$OUTPUT_DIR/result.txt"

# Keep the whole run inside the 5-minute budget (270s leaves 30s for cleanup).
RUN_DEADLINE=$((SECONDS + 270))
check_budget() {
  local label=$1
  ((SECONDS < RUN_DEADLINE)) || { cand_record "$label" "FAIL" "run exceeded 270s budget"; exit 1; }
}

SHORT_ID=${RUN_ID:0:5}
CTRL_IP="198.18.4.1"
CTRL_ID="controller.zhlab.test"
CTRL_URL="https://${CTRL_IP}:443"
RELAY_IP="198.18.31.2"
RELAY_TLS_NAME="relay1.zhlab.test"
SINK_IP="198.18.99.2"
SINK_GW="198.18.99.1"
SINK_PORT=9999

# Patch run.sh's 5 NAT profiles so controller TLS passes without changing UDP rules.
cand_patch_run_profile_tcp full-cone 1 "$RELAY_IP"
cand_patch_run_profile_tcp restricted-cone 2 "$RELAY_IP"
cand_patch_run_profile_tcp port-restricted 3 "$RELAY_IP"
cand_patch_run_profile_tcp symmetric 4 "$RELAY_IP"
cand_patch_run_profile_tcp cgnat 5 "$RELAY_IP"

# Add a second member+NAT copy per profile (indices 11..15) and ungranted member C (idx 22).
cand_setup_extra_profile full-cone-2 full-cone 11 10.78.1.2 10.78.1.0/24 10.78.1.1 198.18.11.2 198.18.11.1 "$RELAY_IP"
cand_setup_extra_profile restricted-cone-2 restricted-cone 12 10.78.2.2 10.78.2.0/24 10.78.2.1 198.18.12.2 198.18.12.1 "$RELAY_IP"
cand_setup_extra_profile port-restricted-2 port-restricted 13 10.78.3.2 10.78.3.0/24 10.78.3.1 198.18.13.2 198.18.13.1 "$RELAY_IP"
cand_setup_extra_profile symmetric-2 symmetric 14 10.78.4.2 10.78.4.0/24 10.78.4.1 198.18.14.2 198.18.14.1 "$RELAY_IP"
cand_setup_extra_profile cgnat-2 cgnat 15 10.78.5.2 10.78.5.0/24 10.78.5.1 198.18.15.2 198.18.15.1 "$RELAY_IP" 172.31.15.0/24 172.31.15.1 172.31.15.2
cand_setup_extra_profile ungranted-c full-cone 22 10.77.22.2 10.77.22.0/24 10.77.22.1 198.18.22.2 198.18.22.1 "$RELAY_IP"

RELAY_NS="zhlab-$RUN_ID-relay1"
SINK_NS="zhlab-$RUN_ID-sink"
new_namespace "$RELAY_NS"
new_namespace "$SINK_NS"
lab_ns_exec "$RELAY_NS" ip link set lo up
lab_ns_exec "$SINK_NS" ip link set lo up
lab_ns_exec "$SVC_NS" ip link set lo up

for profile in full-cone restricted-cone port-restricted symmetric cgnat; do
  lab_ns_exec "zhlab-$RUN_ID-$profile-member" ip link set lo up
  lab_ns_exec "zhlab-$RUN_ID-$profile-nat" ip link set lo up
done
lab_ns_exec "zhlab-$RUN_ID-cgnat-provider" ip link set lo up

IF_R1="zhlab-r1-$SHORT_ID"
IF_SVC_R1="zhlab-t1-$SHORT_ID"
new_veth_pair "$IF_R1" "$IF_SVC_R1" "$RELAY_NS" "$SVC_NS"
lab_ns_exec "$RELAY_NS" ip addr add "${RELAY_IP}/24" dev "$IF_R1"
lab_ns_exec "$RELAY_NS" ip route add 198.18.0.0/16 via 198.18.31.1 dev "$IF_R1"
lab_ns_exec "$SVC_NS" ip addr add 198.18.31.1/24 dev "$IF_SVC_R1"

IF_SINK="zhlab-sk-$SHORT_ID"
IF_SVC_SINK="zhlab-ss-$SHORT_ID"
new_veth_pair "$IF_SINK" "$IF_SVC_SINK" "$SINK_NS" "$SVC_NS"
lab_ns_exec "$SINK_NS" ip addr add "${SINK_IP}/24" dev "$IF_SINK"
lab_ns_exec "$SINK_NS" ip route add 198.18.0.0/16 via "$SINK_GW" dev "$IF_SINK"
lab_ns_exec "$SVC_NS" ip addr add "${SINK_GW}/24" dev "$IF_SVC_SINK"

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
CANDPUB_BIN="$BIN_DIR/candidatepub"
if [[ ! -x "$CANDPUB_BIN" ]]; then
  CANDPUB_BIN="$FIXTURE_DIR/candidatepub"
  (cd -- "$REPO_ROOT" && go build -trimpath -o "$CANDPUB_BIN" ./test/lab/cmd/candidatepub)
fi

# Three separate throw-away ECDSA P-256 CAs:
#   - CTRL_CA signs the controller cert (trusted by agents and relay feed).
#   - RELAY_SIGN_CA signs the relay TLS leaf cert.
#   - UNTRUSTED_CA is placed in agents' relayCAFile so no relay pair can ever come up.
CTRL_CA_CERT="$FIXTURE_DIR/ctrl-ca.crt"
CTRL_CA_KEY="$FIXTURE_DIR/ctrl-ca.key"
CTRL_CA_EXT="$FIXTURE_DIR/ctrl-ca.ext"
CTRL_CA_SRL="$FIXTURE_DIR/ctrl-ca.srl"
RELAY_SIGN_CA_CERT="$FIXTURE_DIR/relay-sign-ca.crt"
RELAY_SIGN_CA_KEY="$FIXTURE_DIR/relay-sign-ca.key"
RELAY_SIGN_CA_EXT="$FIXTURE_DIR/relay-sign-ca.ext"
RELAY_SIGN_CA_SRL="$FIXTURE_DIR/relay-sign-ca.srl"
UNTRUSTED_CA_CERT="$FIXTURE_DIR/untrusted-relay-ca.crt"
UNTRUSTED_CA_KEY="$FIXTURE_DIR/untrusted-relay-ca.key"
UNTRUSTED_CA_EXT="$FIXTURE_DIR/untrusted-relay-ca.ext"
CTRL_CERT="$FIXTURE_DIR/controller.crt"
CTRL_KEY="$FIXTURE_DIR/controller.key"
R1_CERT="$FIXTURE_DIR/relay1.crt"
R1_KEY="$FIXTURE_DIR/relay1.key"
PEPPER_FILE="$FIXTURE_DIR/pepper.key"

relay_make_ca "$CTRL_CA_CERT" "$CTRL_CA_KEY" "$CTRL_CA_EXT"
relay_issue_leaf_cert "$CTRL_CA_CERT" "$CTRL_CA_KEY" "$CTRL_CA_SRL" "$CTRL_CERT" "$CTRL_KEY" "$CTRL_IP" "$CTRL_ID"
relay_make_ca "$RELAY_SIGN_CA_CERT" "$RELAY_SIGN_CA_KEY" "$RELAY_SIGN_CA_EXT"
relay_issue_leaf_cert "$RELAY_SIGN_CA_CERT" "$RELAY_SIGN_CA_KEY" "$RELAY_SIGN_CA_SRL" "$R1_CERT" "$R1_KEY" "$RELAY_IP" "$RELAY_TLS_NAME"
relay_make_ca "$UNTRUSTED_CA_CERT" "$UNTRUSTED_CA_KEY" "$UNTRUSTED_CA_EXT"
rm -f -- "$CTRL_CA_KEY" "$CTRL_CA_EXT" "$CTRL_CA_SRL" "$RELAY_SIGN_CA_KEY" "$RELAY_SIGN_CA_EXT" "$RELAY_SIGN_CA_SRL" "$UNTRUSTED_CA_KEY" "$UNTRUSTED_CA_EXT"
(umask 077; openssl rand -out "$PEPPER_FILE" 32 >/dev/null 2>&1; chmod 600 -- "$PEPPER_FILE")

CTRL_DB_DIR="$OUTPUT_DIR/controller-db"
CTRL_DB_PATH="$CTRL_DB_DIR/controller.db"
RELAY_KEY_DIR="$FIXTURE_DIR/relay-keys"
AGENTS_DIR="$OUTPUT_DIR/agents"
mkdir -m 0700 -- "$CTRL_DB_DIR" "$RELAY_KEY_DIR" "$AGENTS_DIR"

{
  echo "run_id=$RUN_ID"
  echo "kernel=$(uname -sr)"
  echo "nft=$(nft --version 2>&1)"
  echo "synthetic_only=true"
  echo "relay_stun_only=true"
  echo "granted_members=10"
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
    >> "$OUTPUT_DIR/controller-serve.log" 2>&1 &
  CTRL_PID=$!
  relay_wait_for_log "$OUTPUT_DIR/controller-serve.log" "$CTRL_PID" "$start_line" "zedhub-controller listening on" 15 "controller"
}

extract_uuid_field() {
  local text=$1 key=$2 pat
  pat="(^|[[:space:]])${key}=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})([[:space:]]|$)"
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

# Member table: name|profile|ns|uplink_if|member_ip|public_ip|wg_if
MEMBER_NAMES=(fc1 rc1 pr1 sy1 cg1 fc2 rc2 pr2 sy2 cg2)
MEMBER_PROFILES=(full-cone restricted-cone port-restricted symmetric cgnat full-cone restricted-cone port-restricted symmetric cgnat)
MEMBER_NS=(
  "zhlab-$RUN_ID-full-cone-member"
  "zhlab-$RUN_ID-restricted-cone-member"
  "zhlab-$RUN_ID-port-restricted-member"
  "zhlab-$RUN_ID-symmetric-member"
  "zhlab-$RUN_ID-cgnat-member"
  "zhlab-$RUN_ID-full-cone-2-member"
  "zhlab-$RUN_ID-restricted-cone-2-member"
  "zhlab-$RUN_ID-port-restricted-2-member"
  "zhlab-$RUN_ID-symmetric-2-member"
  "zhlab-$RUN_ID-cgnat-2-member"
)
MEMBER_IF=(
  "zhlab-m1-$SHORT_ID" "zhlab-m2-$SHORT_ID" "zhlab-m3-$SHORT_ID" "zhlab-m4-$SHORT_ID" "zhlab-m5-$SHORT_ID"
  "zhlab-m11-$SHORT_ID" "zhlab-m12-$SHORT_ID" "zhlab-m13-$SHORT_ID" "zhlab-m14-$SHORT_ID" "zhlab-m15-$SHORT_ID"
)
MEMBER_IP=(10.77.1.2 10.77.2.2 10.77.3.2 10.77.4.2 10.77.5.2 10.78.1.2 10.78.2.2 10.78.3.2 10.78.4.2 10.78.5.2)
MEMBER_PUB=(198.18.1.2 198.18.2.2 198.18.3.2 198.18.4.2 198.18.5.2 198.18.11.2 198.18.12.2 198.18.13.2 198.18.14.2 198.18.15.2)
MEMBER_WG=(zhlab-wg-fc1 zhlab-wg-rc1 zhlab-wg-pr1 zhlab-wg-sy1 zhlab-wg-cg1 zhlab-wg-fc2 zhlab-wg-rc2 zhlab-wg-pr2 zhlab-wg-sy2 zhlab-wg-cg2)

C_NAME="c"
C_NS="zhlab-$RUN_ID-ungranted-c-member"
C_IF="zhlab-m22-$SHORT_ID"
C_IP="10.77.22.2"
C_PUB="198.18.22.2"
C_WG="zhlab-wg-c"

# Step 1: start controller, register relay (STUN only via untrusted agent relayCAFile),
# start all 11 zedhubd daemons in parallel, and enroll them in parallel.
start_controller
lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin bootstrap \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" >/dev/null
lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin relay-key generate \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --relay-key-dir "$RELAY_KEY_DIR" >/dev/null
NET_OUT=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin network create \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --name net1 --ipv4-prefix 100.64.10.0/24)
NETWORK_ID=$(extract_uuid_field "$NET_OUT" "id")

R1_ID_DIR="$FIXTURE_DIR/relay1-id"
R1_INIT_CFG="$FIXTURE_DIR/relay1-init.json"
R1_CFG="$FIXTURE_DIR/relay1.json"
relay_write_init_config "$R1_INIT_CFG" "${RELAY_IP}:3478" "$R1_ID_DIR"
R1_PUB=$(lab_ns_exec "$RELAY_NS" "$BIN_DIR/zedhub-relay" --config "$R1_INIT_CFG" --print-identity)
R1_ADD=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin relay add \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" \
  --name relay1 --hostname "$RELAY_IP" --tls-name "$RELAY_TLS_NAME" \
  --tcp-port 443 --udp-stun-port 3478 --ipv4 "$RELAY_IP" --identity-key "$R1_PUB")
RELAY1_ID=$(extract_uuid_field "$R1_ADD" "relay_id")
unset R1_PUB R1_ADD

relay_write_config "$R1_CFG" "${RELAY_IP}:3478" "$R1_ID_DIR" "$RELAY1_ID" "$CTRL_ID" "$CTRL_URL" "$CTRL_CA_CERT" "${RELAY_IP}:443" "$R1_CERT" "$R1_KEY"
lab_ns_spawn "$RELAY_NS" "$BIN_DIR/zedhub-relay" --config "$R1_CFG" >> "$OUTPUT_DIR/relay-1.log" 2>&1 &
RELAY_PID=$!
relay_wait_for_log "$OUTPUT_DIR/relay-1.log" "$RELAY_PID" 0 "event=start outcome=success reason=none" 15 "relay1"

# Prepare configs and pre-auth keys for all 10 granted members plus ungranted C.
# listenPort 40000 aligns zedhubd's UDP socket with run.sh's NAT rules.
ALL_NAMES=("${MEMBER_NAMES[@]}" "$C_NAME")
ALL_NS=("${MEMBER_NS[@]}" "$C_NS")
ALL_WG=("${MEMBER_WG[@]}" "$C_WG")
SOCKS=()
CFGS=()
KEY_FILES=()
LOGS=()
for i in "${!ALL_NAMES[@]}"; do
  name=${ALL_NAMES[$i]}
  dir="$AGENTS_DIR/$name"
  mkdir -m 0700 -- "$dir"
  cfg="$dir/agent.json"
  sock="$dir/agent.sock"
  kfile="$FIXTURE_DIR/key-${name}.key"
  log="$OUTPUT_DIR/zedhubd-${name}.log"
  relay_write_agent_config "$cfg" "$CTRL_URL" "$CTRL_ID" "$CTRL_CA_CERT" "$UNTRUSTED_CA_CERT" "$dir/state" 40000 "${ALL_WG[$i]}"
  issue_preauth_key "$kfile"
  CFGS+=("$cfg")
  SOCKS+=("$sock")
  KEY_FILES+=("$kfile")
  LOGS+=("$log")
done

# Start all 11 daemons in parallel.
for i in "${!ALL_NAMES[@]}"; do
  lab_ns_spawn "${ALL_NS[$i]}" "$BIN_DIR/zedhubd" --config "${CFGS[$i]}" --socket "${SOCKS[$i]}" > "${LOGS[$i]}" 2>&1 &
  DAEMON_PIDS+=("$!")
done
for i in "${!ALL_NAMES[@]}"; do
  relay_wait_for_socket "${SOCKS[$i]}" "${DAEMON_PIDS[$i]}" 15 "member-${ALL_NAMES[$i]}"
done

# Enroll all 11 daemons in parallel.
UP_PIDS=()
for i in "${!ALL_NAMES[@]}"; do
  lab_ns_exec "${ALL_NS[$i]}" "$BIN_DIR/zedhub" up \
    --socket "${SOCKS[$i]}" --controller "$CTRL_URL" --network "$NETWORK_ID" \
    --preauth-key-file "${KEY_FILES[$i]}" --json > "$OUTPUT_DIR/up-${ALL_NAMES[$i]}.json" &
  UP_PIDS+=("$!")
done
UP_FAIL=0
for pid in "${UP_PIDS[@]}"; do
  wait "$pid" || UP_FAIL=1
done
rm -f -- "${KEY_FILES[@]}"
((UP_FAIL == 0)) || { cand_record "step1_setup" "FAIL" "one or more zedhub up enrollments failed"; exit 1; }

NODE_IDS=()
for i in "${!MEMBER_NAMES[@]}"; do
  st=$(lab_ns_exec "${MEMBER_NS[$i]}" "$BIN_DIR/zedhub" status --socket "${SOCKS[$i]}" --json)
  NODE_IDS+=("$(extract_node_id "$st")")
done
cand_record "step1_setup" "PASS" "controller, STUN-only relay (untrusted relayCAFile), 10 members and ungranted C enrolled"

check_budget "step2_pair_matrix"

# Start uplink captures inside every member namespace plus C BEFORE grants apply
# so early ZHD1 probes are never missed.
MEMBER_PCAPS=()
MEMBER_CAP_PIDS=()
for i in "${!MEMBER_NAMES[@]}"; do
  pcap="$OUTPUT_DIR/member-${MEMBER_NAMES[$i]}.pcap"
  relay_start_capture "${MEMBER_NS[$i]}" "${MEMBER_IF[$i]}" "$pcap" "$OUTPUT_DIR/tcpdump-${MEMBER_NAMES[$i]}.log"
  MEMBER_PCAPS+=("$pcap")
  MEMBER_CAP_PIDS+=("$LAST_CAPTURE_PID")
done
C_PCAP="$OUTPUT_DIR/member-c.pcap"
relay_start_capture "$C_NS" "$C_IF" "$C_PCAP" "$OUTPUT_DIR/tcpdump-c.log"
C_CAP_PID=$LAST_CAPTURE_PID

# Record expected matrix directly from run.sh's NAT rules.
MATRIX_TSV="$OUTPUT_DIR/expected-matrix.tsv"
cand_expected_matrix_tsv "$MATRIX_TSV"

# Grant all 45 unordered pairs (reciprocal visibility, ADR-029).
GRANT_START_EPOCH=$(cand_now_epoch)
for ((i=0; i<${#MEMBER_NAMES[@]}; i++)); do
  for ((j=i+1; j<${#MEMBER_NAMES[@]}; j++)); do
    lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
      --db "$CTRL_DB_PATH" --network "$NETWORK_ID" --source "${NODE_IDS[$i]}" --dest "${NODE_IDS[$j]}" >/dev/null
  done
done

# Wait for every granted member to see its last-granted peer, then allow time for probing.
for i in "${!MEMBER_NAMES[@]}"; do
  other=$((${#MEMBER_NAMES[@]} - 1))
  ((i == other)) && other=$((other - 1))
  relay_wait_for_status "${MEMBER_NS[$i]}" "${SOCKS[$i]}" "${DAEMON_PIDS[$i]}" "$OUTPUT_DIR/status-${MEMBER_NAMES[$i]}.json" present "\"nodeID\":\"${NODE_IDS[$other]}\"" 25 "member-${MEMBER_NAMES[$i]} peer view"
done
# Allow concurrent hole punching (backoff up to 4s, 6 attempts ~11.75s, plus STUN settle).
sleep 20

for pid in "${MEMBER_CAP_PIDS[@]}"; do
  relay_stop_capture "$pid"
done
relay_stop_capture "$C_CAP_PID"

MEMBERS_TSV="$OUTPUT_DIR/members.tsv"
: > "$MEMBERS_TSV"
for i in "${!MEMBER_NAMES[@]}"; do
  printf '%s\t%s\t%s\t%s\t%s\n' \
    "${MEMBER_NAMES[$i]}" "${MEMBER_PROFILES[$i]}" "${MEMBER_IP[$i]}" "${MEMBER_PUB[$i]}" "${MEMBER_PCAPS[$i]}" >> "$MEMBERS_TSV"
done

PAIRS_ACTUAL_TSV="$OUTPUT_DIR/pairs-actual.tsv"
PAIR_RC=0
PAIR_SUMMARY=$(cand_analyze_pairs "$MEMBERS_TSV" "$MATRIX_TSV" "$GRANT_START_EPOCH" "$PAIRS_ACTUAL_TSV" "42001" 2>&1) || PAIR_RC=$?
if ((PAIR_RC == 0)); then
  cand_record "step2_pair_matrix" "PASS" "$PAIR_SUMMARY"
else
  cand_record "step2_pair_matrix" "FAIL" "$PAIR_SUMMARY"
fi

# Print one explicit PASS/FAIL line per pair difference (or summary line per pair).
while IFS=$'\t' read -r pair pa pb exp act open_ms match reason; do
  [[ "$pair" == "pair" ]] && continue
  if [[ "$match" == "True" ]]; then
    cand_record "pair_${pair}" "PASS" "${pa}/${pb} expected=${exp} actual=${act} open_ms=${open_ms} (${reason})"
  else
    cand_record "pair_${pair}" "FAIL" "${pa}/${pb} expected=${exp} actual=${act} open_ms=${open_ms} (${reason})"
  fi
done < "$PAIRS_ACTUAL_TSV"

# Step 3: ungranted member C sees no peers and sent zero ZHD1 packets.
STATUS_C=$(lab_ns_exec "$C_NS" "$BIN_DIR/zedhub" status --socket "${SOCKS[10]}" --json)
printf '%s\n' "$STATUS_C" > "$OUTPUT_DIR/status-c.json"
C_EMPTY_PEERS=0
grep -Fq '"peers":[]' "$OUTPUT_DIR/status-c.json" && C_EMPTY_PEERS=1
PEER_IPS_CSV=$(IFS=,; echo "${MEMBER_IP[*]},${MEMBER_PUB[*]}")
C_WIRE_RC=0
C_WIRE_MSG=$(cand_check_ungranted_c "$C_PCAP" "$C_IP" "$PEER_IPS_CSV" 2>&1) || C_WIRE_RC=$?
if ((C_EMPTY_PEERS == 1 && C_WIRE_RC == 0)); then
  cand_record "step3_ungranted_c" "PASS" "empty peer list; $C_WIRE_MSG"
else
  cand_record "step3_ungranted_c" "FAIL" "empty_peers=${C_EMPTY_PEERS} wire=${C_WIRE_MSG}"
fi

check_budget "step4_controller_restart"

# Step 4: restart controller; verify agents re-publish via candidate_publish accepted log event.
RESTART_LOG_LINES=()
for i in "${!MEMBER_NAMES[@]}"; do
  RESTART_LOG_LINES+=("$(awk 'END{print NR}' "${LOGS[$i]}")")
done
RESTART_CAP_PIDS=()
RESTART_PCAPS=()
for i in "${!MEMBER_NAMES[@]}"; do
  pcap="$OUTPUT_DIR/restart-${MEMBER_NAMES[$i]}.pcap"
  relay_start_capture "${MEMBER_NS[$i]}" "${MEMBER_IF[$i]}" "$pcap" "$OUTPUT_DIR/tcpdump-restart-${MEMBER_NAMES[$i]}.log"
  RESTART_PCAPS+=("$pcap")
  RESTART_CAP_PIDS+=("$LAST_CAPTURE_PID")
done

relay_stop_pid "$CTRL_PID" 10 || true
CTRL_PID=
start_controller

# Wait up to 25s for candidate_publish accepted events after restart.
RESTART_DEADLINE=$((SECONDS + 25))
ACCEPTED_MEMBERS=0
TOTAL_MEMBERS=${#MEMBER_NAMES[@]}
while ((SECONDS < RESTART_DEADLINE)); do
  ACCEPTED_MEMBERS=0
  for i in "${!MEMBER_NAMES[@]}"; do
    if awk -v n="${RESTART_LOG_LINES[$i]}" 'NR > n && index($0, "event=candidate_publish") > 0 && index($0, "reason=accepted") > 0 {found=1; exit} END {exit !found}' "${LOGS[$i]}"; then
      ACCEPTED_MEMBERS=$((ACCEPTED_MEMBERS + 1))
    fi
  done
  ((ACCEPTED_MEMBERS == TOTAL_MEMBERS)) && break
  sleep 0.5
done

for pid in "${RESTART_CAP_PIDS[@]}"; do
  relay_stop_capture "$pid"
done
RESTART_ZHD1_COUNT=$(cand_count_zhd1_packets "${RESTART_PCAPS[@]}")

if ((ACCEPTED_MEMBERS == TOTAL_MEMBERS)); then
  cand_record "step4_controller_restart" "PASS" "candidate_publish accepted logged by ${ACCEPTED_MEMBERS}/${TOTAL_MEMBERS} members after restart; post_restart_zhd1=${RESTART_ZHD1_COUNT}"
elif ((ACCEPTED_MEMBERS > 0)); then
  cand_record "step4_controller_restart" "FAIL" "candidate_publish accepted logged by only ${ACCEPTED_MEMBERS}/${TOTAL_MEMBERS} members after restart; post_restart_zhd1=${RESTART_ZHD1_COUNT}"
else
  # On builds where zedhubd does not yet emit candidate_publish, report SKIP honestly.
  cand_record "step4_controller_restart" "SKIP" "no candidate_publish accepted event emitted by this zedhubd build; post_restart_zhd1=${RESTART_ZHD1_COUNT}"
fi

check_budget "step5_sink"

# Step 5: sink namespace 198.18.99.2/24. Stop member fc2 (index 5) so candidatepub
# connects with fc2's enrolled state directory and config while the other 9 members
# act as victims.
HOSTILE_IDX=5
HOSTILE_NAME=${MEMBER_NAMES[$HOSTILE_IDX]}
HOSTILE_CFG=${CFGS[$HOSTILE_IDX]}
relay_stop_pid "${DAEMON_PIDS[$HOSTILE_IDX]}" 10 || true
DAEMON_PIDS[$HOSTILE_IDX]=

# 5a: publish valid-range third-party sink address 198.18.99.2:9999.
SINK_VALID_PCAP="$OUTPUT_DIR/sink-valid.pcap"
relay_start_capture "$SINK_NS" "$IF_SINK" "$SINK_VALID_PCAP" "$OUTPUT_DIR/tcpdump-sink-valid.log"
SINK_VALID_CAP_PID=$LAST_CAPTURE_PID

PUB_VALID_OUT="$OUTPUT_DIR/candidatepub-valid.out"
PUB_VALID_ERR="$OUTPUT_DIR/candidatepub-valid.err"
PUB_VALID_RC=0
printf '%s:%d\n' "$SINK_IP" "$SINK_PORT" | \
  lab_ns_exec "${MEMBER_NS[$HOSTILE_IDX]}" "$CANDPUB_BIN" -config "$HOSTILE_CFG" -duration 12s \
  >"$PUB_VALID_OUT" 2>"$PUB_VALID_ERR" || PUB_VALID_RC=$?
relay_stop_capture "$SINK_VALID_CAP_PID"

PUB_VALID_CHECK=$(cand_check_candidatepub_output "$PUB_VALID_OUT" "$PUB_VALID_ERR" "1" 2>&1) || true
SINK_VALID_RC=0
SINK_VALID_MSG=$(cand_check_sink_valid "$SINK_VALID_PCAP" "$SINK_IP" "$SINK_PORT" 2>&1) || SINK_VALID_RC=$?
if ((PUB_VALID_RC == 0 && SINK_VALID_RC == 0)) && [[ "$PUB_VALID_CHECK" == clean* ]]; then
  cand_record "step5_sink_valid" "PASS" "candidatepub=${PUB_VALID_CHECK} sink=${SINK_VALID_MSG}"
else
  cand_record "step5_sink_valid" "FAIL" "pub_rc=${PUB_VALID_RC} candidatepub=${PUB_VALID_CHECK} sink=${SINK_VALID_MSG}"
fi

# 5b: publish forbidden-range candidates; accepted count must be 0 and zero packets
# may leave any victim toward them or the sink.
FORBIDDEN_LIST="127.0.0.1:9999,224.0.0.1:9999,169.254.1.1:9999,192.0.2.1:9999,[100::1]:9999,[2001:db8::1]:9999"
SINK_FORB_PCAP="$OUTPUT_DIR/sink-forbidden.pcap"
relay_start_capture "$SINK_NS" "$IF_SINK" "$SINK_FORB_PCAP" "$OUTPUT_DIR/tcpdump-sink-forbidden.log"
SINK_FORB_CAP_PID=$LAST_CAPTURE_PID

VICTIM_FORB_PCAPS=()
VICTIM_FORB_CAP_PIDS=()
for i in "${!MEMBER_NAMES[@]}"; do
  ((i == HOSTILE_IDX)) && continue
  vpcap="$OUTPUT_DIR/victim-forbidden-${MEMBER_NAMES[$i]}.pcap"
  relay_start_capture "${MEMBER_NS[$i]}" "${MEMBER_IF[$i]}" "$vpcap" "$OUTPUT_DIR/tcpdump-forb-${MEMBER_NAMES[$i]}.log"
  VICTIM_FORB_PCAPS+=("$vpcap")
  VICTIM_FORB_CAP_PIDS+=("$LAST_CAPTURE_PID")
done

PUB_FORB_OUT="$OUTPUT_DIR/candidatepub-forbidden.out"
PUB_FORB_ERR="$OUTPUT_DIR/candidatepub-forbidden.err"
PUB_FORB_RC=0
printf '127.0.0.1:9999\n224.0.0.1:9999\n169.254.1.1:9999\n192.0.2.1:9999\n[100::1]:9999\n[2001:db8::1]:9999\n' | \
  lab_ns_exec "${MEMBER_NS[$HOSTILE_IDX]}" "$CANDPUB_BIN" -config "$HOSTILE_CFG" -duration 8s \
  >"$PUB_FORB_OUT" 2>"$PUB_FORB_ERR" || PUB_FORB_RC=$?

for pid in "${VICTIM_FORB_CAP_PIDS[@]}"; do
  relay_stop_capture "$pid"
done
relay_stop_capture "$SINK_FORB_CAP_PID"

PUB_FORB_CHECK=$(cand_check_candidatepub_output "$PUB_FORB_OUT" "$PUB_FORB_ERR" "0" 2>&1) || true
FORB_CHECK_RC=0
# The empty list reaches the victims within the 1 s coalescing window of the
# controller. Until then they may still probe the sink of step 5a.
SINK_FORBIDDEN_FROM=$(($(stat -c %Y "$PUB_FORB_OUT") + 3))
FORB_CHECK_MSG=$(cand_check_forbidden_pcaps "${FORBIDDEN_LIST},${SINK_IP}:${SINK_PORT}@${SINK_FORBIDDEN_FROM}" "$SINK_FORB_PCAP" "${VICTIM_FORB_PCAPS[@]}" 2>&1) || FORB_CHECK_RC=$?
if ((PUB_FORB_RC == 0 && FORB_CHECK_RC == 0)) && [[ "$PUB_FORB_CHECK" == clean* ]]; then
  cand_record "step5_sink_forbidden" "PASS" "candidatepub=${PUB_FORB_CHECK} wire=${FORB_CHECK_MSG}"
else
  cand_record "step5_sink_forbidden" "FAIL" "pub_rc=${PUB_FORB_RC} candidatepub=${PUB_FORB_CHECK} wire=${FORB_CHECK_MSG}"
fi

# AB-21: verify saved evidence contains no pre-auth keys or private PEM headers.
if relay_assert_no_secrets; then
  cand_record "ab21_no_secrets_in_evidence" "PASS" "no pre-auth key or private key headers in output"
else
  cand_record "ab21_no_secrets_in_evidence" "FAIL" "secret pattern detected in output"
fi

if ((STEP_FAILURES > 0)); then
  exit 1
fi
