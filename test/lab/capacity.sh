#!/usr/bin/env bash
# P2-11 / Q-02 / ADR-126 controller capacity harness (M3).
# Runs one real zedhub-controller on loopback inside a single zhlab- namespace
# with a temporary database, sets up 5 networks, hub grants, 1 synthetic relay
# record, and 250 pre-auth keys (50 per network), runs ctlload, and cleans up.
set +x
set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
# shellcheck source=lib/relay.sh
source "$SCRIPT_DIR/lib/relay.sh"

ZHLAB_RESULT_PREFIX=capacity

usage() {
  cat <<'EOF'
Usage: test/lab/capacity.sh [--output DIR]
Runs one zedhub-controller on loopback inside a single zhlab- namespace, sets
up 5 networks x 50 pre-auth keys, runs ctlload (enroll, connect, 20 relay-map
fan-out changes, restart storm, /proc memory), compares against ADR-126
targets, and cleans up. Refuses an existing --output directory.
Set ZHLAB_BIN_DIR to reuse prebuilt zedhub-controller (and optional ctlload).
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
lab_require_commands ip nft go openssl python3 awk grep cmp sha256sum mkfifo timeout
[[ $(id -u) -eq 0 ]] || lab_die "requires root on the dedicated lab VM"
[[ -r /proc/self/ns/net ]] || lab_die "kernel network namespace support is unavailable"

if [[ -n "${ZHLAB_BIN_DIR:-}" ]]; then
  [[ "$ZHLAB_BIN_DIR" == /* && -d "$ZHLAB_BIN_DIR" && ! -L "$ZHLAB_BIN_DIR" ]] || \
    lab_die "ZHLAB_BIN_DIR must be an existing absolute directory"
  [[ -f "$ZHLAB_BIN_DIR/zedhub-controller" && ! -L "$ZHLAB_BIN_DIR/zedhub-controller" && -x "$ZHLAB_BIN_DIR/zedhub-controller" ]] || \
    lab_die "missing executable binary in ZHLAB_BIN_DIR: zedhub-controller"
fi

# Refuse any pre-existing output path before creating namespaces or files.
if [[ -n "$OUTPUT_DIR" ]]; then
  if [[ -e "$OUTPUT_DIR" || -L "$OUTPUT_DIR" ]]; then
    lab_die "output directory already exists: use a fresh directory"
  fi
  (umask 077; mkdir -p -- "$OUTPUT_DIR")
  OUTPUT_DIR=$(cd -P -- "$OUTPUT_DIR" && pwd)
fi

RUN_ID=${ZHLAB_RUN_ID:-cap${EPOCHREALTIME//./}$$}
[[ "$RUN_ID" =~ ^[A-Za-z0-9]+$ ]] || lab_die "ZHLAB_RUN_ID must contain only letters and digits"
if [[ -z "$OUTPUT_DIR" ]]; then
  OUTPUT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/zhlab-cap-${RUN_ID}.XXXXXX")
  chmod 700 -- "$OUTPUT_DIR"
  OUTPUT_DIR=$(cd -P -- "$OUTPUT_DIR" && pwd)
fi
relay_validate_output_dir "$OUTPUT_DIR"

CAP_NS="zhlab-${RUN_ID}-cap"
FIXTURE_DIR=
FIXTURE_DIR_OWNED=0
CTRL_PID=
CTLLOAD_PID=
NS_CREATED=0
STEP_FAILURES=0
CAP_CLEANED=0
ROOT_LINKS_OK=false
ROOT_NFT_OK=false
NETWORKS=5
NODES_PER_NETWORK=50
CHANGES=20

cap_cleanup() {
  local status=$?
  trap '' INT TERM
  [[ $CAP_CLEANED -eq 1 ]] && return "$status"
  CAP_CLEANED=1
  set +e

  exec 3>&- 2>/dev/null || true
  relay_stop_pid "$CTLLOAD_PID" 15 || true
  relay_stop_pid "$CTRL_PID" 10 || true

  if [[ "$NS_CREATED" == 1 ]]; then
    lab_delete_namespace "$CAP_NS" || { ((status != 0)) || status=1; }
  fi
  if [[ "$FIXTURE_DIR_OWNED" == 1 && -n "$FIXTURE_DIR" && -d "$FIXTURE_DIR" ]]; then
    rm -rf -- "$FIXTURE_DIR" || { ((status != 0)) || status=1; }
  fi

  if [[ -f "$OUTPUT_DIR/root-links.before.txt" ]]; then
    ip -o link show > "$OUTPUT_DIR/root-links.after.txt" || { ((status != 0)) || status=1; }
    nft --stateless list ruleset | sha256sum > "$OUTPUT_DIR/root-nft.after.sha256" || { ((status != 0)) || status=1; }
    if cmp -s "$OUTPUT_DIR/root-links.before.txt" "$OUTPUT_DIR/root-links.after.txt"; then
      ROOT_LINKS_OK=true
    else
      echo "test-lab-capacity: root links changed during run" >&2
      ((status != 0)) || status=1
    fi
    if cmp -s "$OUTPUT_DIR/root-nft.before.sha256" "$OUTPUT_DIR/root-nft.after.sha256"; then
      ROOT_NFT_OK=true
    else
      echo "test-lab-capacity: root nftables ruleset changed during run" >&2
      ((status != 0)) || status=1
    fi
    printf 'root_links_unchanged=%s\nroot_nft_unchanged=%s\nstep_failures=%d\n' \
      "$ROOT_LINKS_OK" "$ROOT_NFT_OK" "$STEP_FAILURES" > "$OUTPUT_DIR/capacity-summary.txt" || true
  fi

  if ((STEP_FAILURES > 0 && status == 0)); then
    status=1
  fi
  exit "$status"
}

trap cap_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

ip -o link show > "$OUTPUT_DIR/root-links.before.txt"
nft --stateless list ruleset | sha256sum > "$OUTPUT_DIR/root-nft.before.sha256"
: > "$OUTPUT_DIR/result.txt"

# Keep total runtime inside the 5-minute budget (270s leaves 30s for cleanup).
START_MS=$(relay_now_ms)
RUN_DEADLINE=$((SECONDS + 270))
check_budget() {
  local label=$1
  ((SECONDS < RUN_DEADLINE)) || { relay_record "$label" "FAIL" "run exceeded 270s budget"; exit 1; }
}

lab_ns_exists "$CAP_NS" && lab_die "namespace already exists: $CAP_NS"
ip netns add "$CAP_NS"
NS_CREATED=1
lab_ns_exec "$CAP_NS" ip link set lo up

FIXTURE_DIR="$OUTPUT_DIR/fixtures"
mkdir -m 0700 -- "$FIXTURE_DIR"
FIXTURE_DIR_OWNED=1

if [[ -n "${ZHLAB_BIN_DIR:-}" ]]; then
  CTRL_BIN="$ZHLAB_BIN_DIR/zedhub-controller"
  CTLLOAD_BIN="$ZHLAB_BIN_DIR/ctlload"
else
  CTRL_BIN="$FIXTURE_DIR/zedhub-controller"
  CTLLOAD_BIN="$FIXTURE_DIR/ctlload"
  (cd -- "$REPO_ROOT" && go build -trimpath -o "$CTRL_BIN" ./cmd/zedhub-controller)
fi
if [[ ! -x "$CTLLOAD_BIN" || -L "$CTLLOAD_BIN" ]]; then
  CTLLOAD_BIN="$FIXTURE_DIR/ctlload"
  (cd -- "$REPO_ROOT" && go build -trimpath -o "$CTLLOAD_BIN" ./test/lab/cmd/ctlload)
fi

CTRL_IP="127.0.0.1"
CTRL_PORT="443"
CTRL_ID="controller.zhlab.test"
CTRL_URL="https://${CTRL_IP}:${CTRL_PORT}"
RELAY_NAME="relay1"
RELAY_IP="198.18.31.2"
RELAY_TLS_NAME="relay1.zhlab.test"

CA_CERT="$FIXTURE_DIR/ca.crt"
CA_KEY="$FIXTURE_DIR/ca.key"
CA_EXT="$FIXTURE_DIR/ca.ext"
CA_SRL="$FIXTURE_DIR/ca.srl"
CTRL_CERT="$FIXTURE_DIR/controller.crt"
CTRL_KEY="$FIXTURE_DIR/controller.key"
PEPPER_FILE="$FIXTURE_DIR/pepper.key"
CTRL_DB_DIR="$FIXTURE_DIR/controller-db"
CTRL_DB_PATH="$CTRL_DB_DIR/controller.db"
CTRL_PID_FILE="$FIXTURE_DIR/controller.pid"
KEYS_FILE="$FIXTURE_DIR/keys.txt"
REQ_FIFO="$FIXTURE_DIR/ctrl-req.fifo"
RESP_FIFO="$FIXTURE_DIR/ctrl-resp.fifo"
mkdir -m 0700 -- "$CTRL_DB_DIR"
mkfifo -m 0600 -- "$REQ_FIFO" "$RESP_FIFO"

relay_make_ca "$CA_CERT" "$CA_KEY" "$CA_EXT"
relay_issue_leaf_cert "$CA_CERT" "$CA_KEY" "$CA_SRL" "$CTRL_CERT" "$CTRL_KEY" "$CTRL_IP" "$CTRL_ID"
rm -f -- "$CA_KEY" "$CA_EXT" "$CA_SRL"
(umask 077; openssl rand -out "$PEPPER_FILE" 32 >/dev/null 2>&1; chmod 600 -- "$PEPPER_FILE")

{
  echo "run_id=$RUN_ID"
  echo "kernel=$(uname -sr)"
  echo "nft=$(nft --version 2>&1)"
  echo "synthetic_only=true"
  echo "loopback_only=true"
  echo "source_attribution=none"
  echo "networks=$NETWORKS"
  echo "nodes_per_network=$NODES_PER_NETWORK"
  echo "changes=$CHANGES"
  echo "budget_seconds=270"
} > "$OUTPUT_DIR/manifest.txt"

start_controller() {
  local start_line=0
  [[ -f "$OUTPUT_DIR/controller-serve.log" ]] && start_line=$(awk 'END{print NR}' "$OUTPUT_DIR/controller-serve.log")
  # source-attribution=none omits per-source limits (direct-tcp caps challenges at
  # 32 per 60 s per IP under ADR-040, making 250 nodes exceed the 5-minute budget).
  # All global and per-identity ADR-046/ADR-060 limits stay active unchanged.
  lab_ns_spawn "$CAP_NS" "$CTRL_BIN" serve \
    --controller-id "$CTRL_ID" \
    --db "$CTRL_DB_PATH" \
    --pepper-file "$PEPPER_FILE" \
    --tls-cert "$CTRL_CERT" \
    --tls-key "$CTRL_KEY" \
    --listen "${CTRL_IP}:${CTRL_PORT}" \
    --source-attribution none \
    >> "$OUTPUT_DIR/controller-serve.log" 2>&1 &
  CTRL_PID=$!
  printf '%s\n' "$CTRL_PID" > "$CTRL_PID_FILE"
  relay_wait_for_log "$OUTPUT_DIR/controller-serve.log" "$CTRL_PID" "$start_line" "zedhub-controller listening on" 15 "controller"
}

extract_uuid_field() {
  local text=$1 key=$2 pat
  pat="(^|[[:space:]])${key}=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})([[:space:]]|$)"
  [[ $text =~ $pat ]] || { lab_die "could not parse $key"; return 1; }
  printf '%s\n' "${BASH_REMATCH[2]}"
}

setup_grants() {
  local net_id line nid hub others
  for net_id in "${NETWORK_IDS[@]}"; do
    hub=
    others=()
    while IFS= read -r line; do
      [[ -n "$line" ]] || continue
      nid=$(extract_uuid_field "$line" "id")
      if [[ -z "$hub" ]]; then
        hub=$nid
      else
        others+=("$nid")
      fi
    done < <(lab_ns_exec "$CAP_NS" "$CTRL_BIN" admin node list --db "$CTRL_DB_PATH" --network "$net_id" --limit 100)
    [[ -n "$hub" ]] || lab_die "no nodes found in network"
    for nid in "${others[@]}"; do
      lab_ns_exec "$CAP_NS" "$CTRL_BIN" admin grant create \
        --db "$CTRL_DB_PATH" --network "$net_id" --source "$hub" --dest "$nid" >/dev/null
    done
  done
}

# Step 1: start controller, create 5 networks, 1 synthetic relay record, and 250 pre-auth keys.
start_controller
lab_ns_exec "$CAP_NS" "$CTRL_BIN" admin bootstrap \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" >/dev/null

NETWORK_IDS=()
for ((n=1; n<=NETWORKS; n++)); do
  prefix="100.64.$((9 + n)).0/24"
  net_out=$(lab_ns_exec "$CAP_NS" "$CTRL_BIN" admin network create \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --name "net${n}" --ipv4-prefix "$prefix")
  NETWORK_IDS+=("$(extract_uuid_field "$net_out" "id")")
done

# Synthetic Ed25519 public key (no relay process is started; ctlload never dials relays).
RELAY_PUB=$(python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode("ascii"))')
lab_ns_exec "$CAP_NS" "$CTRL_BIN" admin relay add \
  --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" \
  --name "$RELAY_NAME" --hostname "$RELAY_IP" --tls-name "$RELAY_TLS_NAME" \
  --tcp-port 443 --udp-stun-port 3478 --ipv4 "$RELAY_IP" --identity-key "$RELAY_PUB" >/dev/null
unset RELAY_PUB

(
  umask 077
  : > "$KEYS_FILE"
  for net_id in "${NETWORK_IDS[@]}"; do
    for ((k=0; k<NODES_PER_NETWORK; k++)); do
      line=$(lab_ns_exec "$CAP_NS" "$CTRL_BIN" admin preauth-key create \
        --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --network "$net_id")
      raw=${line#*key=}; raw=${raw%% *}
      [[ "$raw" == zhpa_* ]] || lab_die "unexpected preauth-key format"
      printf '%s %s\n' "$net_id" "$raw" >> "$KEYS_FILE"
    done
  done
  chmod 600 -- "$KEYS_FILE"
)

SETUP_MS=$(( $(relay_now_ms) - START_MS ))
relay_record "step1_setup" "PASS" "loopback controller, 5 networks, 1 synthetic relay, 250 pre-auth keys elapsed_ms=${SETUP_MS}"
check_budget "step2_load"

# Step 2: run ctlload and service GRANTS + RESTART FIFO requests from this owner loop.
CTLLOAD_OUT="$OUTPUT_DIR/ctlload.txt"
CTLLOAD_ERR="$OUTPUT_DIR/ctlload.err"
REMAINING=$((RUN_DEADLINE - SECONDS))
((REMAINING > 10)) || { relay_record "step2_load" "FAIL" "insufficient budget remaining"; exit 1; }

lab_ns_spawn "$CAP_NS" timeout -k 5s "${REMAINING}s" "$CTLLOAD_BIN" \
  --controller-url "$CTRL_URL" \
  --controller-id "$CTRL_ID" \
  --ca-file "$CA_CERT" \
  --keys-file "$KEYS_FILE" \
  --admin-bin "$CTRL_BIN" \
  --db "$CTRL_DB_PATH" \
  --pepper-file "$PEPPER_FILE" \
  --controller-pid-file "$CTRL_PID_FILE" \
  --relay-name "$RELAY_NAME" \
  --restart-req-fifo "$REQ_FIFO" \
  --restart-resp-fifo "$RESP_FIFO" \
  --networks "$NETWORKS" \
  --nodes-per-network "$NODES_PER_NETWORK" \
  --changes "$CHANGES" \
  > "$CTLLOAD_OUT" 2> "$CTLLOAD_ERR" &
CTLLOAD_PID=$!

# Open the request FIFO read-write so read -t never blocks on open if ctlload exits early.
exec 3<>"$REQ_FIFO"
while kill -0 "$CTLLOAD_PID" 2>/dev/null; do
  if IFS= read -r -t 1 cmd <&3; then
    case "$cmd" in
      GRANTS)
        setup_grants
        printf 'OK\n' > "$RESP_FIFO"
        ;;
      RESTART)
        relay_stop_pid "$CTRL_PID" 10 || true
        CTRL_PID=
        start_controller
        printf 'OK %s\n' "$CTRL_PID" > "$RESP_FIFO"
        ;;
      *)
        printf 'ERR\n' > "$RESP_FIFO"
        ;;
    esac
  fi
done
exec 3>&-

CTLLOAD_RC=0
wait "$CTLLOAD_PID" || CTLLOAD_RC=$?
CTLLOAD_PID=
rm -f -- "$KEYS_FILE"

if ((CTLLOAD_RC == 0)); then
  relay_record "step2_load" "PASS" "ctlload completed with all required measurements exit=0"
else
  relay_record "step2_load" "FAIL" "ctlload exited ${CTLLOAD_RC} (missing measurement or error)"
fi

# Step 3: record ADR-126 target comparisons (target met or target missed both pass completeness).
FANOUT_STATUS=$(awk -F= '/^fanout_target=/{print $2}' "$CTLLOAD_OUT" 2>/dev/null || true)
MEM_STATUS=$(awk -F= '/^controller_memory_target=/{print $2}' "$CTLLOAD_OUT" 2>/dev/null || true)
OVERALL_STATUS=$(awk -F= '/^overall_target=/{print $2}' "$CTLLOAD_OUT" 2>/dev/null || true)
if [[ ( "$FANOUT_STATUS" == "target met" || "$FANOUT_STATUS" == "target missed" ) &&
      ( "$MEM_STATUS" == "target met" || "$MEM_STATUS" == "target missed" ) ]]; then
  relay_record "step3_targets" "PASS" "fanout=${FANOUT_STATUS} memory=${MEM_STATUS} overall=${OVERALL_STATUS}"
else
  relay_record "step3_targets" "FAIL" "missing ADR-126 target status (fanout=${FANOUT_STATUS:-missing} memory=${MEM_STATUS:-missing})"
fi

# Step 4: AB-21 hygiene check — no secrets, addresses, or UUIDs in ctlload output or logs.
if relay_assert_no_secrets && \
   lab_grep_absent -Ei '127\.0\.0\.1|198\.18\.|100\.64\.|[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}' "$CTLLOAD_OUT" "$CTLLOAD_ERR"; then
  relay_record "step4_hygiene" "PASS" "no secrets, addresses, or identifiers in ctlload output or logs"
else
  relay_record "step4_hygiene" "FAIL" "secret, address, or identifier detected in output"
fi

TOTAL_MS=$(( $(relay_now_ms) - START_MS ))
printf 'total_elapsed_ms=%d\n' "$TOTAL_MS" >> "$OUTPUT_DIR/manifest.txt"
((STEP_FAILURES == 0)) || exit 1
