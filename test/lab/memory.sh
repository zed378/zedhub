#!/usr/bin/env bash
# P5-06 / PG-05 memory, reconnect-storm, and relay resource measurement harness.
# Measures with real binaries inside zhlab- namespaces, portMapping=false,
# dnsMode=none, and writes one sanitized JSON file (memory.json).
set +x
set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
# shellcheck source=lib/relay.sh
source "$SCRIPT_DIR/lib/relay.sh"
# shellcheck source=lib/memory.sh
source "$SCRIPT_DIR/lib/memory.sh"

ZHLAB_RESULT_PREFIX=memory

usage() {
  cat <<'EOF'
Usage: test/lab/memory.sh [--output DIR] [--step all|agent|storm|relay]
                          [--relay-traffic-mb N] [--settle-seconds N]
Measures:
  agent  zedhubd RSS, peak RSS (VmHWM), and heap (from zedhub metrics):
         idle without peers, 1 peer with traffic, and 49 visible peers
         (48 silent enrolled agents via memload), 3 samples each.
  storm  Q-02 reconnect storm (5 networks x 50 nodes): restart controller,
         record time to 50/95/100%, controller peak RSS, and refusals.
  relay  zedhub-relay CPU seconds and RSS for a fixed relayed payload
         (default 50 MB at 1200-byte ICMP payload using ping).
Writes one JSON file (memory.json) with raw samples and host facts, without
secrets, host addresses, or hostname. Only existing targets are judged
(controller RSS <= 256 MiB); all other measures report "no target".
Set ZHLAB_BIN_DIR to reuse prebuilt binaries. Refuses an existing --output dir.
EOF
}

OUTPUT_DIR=
STEP_SELECT=all
RELAY_TRAFFIC_MB=50
SETTLE_SECONDS=5

while (($#)); do
  case "$1" in
    --output) (($# >= 2)) || lab_die "--output requires a directory"; OUTPUT_DIR=$2; shift ;;
    --step) (($# >= 2)) || lab_die "--step requires a value"; STEP_SELECT=$2; shift ;;
    --relay-traffic-mb) (($# >= 2)) || lab_die "--relay-traffic-mb requires a number"; RELAY_TRAFFIC_MB=$2; shift ;;
    --settle-seconds) (($# >= 2)) || lab_die "--settle-seconds requires a number"; SETTLE_SECONDS=$2; shift ;;
    -h|--help) usage; exit 0 ;;
    *) lab_die "unknown argument: $1" ;;
  esac
  shift
done

case "$STEP_SELECT" in
  all|agent|storm|relay) ;;
  *) lab_die "invalid --step value: $STEP_SELECT (expected all, agent, storm, or relay)" ;;
esac
[[ "$RELAY_TRAFFIC_MB" =~ ^[0-9]+$ ]] && ((RELAY_TRAFFIC_MB >= 1)) || lab_die "--relay-traffic-mb must be a positive integer"
[[ "$SETTLE_SECONDS" =~ ^[0-9]+$ ]] && ((SETTLE_SECONDS >= 1)) || lab_die "--settle-seconds must be a positive integer"

[[ $(uname -s) == Linux ]] || lab_die "requires Linux on the dedicated lab VM"
lab_require_commands ip nft go openssl python3 awk grep cmp sha256sum mkfifo timeout ping
[[ $(id -u) -eq 0 ]] || lab_die "requires root on the dedicated lab VM"
[[ -r /proc/self/ns/net ]] || lab_die "kernel network namespace support is unavailable"

if [[ -n "${ZHLAB_BIN_DIR:-}" ]]; then
  relay_valid_bin_dir "$ZHLAB_BIN_DIR"
fi

if [[ -n "$OUTPUT_DIR" ]]; then
  if [[ -e "$OUTPUT_DIR" || -L "$OUTPUT_DIR" ]]; then
    lab_die "output directory already exists: use a fresh directory"
  fi
  (umask 077; mkdir -p -- "$OUTPUT_DIR")
  OUTPUT_DIR=$(cd -P -- "$OUTPUT_DIR" && pwd)
fi

RUN_ID=${ZHLAB_RUN_ID:-mem${EPOCHREALTIME//./}$$}
[[ "$RUN_ID" =~ ^[A-Za-z0-9]+$ ]] || lab_die "ZHLAB_RUN_ID must contain only letters and digits"
if [[ -z "$OUTPUT_DIR" ]]; then
  OUTPUT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/zhlab-mem-${RUN_ID}.XXXXXX")
  chmod 700 -- "$OUTPUT_DIR"
  OUTPUT_DIR=$(cd -P -- "$OUTPUT_DIR" && pwd)
fi
relay_validate_output_dir "$OUTPUT_DIR"

RUN_START_S=$SECONDS
if [[ "$STEP_SELECT" == all ]]; then
  RUN_DEADLINE=$((SECONDS + 330))
else
  RUN_DEADLINE=$((SECONDS + 120))
fi

FIXTURE_DIR=
NAMESPACES=()
CTRL_PID=
RELAY_PID=
DAEMON_A_PID=
DAEMON_B_PID=
MEMLOAD_PID=
FLOW_PID=
STEP_FAILURES=0
MEM_CLEANED=0
ROOT_LINKS_OK=false
ROOT_NFT_OK=false
CURRENT_STEP=setup
AGENT_JSON=
STORM_JSON=
RELAY_JSON=

mem_stop_all_procs() {
  local pid
  for pid in "${FLOW_PID:-}" "${MEMLOAD_PID:-}" "${DAEMON_A_PID:-}" "${DAEMON_B_PID:-}" "${RELAY_PID:-}" "${CTRL_PID:-}"; do
    relay_stop_pid "$pid" 10 || true
  done
  FLOW_PID=
  MEMLOAD_PID=
  DAEMON_A_PID=
  DAEMON_B_PID=
  RELAY_PID=
  CTRL_PID=
}

mem_delete_all_namespaces() {
  local i
  for ((i=${#NAMESPACES[@]}-1; i>=0; i--)); do
    lab_delete_namespace "${NAMESPACES[i]}" || true
  done
  NAMESPACES=()
}

mem_cleanup() {
  local status=$?
  trap '' INT TERM
  [[ $MEM_CLEANED -eq 1 ]] && return "$status"
  MEM_CLEANED=1
  set +e

  exec 3>&- 2>/dev/null || true
  mem_stop_all_procs
  mem_delete_all_namespaces
  if [[ -n "$FIXTURE_DIR" && -d "$FIXTURE_DIR" ]]; then
    rm -rf -- "$FIXTURE_DIR" || { ((status != 0)) || status=1; }
  fi

  if [[ -f "$OUTPUT_DIR/root-links.before.txt" ]]; then
    ip -o link show > "$OUTPUT_DIR/root-links.after.txt" || { ((status != 0)) || status=1; }
    nft --stateless list ruleset | sha256sum > "$OUTPUT_DIR/root-nft.after.sha256" || { ((status != 0)) || status=1; }
    if cmp -s "$OUTPUT_DIR/root-links.before.txt" "$OUTPUT_DIR/root-links.after.txt"; then
      ROOT_LINKS_OK=true
    else
      echo "test-lab-memory: root links changed during run" >&2
      ((status != 0)) || status=1
    fi
    if cmp -s "$OUTPUT_DIR/root-nft.before.sha256" "$OUTPUT_DIR/root-nft.after.sha256"; then
      ROOT_NFT_OK=true
    else
      echo "test-lab-memory: root nftables ruleset changed during run" >&2
      ((status != 0)) || status=1
    fi
  fi

  local hygiene_status=skipped
  if [[ -f "$OUTPUT_DIR/memory.json" ]]; then
    if mem_hygiene_scan "$OUTPUT_DIR/memory.json" "$OUTPUT_DIR/result.txt" >/dev/null 2>&1; then
      hygiene_status=clean
    else
      hygiene_status=failed
      echo "test-lab-memory: hygiene scan failed" >&2
      ((status != 0)) || status=1
    fi
    python3 - "$OUTPUT_DIR/memory.json" "$ROOT_LINKS_OK" "$ROOT_NFT_OK" "$hygiene_status" <<'PY' >/dev/null 2>&1 || true
import json, sys
p, links_ok, nft_ok, hygiene = sys.argv[1:5]
with open(p, "r", encoding="utf-8") as f:
    doc = json.load(f)
doc["root_links_unchanged"] = (links_ok == "true")
doc["root_nft_unchanged"] = (nft_ok == "true")
doc["hygiene"] = hygiene
with open(p, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2)
    f.write("\n")
PY
  fi
  printf 'root_links_unchanged=%s\nroot_nft_unchanged=%s\nhygiene=%s\nstep_failures=%d\n' \
    "$ROOT_LINKS_OK" "$ROOT_NFT_OK" "$hygiene_status" "$STEP_FAILURES" > "$OUTPUT_DIR/memory-summary.txt" || true

  if ((STEP_FAILURES > 0 && status == 0)); then
    status=1
  fi
  exit "$status"
}

trap mem_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

ip -o link show > "$OUTPUT_DIR/root-links.before.txt"
nft --stateless list ruleset | sha256sum > "$OUTPUT_DIR/root-nft.before.sha256"
: > "$OUTPUT_DIR/result.txt"

FIXTURE_DIR="$OUTPUT_DIR/fixtures"
mkdir -m 0700 -- "$FIXTURE_DIR"

BIN_DIR="${ZHLAB_BIN_DIR:-$FIXTURE_DIR/bin}"
if [[ -z "${ZHLAB_BIN_DIR:-}" ]]; then
  mkdir -m 0700 -- "$BIN_DIR"
  (cd -- "$REPO_ROOT" && env GOTOOLCHAIN=local GOPROXY=off go build -trimpath -o "$BIN_DIR/" \
    ./cmd/zedhub-controller ./cmd/zedhub-relay ./cmd/zedhubd ./cmd/zedhub)
fi
MEMLOAD_BIN="$FIXTURE_DIR/memload"
if [[ -n "${ZHLAB_BIN_DIR:-}" && -f "$ZHLAB_BIN_DIR/memload" && ! -L "$ZHLAB_BIN_DIR/memload" && -x "$ZHLAB_BIN_DIR/memload" ]]; then
  MEMLOAD_BIN="$ZHLAB_BIN_DIR/memload"
else
  (cd -- "$REPO_ROOT" && env GOTOOLCHAIN=local GOPROXY=off go build -trimpath -o "$MEMLOAD_BIN" ./test/lab/cmd/memload)
fi

CTRL_BIN="$BIN_DIR/zedhub-controller"
RELAY_BIN="$BIN_DIR/zedhub-relay"
AGENT_BIN="$BIN_DIR/zedhubd"
ZEDHUB_BIN="$BIN_DIR/zedhub"

check_budget() {
  local label=$1
  ((SECONDS < RUN_DEADLINE)) || { relay_record "$label" "FAIL" "run exceeded budget"; exit 1; }
}

# start_agent_relay_env starts controller + relay1 + enrolled A (and optionally B).
start_agent_relay_env() {
  local tag=$1
  CTRL_IP="198.18.4.1"
  CTRL_PORT="443"
  CTRL_ID="controller.zhlab.test"
  CTRL_URL="https://${CTRL_IP}:${CTRL_PORT}"
  RELAY1_IP="198.18.31.2"
  RELAY1_TLS_NAME="relay1.zhlab.test"
  RELAY_METRICS="127.0.0.1:9101"

  mem_setup_agent_relay_topology

  ENV_DIR="$FIXTURE_DIR/${tag}"
  mkdir -m 0700 -- "$ENV_DIR"
  CA_CERT="$ENV_DIR/ca.crt"
  CA_KEY="$ENV_DIR/ca.key"
  CA_EXT="$ENV_DIR/ca.ext"
  CA_SRL="$ENV_DIR/ca.srl"
  CTRL_CERT="$ENV_DIR/controller.crt"
  CTRL_KEY="$ENV_DIR/controller.key"
  RELAY_CERT="$ENV_DIR/relay1.crt"
  RELAY_KEY="$ENV_DIR/relay1.key"
  PEPPER_FILE="$ENV_DIR/pepper.key"
  RELAY_KEY_DIR="$ENV_DIR/relay-keys"
  CTRL_DB_DIR="$ENV_DIR/controller-db"
  CTRL_DB_PATH="$CTRL_DB_DIR/controller.db"
  mkdir -m 0700 -- "$RELAY_KEY_DIR" "$CTRL_DB_DIR"

  relay_make_ca "$CA_CERT" "$CA_KEY" "$CA_EXT"
  relay_issue_leaf_cert "$CA_CERT" "$CA_KEY" "$CA_SRL" "$CTRL_CERT" "$CTRL_KEY" "$CTRL_IP" "$CTRL_ID"
  relay_issue_leaf_cert "$CA_CERT" "$CA_KEY" "$CA_SRL" "$RELAY_CERT" "$RELAY_KEY" "$RELAY1_IP" "$RELAY1_TLS_NAME"
  rm -f -- "$CA_KEY" "$CA_EXT" "$CA_SRL"
  (umask 077; openssl rand -out "$PEPPER_FILE" 32 >/dev/null 2>&1; chmod 600 -- "$PEPPER_FILE")

  local ctrl_log="$ENV_DIR/controller.log"
  lab_ns_spawn "$SVC_NS" "$CTRL_BIN" serve \
    --controller-id "$CTRL_ID" \
    --db "$CTRL_DB_PATH" \
    --pepper-file "$PEPPER_FILE" \
    --relay-key-dir "$RELAY_KEY_DIR" \
    --tls-cert "$CTRL_CERT" \
    --tls-key "$CTRL_KEY" \
    --listen "${CTRL_IP}:${CTRL_PORT}" \
    --source-attribution none \
    > "$ctrl_log" 2>&1 &
  CTRL_PID=$!
  relay_wait_for_log "$ctrl_log" "$CTRL_PID" 0 "zedhub-controller listening on" 15 "controller"

  lab_ns_exec "$SVC_NS" "$CTRL_BIN" admin bootstrap --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" >/dev/null
  lab_ns_exec "$SVC_NS" "$CTRL_BIN" admin relay-key generate --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --relay-key-dir "$RELAY_KEY_DIR" >/dev/null
  local net_out
  net_out=$(lab_ns_exec "$SVC_NS" "$CTRL_BIN" admin network create --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --name net1 --ipv4-prefix 100.64.10.0/24)
  NETWORK_ID=$(mem_extract_field "$net_out" id)

  local relay_init="$ENV_DIR/relay-init.json"
  local relay_cfg="$ENV_DIR/relay.json"
  local relay_id_dir="$ENV_DIR/relay-id"
  relay_write_init_config "$relay_init" "${RELAY1_IP}:3478" "$relay_id_dir"
  local relay_pub relay_out
  relay_pub=$(lab_ns_exec "$RELAY1_NS" "$RELAY_BIN" --config "$relay_init" --print-identity)
  relay_out=$(lab_ns_exec "$SVC_NS" "$CTRL_BIN" admin relay add \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" \
    --name relay1 --hostname "$RELAY1_IP" --tls-name "$RELAY1_TLS_NAME" \
    --tcp-port 8443 --udp-stun-port 3478 --ipv4 "$RELAY1_IP" --identity-key "$relay_pub")
  RELAY1_ID=$(mem_extract_field "$relay_out" relay_id)
  relay_write_config "$relay_cfg" "${RELAY1_IP}:3478" "$relay_id_dir" "$RELAY1_ID" \
    "$CTRL_ID" "$CTRL_URL" "$CA_CERT" "${RELAY1_IP}:8443" "$RELAY_CERT" "$RELAY_KEY" "$RELAY_METRICS"

  local relay_log="$ENV_DIR/relay1.log"
  lab_ns_spawn "$RELAY1_NS" "$RELAY_BIN" --config "$relay_cfg" > "$relay_log" 2>&1 &
  RELAY_PID=$!
  relay_wait_for_log "$relay_log" "$RELAY_PID" 0 "event=start outcome=success reason=none" 15 "relay1"

  # Prepare agent A and B configs with portMapping=false and dnsMode=none.
  SOCK_A="$ENV_DIR/run-a/agent.sock"
  SOCK_B="$ENV_DIR/run-b/agent.sock"
  mkdir -m 0700 -- "$ENV_DIR/run-a" "$ENV_DIR/run-b"
  CFG_A="$ENV_DIR/agent-a.json"
  CFG_B="$ENV_DIR/agent-b.json"
  mem_write_agent_config "$CFG_A" "$CTRL_URL" "$CTRL_ID" "$CA_CERT" "$CA_CERT" "$ENV_DIR/state-a" 51820 "zhlab-wga"
  mem_write_agent_config "$CFG_B" "$CTRL_URL" "$CTRL_ID" "$CA_CERT" "$CA_CERT" "$ENV_DIR/state-b" 51820 "zhlab-wgb"

  lab_ns_spawn "$MEMBER_A_NS" "$AGENT_BIN" --config "$CFG_A" --socket "$SOCK_A" > "$ENV_DIR/zedhubd-a.log" 2>&1 &
  DAEMON_A_PID=$!
  relay_wait_for_socket "$SOCK_A" "$DAEMON_A_PID" 10 "member-a"

  local key_a_out key_a_file
  key_a_out=$(lab_ns_exec "$SVC_NS" "$CTRL_BIN" admin preauth-key create --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --network "$NETWORK_ID")
  key_a_file="$ENV_DIR/a.preauth"
  (umask 077; printf '%s\n' "$(mem_extract_field "$key_a_out" key)" > "$key_a_file")
  lab_ns_exec "$MEMBER_A_NS" "$ZEDHUB_BIN" up --socket "$SOCK_A" --controller "$CTRL_URL" --network "$NETWORK_ID" --preauth-key-file "$key_a_file" --json >/dev/null
  rm -f -- "$key_a_file"
  relay_wait_for_status "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" "$ENV_DIR/status-a.json" present '"controllerConnected":true' 20 "member-a"
  read -r NODE_A_ID NODE_A_V4 < <(mem_member_info "$ENV_DIR/status-a.json" "$NETWORK_ID")
}

start_agent_b() {
  lab_ns_spawn "$MEMBER_B_NS" "$AGENT_BIN" --config "$CFG_B" --socket "$SOCK_B" > "$ENV_DIR/zedhubd-b.log" 2>&1 &
  DAEMON_B_PID=$!
  relay_wait_for_socket "$SOCK_B" "$DAEMON_B_PID" 10 "member-b"

  local key_b_out key_b_file
  key_b_out=$(lab_ns_exec "$SVC_NS" "$CTRL_BIN" admin preauth-key create --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --network "$NETWORK_ID")
  key_b_file="$ENV_DIR/b.preauth"
  (umask 077; printf '%s\n' "$(mem_extract_field "$key_b_out" key)" > "$key_b_file")
  lab_ns_exec "$MEMBER_B_NS" "$ZEDHUB_BIN" up --socket "$SOCK_B" --controller "$CTRL_URL" --network "$NETWORK_ID" --preauth-key-file "$key_b_file" --json >/dev/null
  rm -f -- "$key_b_file"
  relay_wait_for_status "$MEMBER_B_NS" "$SOCK_B" "$DAEMON_B_PID" "$ENV_DIR/status-b.json" present '"controllerConnected":true' 20 "member-b"
  read -r NODE_B_ID NODE_B_V4 < <(mem_member_info "$ENV_DIR/status-b.json" "$NETWORK_ID")

  lab_ns_exec "$SVC_NS" "$CTRL_BIN" admin grant create --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" \
    --network "$NETWORK_ID" --source "$NODE_A_ID" --dest "$NODE_B_ID" >/dev/null
  relay_wait_for_status "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" "$ENV_DIR/status-a.json" present "\"nodeID\":\"$NODE_B_ID\"" 20 "member-a peer b"
  relay_wait_for_status "$MEMBER_B_NS" "$SOCK_B" "$DAEMON_B_PID" "$ENV_DIR/status-b.json" present "\"nodeID\":\"$NODE_A_ID\"" 20 "member-b peer a"
}

run_step_agent() {
  CURRENT_STEP=step_agent
  check_budget "$CURRENT_STEP"
  start_agent_relay_env "agent"

  local samples_jsonl="$FIXTURE_DIR/agent-samples.jsonl"
  : > "$samples_jsonl"

  # 1a: idle without peers.
  mem_sample_agent_phase "$MEMBER_A_NS" "$DAEMON_A_PID" "$SOCK_A" "idle_0_peers" "$SETTLE_SECONDS" "$samples_jsonl"

  # 1b: 1 visible peer (B) with active ping traffic.
  start_agent_b
  lab_ns_spawn "$MEMBER_A_NS" ping -n -i 0.05 -s 1000 "$NODE_B_V4" > "$ENV_DIR/ping-1peer.log" 2>&1 &
  FLOW_PID=$!
  relay_wait_for_log "$ENV_DIR/ping-1peer.log" "$FLOW_PID" 0 " bytes from $NODE_B_V4:" 30 "agent 1-peer ping"
  mem_sample_agent_phase "$MEMBER_A_NS" "$DAEMON_A_PID" "$SOCK_A" "1_peer_traffic" "$SETTLE_SECONDS" "$samples_jsonl"
  relay_stop_pid "$FLOW_PID" 5 || true
  FLOW_PID=

  # 1c: 49 visible peers (real peer B + 48 silent enrolled agents via memload).
  local silent_keys="$ENV_DIR/silent-keys.txt"
  local silent_ready="$ENV_DIR/silent.ready"
  (
    umask 077
    : > "$silent_keys"
    local k line raw
    for ((k=0; k<48; k++)); do
      line=$(lab_ns_exec "$SVC_NS" "$CTRL_BIN" admin preauth-key create \
        --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --network "$NETWORK_ID")
      raw=$(mem_extract_field "$line" key)
      [[ "$raw" == zhpa_* ]] || lab_die "unexpected preauth-key format"
      printf '%s %s\n' "$NETWORK_ID" "$raw" >> "$silent_keys"
    done
    chmod 600 -- "$silent_keys"
  )

  lab_ns_spawn "$SVC_NS" "$MEMLOAD_BIN" \
    -mode silent \
    -controller-url "$CTRL_URL" \
    -controller-id "$CTRL_ID" \
    -ca-file "$CA_CERT" \
    -keys-file "$silent_keys" \
    -networks 1 \
    -nodes-per-network 48 \
    -ready-file "$silent_ready" \
    -output-json "$ENV_DIR/silent-summary.json" \
    > "$ENV_DIR/memload-silent.log" 2>&1 &
  MEMLOAD_PID=$!

  local deadline=$((SECONDS + 60))
  while ((SECONDS < deadline)); do
    kill -0 "$MEMLOAD_PID" 2>/dev/null || lab_die "memload silent exited early"
    [[ -f "$silent_ready" ]] && break
    sleep 0.1
  done
  [[ -f "$silent_ready" ]] || lab_die "memload silent readiness timed out"
  rm -f -- "$silent_keys"

  # Grant A -> every silent enrolled node so A sees 49 peers total.
  local line nid
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    nid=$(mem_extract_field "$line" id)
    if [[ "$nid" == "$NODE_A_ID" || "$nid" == "$NODE_B_ID" ]]; then
      continue
    fi
    lab_ns_exec "$SVC_NS" "$CTRL_BIN" admin grant create \
      --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" \
      --network "$NETWORK_ID" --source "$NODE_A_ID" --dest "$nid" >/dev/null
  done < <(lab_ns_exec "$SVC_NS" "$CTRL_BIN" admin node list --db "$CTRL_DB_PATH" --network "$NETWORK_ID" --limit 100)

  mem_wait_peer_count "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" 49 30 "$ENV_DIR/status-a-49.json"
  mem_sample_agent_phase "$MEMBER_A_NS" "$DAEMON_A_PID" "$SOCK_A" "49_visible_peers_48_silent" "$SETTLE_SECONDS" "$samples_jsonl"

  AGENT_JSON="$FIXTURE_DIR/step-agent.json"
  python3 - "$samples_jsonl" "$SETTLE_SECONDS" "$AGENT_JSON" <<'PY'
import json, sys

samples = []
with open(sys.argv[1], "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if line:
            samples.append(json.loads(line))
out = {
    "status": "passed",
    "settle_seconds": int(sys.argv[2]),
    "samples_per_phase": 3,
    "target_status": "no target",
    "samples": samples,
}
with open(sys.argv[3], "w", encoding="utf-8") as f:
    json.dump(out, f, indent=2)
PY

  mem_stop_all_procs
  mem_delete_all_namespaces
  relay_record "$CURRENT_STEP" "PASS" "idle, 1-peer-traffic, and 49-visible-peers (3 samples each, target=no target)"
}

run_step_storm() {
  CURRENT_STEP=step_storm
  check_budget "$CURRENT_STEP"

  local cap_ns="zhlab-${RUN_ID}-cap"
  mem_new_namespace "$cap_ns"

  local sdir="$FIXTURE_DIR/storm"
  mkdir -m 0700 -- "$sdir"
  local ctrl_ip="127.0.0.1"
  local ctrl_port="443"
  local ctrl_id="controller.zhlab.test"
  local ctrl_url="https://${ctrl_ip}:${ctrl_port}"
  local ca_cert="$sdir/ca.crt" ca_key="$sdir/ca.key" ca_ext="$sdir/ca.ext" ca_srl="$sdir/ca.srl"
  local ctrl_cert="$sdir/controller.crt" ctrl_key="$sdir/controller.key"
  local pepper_file="$sdir/pepper.key"
  local db_dir="$sdir/db" db_path="$sdir/db/controller.db"
  local pid_file="$sdir/controller.pid"
  local keys_file="$sdir/keys.txt"
  local req_fifo="$sdir/req.fifo" resp_fifo="$sdir/resp.fifo"
  local ctrl_log="$sdir/controller.log"
  local storm_raw="$sdir/storm-raw.json"
  mkdir -m 0700 -- "$db_dir"
  mkfifo -m 0600 -- "$req_fifo" "$resp_fifo"

  relay_make_ca "$ca_cert" "$ca_key" "$ca_ext"
  relay_issue_leaf_cert "$ca_cert" "$ca_key" "$ca_srl" "$ctrl_cert" "$ctrl_key" "$ctrl_ip" "$ctrl_id"
  rm -f -- "$ca_key" "$ca_ext" "$ca_srl"
  (umask 077; openssl rand -out "$pepper_file" 32 >/dev/null 2>&1; chmod 600 -- "$pepper_file")

  start_storm_ctrl() {
    local start_line=0
    [[ -f "$ctrl_log" ]] && start_line=$(awk 'END{print NR}' "$ctrl_log")
    lab_ns_spawn "$cap_ns" "$CTRL_BIN" serve \
      --controller-id "$ctrl_id" \
      --db "$db_path" \
      --pepper-file "$pepper_file" \
      --tls-cert "$ctrl_cert" \
      --tls-key "$ctrl_key" \
      --listen "${ctrl_ip}:${ctrl_port}" \
      --source-attribution none \
      >> "$ctrl_log" 2>&1 &
    CTRL_PID=$!
    printf '%s\n' "$CTRL_PID" > "$pid_file"
    relay_wait_for_log "$ctrl_log" "$CTRL_PID" "$start_line" "zedhub-controller listening on" 15 "storm controller"
  }

  start_storm_ctrl
  lab_ns_exec "$cap_ns" "$CTRL_BIN" admin bootstrap --db "$db_path" --pepper-file "$pepper_file" >/dev/null

  local networks=5 nodes_per=50 n k net_out net_id line raw
  local net_ids=()
  for ((n=1; n<=networks; n++)); do
    net_out=$(lab_ns_exec "$cap_ns" "$CTRL_BIN" admin network create \
      --db "$db_path" --pepper-file "$pepper_file" --name "net${n}" --ipv4-prefix "100.64.$((9 + n)).0/24")
    net_id=$(mem_extract_field "$net_out" id)
    net_ids+=("$net_id")
  done

  (
    umask 077
    : > "$keys_file"
    for net_id in "${net_ids[@]}"; do
      for ((k=0; k<nodes_per; k++)); do
        line=$(lab_ns_exec "$cap_ns" "$CTRL_BIN" admin preauth-key create \
          --db "$db_path" --pepper-file "$pepper_file" --network "$net_id")
        raw=$(mem_extract_field "$line" key)
        [[ "$raw" == zhpa_* ]] || lab_die "unexpected preauth-key format"
        printf '%s %s\n' "$net_id" "$raw" >> "$keys_file"
      done
    done
    chmod 600 -- "$keys_file"
  )

  local remaining=$((RUN_DEADLINE - SECONDS))
  ((remaining > 15)) || lab_die "insufficient budget for storm step"

  lab_ns_spawn "$cap_ns" timeout -k 5s "${remaining}s" "$MEMLOAD_BIN" \
    -mode storm \
    -controller-url "$ctrl_url" \
    -controller-id "$ctrl_id" \
    -ca-file "$ca_cert" \
    -keys-file "$keys_file" \
    -controller-pid-file "$pid_file" \
    -restart-req-fifo "$req_fifo" \
    -restart-resp-fifo "$resp_fifo" \
    -networks "$networks" \
    -nodes-per-network "$nodes_per" \
    -output-json "$storm_raw" \
    > "$sdir/memload-storm.log" 2>&1 &
  MEMLOAD_PID=$!

  exec 3<>"$req_fifo"
  while kill -0 "$MEMLOAD_PID" 2>/dev/null; do
    if IFS= read -r -t 1 cmd <&3; then
      case "$cmd" in
        RESTART)
          relay_stop_pid "$CTRL_PID" 10 || true
          CTRL_PID=
          start_storm_ctrl
          printf 'OK %s\n' "$CTRL_PID" > "$resp_fifo"
          ;;
        *)
          printf 'ERR\n' > "$resp_fifo"
          ;;
      esac
    fi
  done
  exec 3>&-

  local rc=0
  wait "$MEMLOAD_PID" || rc=$?
  MEMLOAD_PID=
  rm -f -- "$keys_file"

  if ((rc == 0)) && [[ -f "$storm_raw" ]]; then
    STORM_JSON="$FIXTURE_DIR/step-storm.json"
    python3 - "$storm_raw" "$STORM_JSON" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    raw = json.load(f)
raw["status"] = "passed"
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(raw, f, indent=2)
PY
    local rss_target p50 p95 p100 refusals
    IFS=' ' read -r p50 p95 p100 refusals rss_target < <(python3 - "$STORM_JSON" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    d = json.load(f)
m = d["milestones"]
print(m["time_to_50pct_ms"], m["time_to_95pct_ms"], m["time_to_100pct_ms"], d["reconnect_refusals"], d["controller_rss_target"])
PY
)
    relay_record "$CURRENT_STEP" "PASS" "p50_ms=${p50} p95_ms=${p95} p100_ms=${p100} refusals=${refusals} controller_rss_target=${rss_target}"
  else
    relay_record "$CURRENT_STEP" "FAIL" "memload storm exited ${rc}"
  fi

  mem_stop_all_procs
  mem_delete_all_namespaces
}

run_step_relay() {
  CURRENT_STEP=step_relay
  check_budget "$CURRENT_STEP"
  start_agent_relay_env "relay"
  start_agent_b

  # Fixed packet size (1200 B ICMP payload; 2400 B delivered per answered echo).
  local pkt_bytes=1200
  local target_bytes=$((RELAY_TRAFFIC_MB * 1000 * 1000))
  local ping_count=$(((target_bytes + (pkt_bytes * 2) - 1) / (pkt_bytes * 2)))
  local ping_log="$ENV_DIR/ping-relay-load.txt"

  # The transfer starts after 20 answers in a row, so the time until the path
  # works is measured on its own and not as loss.
  local warm0 warm_ms warm_ok=0
  warm0=$(relay_now_ms)
  while (($(relay_now_ms) - warm0 < 60000)); do
    if lab_ns_exec "$MEMBER_A_NS" ping -n -q -c 20 -i 0.05 -W 1 -s "$pkt_bytes" "$NODE_B_V4" 2>/dev/null | grep -q ' 0% packet loss'; then
      warm_ok=1; break
    fi
  done
  ((warm_ok)) || lab_die "relay path not steady after 60 s"
  warm_ms=$(($(relay_now_ms) - warm0))

  local fwd_before fwd_after u0 s0 clk rss0 hwm0 u1 s1 rss1 hwm1 t0_ms t1_ms
  fwd_before=$(relay_metric "$RELAY1_NS" "$RELAY_METRICS" 'zedhub_relay_forwarded_bytes_total{reason="sent"}' 2>/dev/null || echo -1)
  read -r u0 s0 clk rss0 hwm0 < <(mem_proc_cpu_and_mem "$RELAY_PID")
  t0_ms=$(relay_now_ms)

  # An agent remembers at most 2048 echo requests for 5 s and drops the rest
  # (ADR-055), so a flood ping would measure that limit and not the relay.
  local remaining=$((RUN_DEADLINE - SECONDS))
  ((remaining > 10)) || lab_die "insufficient budget for relay step"
  lab_ns_exec "$MEMBER_A_NS" timeout -k 5s "${remaining}s" \
    ping -n -q -i 0.003 -c "$ping_count" -s "$pkt_bytes" "$NODE_B_V4" > "$ping_log" 2>&1 || true

  t1_ms=$(relay_now_ms)
  read -r u1 s1 _ rss1 hwm1 < <(mem_proc_cpu_and_mem "$RELAY_PID")
  fwd_after=$(relay_metric "$RELAY1_NS" "$RELAY_METRICS" 'zedhub_relay_forwarded_bytes_total{reason="sent"}' 2>/dev/null || echo -1)

  local tx rx lost
  read -r tx rx lost < <(mem_parse_ping_summary "$ping_log")
  local delivered=$((rx * pkt_bytes * 2))
  local fwd_delta=-1
  if ((fwd_before >= 0 && fwd_after >= fwd_before)); then
    fwd_delta=$((fwd_after - fwd_before))
  fi

  RELAY_JSON="$FIXTURE_DIR/step-relay.json"
  python3 - "$RELAY_JSON" "$RELAY_TRAFFIC_MB" "$pkt_bytes" "$target_bytes" "$tx" "$rx" "$lost" \
    "$delivered" "$fwd_delta" "$((t1_ms - t0_ms))" "$((u1 - u0))" "$((s1 - s0))" "$clk" \
    "$rss0" "$rss1" "$hwm1" "$warm_ms" <<'PY'
import json, sys

(out_path, mb, pkt_b, target_b, tx, rx, lost, delivered, fwd_delta,
 elapsed_ms, du, ds, clk, rss0, rss1, hwm1, warm_ms) = sys.argv[1:18]
clk_f = float(clk)
cpu_u = int(du) / clk_f if clk_f > 0 else -1.0
cpu_s = int(ds) / clk_f if clk_f > 0 else -1.0
cpu_t = cpu_u + cpu_s if cpu_u >= 0 else -1.0
status = "passed" if int(rx) * 100 >= int(tx) * 99 > 0 and int(fwd_delta) > 0 else "failed"
doc = {
    "status": status,
    "traffic_tool": "ping",
    "target_traffic_mb": int(mb),
    "target_traffic_bytes": int(target_b),
    "packet_size_bytes": int(pkt_b),
    "path_steady_after_ms": int(warm_ms),
    "ping_tx": int(tx),
    "ping_rx": int(rx),
    "ping_lost": int(lost),
    "delivered_payload_bytes": int(delivered),
    "relay_forwarded_bytes_delta": int(fwd_delta),
    "elapsed_seconds": round(int(elapsed_ms) / 1000.0, 3),
    "cpu_user_seconds": round(cpu_u, 4),
    "cpu_system_seconds": round(cpu_s, 4),
    "cpu_total_seconds": round(cpu_t, 4),
    "rss_before_bytes": int(rss0),
    "rss_after_bytes": int(rss1),
    "hwm_bytes": int(hwm1),
    "target_status": "no target",
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2)
PY

  local cpu_s_str
  cpu_s_str=$(python3 - "$RELAY_JSON" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    d = json.load(f)
print(f"{d['cpu_total_seconds']:.4f}")
PY
)
  if ((rx > 0 && fwd_delta > 0)); then
    relay_record "$CURRENT_STEP" "PASS" "delivered_bytes=${delivered} fwd_delta=${fwd_delta} cpu_total_s=${cpu_s_str} rss_after_bytes=${rss1} target=no target"
  else
    relay_record "$CURRENT_STEP" "FAIL" "rx=${rx} fwd_delta=${fwd_delta}"
  fi

  mem_stop_all_procs
  mem_delete_all_namespaces
}

if [[ "$STEP_SELECT" == all || "$STEP_SELECT" == agent ]]; then
  run_step_agent
fi
if [[ "$STEP_SELECT" == all || "$STEP_SELECT" == storm ]]; then
  run_step_storm
fi
if [[ "$STEP_SELECT" == all || "$STEP_SELECT" == relay ]]; then
  run_step_relay
fi

TOTAL_ELAPSED=$((SECONDS - RUN_START_S))
mem_build_final_json "$OUTPUT_DIR/memory.json" "$STEP_SELECT" "$TOTAL_ELAPSED" \
  "pending" "pending" "pending" "$AGENT_JSON" "$STORM_JSON" "$RELAY_JSON"

if mem_hygiene_scan "$OUTPUT_DIR/memory.json" "$OUTPUT_DIR/result.txt" >/dev/null 2>&1; then
  relay_record "hygiene" "PASS" "no secrets, lab/loopback addresses, UUIDs, or hostname in memory.json"
else
  relay_record "hygiene" "FAIL" "hygiene scan detected forbidden pattern"
fi

# mem_cleanup verifies root links/nft and hygiene and updates memory.json on exit.
((STEP_FAILURES == 0)) || exit 1
