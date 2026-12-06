#!/usr/bin/env bash
# P1-13 Phase 1 overlay lab harness scaffold.
# Implements preflight, zhlab- topology, NAT boundaries, and scoped cleanup.
# The current zedhubd stub blocks S1; incomplete later scenarios remain pending.
set -Eeuo pipefail
IFS=$'\n\t'
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../lib/common.sh
source "$SCRIPT_DIR/../lib/common.sh"

usage() {
  cat <<'EOF'
Usage: test/lab/overlay/run.sh [--cleanup RUN_ID] [--output DIR]
Configures the zhlab-scoped Phase 1 overlay topology (svc, nat-a, member-a,
reachable-b, nat-c, member-c) and verifies cleanup on every exit.
Daemon steps are not yet implemented and exit non-zero.
--cleanup accepts only an alphanumeric run id printed by this script.
ZHLAB_INTERRUPT_AT optionally self-sends TERM at after-namespaces,
after-nftables, or after-topology.
EOF
}

CLEANUP_ID=
OUTPUT_DIR=
PREFLIGHT_ONLY=${ZHLAB_PREFLIGHT_ONLY:-0}
INTERRUPT_AT=${ZHLAB_INTERRUPT_AT:-}
case "$INTERRUPT_AT" in
  ''|after-namespaces|after-nftables|after-topology) ;;
  *) lab_die "invalid ZHLAB_INTERRUPT_AT: $INTERRUPT_AT" ;;
esac

while (($#)); do
  case "$1" in
    --cleanup) (($# >= 2)) || lab_die "--cleanup requires a run id"; CLEANUP_ID=$2; shift ;;
    --output) (($# >= 2)) || lab_die "--output requires a directory"; OUTPUT_DIR=$2; shift ;;
    -h|--help) usage; exit 0 ;;
    *) lab_die "unknown argument: $1" ;;
  esac
  shift
done

[[ $(uname -s) == Linux ]] || lab_die "requires Linux on the dedicated lab VM"
lab_require_commands ip nft go sha256sum cmp awk grep rm
[[ $(id -u) -eq 0 ]] || lab_die "requires root on the dedicated lab VM"
[[ -r /proc/self/ns/net ]] || lab_die "kernel network namespace support is unavailable"

if [[ "$PREFLIGHT_ONLY" == 1 ]]; then
  preflight_ns="zhlab-ovl-preflight-$$"
  ip netns add "$preflight_ns" || lab_die "kernel network namespace creation is unavailable"
  ip netns del "$preflight_ns" || lab_die "could not remove preflight namespace $preflight_ns"
  echo "test-lab-overlay: prerequisites passed (Linux, root, ip, nft, go, network namespaces)"
  exit 0
fi

valid_run_id() { [[ "$1" =~ ^[A-Za-z0-9]+$ ]]; }

cleanup_known_run() {
  local tag=$1 suffix
  for suffix in member-a nat-a reachable-b member-c nat-c svc; do
    lab_delete_namespace "$tag-$suffix"
  done
}

if [[ -n "$CLEANUP_ID" ]]; then
  valid_run_id "$CLEANUP_ID" || lab_die "cleanup run id must contain only letters and digits"
  cleanup_known_run "zhlab-$CLEANUP_ID"
  echo "test-lab-overlay: removed only namespaces for run $CLEANUP_ID"
  exit 0
fi

RUN_ID=${ZHLAB_RUN_ID:-$(date -u +%Y%m%d%H%M%S)$$}
valid_run_id "$RUN_ID" || lab_die "ZHLAB_RUN_ID must contain only letters and digits"
SHORT_ID=${RUN_ID:0:5}
RUN_TAG="zhlab-$RUN_ID"

SVC_NS="$RUN_TAG-svc"
NAT_A_NS="$RUN_TAG-nat-a"
MEMBER_A_NS="$RUN_TAG-member-a"
REACHABLE_B_NS="$RUN_TAG-reachable-b"
NAT_C_NS="$RUN_TAG-nat-c"
MEMBER_C_NS="$RUN_TAG-member-c"

if [[ -z "$OUTPUT_DIR" ]]; then
  OUTPUT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/zhlab-ovl-$RUN_ID.XXXXXX")
else
  mkdir -p -- "$OUTPUT_DIR"
fi
chmod 700 "$OUTPUT_DIR"
OUTPUT_DIR=$(cd -P -- "$OUTPUT_DIR" && pwd)

ip -4 route show table all > "$OUTPUT_DIR/root-ip4-route.before.txt"
ip -6 route show table all > "$OUTPUT_DIR/root-ip6-route.before.txt"
ip -o link show > "$OUTPUT_DIR/root-links.before.txt"
nft --stateless list ruleset | sha256sum > "$OUTPUT_DIR/root-nft.before.sha256"

NAMESPACES=()
OWNED_PIDS=()
CLEANED=0
FIXTURE_DIR=
FIXTURE_DIR_OWNED=0

cleanup() {
  local status=$?
  [[ $CLEANED -eq 1 ]] && return "$status"
  CLEANED=1
  local pid idx created

  for pid in "${OWNED_PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
  for pid in "${OWNED_PIDS[@]}"; do
    wait "$pid" 2>/dev/null || true
  done
  for ((idx=${#NAMESPACES[@]}-1; idx>=0; idx--)); do
    lab_delete_namespace "${NAMESPACES[$idx]}"
  done
  if [[ "$FIXTURE_DIR_OWNED" == 1 ]]; then
    rm -rf -- "$FIXTURE_DIR" || {
      echo "test-lab-overlay: could not remove run-owned synthetic secrets directory" >&2
      status=1
    }
  fi

  ip -4 route show table all > "$OUTPUT_DIR/root-ip4-route.after.txt"
  ip -6 route show table all > "$OUTPUT_DIR/root-ip6-route.after.txt"
  ip -o link show > "$OUTPUT_DIR/root-links.after.txt"
  nft --stateless list ruleset | sha256sum > "$OUTPUT_DIR/root-nft.after.sha256"

  if ! cmp -s "$OUTPUT_DIR/root-ip4-route.before.txt" "$OUTPUT_DIR/root-ip4-route.after.txt" || \
     ! cmp -s "$OUTPUT_DIR/root-ip6-route.before.txt" "$OUTPUT_DIR/root-ip6-route.after.txt" || \
     ! cmp -s "$OUTPUT_DIR/root-links.before.txt" "$OUTPUT_DIR/root-links.after.txt" || \
     ! cmp -s "$OUTPUT_DIR/root-nft.before.sha256" "$OUTPUT_DIR/root-nft.after.sha256"; then
    echo "test-lab-overlay: root namespace state changed during run" >&2
    status=1
  fi

  ip netns list | awk -v prefix="$RUN_TAG-" 'index($1, prefix) == 1 {print}' > "$OUTPUT_DIR/namespaces.remaining.txt"
  if [[ -s "$OUTPUT_DIR/namespaces.remaining.txt" ]]; then
    echo "test-lab-overlay: zhlab namespaces remain after cleanup" >&2
    status=1
  fi

  {
    echo "run_id=$RUN_ID"
    created=$(IFS=,; echo "${NAMESPACES[*]}")
    echo "namespaces_created=$created"
    echo "namespaces_remaining=$(tr '\n' ',' < "$OUTPUT_DIR/namespaces.remaining.txt")"
    echo "root_ipv4_routes_unchanged=$(cmp -s "$OUTPUT_DIR/root-ip4-route.before.txt" "$OUTPUT_DIR/root-ip4-route.after.txt" && echo true || echo false)"
    echo "root_ipv6_routes_unchanged=$(cmp -s "$OUTPUT_DIR/root-ip6-route.before.txt" "$OUTPUT_DIR/root-ip6-route.after.txt" && echo true || echo false)"
    echo "root_links_unchanged=$(cmp -s "$OUTPUT_DIR/root-links.before.txt" "$OUTPUT_DIR/root-links.after.txt" && echo true || echo false)"
    echo "root_nft_unchanged=$(cmp -s "$OUTPUT_DIR/root-nft.before.sha256" "$OUTPUT_DIR/root-nft.after.sha256" && echo true || echo false)"
  } > "$OUTPUT_DIR/run-summary.txt"

  if [[ $status -ne 0 ]]; then
    echo "test-lab-overlay: run $RUN_ID failed; scoped cleanup attempted (evidence: $OUTPUT_DIR)" >&2
  else
    echo "test-lab-overlay: run $RUN_ID cleaned up (evidence: $OUTPUT_DIR)"
  fi
  return "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

interrupt_at() {
  local stage=$1
  if [[ "$INTERRUPT_AT" == "$stage" ]]; then
    echo "interrupt_at=$stage"
    kill -TERM "$$"
    lab_die "TERM did not stop the runner at $stage"
  fi
}

new_namespace() {
  local namespace=$1
  [[ "$namespace" == zhlab-* ]] || lab_die "namespace is not zhlab-scoped: $namespace"
  if lab_ns_exists "$namespace"; then
    lab_die "namespace already exists: $namespace"
  fi
  ip netns add "$namespace"
  NAMESPACES+=("$namespace")
  lab_ns_exec "$namespace" ip link set lo up
}

# All veth names stay <= 14 bytes (IFNAMSIZ limit is 15 bytes + NUL).
new_veth_pair() {
  local left=$1 right=$2 left_ns=$3 right_ns=$4
  [[ "$left" == zhlab-* && "$right" == zhlab-* ]] || lab_die "veth names must be zhlab-scoped"
  (( ${#left} <= 15 && ${#right} <= 15 )) || lab_die "veth name exceeds 15 bytes: $left / $right"
  lab_ns_exec "$left_ns" ip link add "$left" type veth peer name "$right" netns "$right_ns"
  lab_ns_exec "$left_ns" ip link set "$left" up
  lab_ns_exec "$right_ns" ip link set "$right" up
}

setup_nat_router() {
  local label=$1 nat_ns=$2 in_if=$3 ext_if=$4 in_net=$5 ext_ip=$6
  local table="zhlab-${RUN_ID}-${label}"
  lab_ns_exec "$nat_ns" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null
  # Port-restricted NAT fixture: outbound SNAT only, zero inbound port forwarding (AC-06).
  lab_ns_exec "$nat_ns" nft -f - <<EOF
table ip ${table} {
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    oifname "${ext_if}" ip saddr ${in_net} snat to ${ext_ip}
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    iifname "${in_if}" oifname "${ext_if}" ip saddr ${in_net} meta l4proto { tcp, udp } accept
    ct state established,related accept
    counter drop
  }
}
EOF
  lab_ns_exec "$nat_ns" nft list table ip "$table" > "$OUTPUT_DIR/nft-${label}.txt"
}

new_namespace "$SVC_NS"
new_namespace "$NAT_A_NS"
new_namespace "$MEMBER_A_NS"
new_namespace "$REACHABLE_B_NS"
new_namespace "$NAT_C_NS"
new_namespace "$MEMBER_C_NS"
interrupt_at after-namespaces

lab_ns_exec "$SVC_NS" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null

# Link 1: member-a (10.77.10.2/24) <-> nat-a (10.77.10.1/24 | 198.18.10.2/24) <-> svc (198.18.10.1/24)
IF_MA="zhlab-a1-$SHORT_ID"
IF_NA_IN="zhlab-n1-$SHORT_ID"
IF_NA_EXT="zhlab-e1-$SHORT_ID"
IF_SVC_A="zhlab-s1-$SHORT_ID"
new_veth_pair "$IF_MA" "$IF_NA_IN" "$MEMBER_A_NS" "$NAT_A_NS"
new_veth_pair "$IF_NA_EXT" "$IF_SVC_A" "$NAT_A_NS" "$SVC_NS"
lab_ns_exec "$MEMBER_A_NS" ip addr add 10.77.10.2/24 dev "$IF_MA"
lab_ns_exec "$MEMBER_A_NS" ip route add default via 10.77.10.1 dev "$IF_MA"
lab_ns_exec "$NAT_A_NS" ip addr add 10.77.10.1/24 dev "$IF_NA_IN"
lab_ns_exec "$NAT_A_NS" ip addr add 198.18.10.2/24 dev "$IF_NA_EXT"
lab_ns_exec "$NAT_A_NS" ip route add default via 198.18.10.1 dev "$IF_NA_EXT"
lab_ns_exec "$SVC_NS" ip addr add 198.18.10.1/24 dev "$IF_SVC_A"

# Link 2: reachable-b (198.18.11.2/24) <-> svc (198.18.11.1/24)
IF_RB="zhlab-b1-$SHORT_ID"
IF_SVC_B="zhlab-s2-$SHORT_ID"
new_veth_pair "$IF_RB" "$IF_SVC_B" "$REACHABLE_B_NS" "$SVC_NS"
lab_ns_exec "$REACHABLE_B_NS" ip addr add 198.18.11.2/24 dev "$IF_RB"
lab_ns_exec "$REACHABLE_B_NS" ip route add default via 198.18.11.1 dev "$IF_RB"
lab_ns_exec "$SVC_NS" ip addr add 198.18.11.1/24 dev "$IF_SVC_B"

# Link 3: member-c (10.77.12.2/24) <-> nat-c (10.77.12.1/24 | 198.18.12.2/24) <-> svc (198.18.12.1/24)
IF_MC="zhlab-c1-$SHORT_ID"
IF_NC_IN="zhlab-n2-$SHORT_ID"
IF_NC_EXT="zhlab-e2-$SHORT_ID"
IF_SVC_C="zhlab-s3-$SHORT_ID"
new_veth_pair "$IF_MC" "$IF_NC_IN" "$MEMBER_C_NS" "$NAT_C_NS"
new_veth_pair "$IF_NC_EXT" "$IF_SVC_C" "$NAT_C_NS" "$SVC_NS"
lab_ns_exec "$MEMBER_C_NS" ip addr add 10.77.12.2/24 dev "$IF_MC"
lab_ns_exec "$MEMBER_C_NS" ip route add default via 10.77.12.1 dev "$IF_MC"
lab_ns_exec "$NAT_C_NS" ip addr add 10.77.12.1/24 dev "$IF_NC_IN"
lab_ns_exec "$NAT_C_NS" ip addr add 198.18.12.2/24 dev "$IF_NC_EXT"
lab_ns_exec "$NAT_C_NS" ip route add default via 198.18.12.1 dev "$IF_NC_EXT"
lab_ns_exec "$SVC_NS" ip addr add 198.18.12.1/24 dev "$IF_SVC_C"

setup_nat_router "nat-a" "$NAT_A_NS" "$IF_NA_IN" "$IF_NA_EXT" "10.77.10.0/24" "198.18.10.2"
setup_nat_router "nat-c" "$NAT_C_NS" "$IF_NC_IN" "$IF_NC_EXT" "10.77.12.0/24" "198.18.12.2"
interrupt_at after-nftables

ip netns list | awk -v prefix="$RUN_TAG-" 'index($1, prefix) == 1 {print}' > "$OUTPUT_DIR/namespaces.txt"
{
  printf 'role\tnamespace\taddress\n'
  printf 'svc\t%s\t198.18.10.1/24,198.18.11.1/24,198.18.12.1/24\n' "$SVC_NS"
  printf 'nat-a\t%s\t10.77.10.1/24,198.18.10.2/24\n' "$NAT_A_NS"
  printf 'member-a\t%s\t10.77.10.2/24\n' "$MEMBER_A_NS"
  printf 'reachable-b\t%s\t198.18.11.2/24\n' "$REACHABLE_B_NS"
  printf 'nat-c\t%s\t10.77.12.1/24,198.18.12.2/24\n' "$NAT_C_NS"
  printf 'member-c\t%s\t10.77.12.2/24\n' "$MEMBER_C_NS"
} > "$OUTPUT_DIR/topology.tsv"
{
  echo "run_id=$RUN_ID"
  echo "kernel=$(uname -sr)"
  echo "nft=$(nft --version 2>&1)"
  echo "synthetic_only=true"
  echo "relay_deployed=false"
} > "$OUTPUT_DIR/manifest.txt"
cat > "$OUTPUT_DIR/artifacts.txt" <<'EOF'
All artifacts are synthetic lab output generated from reserved benchmark/test addresses.
No real keys, pre-auth secrets, or user payloads are present.
EOF
interrupt_at after-topology

# Build current binaries and execute P1-13 scenarios S1-S8 as far as current
# command interfaces allow. Where zedhubd cannot start the overlay yet, fail
# explicitly after scoped cleanup.
BIN_DIR="$OUTPUT_DIR/bin"
FIXTURE_DIR="$OUTPUT_DIR/fixtures"
CTRL_DB_DIR="$OUTPUT_DIR/controller-db"
AGENT_A_DIR="$OUTPUT_DIR/agent-a"
AGENT_B_DIR="$OUTPUT_DIR/agent-b"
AGENT_C_DIR="$OUTPUT_DIR/agent-c"
mkdir -m 700 -p -- "$BIN_DIR" "$CTRL_DB_DIR" "$AGENT_A_DIR" "$AGENT_B_DIR" "$AGENT_C_DIR"
mkdir -m 700 -- "$FIXTURE_DIR"
FIXTURE_DIR_OWNED=1

go build -trimpath -o "$BIN_DIR/zedhub-controller" ./cmd/zedhub-controller
go build -trimpath -o "$BIN_DIR/zedhubd" ./cmd/zedhubd
go build -trimpath -o "$BIN_DIR/zedhub" ./cmd/zedhub
go build -trimpath -o "$BIN_DIR/labtls" ./test/lab/overlay/cmd/labtls

"$BIN_DIR/zedhub-controller" --version > "$OUTPUT_DIR/versions.txt"
"$BIN_DIR/zedhubd" --version >> "$OUTPUT_DIR/versions.txt"
"$BIN_DIR/zedhub" --version >> "$OUTPUT_DIR/versions.txt"

CTRL_DB_PATH="$CTRL_DB_DIR/controller.db"
PEPPER_FILE="$FIXTURE_DIR/pepper.key"
CERT_FILE="$FIXTURE_DIR/controller.crt"
KEY_FILE="$FIXTURE_DIR/controller.key"
CTRL_IP="198.18.10.1"
CTRL_PORT="443"
CTRL_ADDR="$CTRL_IP:$CTRL_PORT"
CTRL_URL="https://$CTRL_ADDR"
CTRL_ID="controller.zhlab.test"

"$BIN_DIR/labtls" -mode=pepper -out="$PEPPER_FILE"
"$BIN_DIR/labtls" -mode=tls -cert="$CERT_FILE" -key="$KEY_FILE" -ip="$CTRL_IP" -dns="$CTRL_ID"

CTRL_PID=
DAEMON_A_PID=
DAEMON_B_PID=
DAEMON_C_PID=

drop_owned_pid() {
  local target=$1 pid
  local -a kept=()
  for pid in "${OWNED_PIDS[@]}"; do
    [[ "$pid" == "$target" ]] || kept+=("$pid")
  done
  OWNED_PIDS=("${kept[@]}")
}

start_controller() {
  local prev_ready=0 ready_count=0 attempt
  if [[ -f "$OUTPUT_DIR/controller-serve.log" ]]; then
    prev_ready=$(grep -c 'zedhub-controller listening on' "$OUTPUT_DIR/controller-serve.log" || true)
  fi
  lab_ns_spawn "$SVC_NS" "$BIN_DIR/zedhub-controller" serve \
    --controller-id "$CTRL_ID" \
    --db "$CTRL_DB_PATH" \
    --pepper-file "$PEPPER_FILE" \
    --tls-cert "$CERT_FILE" \
    --tls-key "$KEY_FILE" \
    --listen "$CTRL_ADDR" \
    --source-attribution direct-tcp \
    >> "$OUTPUT_DIR/controller-serve.log" 2>&1 &
  CTRL_PID=$!
  OWNED_PIDS+=("$CTRL_PID")
  for ((attempt=0; attempt<100; attempt++)); do
    if [[ -f "$OUTPUT_DIR/controller-serve.log" ]]; then
      ready_count=$(grep -c 'zedhub-controller listening on' "$OUTPUT_DIR/controller-serve.log" || true)
      if (( ready_count > prev_ready )); then
        return 0
      fi
    fi
    kill -0 "$CTRL_PID" 2>/dev/null || lab_die "zedhub-controller serve exited before readiness (see $OUTPUT_DIR/controller-serve.log)"
    sleep 0.05
  done
  lab_die "zedhub-controller serve readiness timed out"
}

stop_controller() {
  if [[ -n "$CTRL_PID" ]]; then
    kill -TERM "$CTRL_PID" 2>/dev/null || true
    wait "$CTRL_PID" 2>/dev/null || true
    drop_owned_pid "$CTRL_PID"
    CTRL_PID=
  fi
}

stop_daemon_pid() {
  local var_name=$1 pid
  pid=${!var_name}
  if [[ -n "$pid" ]]; then
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    drop_owned_pid "$pid"
    printf -v "$var_name" ''
  fi
}

wait_for_socket() {
  local sock_path=$1 pid=$2 label=$3 attempt
  for ((attempt=0; attempt<100; attempt++)); do
    if [[ -S "$sock_path" ]]; then
      return 0
    fi
    kill -0 "$pid" 2>/dev/null || lab_die "$label zedhubd exited before opening socket $sock_path"
    sleep 0.05
  done
  lab_die "$label zedhubd socket readiness timed out: $sock_path"
}

extract_node_id() {
  local json_text=$1 pat='"nodeID":"([0-9a-f-]+)"'
  [[ $json_text =~ $pat ]] || lab_die "could not parse nodeID from zedhub JSON output"
  printf '%s\n' "${BASH_REMATCH[1]}"
}

wait_for_status_json() {
  local ns=$1 sock_path=$2 out_file=$3 check_mode=$4 needle=$5 label=$6
  local attempt rc status_json
  for ((attempt=0; attempt<75; attempt++)); do
    set +e
    status_json=$(lab_ns_exec "$ns" "$BIN_DIR/zedhub" status --socket "$sock_path" --json 2>&1)
    rc=$?
    set -e
    printf '%s\n' "$status_json" > "$out_file"
    if [[ "$check_mode" == "present" && $rc -eq 0 ]]; then
      if grep -Fq "$needle" "$out_file"; then
        return 0
      fi
    elif [[ "$check_mode" == "absent" && $rc -eq 0 ]]; then
      if ! grep -Fq "$needle" "$out_file"; then
        return 0
      fi
    elif [[ "$check_mode" == "disabled" && $rc -eq 5 ]]; then
      if grep -Fq "$needle" "$out_file"; then
        return 0
      fi
    fi
    sleep 0.2
  done
  lab_die "$label: timed out waiting for status ($check_mode: $needle)"
}

probe_controller_surfaces() {
  local ns=$1 label=$2
  lab_ns_exec "$ns" "$BIN_DIR/labtls" -mode=probe -ca="$CERT_FILE" \
    -url="$CTRL_URL/healthz" -server-name="$CTRL_ID" -expect-status=200 \
    > "$OUTPUT_DIR/probe-healthz-$label.log" 2>&1 || \
    lab_die "$label: /healthz TLS 1.3 probe failed"
  lab_ns_exec "$ns" "$BIN_DIR/labtls" -mode=probe -ca="$CERT_FILE" \
    -url="$CTRL_URL/api/v1/networks" -server-name="$CTRL_ID" -expect-status=0 \
    > "$OUTPUT_DIR/probe-apiv1-$label.log" 2>&1 || \
    lab_die "$label: /api/v1/networks did not fail closed (ADR-035)"
}

issue_preauth_key() {
  local network=$1 out_key_file=$2 label=$3 line cred_id net_id exp_at raw_key old_umask
  old_umask=$(umask)
  umask 0077
  if ! line=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin preauth-key create \
      --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --network "$network"); then
    umask "$old_umask"
    lab_die "preauth-key create failed for $label"
  fi
  cred_id=${line#*credential_id=}; cred_id=${cred_id%% *}
  net_id=${line#*network_id=}; net_id=${net_id%% *}
  exp_at=${line#*expires_at=}; exp_at=${exp_at%% *}
  raw_key=${line#*key=}; raw_key=${raw_key%% *}
  if [[ "$raw_key" != zhpa_* ]]; then
    umask "$old_umask"
    lab_die "unexpected preauth-key format for $label"
  fi
  printf '%s\n' "$raw_key" > "$out_key_file"
  chmod 0600 "$out_key_file"
  umask "$old_umask"
  printf 'label=%s credential_id=%s network_id=%s expires_at=%s\n' \
    "$label" "$cred_id" "$net_id" "$exp_at" >> "$OUTPUT_DIR/preauth-metadata.log"
}

write_agent_config() {
  local cfg_path=$1 state_dir=$2 listen_port=$3 interface_name=$4
  mkdir -m 0700 -p -- "$state_dir"
  cat > "$cfg_path" <<EOF
{"controllerURL":"$CTRL_URL","controllerID":"$CTRL_ID","caFile":"$CERT_FILE","stateDir":"$state_dir","listenPort":$listen_port,"interfaceName":"$interface_name"}
EOF
  chmod 0600 "$cfg_path"
}

SOCK_A="$AGENT_A_DIR/agent.sock"
SOCK_B="$AGENT_B_DIR/agent.sock"
SOCK_C="$AGENT_C_DIR/agent.sock"
CFG_A="$AGENT_A_DIR/agent.json"
CFG_B="$AGENT_B_DIR/agent.json"
CFG_C="$AGENT_C_DIR/agent.json"
KEY_A_FILE="$FIXTURE_DIR/k_a.key"
KEY_B_FILE="$FIXTURE_DIR/k_b.key"
KEY_C_FILE="$FIXTURE_DIR/k_c.key"

NETWORK_ID=
NETWORK_2_ID=
NODE_A_ID=
NODE_B_ID=
NODE_C_ID=
S1_DAEMON_BLOCKED=0

run_s1_enroll() {
  local old_umask up_out up_status daemon_status rc bad_out node_list_out
  local status_a status_b status_c
  local network_pattern='^id=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}) '
  old_umask=$(umask)
  umask 0077
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin bootstrap \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" > "$OUTPUT_DIR/admin-bootstrap.log"

  # AB-01: repeat bootstrap and unsupported P1 flags must fail closed.
  set +e
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin bootstrap \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" > "$OUTPUT_DIR/admin-bootstrap-repeat.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 4 ]] || lab_die "repeat admin bootstrap expected exit 4, got $rc"

  set +e
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin network create \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" \
    --name bad-approval --ipv4-prefix 100.64.30.0/24 --require-approval \
    > "$OUTPUT_DIR/admin-approval-rejected.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 2 ]] || lab_die "require-approval in P1 expected exit 2, got $rc"

  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin network create \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" \
    --name net1 --ipv4-prefix 100.64.10.0/24 > "$OUTPUT_DIR/admin-net1.log"
  # ADR-107 requires the canonical network UUID, not the admin CLI's name alias.
  [[ $(< "$OUTPUT_DIR/admin-net1.log") =~ $network_pattern ]] || lab_die "could not parse canonical network UUID from admin output"
  NETWORK_ID=${BASH_REMATCH[1]}
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin network create \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" \
    --name net2 --ipv4-prefix 100.64.20.0/24 > "$OUTPUT_DIR/admin-net2.log"
  [[ $(< "$OUTPUT_DIR/admin-net2.log") =~ $network_pattern ]] || lab_die "could not parse canonical net2 UUID from admin output"
  NETWORK_2_ID=${BASH_REMATCH[1]}

  set +e
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin preauth-key create \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --network net1 --tags role:edge \
    > "$OUTPUT_DIR/admin-tags-rejected.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 2 ]] || lab_die "preauth-key tags in P1 expected exit 2, got $rc"

  issue_preauth_key net1 "$KEY_A_FILE" "node-a"
  issue_preauth_key net1 "$KEY_B_FILE" "node-b"
  issue_preauth_key net1 "$KEY_C_FILE" "node-c"

  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin preauth-key list \
    --db "$CTRL_DB_PATH" --network net1 > "$OUTPUT_DIR/admin-preauth-list.log"
  umask "$old_umask"
  ! grep -q 'zhpa_' "$OUTPUT_DIR/admin-preauth-list.log" || lab_die "preauth-key list exposed raw key"

  # ADR-104 keeps tunnel devices inside the shared lab's zhlab- naming boundary.
  write_agent_config "$CFG_A" "$AGENT_A_DIR/state" 51820 zhlab-wga
  write_agent_config "$CFG_B" "$AGENT_B_DIR/state" 51820 zhlab-wgb
  write_agent_config "$CFG_C" "$AGENT_C_DIR/state" 51820 zhlab-wgc
  echo "overlay_s1_admin_setup=passed" >> "$OUTPUT_DIR/result.txt"

  # AB-21 / P1-12: raw secret flag and P2 netcheck must fail closed with exit 2.
  set +e
  bad_out=$(lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" up \
    --socket "$SOCK_A" --network "$NETWORK_ID" --preauth-key SYNTHETIC_SECRET_RAW_FLAG 2>&1)
  rc=$?
  set -e
  printf '%s\n' "$bad_out" > "$OUTPUT_DIR/cli-raw-flag-rejected.log"
  [[ $rc -eq 2 ]] || lab_die "expected exit 2 from raw --preauth-key flag, got $rc"
  ! grep -Fq 'SYNTHETIC_SECRET_RAW_FLAG' "$OUTPUT_DIR/cli-raw-flag-rejected.log" || \
    lab_die "zedhub up echoed raw secret flag sentinel"

  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" netcheck --socket "$SOCK_A" \
    > "$OUTPUT_DIR/cli-netcheck-p1.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 2 ]] || lab_die "expected exit 2 from zedhub netcheck in P1, got $rc"

  # Verify CLI fails closed without leaking the pre-auth key while zedhubd is absent (AB-21).
  set +e
  up_out=$(lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" up \
    --socket "$SOCK_A" --controller "$CTRL_URL" --network "$NETWORK_ID" --preauth-key-file "$KEY_A_FILE" 2>&1)
  up_status=$?
  set -e
  printf '%s\n' "$up_out" > "$OUTPUT_DIR/cli-absent-daemon.log"
  [[ $up_status -eq 4 ]] || lab_die "expected exit 4 from zedhub up without zedhubd, got $up_status"
  ! grep -q 'zhpa_' "$OUTPUT_DIR/cli-absent-daemon.log" || lab_die "zedhub up leaked preauth key"
  echo "overlay_s1_cli_absent_daemon=passed" >> "$OUTPUT_DIR/result.txt"

  # Current zedhubd exposes only help/version. Check its CLI before recording
  # the explicit startup stub as the S1 blocker.
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhubd" --help > "$OUTPUT_DIR/zedhubd-help.log"
  grep -Fq 'Usage: zedhubd [--version|-version|--help]' "$OUTPUT_DIR/zedhubd-help.log" || \
    lab_die "unexpected zedhubd CLI; review S1 startup arguments"

  lab_ns_spawn "$MEMBER_A_NS" "$BIN_DIR/zedhubd" \
    > "$OUTPUT_DIR/zedhubd-a.log" 2>&1 &
  DAEMON_A_PID=$!
  OWNED_PIDS+=("$DAEMON_A_PID")
  local daemon_attempt
  for ((daemon_attempt=0; daemon_attempt<100; daemon_attempt++)); do
    kill -0 "$DAEMON_A_PID" 2>/dev/null && sleep 0.05 || break
  done
  if ! kill -0 "$DAEMON_A_PID" 2>/dev/null; then
    set +e
    wait "$DAEMON_A_PID"
    daemon_status=$?
    set -e
    [[ $daemon_status -eq 1 ]] || lab_die "zedhubd exited unexpectedly with status $daemon_status"
    grep -Fq 'zedhubd: daemon startup unavailable: identity configuration and node-key handoff are incomplete' \
      "$OUTPUT_DIR/zedhubd-a.log" || lab_die "zedhubd did not report the expected startup blocker"
    drop_owned_pid "$DAEMON_A_PID"
    DAEMON_A_PID=
    echo "overlay_s1_daemon=blocked (exit=$daemon_status)" >> "$OUTPUT_DIR/result.txt"
    S1_DAEMON_BLOCKED=1
    return 0
  fi

  wait_for_socket "$SOCK_A" "$DAEMON_A_PID" "member-a"
  lab_ns_spawn "$REACHABLE_B_NS" "$BIN_DIR/zedhubd" --config "$CFG_B" --socket "$SOCK_B" \
    > "$OUTPUT_DIR/zedhubd-b.log" 2>&1 &
  DAEMON_B_PID=$!
  OWNED_PIDS+=("$DAEMON_B_PID")
  wait_for_socket "$SOCK_B" "$DAEMON_B_PID" "reachable-b"

  lab_ns_spawn "$MEMBER_C_NS" "$BIN_DIR/zedhubd" --config "$CFG_C" --socket "$SOCK_C" \
    > "$OUTPUT_DIR/zedhubd-c.log" 2>&1 &
  DAEMON_C_PID=$!
  OWNED_PIDS+=("$DAEMON_C_PID")
  wait_for_socket "$SOCK_C" "$DAEMON_C_PID" "member-c"

  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" up \
    --socket "$SOCK_A" --controller "$CTRL_URL" --network "$NETWORK_ID" --preauth-key-file "$KEY_A_FILE" --json \
    > "$OUTPUT_DIR/s1-up-a.json"
  ! grep -q 'zhpa_' "$OUTPUT_DIR/s1-up-a.json" || lab_die "S1 zedhub up A leaked preauth key"
  grep -Fq '"state":"connected"' "$OUTPUT_DIR/s1-up-a.json" || lab_die "S1 zedhub up A did not report connected state (ADR-110)"

  # ADR-107: after enrollment, supplying a different --network must fail closed.
  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" up \
    --socket "$SOCK_A" --network "$NETWORK_2_ID" \
    > "$OUTPUT_DIR/s1-up-a-wrong-network.log" 2>&1
  rc=$?
  set -e
  [[ $rc -ne 0 ]] || lab_die "S1 zedhub up A with different --network unexpectedly succeeded (ADR-107)"

  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/zedhub" up \
    --socket "$SOCK_B" --controller "$CTRL_URL" --network "$NETWORK_ID" --preauth-key-file "$KEY_B_FILE" --json \
    > "$OUTPUT_DIR/s1-up-b.json"
  ! grep -q 'zhpa_' "$OUTPUT_DIR/s1-up-b.json" || lab_die "S1 zedhub up B leaked preauth key"

  lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" up \
    --socket "$SOCK_C" --controller "$CTRL_URL" --network "$NETWORK_ID" --preauth-key-file "$KEY_C_FILE" --json \
    > "$OUTPUT_DIR/s1-up-c.json"
  ! grep -q 'zhpa_' "$OUTPUT_DIR/s1-up-c.json" || lab_die "S1 zedhub up C leaked preauth key"

  status_a=$(lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_A" --json)
  status_b=$(lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_B" --json)
  status_c=$(lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_C" --json)
  printf '%s\n' "$status_a" > "$OUTPUT_DIR/s1-status-a.json"
  printf '%s\n' "$status_b" > "$OUTPUT_DIR/s1-status-b.json"
  printf '%s\n' "$status_c" > "$OUTPUT_DIR/s1-status-c.json"
  NODE_A_ID=$(extract_node_id "$status_a")
  NODE_B_ID=$(extract_node_id "$status_b")
  NODE_C_ID=$(extract_node_id "$status_c")

  node_list_out=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node list \
    --db "$CTRL_DB_PATH" --network net1)
  printf '%s\n' "$node_list_out" > "$OUTPUT_DIR/s1-node-list.log"
  grep -Fq "id=$NODE_A_ID " "$OUTPUT_DIR/s1-node-list.log" || lab_die "S1 Node A missing from admin node list"
  grep -Fq "id=$NODE_B_ID " "$OUTPUT_DIR/s1-node-list.log" || lab_die "S1 Node B missing from admin node list"
  grep -Fq "id=$NODE_C_ID " "$OUTPUT_DIR/s1-node-list.log" || lab_die "S1 Node C missing from admin node list"

  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node set-endpoint "$NODE_B_ID" \
    --db "$CTRL_DB_PATH" --network net1 --endpoint 198.18.11.2:51820 \
    > "$OUTPUT_DIR/s1-set-endpoint-b.log"
  echo "overlay_s1_enroll=passed" >> "$OUTPUT_DIR/result.txt"
  return 0
}

run_s2_netmap_visibility() {
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_A_ID" --dest "$NODE_B_ID" \
    > "$OUTPUT_DIR/s2-grant-create.log"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant list \
    --db "$CTRL_DB_PATH" --network net1 > "$OUTPUT_DIR/s2-grant-list.log"

  # Wait past the ADR-070 1s outbox poll interval for A and B to install reciprocal views.
  wait_for_status_json "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s2-status-a.json" present "\"nodeID\":\"$NODE_B_ID\"" "S2 A sees B"
  grep -Fq '"gateOpen":true' "$OUTPUT_DIR/s2-status-a.json" || lab_die "S2 Node A gate did not open"
  ! grep -Fq "$NODE_C_ID" "$OUTPUT_DIR/s2-status-a.json" || lab_die "S2 Node A leaked ungranted Node C (AB-12)"

  wait_for_status_json "$REACHABLE_B_NS" "$SOCK_B" "$OUTPUT_DIR/s2-status-b.json" present "\"nodeID\":\"$NODE_A_ID\"" "S2 B sees A"
  grep -Fq '"gateOpen":true' "$OUTPUT_DIR/s2-status-b.json" || lab_die "S2 Node B gate did not open"
  ! grep -Fq "$NODE_C_ID" "$OUTPUT_DIR/s2-status-b.json" || lab_die "S2 Node B leaked ungranted Node C (AB-12)"

  lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_C" --json > "$OUTPUT_DIR/s2-status-c.json"
  grep -Fq '"peers":[]' "$OUTPUT_DIR/s2-status-c.json" || lab_die "S2 Node C peers list is not empty (AB-12)"
  ! grep -Fq "$NODE_A_ID" "$OUTPUT_DIR/s2-status-c.json" || lab_die "S2 Node C leaked Node A (AB-12)"
  ! grep -Fq "$NODE_B_ID" "$OUTPUT_DIR/s2-status-c.json" || lab_die "S2 Node C leaked Node B (AB-12)"
  echo "overlay_s2_netmap_visibility=passed" >> "$OUTPUT_DIR/result.txt"
}

run_s3_ping_allowed() {
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 4 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s3-ping-a-to-b-v4.log"
  grep -Fq '4 probes transmitted, 4 replies matched' "$OUTPUT_DIR/s3-ping-a-to-b-v4.log" || \
    lab_die "S3 IPv4 ping A->B did not match 4/4 replies"
  grep -Fq 'via direct WireGuard' "$OUTPUT_DIR/s3-ping-a-to-b-v4.log" || \
    lab_die "S3 IPv4 ping A->B did not report direct WireGuard"

  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv6 --count 4 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s3-ping-a-to-b-v6.log"
  grep -Fq '4 probes transmitted, 4 replies matched' "$OUTPUT_DIR/s3-ping-a-to-b-v6.log" || \
    lab_die "S3 IPv6 ping A->B did not match 4/4 replies"
  grep -Fq 'via direct WireGuard' "$OUTPUT_DIR/s3-ping-a-to-b-v6.log" || \
    lab_die "S3 IPv6 ping A->B did not report direct WireGuard"
  echo "overlay_s3_ping_allowed=passed" >> "$OUTPUT_DIR/result.txt"
}

run_s4_ping_denied() {
  local rc
  set +e
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_B" --ipv4 --count 2 "$NODE_A_ID" \
    > "$OUTPUT_DIR/s4-reverse-b-to-a-v4.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 6 ]] || lab_die "S4 reverse IPv4 ping B->A expected exit 6, got $rc"

  set +e
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_B" --ipv6 --count 2 "$NODE_A_ID" \
    > "$OUTPUT_DIR/s4-reverse-b-to-a-v6.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 6 ]] || lab_die "S4 reverse IPv6 ping B->A expected exit 6, got $rc"

  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 2 "$NODE_C_ID" \
    > "$OUTPUT_DIR/s4-ungranted-a-to-c.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 6 ]] || lab_die "S4 ungranted ping A->C expected exit 6, got $rc"

  set +e
  lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_C" --ipv4 --count 2 "$NODE_A_ID" \
    > "$OUTPUT_DIR/s4-ungranted-c-to-a.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 6 ]] || lab_die "S4 ungranted ping C->A expected exit 6, got $rc"
  echo "overlay_s4_ping_denied=passed" >> "$OUTPUT_DIR/result.txt"
}

run_s6_controller_restart() {
  stop_controller
  wait_for_status_json "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s6-status-offline.json" present '"state":"offline-lease"' "S6 offline-lease"
  grep -Fq '"controllerConnected":false' "$OUTPUT_DIR/s6-status-offline.json" || \
    lab_die "S6 offline status still reports controllerConnected=true"
  grep -Fq '"gateOpen":true' "$OUTPUT_DIR/s6-status-offline.json" || \
    lab_die "S6 offline lease unexpectedly closed gate"

  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 2 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s6-ping-offline-lease.log"
  grep -Fq '2 probes transmitted, 2 replies matched' "$OUTPUT_DIR/s6-ping-offline-lease.log" || \
    lab_die "S6 offline-lease ping A->B did not match 2/2 replies (AC-07)"

  start_controller
  probe_controller_surfaces "$MEMBER_A_NS" "s6-restart"
  wait_for_status_json "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s6-status-reconnected.json" present '"state":"connected"' "S6 reconnected"
  grep -Fq '"controllerConnected":true' "$OUTPUT_DIR/s6-status-reconnected.json" || \
    lab_die "S6 reconnected status reports controllerConnected=false"
  grep -Fq '"gateOpen":true' "$OUTPUT_DIR/s6-status-reconnected.json" || \
    lab_die "S6 reconnected status reports gateOpen=false"

  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 2 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s6-ping-reconnected.log"
  grep -Fq '2 probes transmitted, 2 replies matched' "$OUTPUT_DIR/s6-ping-reconnected.log" || \
    lab_die "S6 post-restart ping A->B did not match 2/2 replies"
  echo "overlay_s6_controller_restart=passed" >> "$OUTPUT_DIR/result.txt"
}

run_s5_revocation() {
  local rc
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant revoke \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_A_ID" --dest "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-grant-revoke.log"
  wait_for_status_json "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s5-status-a-revoked.json" absent "\"nodeID\":\"$NODE_B_ID\"" "S5 A drops B on grant revoke"

  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 2 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-ping-after-revoke.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 6 ]] || lab_die "S5 ping after grant revoke expected exit 6, got $rc"

  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_A_ID" --dest "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-regrant.log"
  wait_for_status_json "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s5-status-a-regranted.json" present "\"nodeID\":\"$NODE_B_ID\"" "S5 A re-admits B"
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 2 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-ping-after-regrant.log"
  grep -Fq '2 probes transmitted, 2 replies matched' "$OUTPUT_DIR/s5-ping-after-regrant.log" || \
    lab_die "S5 ping after re-grant did not match 2/2 replies"

  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node disable "$NODE_B_ID" \
    --db "$CTRL_DB_PATH" --network net1 > "$OUTPUT_DIR/s5-node-disable.log"
  wait_for_status_json "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s5-status-a-disabled-b.json" absent "\"nodeID\":\"$NODE_B_ID\"" "S5 A drops disabled B"
  wait_for_status_json "$REACHABLE_B_NS" "$SOCK_B" "$OUTPUT_DIR/s5-status-b-disabled.json" disabled '"state":"disabled"' "S5 B reports disabled"

  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 2 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-ping-after-disable.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 6 ]] || lab_die "S5 ping after node disable expected exit 6, got $rc"

  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node remove "$NODE_B_ID" \
    --db "$CTRL_DB_PATH" --network net1 > "$OUTPUT_DIR/s5-node-remove.log"
  grep -Fq 'state=removed' "$OUTPUT_DIR/s5-node-remove.log" || \
    lab_die "S5 node remove did not report state=removed"
  echo "overlay_s5_revocation=passed" >> "$OUTPUT_DIR/result.txt"
}

run_s7_lease_expiry_and_skew() {
  # Boundary requires controlled monotonic/wall clock hooks across 24h offline lease and not_after - 5m (ADR-045).
  echo "overlay_s7_requires_daemon_clock_harness=pending" >> "$OUTPUT_DIR/result.txt"
}

run_s8_teardown() {
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" down --socket "$SOCK_A" > "$OUTPUT_DIR/s8-down-a.log"
  grep -Fq 'Overlay is down' "$OUTPUT_DIR/s8-down-a.log" || lab_die "S8 zedhub down A did not confirm overlay down"
  # ADR-109: down removes only the overlay; zedhubd and its local socket stay alive.
  [[ -S "$SOCK_A" ]] || lab_die "S8 zedhub down A removed local socket (ADR-109)"
  wait_for_status_json "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s8-status-a-down.json" present '"state":"down"' "S8 A reports down after zedhub down"
  grep -Fq '"gateOpen":false' "$OUTPUT_DIR/s8-status-a-down.json" || lab_die "S8 Node A gateOpen remained true after down"
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/zedhub" down --socket "$SOCK_B" > "$OUTPUT_DIR/s8-down-b.log"
  lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" down --socket "$SOCK_C" > "$OUTPUT_DIR/s8-down-c.log"
  stop_daemon_pid DAEMON_A_PID
  stop_daemon_pid DAEMON_B_PID
  stop_daemon_pid DAEMON_C_PID
  stop_controller
  echo "overlay_s8_teardown=passed" >> "$OUTPUT_DIR/result.txt"
}

: > "$OUTPUT_DIR/result.txt"
start_controller
probe_controller_surfaces "$MEMBER_A_NS" "member-a"
probe_controller_surfaces "$REACHABLE_B_NS" "reachable-b"
probe_controller_surfaces "$MEMBER_C_NS" "member-c"
lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/labtls" -mode=probe-tls12-fail -ca="$CERT_FILE" \
  -url="$CTRL_URL/healthz" -server-name="$CTRL_ID" > "$OUTPUT_DIR/probe-tls12-fail.log" 2>&1 || \
  lab_die "TLS 1.2 downgrade was not rejected (AB-10)"
echo "overlay_controller_serve=passed" >> "$OUTPUT_DIR/result.txt"

run_s1_enroll
if [[ "$S1_DAEMON_BLOCKED" == 1 ]]; then
  stop_controller
  echo "overlay_status=daemon scenario blocked at S1: zedhubd cannot start overlay yet" >> "$OUTPUT_DIR/result.txt"
  echo "test-lab-overlay: daemon scenario blocked at S1 (zedhubd cannot start overlay yet)" >&2
  exit 1
fi

run_s2_netmap_visibility
run_s3_ping_allowed
run_s4_ping_denied
# S6 and S7 run while A->B is active, before S5 permanently disables Node B.
run_s6_controller_restart
run_s7_lease_expiry_and_skew
run_s5_revocation
run_s8_teardown
lab_die "P1-13 incomplete: packet injection, continuous restart traffic and S7 clock/lease assertions remain pending"
