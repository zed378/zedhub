#!/usr/bin/env bash
# P1-13 Phase 1 overlay lab harness scaffold.
# Implements preflight, zhlab- topology, NAT boundaries, and scoped cleanup.
# Daemon scenarios (S1-S8) are not wired yet and fail explicitly.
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
lab_require_commands ip nft go sha256sum cmp awk grep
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
SECRETS_DIR="$OUTPUT_DIR/secrets"
CTRL_DB_DIR="$OUTPUT_DIR/controller-db"
AGENT_A_DIR="$OUTPUT_DIR/agent-a"
AGENT_B_DIR="$OUTPUT_DIR/agent-b"
AGENT_C_DIR="$OUTPUT_DIR/agent-c"
mkdir -m 700 -p -- "$BIN_DIR" "$SECRETS_DIR" "$CTRL_DB_DIR" "$AGENT_A_DIR" "$AGENT_B_DIR" "$AGENT_C_DIR"

go build -trimpath -o "$BIN_DIR/zedhub-controller" ./cmd/zedhub-controller
go build -trimpath -o "$BIN_DIR/zedhubd" ./cmd/zedhubd
go build -trimpath -o "$BIN_DIR/zedhub" ./cmd/zedhub
go build -trimpath -o "$BIN_DIR/labtls" ./test/lab/overlay/cmd/labtls

"$BIN_DIR/zedhub-controller" --version > "$OUTPUT_DIR/versions.txt"
"$BIN_DIR/zedhubd" --version >> "$OUTPUT_DIR/versions.txt"
"$BIN_DIR/zedhub" --version >> "$OUTPUT_DIR/versions.txt"

CTRL_DB_PATH="$CTRL_DB_DIR/controller.db"
PEPPER_FILE="$SECRETS_DIR/pepper.key"
CERT_FILE="$SECRETS_DIR/controller.crt"
KEY_FILE="$SECRETS_DIR/controller.key"
CTRL_IP="198.18.10.1"
CTRL_PORT="443"
CTRL_ADDR="$CTRL_IP:$CTRL_PORT"
CTRL_URL="https://$CTRL_ADDR"
CTRL_ID="controller.zhlab.test"

"$BIN_DIR/labtls" -mode=pepper -out="$PEPPER_FILE"
"$BIN_DIR/labtls" -mode=tls -cert="$CERT_FILE" -key="$KEY_FILE" -ip="$CTRL_IP" -dns="$CTRL_ID"

CTRL_PID=
start_controller() {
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
  local attempt
  for ((attempt=0; attempt<100; attempt++)); do
    if grep -q 'zedhub-controller listening on' "$OUTPUT_DIR/controller-serve.log" 2>/dev/null; then
      return 0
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
    CTRL_PID=
  fi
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
  local cfg_path=$1 state_dir=$2 listen_port=$3
  mkdir -m 0700 -p -- "$state_dir"
  cat > "$cfg_path" <<EOF
{"controllerURL":"$CTRL_URL","controllerID":"$CTRL_ID","caFile":"$CERT_FILE","stateDir":"$state_dir","listenPort":$listen_port}
EOF
  chmod 0600 "$cfg_path"
}

SOCK_A="$AGENT_A_DIR/agent.sock"
SOCK_B="$AGENT_B_DIR/agent.sock"
SOCK_C="$AGENT_C_DIR/agent.sock"
CFG_A="$AGENT_A_DIR/agent.json"
CFG_B="$AGENT_B_DIR/agent.json"
CFG_C="$AGENT_C_DIR/agent.json"
KEY_A_FILE="$SECRETS_DIR/k_a.key"
KEY_B_FILE="$SECRETS_DIR/k_b.key"
KEY_C_FILE="$SECRETS_DIR/k_c.key"

NODE_A_ID=
NODE_B_ID=
NODE_C_ID=

run_s1_enroll() {
  local old_umask up_out up_status daemon_status
  old_umask=$(umask)
  umask 0077
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin bootstrap \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" > "$OUTPUT_DIR/admin-bootstrap.log"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin network create \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" \
    --name net1 --ipv4-prefix 100.64.10.0/24 > "$OUTPUT_DIR/admin-net1.log"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin network create \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" \
    --name net2 --ipv4-prefix 100.64.20.0/24 > "$OUTPUT_DIR/admin-net2.log"

  issue_preauth_key net1 "$KEY_A_FILE" "node-a"
  issue_preauth_key net1 "$KEY_B_FILE" "node-b"
  issue_preauth_key net1 "$KEY_C_FILE" "node-c"

  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin preauth-key list \
    --db "$CTRL_DB_PATH" --network net1 > "$OUTPUT_DIR/admin-preauth-list.log"
  umask "$old_umask"
  ! grep -q 'zhpa_' "$OUTPUT_DIR/admin-preauth-list.log" || lab_die "preauth-key list exposed raw key"

  write_agent_config "$CFG_A" "$AGENT_A_DIR/state" 51820
  write_agent_config "$CFG_B" "$AGENT_B_DIR/state" 51820
  write_agent_config "$CFG_C" "$AGENT_C_DIR/state" 51820
  echo "overlay_s1_admin_setup=passed" >> "$OUTPUT_DIR/result.txt"

  # Verify CLI fails closed without leaking the pre-auth key while zedhubd is absent (AB-21).
  set +e
  up_out=$(lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" up \
    --socket "$SOCK_A" --controller "$CTRL_URL" --preauth-key-file "$KEY_A_FILE" 2>&1)
  up_status=$?
  set -e
  printf '%s\n' "$up_out" > "$OUTPUT_DIR/cli-absent-daemon.log"
  [[ $up_status -eq 4 ]] || lab_die "expected exit 4 from zedhub up without zedhubd, got $up_status"
  ! grep -q 'zhpa_' "$OUTPUT_DIR/cli-absent-daemon.log" || lab_die "zedhub up leaked preauth key"
  echo "overlay_s1_cli_absent_daemon=passed" >> "$OUTPUT_DIR/result.txt"

  # Probe zedhubd daemon startup in member-a without blocking if a future build
  # enters a long-lived serve loop; current cmd/zedhubd exits 1 immediately.
  lab_ns_spawn "$MEMBER_A_NS" "$BIN_DIR/zedhubd" --config "$CFG_A" --socket "$SOCK_A" \
    > "$OUTPUT_DIR/zedhubd-probe.log" 2>&1 &
  local daemon_pid=$!
  OWNED_PIDS+=("$daemon_pid")
  sleep 0.2
  if ! kill -0 "$daemon_pid" 2>/dev/null; then
    set +e
    wait "$daemon_pid"
    daemon_status=$?
    set -e
    echo "overlay_s1_daemon=blocked (exit=$daemon_status)" >> "$OUTPUT_DIR/result.txt"
    return 1
  fi

  # Planned S1 completion once zedhubd supports overlay startup:
  # - Start zedhubd in $MEMBER_A_NS, $REACHABLE_B_NS, $MEMBER_C_NS and enroll with $KEY_*_FILE
  # - Resolve NODE_A_ID, NODE_B_ID, NODE_C_ID via `zedhub-controller admin node list --db "$CTRL_DB_PATH" --network net1`
  # - Set Node B's reachable UDP endpoint (ADR-091):
  #   zedhub-controller admin node set-endpoint "$NODE_B_ID" --db "$CTRL_DB_PATH" --network net1 --endpoint 198.18.11.2:51820
  return 0
}

run_s2_netmap_visibility() {
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_A_ID" --dest "$NODE_B_ID" \
    > "$OUTPUT_DIR/s2-grant-create.log"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant list \
    --db "$CTRL_DB_PATH" --network net1 > "$OUTPUT_DIR/s2-grant-list.log"
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_A" --json > "$OUTPUT_DIR/s2-status-a.json"
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_B" --json > "$OUTPUT_DIR/s2-status-b.json"
  lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_C" --json > "$OUTPUT_DIR/s2-status-c.json"
}

run_s3_ping_allowed() {
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 4 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s3-ping-a-to-b-v4.log"
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv6 --count 4 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s3-ping-a-to-b-v6.log"
}

run_s4_ping_denied_and_spoof() {
  local rc
  set +e
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_B" --ipv4 --count 2 "$NODE_A_ID" \
    > "$OUTPUT_DIR/s4-reverse-b-to-a.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 6 ]] || lab_die "S4 reverse ping B->A expected exit 6, got $rc"

  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 2 "$NODE_C_ID" \
    > "$OUTPUT_DIR/s4-ungranted-a-to-c.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 6 ]] || lab_die "S4 ungranted ping A->C expected exit 6, got $rc"
}

run_s5_revocation() {
  local rc
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant revoke \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_A_ID" --dest "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-grant-revoke.log"
  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 2 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-ping-after-revoke.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 6 ]] || lab_die "S5 ping after grant revoke expected exit 6, got $rc"

  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_A_ID" --dest "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-regrant.log"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node disable "$NODE_B_ID" \
    --db "$CTRL_DB_PATH" --network net1 > "$OUTPUT_DIR/s5-node-disable.log"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node remove "$NODE_B_ID" \
    --db "$CTRL_DB_PATH" --network net1 > "$OUTPUT_DIR/s5-node-remove.log"
}

run_s6_controller_restart() {
  stop_controller
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_A" --json > "$OUTPUT_DIR/s6-status-offline.json"
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 2 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s6-ping-offline-lease.log"
  start_controller
  probe_controller_surfaces "$MEMBER_A_NS" "s6-restart"
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_A" --json > "$OUTPUT_DIR/s6-status-reconnected.json"
}

run_s7_lease_expiry_and_skew() {
  # Boundary requires controlled monotonic/wall clock hooks across 24h offline lease and not_after - 5m (ADR-045).
  echo "overlay_s7_requires_daemon_clock_harness=pending" >> "$OUTPUT_DIR/result.txt"
}

run_s8_teardown() {
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" down --socket "$SOCK_A" > "$OUTPUT_DIR/s8-down-a.log"
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/zedhub" down --socket "$SOCK_B" > "$OUTPUT_DIR/s8-down-b.log"
  lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" down --socket "$SOCK_C" > "$OUTPUT_DIR/s8-down-c.log"
  stop_controller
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

if ! run_s1_enroll; then
  stop_controller
  echo "overlay_status=daemon scenario blocked at S1: zedhubd cannot start overlay yet" >> "$OUTPUT_DIR/result.txt"
  echo "test-lab-overlay: daemon scenario blocked at S1 (zedhubd cannot start overlay yet)" >&2
  exit 1
fi

run_s2_netmap_visibility
run_s3_ping_allowed
run_s4_ping_denied_and_spoof
run_s5_revocation
run_s6_controller_restart
run_s7_lease_expiry_and_skew
run_s8_teardown
