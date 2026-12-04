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

# P1-13 scenarios S1-S8 require wired zedhub-controller serve, zedhubd, and zedhub binaries.
echo "overlay_status=daemon scenario not implemented" > "$OUTPUT_DIR/result.txt"
echo "test-lab-overlay: daemon scenario not implemented" >&2
exit 1
