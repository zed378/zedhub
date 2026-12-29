#!/usr/bin/env bash
# P1-13 Phase 1 overlay lab harness.
# Implements preflight, zhlab- topology, NAT boundaries, S1-S3/S5/S8 overlay
# checks (plus S4/S6 when s4.sh/s6.sh exist) using the zedhubd --config
# --socket contract, and scoped cleanup. S7 remains pending under ADR-115:
# injected-clock coverage runs in process, never by changing the shared VM clock.
set +x
set -Eeuo pipefail
IFS=$'\n\t'
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../lib/common.sh
source "$SCRIPT_DIR/../lib/common.sh"

usage() {
  cat <<'EOF'
Usage: test/lab/overlay/run.sh [--cleanup RUN_ID] [--output DIR] [--strict-p1-13]
Configures the zhlab-scoped Phase 1 overlay topology (svc, nat-a, member-a,
reachable-b, nat-c, member-c), exercises S1-S3, S5, and S8 (plus S4/S6 when
s4.sh/s6.sh exist) against zedhubd, marks remaining scenarios explicit pending,
and verifies cleanup on every exit.
--cleanup accepts only an alphanumeric run id printed by this script.
--strict-p1-13 fails non-zero if any P1-13 scenario remains pending.
ZHLAB_INTERRUPT_AT optionally self-sends TERM at after-namespaces,
after-nftables, after-topology, or during-overlay.
EOF
}

CLEANUP_ID=
OUTPUT_DIR=
STRICT_P1_13=0
PREFLIGHT_ONLY=${ZHLAB_PREFLIGHT_ONLY:-0}
INTERRUPT_AT=${ZHLAB_INTERRUPT_AT:-}
case "$INTERRUPT_AT" in
  ''|after-namespaces|after-nftables|after-topology|during-overlay) ;;
  *) lab_die "invalid ZHLAB_INTERRUPT_AT: $INTERRUPT_AT" ;;
esac

while (($#)); do
  case "$1" in
    --cleanup) (($# >= 2)) || lab_die "--cleanup requires a run id"; CLEANUP_ID=$2; shift ;;
    --output) (($# >= 2)) || lab_die "--output requires a directory"; OUTPUT_DIR=$2; shift ;;
    --strict-p1-13) STRICT_P1_13=1 ;;
    -h|--help) usage; exit 0 ;;
    *) lab_die "unknown argument: $1" ;;
  esac
  shift
done

[[ $(uname -s) == Linux ]] || lab_die "requires Linux on the dedicated lab VM"
lab_require_commands ip nft go sha256sum cmp awk grep rm python3 od tr
[[ $(id -u) -eq 0 ]] || lab_die "requires root on the dedicated lab VM"
[[ -r /proc/self/ns/net ]] || lab_die "kernel network namespace support is unavailable"

validate_output_directory() {
  # ADR-044/ADR-059: OUTPUT_DIR is the socket parent; agent-* is the
  # socket directory. localapi verifies these two levels, not all ancestors
  # (in particular, the default mktemp directory may live under /tmp).
  python3 - "$1" 2>/dev/null <<'PY' || lab_die "unsafe output directory: socket directory and parent must be root-owned directories without group/other write (ADR-044, ADR-059)"
import os
import stat
import sys

try:
    # Match the runner's cd -P before constructing daemon socket paths.
    output = os.path.realpath(sys.argv[1])
    for path in [output] + [os.path.join(output, "agent-" + node) for node in "abce"]:
        try:
            metadata = os.stat(path, follow_symlinks=False)
        except FileNotFoundError:
            # Missing directories will be created as root with mode 0700.
            continue
        if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 0
                or metadata.st_mode & 0o022):
            sys.exit(1)
except (OSError, ValueError):
    sys.exit(1)
PY
}

# P1-13: refuse incompatible evidence paths before even a preflight namespace.
if [[ -n "$OUTPUT_DIR" && -z "$CLEANUP_ID" ]]; then
  validate_output_directory "$OUTPUT_DIR"
fi

if [[ "$PREFLIGHT_ONLY" == 1 ]]; then
  preflight_ns="zhlab-ovl-preflight-$$"
  lab_ns_exists "$preflight_ns" && lab_die "preflight namespace already exists: $preflight_ns"
  # P1-13: interruption must not leave even the preflight namespace behind.
  preflight_signal=0
  preflight_owned=0
  trap 'if ((preflight_owned)); then lab_delete_namespace "$preflight_ns"; fi' EXIT
  trap 'preflight_signal=130' INT
  trap 'preflight_signal=143' TERM
  ip netns add "$preflight_ns" || lab_die "kernel network namespace creation is unavailable"
  preflight_owned=1
  ip netns del "$preflight_ns" || lab_die "could not remove preflight namespace $preflight_ns"
  trap - EXIT INT TERM
  ((preflight_signal == 0)) || exit "$preflight_signal"
  echo "test-lab-overlay: prerequisites passed (Linux, root, ip, nft, go, network namespaces)"
  exit 0
fi

valid_run_id() { [[ "$1" =~ ^[A-Za-z0-9]+$ ]]; }

cleanup_known_run() {
  local tag=$1 suffix failed=0
  for suffix in member-a nat-a reachable-b member-c nat-c member-e svc; do
    lab_delete_namespace "$tag-$suffix" || failed=1
  done
  return "$failed"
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
  (umask 077; mkdir -p -- "$OUTPUT_DIR")
fi
validate_output_directory "$OUTPUT_DIR"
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
  local original=$? status=0
  trap '' INT TERM
  [[ $CLEANED -eq 1 ]] && return "$original"
  CLEANED=1
  local pid idx created
  # P1-13: complete cleanup after individual command failures and avoid an
  # unbounded wait if a failed daemon cannot finish its own shutdown.
  set +e
  local attempt running

  if [[ ${P115_STARTED:-0} == 1 && ${P115_PASSED:-0} != 1 ]]; then
    echo 'overlay_p115_omitted_controller_url=failed' >> "$OUTPUT_DIR/result.txt"
  fi

  for pid in "${OWNED_PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
  for ((attempt=0; attempt<300; attempt++)); do
    running=0
    for pid in "${OWNED_PIDS[@]}"; do
      if kill -0 "$pid" 2>/dev/null; then running=1; fi
    done
    [[ $running -eq 0 ]] && break
    sleep 0.05
  done
  for pid in "${OWNED_PIDS[@]}"; do
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
      status=1
      if kill -0 "$pid" 2>/dev/null; then continue; fi
    fi
    wait "$pid" 2>/dev/null || true
  done
  for ((idx=${#NAMESPACES[@]}-1; idx>=0; idx--)); do
    lab_delete_namespace "${NAMESPACES[$idx]}" || status=1
  done
  if [[ "$FIXTURE_DIR_OWNED" == 1 ]]; then
    rm -rf -- "$FIXTURE_DIR" || {
      echo "test-lab-overlay: could not remove run-owned synthetic secrets directory" >&2
      status=1
    }
  fi

  ip -4 route show table all > "$OUTPUT_DIR/root-ip4-route.after.txt" || status=1
  ip -6 route show table all > "$OUTPUT_DIR/root-ip6-route.after.txt" || status=1
  ip -o link show > "$OUTPUT_DIR/root-links.after.txt" || status=1
  nft --stateless list ruleset | sha256sum > "$OUTPUT_DIR/root-nft.after.sha256" || status=1

  if ! cmp -s "$OUTPUT_DIR/root-ip4-route.before.txt" "$OUTPUT_DIR/root-ip4-route.after.txt" || \
     ! cmp -s "$OUTPUT_DIR/root-ip6-route.before.txt" "$OUTPUT_DIR/root-ip6-route.after.txt" || \
     ! cmp -s "$OUTPUT_DIR/root-links.before.txt" "$OUTPUT_DIR/root-links.after.txt" || \
     ! cmp -s "$OUTPUT_DIR/root-nft.before.sha256" "$OUTPUT_DIR/root-nft.after.sha256"; then
    echo "test-lab-overlay: root namespace state changed during run" >&2
    status=1
  fi

  ip netns list | awk -v prefix="$RUN_TAG-" 'index($1, prefix) == 1 {print}' > "$OUTPUT_DIR/namespaces.remaining.txt" || status=1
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
  } > "$OUTPUT_DIR/run-summary.txt" || status=1

  if ((original != 0)); then status=$original; fi
  if [[ $status -ne 0 ]]; then
    echo "test-lab-overlay: run $RUN_ID failed; scoped cleanup attempted (evidence: $OUTPUT_DIR)" >&2
  else
    echo "test-lab-overlay: run $RUN_ID cleaned up (evidence: $OUTPUT_DIR)"
  fi
  exit "$status"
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
  local pending_signal=0
  trap 'pending_signal=130' INT
  trap 'pending_signal=143' TERM
  ip netns add "$namespace"
  NAMESPACES+=("$namespace")
  trap 'exit 130' INT
  trap 'exit 143' TERM
  ((pending_signal == 0)) || exit "$pending_signal"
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
DAEMON_E_PID=
MEMBER_E_NS=
SOCK_E=

drop_owned_pid() {
  local target=$1 pid
  local -a kept=()
  for pid in ${OWNED_PIDS[@]+"${OWNED_PIDS[@]}"}; do
    [[ "$pid" == "$target" ]] || kept+=("$pid")
  done
  if ((${#kept[@]})); then
    OWNED_PIDS=("${kept[@]}")
  else
    OWNED_PIDS=()
  fi
}

start_controller() {
  local prev_ready=0 ready_count=0 attempt
  if [[ -f "$OUTPUT_DIR/controller-serve.log" ]]; then
    prev_ready=$(lab_count_matches 'zedhub-controller listening on' "$OUTPUT_DIR/controller-serve.log")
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
    kill -0 "$CTRL_PID" 2>/dev/null || lab_die "zedhub-controller serve exited before readiness (see $OUTPUT_DIR/controller-serve.log)"
    if [[ -f "$OUTPUT_DIR/controller-serve.log" ]]; then
      ready_count=$(lab_count_matches 'zedhub-controller listening on' "$OUTPUT_DIR/controller-serve.log")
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
  local attempt rc=0
  if [[ -n "$CTRL_PID" ]]; then
    kill -TERM "$CTRL_PID" 2>/dev/null || lab_die "controller shutdown signal failed"
    for ((attempt=0; attempt<300; attempt++)); do
      if ! kill -0 "$CTRL_PID" 2>/dev/null; then break; fi
      sleep 0.05
    done
    if kill -0 "$CTRL_PID" 2>/dev/null; then
      lab_die "controller shutdown timed out"
    fi
    wait "$CTRL_PID" || rc=$?
    drop_owned_pid "$CTRL_PID"
    CTRL_PID=
    [[ $rc -eq 0 ]] || lab_die "controller shutdown exited $rc, want 0"
  fi
}

stop_daemon_clean() {
  local var_name=$1 sock_path=$2 label=$3 pid attempt rc=0
  pid=${!var_name}
  if [[ -z "$pid" ]]; then
    return 0
  fi
  kill -TERM "$pid" 2>/dev/null || lab_die "$label: failed to send SIGTERM to zedhubd (pid=$pid)"
  for ((attempt=0; attempt<200; attempt++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      break
    fi
    sleep 0.05
  done
  if kill -0 "$pid" 2>/dev/null; then
    lab_die "$label: zedhubd did not exit within 10s shutdown budget (ADR-098)"
  fi
  set +e
  wait "$pid"
  rc=$?
  set -e
  drop_owned_pid "$pid"
  printf -v "$var_name" ''
  [[ $rc -eq 0 ]] || lab_die "$label: zedhubd clean SIGTERM shutdown exited $rc, want 0"
  [[ ! -e "$sock_path" ]] || lab_die "$label: local socket $sock_path remained after clean SIGTERM shutdown"
}

wait_for_socket() {
  local sock_path=$1 pid=$2 label=$3 log_path=$4 attempt rc=0
  for ((attempt=0; attempt<200; attempt++)); do
    if [[ -S "$sock_path" ]]; then
      return 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      set +e
      wait "$pid"
      rc=$?
      set -e
      drop_owned_pid "$pid"
      if [[ -f "$log_path" ]] && grep -Fq 'daemon startup unavailable' "$log_path"; then
        lab_die "$label: zedhubd exited ($rc) with startup-unavailable stub; cmd/zedhubd bootstrap has not landed"
      fi
      lab_die "$label: zedhubd exited ($rc) before opening socket $sock_path (see $log_path)"
    fi
    sleep 0.05
  done
  lab_die "$label: zedhubd socket readiness timed out: $sock_path (see $log_path)"
}

assert_no_secrets_in_output() {
  local f
  for f in "$OUTPUT_DIR"/*.log "$OUTPUT_DIR"/*.json "$OUTPUT_DIR"/*/*.log "$OUTPUT_DIR"/*/*.json; do
    [[ -f "$f" ]] || continue
    if grep -Eq 'zhpa_|SYNTHETIC_SECRET_|BEGIN [A-Z ]*PRIVATE KEY' "$f"; then
      lab_die "secret pattern detected in artifact: $f (AB-21)"
    elif [[ $? -ne 1 ]]; then
      lab_die "could not scan artifact: $f (AB-21)"
    fi
  done
}

extract_node_id() {
  local json_text=$1 pat='"nodeID":"([0-9a-f-]+)"'
  [[ $json_text =~ $pat ]] || lab_die "could not parse nodeID from zedhub JSON output"
  printf '%s\n' "${BASH_REMATCH[1]}"
}

# P1-13: a removal/apply isolation failure terminates zedhubd. Never turn
# process death into an ordinary status timeout or a successful absent-peer check.
assert_daemon_alive() {
  local ns=$1 label=$2 pid
  case "$ns" in
    "$MEMBER_A_NS") pid=$DAEMON_A_PID ;;
    "$REACHABLE_B_NS") pid=$DAEMON_B_PID ;;
    "$MEMBER_C_NS") pid=$DAEMON_C_PID ;;
    "${MEMBER_E_NS:-}") pid=${DAEMON_E_PID:-} ;;
    "${S4E_NS_ACTIVE:-}") pid=${S4E_DAEMON_PID:-} ;;
    *) lab_die "$label: unknown daemon namespace"; return 1 ;;
  esac
  [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null || \
    lab_die "$label: zedhubd exited; inspect zedhubd logs for apply/isolation/shutdown failure"
}

wait_for_status_json() {
  local ns=$1 sock_path=$2 out_file=$3 check_mode=$4 needle=$5 label=$6
  local attempt rc status_json
  for ((attempt=0; attempt<75; attempt++)); do
    assert_daemon_alive "$ns" "$label"
    set +e
    status_json=$(lab_ns_exec "$ns" "$BIN_DIR/zedhub" status --socket "$sock_path" --timeout 2s --json 2>&1)
    rc=$?
    set -e
    printf '%s\n' "$status_json" > "$out_file"
    if [[ "$check_mode" == "present" && $rc -eq 0 ]]; then
      if grep -Fq "$needle" "$out_file"; then
        return 0
      fi
    elif [[ "$check_mode" == "absent" && $rc -eq 0 ]]; then
      if grep -Fq "$needle" "$out_file"; then
        :
      elif [[ $? -eq 1 ]]; then
        return 0
      else
        lab_die "$label: could not read status artifact"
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
  local cfg_path=$1 state_dir=$2 listen_port=$3 interface_name=$4 old_umask
  old_umask=$(umask)
  umask 0077
  mkdir -m 0700 -p -- "$state_dir"
  cat > "$cfg_path" <<EOF
{"controllerURL":"$CTRL_URL","controllerID":"$CTRL_ID","caFile":"$CERT_FILE","stateDir":"$state_dir","listenPort":$listen_port,"interfaceName":"$interface_name"}
EOF
  chmod 0600 "$cfg_path"
  umask "$old_umask"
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

run_s1_enroll() {
  local old_umask up_out up_status rc bad_out node_list_out preauth_list_out
  local status_a status_b status_c bad_key_file
  local network_pattern='^id=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}) '
  old_umask=$(umask)
  umask 0077
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin bootstrap \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" > "$OUTPUT_DIR/admin-bootstrap.log"

  # AB-01: repeat bootstrap must fail closed.
  set +e
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin bootstrap \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" > "$OUTPUT_DIR/admin-bootstrap-repeat.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 4 ]] || lab_die "repeat admin bootstrap expected exit 4, got $rc"

  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin network create \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" \
    --name bad-approval --ipv4-prefix 100.64.30.0/24 --require-approval \
    > "$OUTPUT_DIR/admin-approval-created.log" 2>&1 \
    || lab_die "network create with --require-approval failed"
  grep -Fq 'require_approval=true' "$OUTPUT_DIR/admin-approval-created.log" \
    || lab_die "network create with --require-approval did not print require_approval=true"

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
  lab_grep_absent -q 'zhpa_' "$OUTPUT_DIR/admin-preauth-list.log" || lab_die "preauth-key list exposed raw key"

  # ADR-104 keeps tunnel devices inside the shared lab's zhlab- naming boundary.
  write_agent_config "$CFG_A" "$AGENT_A_DIR/state" 51820 zhlab-wga
  write_agent_config "$CFG_B" "$AGENT_B_DIR/state" 51820 zhlab-wgb
  write_agent_config "$CFG_C" "$AGENT_C_DIR/state" 51820 zhlab-wgc
  echo "overlay_s1_admin_setup=passed" >> "$OUTPUT_DIR/result.txt"

  # PG-39/ADR-117/143: use member-c before its ordinary S1 overlay exists.
  run_abandon_pending

  # P1-15/ADR-113: reuse member-c before its ordinary S1 overlay exists.
  run_p115_omitted_controller_url

  # AB-21 / P1-12: raw secret flag, and unsafe key file mode must fail closed with exit 2.
  set +e
  bad_out=$(lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" up \
    --socket "$SOCK_A" --network "$NETWORK_ID" --preauth-key SYNTHETIC_SECRET_RAW_FLAG 2>&1)
  rc=$?
  set -e
  printf '%s\n' "$bad_out" > "$OUTPUT_DIR/cli-raw-flag-rejected.log"
  [[ $rc -eq 2 ]] || lab_die "expected exit 2 from raw --preauth-key flag, got $rc"
  lab_grep_absent -Fq 'SYNTHETIC_SECRET_RAW_FLAG' "$OUTPUT_DIR/cli-raw-flag-rejected.log" || \
    lab_die "zedhub up echoed raw secret flag sentinel"

  bad_key_file="$FIXTURE_DIR/world-readable.key"
  printf '%s\n' 'SYNTHETIC_SECRET_WORLD_READABLE' > "$bad_key_file"
  chmod 0644 "$bad_key_file"
  set +e
  bad_out=$(lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" up \
    --socket "$SOCK_A" --network "$NETWORK_ID" --preauth-key-file "$bad_key_file" 2>&1)
  rc=$?
  set -e
  printf '%s\n' "$bad_out" > "$OUTPUT_DIR/cli-world-key-rejected.log"
  [[ $rc -eq 2 ]] || lab_die "expected exit 2 from world-readable --preauth-key-file, got $rc"
  lab_grep_absent -Fq 'SYNTHETIC_SECRET_WORLD_READABLE' "$OUTPUT_DIR/cli-world-key-rejected.log" || \
    lab_die "zedhub up echoed secret from world-readable file"

  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" netcheck --socket "$SOCK_A" \
    > "$OUTPUT_DIR/cli-netcheck-absent-daemon.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 4 ]] || lab_die "expected exit 4 from zedhub netcheck without zedhubd, got $rc"

  # Verify CLI fails closed without leaking the pre-auth key while zedhubd is absent (AB-21).
  set +e
  up_out=$(lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" up \
    --socket "$SOCK_A" --controller "$CTRL_URL" --network "$NETWORK_ID" --preauth-key-file "$KEY_A_FILE" 2>&1)
  up_status=$?
  set -e
  printf '%s\n' "$up_out" > "$OUTPUT_DIR/cli-absent-daemon.log"
  [[ $up_status -eq 4 ]] || lab_die "expected exit 4 from zedhub up without zedhubd, got $up_status"
  lab_grep_absent -q 'zhpa_' "$OUTPUT_DIR/cli-absent-daemon.log" || lab_die "zedhub up leaked preauth key"
  echo "overlay_s1_cli_absent_daemon=passed" >> "$OUTPUT_DIR/result.txt"

  # Verify zedhubd --help and launch Node A using the process contract (--config, --socket).
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhubd" --help > "$OUTPUT_DIR/zedhubd-help.log"
  grep -Fq 'Usage:' "$OUTPUT_DIR/zedhubd-help.log" || \
    lab_die "unexpected zedhubd --help output (missing Usage:)"
  grep -Fq -- '--version' "$OUTPUT_DIR/zedhubd-help.log" || \
    lab_die "unexpected zedhubd --help output (missing --version)"

  lab_ns_spawn "$MEMBER_A_NS" "$BIN_DIR/zedhubd" --config "$CFG_A" --socket "$SOCK_A" \
    > "$OUTPUT_DIR/zedhubd-a.log" 2>&1 &
  DAEMON_A_PID=$!
  OWNED_PIDS+=("$DAEMON_A_PID")
  wait_for_socket "$SOCK_A" "$DAEMON_A_PID" "member-a" "$OUTPUT_DIR/zedhubd-a.log"

  # Process contract exit codes: usage error -> 2, missing config -> 1, duplicate stateDir lock -> 1 (ADR-111).
  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhubd" --unknown-flag \
    > "$OUTPUT_DIR/zedhubd-usage-error.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 2 ]] || lab_die "zedhubd --unknown-flag expected exit 2, got $rc"

  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhubd" \
    --config "$FIXTURE_DIR/missing-agent.json" --socket "$AGENT_A_DIR/missing.sock" \
    > "$OUTPUT_DIR/zedhubd-missing-config.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 1 ]] || lab_die "zedhubd missing config expected exit 1, got $rc"
  [[ ! -e "$AGENT_A_DIR/missing.sock" ]] || lab_die "zedhubd created socket despite missing config"

  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhubd" \
    --config "$CFG_A" --socket "$AGENT_A_DIR/dup.sock" \
    > "$OUTPUT_DIR/zedhubd-dup-lock.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 1 ]] || lab_die "duplicate zedhubd on locked stateDir expected exit 1, got $rc (ADR-111)"
  [[ ! -e "$AGENT_A_DIR/dup.sock" ]] || lab_die "duplicate zedhubd created socket while agent.lock was held (ADR-111)"
  kill -0 "$DAEMON_A_PID" 2>/dev/null || lab_die "primary zedhubd exited during duplicate lock check"
  [[ -S "$SOCK_A" ]] || lab_die "primary socket disappeared during duplicate lock check"
  echo "overlay_s1_daemon_process_contract=passed" >> "$OUTPUT_DIR/result.txt"

  lab_ns_spawn "$REACHABLE_B_NS" "$BIN_DIR/zedhubd" --config "$CFG_B" --socket "$SOCK_B" \
    > "$OUTPUT_DIR/zedhubd-b.log" 2>&1 &
  DAEMON_B_PID=$!
  OWNED_PIDS+=("$DAEMON_B_PID")
  wait_for_socket "$SOCK_B" "$DAEMON_B_PID" "reachable-b" "$OUTPUT_DIR/zedhubd-b.log"

  lab_ns_spawn "$MEMBER_C_NS" "$BIN_DIR/zedhubd" --config "$CFG_C" --socket "$SOCK_C" \
    > "$OUTPUT_DIR/zedhubd-c.log" 2>&1 &
  DAEMON_C_PID=$!
  OWNED_PIDS+=("$DAEMON_C_PID")
  wait_for_socket "$SOCK_C" "$DAEMON_C_PID" "member-c" "$OUTPUT_DIR/zedhubd-c.log"

  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" up \
    --socket "$SOCK_A" --controller "$CTRL_URL" --network "$NETWORK_ID" --preauth-key-file "$KEY_A_FILE" --json \
    > "$OUTPUT_DIR/s1-up-a.json"
  lab_grep_absent -q 'zhpa_' "$OUTPUT_DIR/s1-up-a.json" || lab_die "S1 zedhub up A leaked preauth key"
  grep -Fq '"state":"connected"' "$OUTPUT_DIR/s1-up-a.json" || lab_die "S1 zedhub up A did not report connected state (ADR-110)"

  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/zedhub" up \
    --socket "$SOCK_B" --controller "$CTRL_URL" --network "$NETWORK_ID" --preauth-key-file "$KEY_B_FILE" --json \
    > "$OUTPUT_DIR/s1-up-b.json"
  lab_grep_absent -q 'zhpa_' "$OUTPUT_DIR/s1-up-b.json" || lab_die "S1 zedhub up B leaked preauth key"
  grep -Fq '"state":"connected"' "$OUTPUT_DIR/s1-up-b.json" || lab_die "S1 zedhub up B did not report connected state (ADR-110)"

  lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" up \
    --socket "$SOCK_C" --controller "$CTRL_URL" --network "$NETWORK_ID" --preauth-key-file "$KEY_C_FILE" --json \
    > "$OUTPUT_DIR/s1-up-c.json"
  lab_grep_absent -q 'zhpa_' "$OUTPUT_DIR/s1-up-c.json" || lab_die "S1 zedhub up C leaked preauth key"
  grep -Fq '"state":"connected"' "$OUTPUT_DIR/s1-up-c.json" || lab_die "S1 zedhub up C did not report connected state (ADR-110)"

  # Verify all three single-use keys are consumed once without leaking raw keys.
  preauth_list_out=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin preauth-key list \
    --db "$CTRL_DB_PATH" --network net1)
  printf '%s\n' "$preauth_list_out" > "$OUTPUT_DIR/s1-preauth-after.log"
  lab_grep_absent -q 'zhpa_' "$OUTPUT_DIR/s1-preauth-after.log" || lab_die "S1 preauth-key list exposed raw key"
  [[ $(lab_count_matches 'use_count=1 state=consumed' "$OUTPUT_DIR/s1-preauth-after.log") -eq 3 ]] || \
    lab_die "S1 expected 3 single-use consumed keys in admin preauth-key list"

  # ADR-107 & ADR-109: down preserves daemon/socket; up with a different --network fails closed;
  # subsequent up without --network or pre-auth key reconnects from persisted identity.json.
  lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" down --socket "$SOCK_C" > "$OUTPUT_DIR/s1-down-c.log"
  kill -0 "$DAEMON_C_PID" 2>/dev/null || lab_die "S1 zedhub down C terminated daemon (ADR-109)"
  [[ -S "$SOCK_C" ]] || lab_die "S1 zedhub down C removed local socket (ADR-109)"

  set +e
  lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" up \
    --socket "$SOCK_C" --network "$NETWORK_2_ID" \
    > "$OUTPUT_DIR/s1-up-c-wrong-network.log" 2>&1
  rc=$?
  set -e
  [[ $rc -ne 0 ]] || lab_die "S1 zedhub up C with different --network unexpectedly succeeded (ADR-107)"

  lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" up --socket "$SOCK_C" --json \
    > "$OUTPUT_DIR/s1-reup-c.json"
  grep -Fq '"state":"connected"' "$OUTPUT_DIR/s1-reup-c.json" || \
    lab_die "S1 zedhub up C without pre-auth key did not reconnect (ADR-107/109)"

  status_a=$(lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_A" --json)
  status_b=$(lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_B" --json)
  status_c=$(lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_C" --json)
  printf '%s\n' "$status_a" > "$OUTPUT_DIR/s1-status-a.json"
  printf '%s\n' "$status_b" > "$OUTPUT_DIR/s1-status-b.json"
  printf '%s\n' "$status_c" > "$OUTPUT_DIR/s1-status-c.json"
  NODE_A_ID=$(extract_node_id "$status_a")
  NODE_B_ID=$(extract_node_id "$status_b")
  NODE_C_ID=$(extract_node_id "$status_c")
  [[ "$NODE_A_ID" != "$NODE_B_ID" && "$NODE_A_ID" != "$NODE_C_ID" && "$NODE_B_ID" != "$NODE_C_ID" ]] || \
    lab_die "S1 enrolled nodes did not receive distinct node IDs"
  grep -Fq "\"networkID\":\"$NETWORK_ID\"" "$OUTPUT_DIR/s1-status-a.json" || lab_die "S1 A networkID mismatch"
  grep -Fq "\"networkID\":\"$NETWORK_ID\"" "$OUTPUT_DIR/s1-status-b.json" || lab_die "S1 B networkID mismatch"
  grep -Fq "\"networkID\":\"$NETWORK_ID\"" "$OUTPUT_DIR/s1-status-c.json" || lab_die "S1 C networkID mismatch"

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

# tunnel_routes NAMESPACE LINK prints what sends traffic into the tunnel, from every
# table: the agent has its own tables (ADR-216). The local table belongs to the kernel.
tunnel_routes() {
  local v4 v6
  v4=$(lab_ns_exec "$1" ip -4 route show table all dev "$2") || return 1
  v6=$(lab_ns_exec "$1" ip -6 route show table all dev "$2") || return 1
  printf '%s\n%s\n' "$v4" "$v6" | awk 'NF && !/ table local( |$)/'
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
  lab_grep_absent -Fq "$NODE_C_ID" "$OUTPUT_DIR/s2-status-a.json" || lab_die "S2 Node A leaked ungranted Node C (AB-12)"

  wait_for_status_json "$REACHABLE_B_NS" "$SOCK_B" "$OUTPUT_DIR/s2-status-b.json" present "\"nodeID\":\"$NODE_A_ID\"" "S2 B sees A"
  grep -Fq '"gateOpen":true' "$OUTPUT_DIR/s2-status-b.json" || lab_die "S2 Node B gate did not open"
  lab_grep_absent -Fq "$NODE_C_ID" "$OUTPUT_DIR/s2-status-b.json" || lab_die "S2 Node B leaked ungranted Node C (AB-12)"

  lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_C" --json > "$OUTPUT_DIR/s2-status-c.json"
  grep -Fq '"peers":[]' "$OUTPUT_DIR/s2-status-c.json" || lab_die "S2 Node C peers list is not empty (AB-12)"
  lab_grep_absent -Fq "$NODE_A_ID" "$OUTPUT_DIR/s2-status-c.json" || lab_die "S2 Node C leaked Node A (AB-12)"
  lab_grep_absent -Fq "$NODE_B_ID" "$OUTPUT_DIR/s2-status-c.json" || lab_die "S2 Node C leaked Node B (AB-12)"

  # Verify owned WireGuard links, narrow host routes (never default or subnet-wide), and agent-owned nftables tables.
  lab_ns_exec "$MEMBER_A_NS" ip link show dev zhlab-wga > "$OUTPUT_DIR/s2-link-a.txt"
  tunnel_routes "$MEMBER_A_NS" zhlab-wga > "$OUTPUT_DIR/s2-routes-a.txt"
  grep -Eq '^100\.64\.10\.' "$OUTPUT_DIR/s2-routes-a.txt" || lab_die "S2 Node A missing peer host route"
  awk '!/^fe80::\/64 / && ($1 == "default" || $1 ~ /\//) {bad=1} END {exit bad}' "$OUTPUT_DIR/s2-routes-a.txt" || \
    lab_die "S2 Node A installed wide route (Hard rule 6)"
  lab_ns_exec "$MEMBER_A_NS" nft list table inet zedhub_filter > "$OUTPUT_DIR/s2-nft-a.txt"

  lab_ns_exec "$REACHABLE_B_NS" ip link show dev zhlab-wgb > "$OUTPUT_DIR/s2-link-b.txt"
  tunnel_routes "$REACHABLE_B_NS" zhlab-wgb > "$OUTPUT_DIR/s2-routes-b.txt"
  grep -Eq '^100\.64\.10\.' "$OUTPUT_DIR/s2-routes-b.txt" || lab_die "S2 Node B missing peer host route"
  awk '!/^fe80::\/64 / && ($1 == "default" || $1 ~ /\//) {bad=1} END {exit bad}' "$OUTPUT_DIR/s2-routes-b.txt" || \
    lab_die "S2 Node B installed wide route (Hard rule 6)"
  lab_ns_exec "$REACHABLE_B_NS" nft list table inet zedhub_filter > "$OUTPUT_DIR/s2-nft-b.txt"

  lab_ns_exec "$MEMBER_C_NS" ip link show dev zhlab-wgc > "$OUTPUT_DIR/s2-link-c.txt"
  tunnel_routes "$MEMBER_C_NS" zhlab-wgc > "$OUTPUT_DIR/s2-routes-c.txt"
  awk '!/proto kernel/ {bad=1} END {exit bad}' "$OUTPUT_DIR/s2-routes-c.txt" || \
    lab_die "S2 Node C unexpectedly installed peer routes (AB-12)"
  lab_ns_exec "$MEMBER_C_NS" nft list table inet zedhub_filter > "$OUTPUT_DIR/s2-nft-c.txt"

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

  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 2 --json "$NODE_B_ID" \
    > "$OUTPUT_DIR/s3-ping-a-to-b-v4.json"
  # The CLI emits keys in sorted order, so check each counter on its own.
  { grep -Fq '"transmitted":2' "$OUTPUT_DIR/s3-ping-a-to-b-v4.json" && grep -Fq '"received":2' "$OUTPUT_DIR/s3-ping-a-to-b-v4.json"; } || \
    lab_die "S3 JSON IPv4 ping A->B did not match 2/2 replies"

  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_A" --json > "$OUTPUT_DIR/s3-status-a.json"
  grep -Fq '"gateOpen":true' "$OUTPUT_DIR/s3-status-a.json" || lab_die "S3 Node A gateOpen became false"
  lab_ns_exec "$NAT_A_NS" nft list table ip "zhlab-${RUN_ID}-nat-a" > "$OUTPUT_DIR/s3-nat-a-after.txt"
  echo "overlay_s3_ping_allowed=passed" >> "$OUTPUT_DIR/result.txt"
  interrupt_at during-overlay
}

run_s4_pending() {
  echo "overlay_s4_ping_denied=pending (reason: raw packet injection for unsolicited replies, ICMP errors, IP fragments, TCP/UDP, spoofed tunnel source IPs, and barrier/revision mismatch injection are not yet implemented)" >> "$OUTPUT_DIR/result.txt"
}

run_s5_pending() {
  echo "overlay_s5_revocation=pending (reason: full revocation checks including late-reply drop, disabled-node reconnect refusal AB-02/AB-13, and ADR-031 non-reuse Node E enrollment are not yet implemented)" >> "$OUTPUT_DIR/result.txt"
}

run_s6_pending() {
  echo "overlay_s6_controller_restart=pending (reason: continuous ping across controller restart, history_epoch transition assertion, and reconnect backoff verification are not yet implemented)" >> "$OUTPUT_DIR/result.txt"
}

run_s7_pending() {
  echo "overlay_s7_lease_expiry_and_skew=pending (ADR-115: shared VM clock must not change; no agent binary clock hook; 24h offline lease, not_after - 5m expiry and backward skew require separate injected-clock receiver/runtime/installer/abuse evidence for P1-14)" >> "$OUTPUT_DIR/result.txt"
}

# P1-13: all scenarios share bounded, coherent status polling and teardown checks.
# shellcheck source=s8.sh
source "$SCRIPT_DIR/s8.sh"
# shellcheck source=abandon-pending.sh
source "$SCRIPT_DIR/abandon-pending.sh"
# shellcheck source=p115.sh
source "$SCRIPT_DIR/p115.sh"
# shellcheck source=reset-identity.sh
source "$SCRIPT_DIR/reset-identity.sh"

# P1-13: only the persistent controller/member daemons may survive a scenario.
# An S4 fault daemon or S6 probe worker must be reaped before S5/S8 begins.
assert_scenario_workers_stopped() {
  local label=$1 ns pid pids existing
  lab_require_commands timeout
  existing=$(timeout 2s ip netns list) || lab_die "$label: could not list namespaces"
  for ns in "${NAMESPACES[@]}"; do
    [[ "$ns" == "$RUN_TAG-"* ]] || lab_die "$label: namespace outside run ownership"
    # S4(e) deletes its fault namespaces but retains their cleanup registration.
    awk -v ns="$ns" '$1 == ns {found=1} END {exit !found}' <<<"$existing" || continue
    pids=$(timeout 2s ip netns pids "$ns") || lab_die "$label: could not inspect namespace processes"
    for pid in $pids; do
      case "$pid" in
        "$CTRL_PID"|"$DAEMON_A_PID"|"$DAEMON_B_PID"|"$DAEMON_C_PID"|"${DAEMON_E_PID:-}") ;;
        *) lab_die "$label: earlier scenario left a process alive in $ns (pid=$pid)" ;;
      esac
    done
  done
  for pid in "${OWNED_PIDS[@]}"; do
    case "$pid" in
      "$CTRL_PID"|"$DAEMON_A_PID"|"$DAEMON_B_PID"|"$DAEMON_C_PID"|"${DAEMON_E_PID:-}") ;;
      *) if kill -0 "$pid" 2>/dev/null; then
           lab_die "$label: earlier scenario left an owned worker alive (pid=$pid)"
         fi ;;
    esac
  done
}

if [[ -f "$SCRIPT_DIR/s4.sh" ]]; then
  # shellcheck source=s4.sh
  source "$SCRIPT_DIR/s4.sh"
fi
if [[ -f "$SCRIPT_DIR/s5.sh" ]]; then
  # shellcheck source=s5.sh
  source "$SCRIPT_DIR/s5.sh"
fi
if [[ -f "$SCRIPT_DIR/s6.sh" ]]; then
  # shellcheck source=s6.sh
  source "$SCRIPT_DIR/s6.sh"
fi

: > "$OUTPUT_DIR/result.txt"
start_controller
probe_controller_surfaces "$MEMBER_A_NS" "member-a"
probe_controller_surfaces "$REACHABLE_B_NS" "reachable-b"
probe_controller_surfaces "$MEMBER_C_NS" "member-c"
lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/labtls" -mode=probe-tls12-fail -ca="$CERT_FILE" \
  -url="$CTRL_URL/healthz" -server-name="$CTRL_ID" > "$OUTPUT_DIR/probe-tls12-fail.log" 2>&1 || \
  lab_die "TLS 1.2 downgrade was not rejected (AB-10)"
echo "overlay_controller_serve=passed" >> "$OUTPUT_DIR/result.txt"

PASSED_SCENARIOS=()
PENDING_SCENARIOS=()

run_s1_enroll
PASSED_SCENARIOS+=("S1")
run_s2_netmap_visibility
PASSED_SCENARIOS+=("S2")
run_s3_ping_allowed
PASSED_SCENARIOS+=("S3")

if declare -F run_s4_ping_denied >/dev/null 2>&1; then
  run_s4_ping_denied
  PASSED_SCENARIOS+=("S4")
else
  run_s4_pending
  PENDING_SCENARIOS+=("S4")
fi

# Run S6 before S5's destructive node removal so A <-> B remains active during
# controller-restart continuous-ping testing, then execute S5 revocation.
if declare -F run_s6_controller_restart >/dev/null 2>&1; then
  run_s6_controller_restart
  PASSED_SCENARIOS+=("S6")
else
  run_s6_pending
  PENDING_SCENARIOS+=("S6")
fi

assert_scenario_workers_stopped "before S5"
if declare -F run_s5_revocation >/dev/null 2>&1; then
  run_s5_revocation
  PASSED_SCENARIOS+=("S5")
else
  run_s5_pending
  PENDING_SCENARIOS+=("S5")
fi

run_s7_pending
PENDING_SCENARIOS+=("S7")

assert_scenario_workers_stopped "before S8"
run_s8_teardown
PASSED_SCENARIOS+=("S8")

passed_csv=$(IFS=,; echo "${PASSED_SCENARIOS[*]}")
pending_csv=$(IFS=,; echo "${PENDING_SCENARIOS[*]}")
echo "overlay_scope=$passed_csv ($pending_csv explicit pending; full P1-13 acceptance incomplete)" >> "$OUTPUT_DIR/result.txt"
if [[ "$STRICT_P1_13" == 1 && ${#PENDING_SCENARIOS[@]} -gt 0 ]]; then
  lab_die "P1-13 strict mode failed: $pending_csv remain pending"
fi
