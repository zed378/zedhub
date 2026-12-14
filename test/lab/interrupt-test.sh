#!/usr/bin/env bash
# P0-06: exercise catchable interruption without changing root networking.
set -Eeuo pipefail
IFS=$'\n\t'
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

[[ $(uname -s) == Linux ]] || lab_die "interruption test requires Linux"
[[ $(id -u) -eq 0 ]] || lab_die "interruption test requires root"
lab_require_commands ip nft go bash timeout sha256sum cmp awk readlink grep mktemp
OUTPUT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/zhlab-interrupt.XXXXXXXX")
chmod 700 "$OUTPUT_DIR"
echo "interrupt_evidence=$OUTPUT_DIR"
CHILD_PID=
stop_child() {
  local status=$?
  trap - EXIT INT TERM
  if [[ -n "$CHILD_PID" ]]; then
    kill -TERM "$CHILD_PID" 2>/dev/null || true
    wait "$CHILD_PID" 2>/dev/null || true
  fi
  exit "$status"
}
trap stop_child EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

snapshot_root() {
  local prefix=$1
  ip -4 route show table all > "$prefix.ipv4"
  ip -6 route show table all > "$prefix.ipv6"
  ip -o link show > "$prefix.links"
  # P0-06: omit live counters so unrelated Docker traffic does not change the hash.
  # This is a read-only root-namespace query; all lab nft mutations stay namespaced.
  nft --stateless list ruleset > "$prefix.nft"
  sha256sum < "$prefix.nft" > "$prefix.nft.sha256"
}

assert_no_resources() {
  local run_id=$1 stage_dir=$2 namespace proc executable short_id
  local -a namespaces=()
  ip netns list > "$stage_dir/namespaces.after.txt"
  awk '{print $1}' "$stage_dir/namespaces.after.txt" > "$stage_dir/namespace-names.txt" || return 1
  mapfile -t namespaces < "$stage_dir/namespace-names.txt" || return 1
  for namespace in "${namespaces[@]}"; do
    [[ "$namespace" != "zhlab-$run_id-"* ]] || lab_die "namespace remains: $namespace"
    # P0-06: also catch a leaked veth moved to another named namespace.
    ip -n "$namespace" -o link show >> "$stage_dir/all-links.after.txt"
  done
  ip -o link show >> "$stage_dir/all-links.after.txt"
  short_id=${run_id:0:5}
  if grep -E "zhlab-([mnespq][1-5]-$short_id|$run_id)([@:[:space:]]|-)" "$stage_dir/all-links.after.txt"; then
    lab_die "run-owned veth remains for $run_id"
  elif [[ $? -ne 1 ]]; then
    lab_die "could not scan links for $run_id"
    return 1
  fi
  # P0-06: executable identity catches orphan probes even after netns unmount.
  # Never use broad pkill/killall on the shared VM.
  for proc in /proc/[0-9]*/exe; do
    executable=$(readlink "$proc" 2>/dev/null) || continue
    case "$executable" in
      "$stage_dir/udpprobe"|"$stage_dir/udpprobe (deleted)")
        lab_die "run-owned udpprobe remains: $proc" ;;
    esac
  done
}

check_scan_failures() (
  local fixture="$OUTPUT_DIR/scan-test"
  mkdir -m 700 -- "$fixture"
  ip() { return 0; }
  if (awk() { return 2; }; assert_no_resources fixture "$fixture") 2>/dev/null; then
    lab_die "namespace parser failure accepted as clean"
  fi
  if (grep() { return 2; }; assert_no_resources fixture "$fixture") 2>/dev/null; then
    lab_die "link scan failure accepted as clean"
  fi
)
check_scan_failures

for stage in after-namespaces after-nftables during-probes; do
  stage_dir="$OUTPUT_DIR/$stage"
  mkdir -m 700 -- "$stage_dir"
  # P0-06: the private mktemp suffix scopes both run IDs and truncated veth IDs.
  run_id="${OUTPUT_DIR##*.}${stage//-/}"
  snapshot_root "$stage_dir/root.before"
  # P0-06: timeouts are tooling initial values, not product performance targets.
  # Do not call the runner in an `if`: Bash would disable errexit in its functions.
  env ZHLAB_RUN_ID="$run_id" ZHLAB_INTERRUPT_AT="$stage" ZHLAB_PREFLIGHT_ONLY=0 \
    timeout --signal=TERM --kill-after=10s 120s \
    bash "$SCRIPT_DIR/run.sh" --calibrate --output "$stage_dir" \
    > "$stage_dir/runner.log" 2>&1 &
  CHILD_PID=$!
  set +e
  wait "$CHILD_PID"
  status=$?
  set -e
  CHILD_PID=
  printf '%s\n' "$status" > "$stage_dir/exit-status.txt"
  [[ "$status" -eq 143 ]] || lab_die "$stage: expected TERM exit 143, got $status (see $stage_dir/runner.log)"
  grep -Fx "interrupt_at=$stage" "$stage_dir/runner.log" >/dev/null || lab_die "$stage: checkpoint not reached"
  [[ -s "$stage_dir/run-summary.txt" ]] || lab_die "$stage: cleanup summary missing"
  snapshot_root "$stage_dir/root.after"
  assert_no_resources "$run_id" "$stage_dir"
  for item in ipv4 ipv6 links nft.sha256; do
    cmp -s "$stage_dir/root.before.$item" "$stage_dir/root.after.$item" || \
      lab_die "$stage: root $item changed (see $stage_dir)"
  done
  echo "interrupt_cleanup=$stage=passed"
done
