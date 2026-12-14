#!/usr/bin/env bash
# P1-13: exercise catchable TERM interruption cleanup across overlay setup stages
# without mutating root networking on the shared lab VM.
set -Eeuo pipefail
IFS=$'\n\t'
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../lib/common.sh
source "$SCRIPT_DIR/../lib/common.sh"

[[ $(uname -s) == Linux ]] || lab_die "interruption test requires Linux"
[[ $(id -u) -eq 0 ]] || lab_die "interruption test requires root"
lab_require_commands ip nft go bash timeout sha256sum cmp awk grep mktemp

OUTPUT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/zhlab-ovl-int.XXXXXXXX")
chmod 700 "$OUTPUT_DIR"
echo "overlay_interrupt_evidence=$OUTPUT_DIR"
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
  nft --stateless list ruleset > "$prefix.nft"
  sha256sum < "$prefix.nft" > "$prefix.nft.sha256"
}

assert_no_resources() {
  local run_id=$1 stage_dir=$2 namespace short_id rc=0
  local -a namespaces=()
  ip netns list > "$stage_dir/namespaces.after.txt"
  awk '{print $1}' "$stage_dir/namespaces.after.txt" > "$stage_dir/namespace-names.txt" || return 1
  mapfile -t namespaces < "$stage_dir/namespace-names.txt" || return 1
  for namespace in "${namespaces[@]}"; do
    [[ "$namespace" != "zhlab-$run_id-"* ]] || lab_die "namespace remains: $namespace"
    ip -n "$namespace" -o link show >> "$stage_dir/all-links.after.txt"
  done
  ip -o link show >> "$stage_dir/all-links.after.txt"
  short_id=${run_id:0:5}
  grep -E "zhlab-([abcns]1|[ens][123])-$short_id([@:[:space:]]|-)" "$stage_dir/all-links.after.txt" || rc=$?
  if [[ $rc == 0 ]]; then
    lab_die "run-owned veth remains for $run_id"
  elif [[ $rc != 1 ]]; then
    lab_die "could not scan links for $run_id"
  fi
}

(
  mkdir -m 700 -- "$OUTPUT_DIR/scan-test"
  ip() { :; }
  grep() { return 2; }
  if assert_no_resources check "$OUTPUT_DIR/scan-test" 2>/dev/null; then
    lab_die 'interruption test accepted a failed link scan'
  fi
  awk() { return 2; }
  grep() { return 1; }
  if assert_no_resources check "$OUTPUT_DIR/scan-test" 2>/dev/null; then
    lab_die 'interruption test accepted a failed namespace scan'
  fi
)

for stage in after-namespaces after-nftables after-topology; do
  stage_dir="$OUTPUT_DIR/$stage"
  mkdir -m 700 -- "$stage_dir"
  run_id="${OUTPUT_DIR##*.}ovl${stage//-/}"
  snapshot_root "$stage_dir/root.before"
  env ZHLAB_RUN_ID="$run_id" ZHLAB_INTERRUPT_AT="$stage" ZHLAB_PREFLIGHT_ONLY=0 \
    timeout --signal=TERM --kill-after=10s 120s \
    bash "$SCRIPT_DIR/run.sh" --output "$stage_dir" \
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
  echo "overlay_interrupt_cleanup=$stage=passed"
done
