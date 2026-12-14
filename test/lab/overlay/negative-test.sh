#!/usr/bin/env bash
# P1-13: exercise missing-tool preflight failures on the overlay harness safely.
set -Eeuo pipefail
IFS=$'\n\t'
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd)
# shellcheck source=../lib/common.sh
source "$SCRIPT_DIR/../lib/common.sh"

[[ $(uname -s) == Linux ]] || lab_die "negative preflight test requires Linux"
lab_require_commands bash dirname uname id ip nft go mktemp cmp grep sha256sum rm

TMP_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/zhlab-ovl-neg.XXXXXXXX")
chmod 700 "$TMP_ROOT"
trap 'rm -rf -- "$TMP_ROOT"' EXIT

snapshot_readonly() {
  local prefix=$1
  ip netns list > "$prefix.netns"
  if [[ $(id -u) -eq 0 ]]; then
    ip -4 route show table all > "$prefix.ipv4"
    ip -6 route show table all > "$prefix.ipv6"
    ip -o link show > "$prefix.links"
    nft --stateless list ruleset | sha256sum > "$prefix.nft.sha256"
  fi
}

verify_unchanged() {
  local before=$1 after=$2 label=$3
  cmp -s "$before.netns" "$after.netns" || lab_die "$label: network namespaces changed"
  if [[ $(id -u) -eq 0 ]]; then
    local item
    for item in ipv4 ipv6 links nft.sha256; do
      cmp -s "$before.$item" "$after.$item" || lab_die "$label: root $item changed"
    done
  fi
}

build_restricted_path() {
  local omit=$1 dir=$2 cmd cmd_path
  mkdir -p -- "$dir"
  for cmd in bash dirname uname id ip nft go sha256sum cmp awk grep rm mktemp; do
    [[ "$cmd" == "$omit" ]] && continue
    cmd_path=$(command -v "$cmd") || lab_die "missing outer prerequisite: $cmd"
    ln -s "$cmd_path" "$dir/$cmd"
  done
}

run_missing_tool_case() {
  local tool=$1 path_dir="$TMP_ROOT/no-$1" output status expected
  build_restricted_path "$tool" "$path_dir"
  snapshot_readonly "$TMP_ROOT/before-$tool"
  set +e
  output=$(cd "$REPO_ROOT" && PATH="$path_dir" ZHLAB_PREFLIGHT_ONLY=1 bash test/lab/overlay/run.sh 2>&1)
  status=$?
  set -e
  snapshot_readonly "$TMP_ROOT/after-$tool"
  verify_unchanged "$TMP_ROOT/before-$tool" "$TMP_ROOT/after-$tool" "missing_$tool"
  expected="missing required command: $tool"
  if [[ $status -eq 0 ]] || ! grep -Fq "$expected" <<<"$output"; then
    echo "$output" >&2
    lab_die "missing-$tool preflight did not fail as expected (exit=$status)"
  fi
  echo "overlay_preflight_missing_${tool}=passed"
}

run_invalid_arg_case() {
  local label=$1 expected=$2 output status
  shift 2
  snapshot_readonly "$TMP_ROOT/before-$label"
  set +e
  output=$(cd "$REPO_ROOT" && "$@" 2>&1)
  status=$?
  set -e
  snapshot_readonly "$TMP_ROOT/after-$label"
  verify_unchanged "$TMP_ROOT/before-$label" "$TMP_ROOT/after-$label" "$label"
  if [[ $status -eq 0 ]] || ! grep -Fq "$expected" <<<"$output"; then
    echo "$output" >&2
    lab_die "$label preflight did not fail as expected (exit=$status)"
  fi
  echo "overlay_preflight_${label}=passed"
}

(
  source "$SCRIPT_DIR/p115.sh"
  if p115_safe_output 'ordinary output' "$TMP_ROOT/missing-patterns" "$TMP_ROOT/evidence" 2>/dev/null ||
     [[ -e "$TMP_ROOT/evidence" ]]; then
    lab_die 'P1-15 published evidence without a readable key pattern file'
  fi
  grep() { if [[ $1 == -Eq ]]; then return 2; fi; command grep "$@"; }
  if p115_safe_output 'ordinary output' /dev/null "$TMP_ROOT/evidence" 2>/dev/null ||
     [[ -e "$TMP_ROOT/evidence" ]]; then
    lab_die 'P1-15 accepted a failed marker scan'
  fi
)

(
  source "$SCRIPT_DIR/s8.sh"
  BIN_DIR=$TMP_ROOT
  assert_daemon_alive() { :; }
  lab_ns_exec() { printf '%s\n' 'still present'; }
  grep() { return 2; }
  if (overlay_wait_for_status zhlab-test unused "$TMP_ROOT/status" absent present S8) 2>/dev/null; then
    lab_die 'S8 accepted an unreadable status as proof of absence'
  fi
  rc=0
  s8_resources_absent zhlab-test '' '' '' '' 2>/dev/null || rc=$?
  [[ $rc == 2 ]] || lab_die 'S8 failed to distinguish a teardown scan error from a match'
)

run_missing_tool_case nft
run_missing_tool_case ip
run_missing_tool_case go
run_invalid_arg_case unknown_flag "unknown argument: --bogus" env ZHLAB_PREFLIGHT_ONLY=1 bash test/lab/overlay/run.sh --bogus
run_invalid_arg_case bad_interrupt_stage "invalid ZHLAB_INTERRUPT_AT: bogus" env ZHLAB_PREFLIGHT_ONLY=1 ZHLAB_INTERRUPT_AT=bogus bash test/lab/overlay/run.sh
echo "overlay_negative_checks_passed=5"
