#!/usr/bin/env bash
# P0-06.5: exercise missing-tool preflight failures safely without mutating the host.
set -Eeuo pipefail
IFS=$'\n\t'
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

[[ $(uname -s) == Linux ]] || lab_die "negative preflight test requires Linux"
lab_require_commands bash dirname uname id ip nft go mktemp cmp timeout env sha256sum rm

TMP_ROOT=
cleanup_temp() {
  local status=$?
  trap - EXIT
  trap '' INT TERM
  if [[ -n $TMP_ROOT ]] && ! rm -rf -- "$TMP_ROOT"; then
    if ((status == 0)); then status=1; fi
  fi
  exit "$status"
}
install_cleanup() {
  trap cleanup_temp EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
}
install_cleanup
temp_parent=${TMPDIR:-/tmp}
[[ $temp_parent == /* ]] || temp_parent="$PWD/$temp_parent"
TMP_ROOT=$(mktemp -d "$temp_parent/zhlab-neg.XXXXXXXX")
chmod 700 "$TMP_ROOT"

check_temp_cleanup() {
  local fixture="$TMP_ROOT/cleanup" status=0
  mkdir -- "$fixture"
  (
    TMP_ROOT=$fixture
    install_cleanup
    exit 17
  ) || status=$?
  [[ $status == 17 && ! -e $fixture ]] || lab_die "temporary cleanup lost status or left files"
}
check_temp_cleanup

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
  for cmd in bash dirname uname id ip nft go; do
    [[ "$cmd" == "$omit" ]] && continue
    cmd_path=$(command -v "$cmd") || lab_die "missing outer prerequisite: $cmd"
    ln -s "$cmd_path" "$dir/$cmd"
  done
}

is_missing_tool_failure() {
  [[ $2 == 1 && $3 == "test-lab: missing required command: $1" ]]
}

if is_missing_tool_failure nft 124 'test-lab: missing required command: nft'; then
  lab_die "timeout accepted as missing nft"
fi
if is_missing_tool_failure ip 1 'test-lab: missing required command: iptables'; then
  lab_die "missing iptables accepted as missing ip"
fi

run_missing_tool_case() {
  local tool=$1 path_dir="$TMP_ROOT/no-$1" output status
  build_restricted_path "$tool" "$path_dir"
  snapshot_readonly "$TMP_ROOT/before-$tool"
  set +e
  output=$(cd "$REPO_ROOT" && [[ -x "$path_dir/bash" ]] && ZHLAB_PREFLIGHT_ONLY=1 timeout --kill-after=10s 120s \
    env PATH="$path_dir" bash test/lab/run.sh 2>&1)
  status=$?
  set -e
  snapshot_readonly "$TMP_ROOT/after-$tool"
  verify_unchanged "$TMP_ROOT/before-$tool" "$TMP_ROOT/after-$tool" "missing_$tool"
  if ! is_missing_tool_failure "$tool" "$status" "$output"; then
    lab_die "missing-$tool preflight did not fail as expected (exit=$status)"
  fi
  echo "calibration_assertion=preflight_missing_${tool}=passed"
}

run_missing_tool_case nft
run_missing_tool_case ip
echo "negative_checks_passed=2"
