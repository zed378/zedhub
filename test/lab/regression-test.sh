#!/usr/bin/env bash
# Regression checks for test/lab/run.sh (P0-06/P0-07). Run as root on the lab VM.
# The recovery case replaces ip with a recording stub and touches no namespace.
# The calibration case creates and removes only this run's zhlab- namespaces.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
[[ $(id -u) -eq 0 ]] || { echo 'regression-test: requires root' >&2; exit 1; }

check_recovery() (
  set -euo pipefail
  work=$(mktemp -d /tmp/zhlab-recovery.XXXXXX)
  export work
  trap 'rm -rf -- "$work"' EXIT
  ip() {
    # run.sh sets IFS without a space, which would change how "$*" joins.
    local IFS=' '
    case "$*" in
      'route show') [[ ! -s $work/deleted ]] ;;
      '-6 route show') return 0 ;;
      'netns add zhlab-preflight-'*|'netns add zhlab-signalcheck-svc')
        printf '%s\n' "$3" > "$work/created"
        kill -TERM "$$" ;;
      'netns list')
        [[ ${fail_list:-0} == 0 ]] || return 1
        printf '%s\n' zhlab-check-full-cone-member zhlab-check-full-cone-provider zhlab-check-svc ;;
      'netns del '*)
        printf '%s\n' "$3" >> "$work/deleted"
        [[ $3 != zhlab-check-full-cone-member ]] ;;
      *) return 1 ;;
    esac
  }
  export -f ip
  if bash test/lab/run.sh --cleanup check; then exit 1; fi
  printf '%s\n' zhlab-check-full-cone-member zhlab-check-svc | cmp - "$work/deleted"
  : > "$work/deleted"
  if fail_list=1 bash test/lab/run.sh --cleanup check; then exit 1; fi
  [[ ! -s $work/deleted ]]
  status=0
  ZHLAB_PREFLIGHT_ONLY=1 bash test/lab/run.sh || status=$?
  [[ $status == 143 && -s $work/created ]]
  cmp "$work/created" "$work/deleted"
  : > "$work/deleted"
  status=0
  ZHLAB_RUN_ID=signalcheck bash test/lab/run.sh --output "$work/signal" || status=$?
  [[ $status == 143 && -s $work/signal/run-summary.txt ]]
  grep -Fx 'root_ipv4_routes_unchanged=false' "$work/signal/run-summary.txt"
  printf '%s\n' zhlab-signalcheck-svc | cmp - "$work/deleted"
  unset -f ip
)

check_calibration() (
  set -euo pipefail
  work=$(mktemp -d /tmp/zhlab-results.XXXXXX)
  trap 'rm -rf -- "$work"' EXIT
  out="$work/calibration only"
  bash test/lab/run.sh --calibrate --output "$out"
  grep -Fx 'calibration=passed' "$out/result.txt"
  awk '/^raw_udp=passed/ {exit 1}' "$out/result.txt"
  cp "$out/profiles.tsv" "$work/original"
  if bash test/lab/run.sh --calibrate --output "$out" 2> "$work/error"; then exit 1; fi
  grep -F 'existing lab evidence' "$work/error"
  cmp "$work/original" "$out/profiles.tsv"
)

check_recovery
echo 'lab_regression_recovery=passed'
check_calibration
echo 'lab_regression_calibration=passed'
