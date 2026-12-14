#!/usr/bin/env bash
# Unprivileged regression checks for test/lab/overlay/run.sh (P1-13). Each case
# loads functions from the runner and replaces every host command with a stub.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.."

# Cleanup: snapshot failures emit the same bytes as the successful case.
(
  set -Eeuo pipefail
  runner=test/lab/overlay/run.sh
  body=$(sed -n '/^cleanup() {$/,/^trap cleanup EXIT$/p' "$runner")
  [[ $body == *'trap cleanup EXIT'* ]]
  OUTPUT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/zhlab-cleanup test.XXXXXX")
  trap 'rm -rf -- "$OUTPUT_DIR"' EXIT
  RUN_ID=test RUN_TAG=zhlab-test CLEANED=0 FIXTURE_DIR_OWNED=0
  OWNED_PIDS=() NAMESPACES=()
  for name in ip4-route ip6-route links; do
    : > "$OUTPUT_DIR/root-$name.before.txt"
  done
  sha256sum </dev/null > "$OUTPUT_DIR/root-nft.before.sha256"
  nft() { [[ $fault != nft ]]; }
  ip() {
    case $1 in
      -4) [[ $fault != route ]] ;;
      netns)
        if [[ $fault == leftover ]]; then echo zhlab-test-svc; fi
        [[ $fault != list ]] ;;
      *) return 0 ;;
    esac
  }
  kill() { return 0; }
  sleep() { return 0; }
  wait() { touch "$OUTPUT_DIR/blocked"; }
  for fault in none leftover list route nft interrupted stuck summary; do
    expected=1 initial=0
    OWNED_PIDS=()
    if [[ $fault == stuck ]]; then OWNED_PIDS=(123); fi
    if [[ $fault == none ]]; then expected=0; fi
    if [[ $fault == interrupted ]]; then expected=143 initial=143 fault=leftover; fi
    rm -f -- "$OUTPUT_DIR/run-summary.txt"
    if [[ $fault == summary ]]; then mkdir "$OUTPUT_DIR/run-summary.txt"; fi
    rc=0
    (eval "$body"; exit "$initial") || rc=$?
    [[ $rc == "$expected" && ! -e "$OUTPUT_DIR/blocked" && ( $fault == summary || -s "$OUTPUT_DIR/run-summary.txt" ) ]] || {
      echo "$fault (initial $initial) returned $rc, expected $expected and summary" >&2
      exit 1
    }
  done
)
echo 'overlay_regression_cleanup=passed'

# A controller that never exits, a failed artifact read and a namespace
# collision. The fake wait records any attempt to block on a live process.
(
  set -Eeu -o pipefail
  runner=test/lab/overlay/run.sh
  OUTPUT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/zhlab-check.XXXXXX")
  trap 'rm -rf -- "$OUTPUT_DIR"' EXIT
  source test/lab/lib/common.sh
  eval "$(sed -n '/^stop_controller() {$/,/^}/p; /^assert_no_secrets_in_output() {$/,/^}/p; /^wait_for_status_json() {$/,/^}/p' "$runner")"
  CTRL_PID=123 BIN_DIR=unused
  kill() { return 0; }
  sleep() { return 0; }
  wait() { touch "$OUTPUT_DIR/blocked"; }
  drop_owned_pid() { :; }
  assert_daemon_alive() { :; }
  lab_ns_exec() { echo '{"peers":[]}'; }
  grep() { return 2; }
  : > "$OUTPUT_DIR/check.log"
  for check in controller scan absent; do
    set +e
    (
      set -e
      case $check in
        controller) stop_controller ;;
        scan) assert_no_secrets_in_output ;;
        absent) wait_for_status_json ns sock "$OUTPUT_DIR/status.json" absent peer test ;;
      esac
    )
    rc=$?
    set -e
    [[ $rc == 1 && ! -e "$OUTPUT_DIR/blocked" ]] || exit 1
  done
  wait() { return 7; }
  kill() { [[ $1 == -TERM ]]; }
  set +e
  (set -e; stop_controller)
  rc=$?
  set -e
  [[ $rc == 1 ]] || exit 1
  lab_ns_exists() { return 1; }
  ip() { return 1; }
  lab_delete_namespace() { touch "$OUTPUT_DIR/deleted"; }
  PREFLIGHT_ONLY=1
  preflight=$(sed -n '/^if .*PREFLIGHT_ONLY.*then$/,/^fi$/p' "$runner")
  [[ -n $preflight ]]
  set +e
  (set -e; eval "$preflight")
  rc=$?
  set -e
  [[ $rc == 1 && ! -e "$OUTPUT_DIR/deleted" ]] || exit 1
  setup=$(sed '/^IFS=/,$d' "$runner")
  (set -x; eval "$setup"; [[ $- != *x* ]]) || exit 1
  RUN_TAG=zhlab-test NAMESPACES=()
  eval "$(sed -n '/^new_namespace() {$/,/^}/p' "$runner")"
  ip() { builtin kill -TERM "$BASHPID"; }
  set +e
  (
    set -e
    trap 'exit 143' TERM
    trap 'printf "%s\\n" "${NAMESPACES[@]}" > "$OUTPUT_DIR/registered"' EXIT
    new_namespace zhlab-test-svc
  )
  rc=$?
  set -e
  [[ $rc == 143 && $(< "$OUTPUT_DIR/registered") == zhlab-test-svc ]]
)
echo 'overlay_regression_failures=passed'
