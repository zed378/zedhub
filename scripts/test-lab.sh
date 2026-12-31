#!/usr/bin/env bash
# Runs the privileged Linux labs one after another. They share the timing of one
# host, so they never run side by side.
set -Eeuo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

# Every lab with a pass or a fail. The scripts that only measure (matrix, perf,
# capacity, memory) and alerts, which needs a Prometheus binary, run by name.
DEFAULT=(topology packets overlay stun disco candidates relay upgrade portmap roam
  multipath netcheck proxy redaction join acl dns subnet exit lease)
BY_NAME=(matrix perf capacity memory alerts)

usage() {
  cat <<USAGE
Usage: scripts/test-lab.sh [--list] [--output DIR] [LAB...]
Runs the named labs, or all default labs, and fails if one of them fails. It
needs root on a Linux host that you can throw away.

Default: ${DEFAULT[*]}
By name: ${BY_NAME[*]}

ZHLAB_BIN_DIR selects prebuilt programs for the labs that accept it.
USAGE
}

die() { echo "test-lab: $1" >&2; exit 1; }

OUT=
labs=()
while (($#)); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --list) printf '%s\n' "${DEFAULT[@]}" "${BY_NAME[@]}"; exit 0 ;;
    --output) (($# >= 2)) || die '--output requires a directory'; OUT=$2; shift ;;
    -*) die "unknown option: $1" ;;
    *) labs+=("$1") ;;
  esac
  shift
done
# Check every name first: a wrong last name must not cost the whole run.
for lab in ${labs[@]+"${labs[@]}"}; do
  [[ " ${DEFAULT[*]} ${BY_NAME[*]} " == *" $lab "* ]] || die "unknown lab: $lab (see --list)"
done
((${#labs[@]})) || labs=("${DEFAULT[@]}")

[[ $(uname -s) == Linux ]] || die 'requires an explicitly selected dedicated Linux host'
for tool in ip nft go; do
  command -v "$tool" >/dev/null || die "missing command: $tool"
done
[[ $(id -u) == 0 ]] || die 'requires root on the dedicated Linux host; ordinary checks do not'

umask 077
if [[ -z "$OUT" ]]; then
  OUT=$(mktemp -d /tmp/zhlab-all.XXXXXX)
else
  mkdir -p -- "$OUT"
  [[ -z $(ls -A -- "$OUT") ]] || die 'use an empty output directory'
  OUT=$(CDPATH= cd -P -- "$OUT" && pwd)
fi
cd -- "$ROOT"

if [[ -z "${ZHLAB_BIN_DIR:-}" ]]; then
  export ZHLAB_BIN_DIR="$OUT/bin"
  mkdir -- "$ZHLAB_BIN_DIR"
  go build -trimpath -o "$ZHLAB_BIN_DIR/" ./cmd/... ./test/lab/cmd/...
  go build -trimpath -o "$ZHLAB_BIN_DIR/labinject" ./test/lab/overlay/inject
fi

# Runs as a job of its own: exec makes the signal of stop reach the lab itself.
run_lab() {
  case "$1" in
    topology) exec bash test/lab/run.sh --output "$OUT/$1" ;;
    overlay) exec bash test/lab/overlay/run.sh --output "$OUT/$1" ;;
    packets)
      exec env ZEDHUB_TEST_NFT_NETNS=1 ZEDHUB_TEST_NFT_PACKETS=1 ZEDHUB_TEST_WG_PACKETS=1 \
        go test -count=1 -timeout 10m ./internal/agent/filter ./test/wgpacket ;;
    *) exec bash "test/lab/$1.sh" --output "$OUT/$1" ;;
  esac
}

child=
stop() {
  trap '' INT TERM
  if [[ -n "$child" ]]; then
    kill -TERM "$child" 2>/dev/null || true
    wait "$child" || true # The lab removes its own namespaces.
  fi
  exit "$1"
}
trap 'stop 130' INT
trap 'stop 143' TERM

failed=()
for lab in "${labs[@]}"; do
  start=$SECONDS
  rc=0
  run_lab "$lab" > "$OUT/$lab.log" 2>&1 < /dev/null &
  child=$!
  wait "$child" || rc=$?
  child=
  if ((rc == 0)); then
    printf 'test-lab: %-10s PASS %4d s\n' "$lab" $((SECONDS - start))
  else
    failed+=("$lab")
    printf 'test-lab: %-10s FAIL %4d s (exit %d)\n' "$lab" $((SECONDS - start)) "$rc"
    tail -n 15 -- "$OUT/$lab.log" | sed 's/^/    /'
  fi
done
printf 'test-lab: %d of %d labs passed, evidence in %s\n' $((${#labs[@]} - ${#failed[@]})) "${#labs[@]}" "$OUT"
((${#failed[@]} == 0)) || exit 1
