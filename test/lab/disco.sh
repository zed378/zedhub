#!/usr/bin/env bash
# P2-02 privileged NAT-lab disco check. Like stun.sh it sources run.sh with
# ZHLAB_TOPOLOGY_ONLY=1, so all resources stay zhlab-scoped and run.sh cleans up.
set -Eeuo pipefail
IFS=$'\n\t'
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

usage() {
  cat <<'EOF'
Usage: test/lab/disco.sh [--output DIR]
For each of the five NAT profiles of test/lab/run.sh, a member behind the NAT
probes a responder with an authenticated Ping, and a third party floods the
responder with forged packets. Checks the confirmation, the address that the
responder observed, that forged packets get zero bytes back, and that a dropped
path gives no confirmation. It does not start zedhubd.
EOF
}

OUTPUT_DIR=
while (($#)); do
  case "$1" in
    --output) (($# >= 2)) || lab_die "--output requires a directory"; OUTPUT_DIR=$2; shift ;;
    -h|--help) usage; exit 0 ;;
    *) lab_die "unknown argument: $1" ;;
  esac
  shift
done

if [[ -n "$OUTPUT_DIR" ]]; then
  for existing in "$OUTPUT_DIR"/disco-*; do
    if [[ -e "$existing" || -L "$existing" ]]; then
      lab_die "existing disco lab evidence: use a fresh output directory"
    fi
  done
fi

RUN_TMP=
ACTIVE_PIDS=()

stop_active() {
  local pid rc=0
  for pid in "${ACTIVE_PIDS[@]}"; do
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" || rc=1
  done
  ACTIVE_PIDS=()
  return "$rc"
}

disco_cleanup() {
  local status=$?
  trap '' INT TERM
  set +e
  stop_active || { ((status != 0)) || status=1; }
  if [[ -n "$RUN_TMP" && -d "$RUN_TMP" ]]; then
    rm -rf -- "$RUN_TMP" || { ((status != 0)) || status=1; }
  fi
  if declare -F cleanup >/dev/null 2>&1; then
    (exit "$status")
    cleanup
  fi
  exit "$status"
}
trap disco_cleanup EXIT

if [[ -n "$OUTPUT_DIR" ]]; then
  set -- --output "$OUTPUT_DIR"
else
  set --
fi
ZHLAB_TOPOLOGY_ONLY=1
# shellcheck source=run.sh
source "$SCRIPT_DIR/run.sh"
[[ -n "${RUN_ID:-}" && -n "${SVC_NS:-}" && -n "${OUTPUT_DIR:-}" ]] || lab_die "topology setup did not initialize run state"
trap disco_cleanup EXIT

TMPDIR_BASE=${TMPDIR:-/tmp}
[[ "$TMPDIR_BASE" == /* ]] || lab_die "TMPDIR must be an absolute path"
RUN_TMP=$(mktemp -d "$TMPDIR_BASE/zhlab-disco-$RUN_ID.XXXXXX")
chmod 700 -- "$RUN_TMP"
PROBE="$RUN_TMP/discoprobe"
(cd -- "$REPO_ROOT" && go build -trimpath -o "$PROBE" ./test/lab/cmd/discoprobe)

json_int() {
  local val
  val=$(sed -n "s/.*\"$2\":\([0-9][0-9]*\).*/\1/p" "$1")
  [[ "$val" =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "$val"
}

json_str() { sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p" "$1"; }

# expect_int FILE KEY OP VALUE compares one number of a probe result.
expect_int() {
  local val
  val=$(json_int "$1" "$2") || lab_die "missing $2 in $1"
  case "$3" in
    eq) ((val == $4)) ;;
    gt) ((val > $4)) ;;
    *) lab_die "unknown comparison $3" ;;
  esac || lab_die "$2=$val in $1, expected $3 $4"
}

start_responder() {
  local label=$1 port=$2
  lab_ns_spawn "$SVC_NS" "$PROBE" -mode=respond -local-port="$port" -duration=60s \
    -key-out="$RUN_TMP/$label.responder" -peer-key="$RUN_TMP/$label.prober" \
    >"$OUTPUT_DIR/disco-$label-responder.json" 2>"$OUTPUT_DIR/disco-$label-responder.err" &
  ACTIVE_PIDS+=("$!")
}

mapfile -t PROFILE_ROWS < "$OUTPUT_DIR/profiles.tsv"
[[ ${#PROFILE_ROWS[@]} -eq 5 ]] || lab_die "expected 5 profiles, found ${#PROFILE_ROWS[@]}"

port=7100
for row in "${PROFILE_ROWS[@]}"; do
  IFS=$'\t' read -r profile member nat member_ip public_ip service_ip _ <<<"$row"
  port=$((port + 1))
  target="$service_ip:$port"
  start_responder "$profile" "$port"

  # The flood starts in another profile's NAT namespace. A second flow of the
  # member would share its one fixed public port, and lo is down in SVC_NS.
  attacker="zhlab-$RUN_ID-full-cone-nat"
  [[ "$profile" != full-cone ]] || attacker="zhlab-$RUN_ID-port-restricted-nat"
  lab_ns_exec "$attacker" "$PROBE" -mode=attack -local-port=40100 -target="$target" -duration=20s \
    -peer-key="$RUN_TMP/$profile.prober" \
    >"$OUTPUT_DIR/disco-$profile-attack.json" 2>"$OUTPUT_DIR/disco-$profile-attack.err" &
  attack_pid=$!
  probe_json="$OUTPUT_DIR/disco-$profile-probe.json"
  probe_rc=0
  lab_ns_exec "$member" "$PROBE" -mode=probe -local-port=40000 -target="$target" -duration=10s \
    -key-out="$RUN_TMP/$profile.prober" -peer-key="$RUN_TMP/$profile.responder" \
    >"$probe_json" 2>"$OUTPUT_DIR/disco-$profile-probe.err" || probe_rc=$?
  wait "$attack_pid" || lab_die "$profile attack did not finish"
  ((probe_rc == 0)) || lab_die "$profile probe failed"
  stop_active || lab_die "$profile responder failed"

  expect_int "$probe_json" confirmed eq 1
  [[ "$(json_str "$probe_json" remote)" == "$target" ]] || lab_die "$profile confirmed another remote"
  observed=$(json_str "$probe_json" observedSelf)
  [[ "${observed%:*}" == "$public_ip" ]] || lab_die "$profile observed ${observed%:*}, expected $public_ip"
  expect_int "$OUTPUT_DIR/disco-$profile-attack.json" sent gt 0
  expect_int "$OUTPUT_DIR/disco-$profile-attack.json" replyBytes eq 0
  responder_json="$OUTPUT_DIR/disco-$profile-responder.json"
  expect_int "$responder_json" DroppedUnknown gt 0
  expect_int "$responder_json" DroppedAuthFailed gt 0
  expect_int "$responder_json" DroppedRateLimit gt 0
  expect_int "$responder_json" Confirmed eq 0
  expect_int "$responder_json" PongsSent gt 0
  echo "disco_profile=${profile}=passed observed=${observed}" | tee -a "$OUTPUT_DIR/result.txt"
  if [[ "$profile" == port-restricted ]]; then
    BLOCK_NAT=$nat BLOCK_MEMBER=$member BLOCK_IP=$member_ip BLOCK_SERVICE=$service_ip
  fi
done

# A blocked path must stay unconfirmed: no fallback, no confirmation (AB-10).
start_responder blocked 7110
lab_ns_exec "$BLOCK_NAT" nft insert rule ip "zhlab-$RUN_ID-3" forward ip saddr "$BLOCK_IP" ip daddr "$BLOCK_SERVICE" udp dport 7110 counter drop
lab_ns_exec "$BLOCK_MEMBER" "$PROBE" -mode=probe -local-port=40000 -target="$BLOCK_SERVICE:7110" -duration=4s \
  -key-out="$RUN_TMP/blocked.prober" -peer-key="$RUN_TMP/blocked.responder" \
  >"$OUTPUT_DIR/disco-blocked-probe.json" 2>"$OUTPUT_DIR/disco-blocked-probe.err" || lab_die "blocked probe failed"
stop_active || lab_die "blocked responder failed"
expect_int "$OUTPUT_DIR/disco-blocked-probe.json" sent gt 0
expect_int "$OUTPUT_DIR/disco-blocked-probe.json" confirmed eq 0
expect_int "$OUTPUT_DIR/disco-blocked-responder.json" PongsSent eq 0
echo "disco_blocked=passed" | tee -a "$OUTPUT_DIR/result.txt"
echo "disco_lab=passed" | tee -a "$OUTPUT_DIR/result.txt"
