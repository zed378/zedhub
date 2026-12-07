#!/usr/bin/env bash
# P1-14 / ADR-119: synthetic first-stream experiment, never a connector manager.
# Invoke with bash, never bash -x: arbitrary arguments must not enter evidence.
set +x
set +v
set -Eeuo pipefail
umask 077
unset TUNNEL_TOKEN TUNNEL_TOKEN_FILE SSLKEYLOGFILE

fail() { printf '%s\n' 'p1-14: refused or failed; review prerequisites and U223 gaps' >&2; exit 1; }
dry=0
# A strict argument allowlist rejects every token value/path without inspecting,
# opening, or echoing it (AB-21). There are no positional or credential options.
for arg in "$@"; do
  [[ "$arg" == --dry-run ]] || fail
  dry=1
done
[[ $EUID == 0 && -n ${P114_HOSTNAME:-} ]] || fail
duration=${P114_DURATION:-5m}
[[ "$duration" =~ ^[1-9][0-9]{0,4}[smh]$ ]] || fail
# Validate in memory; neither public hostname nor normalized origin is emitted.
python3 - "$duration" <<'PY' || fail
import os, re, sys
h = os.environ['P114_HOSTNAME']
if (len(h) > 253 or '.' not in h or not h.isascii() or
    any(not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', s)
        for s in h.split('.'))):
    sys.exit(1)
d = sys.argv[1]
seconds = int(d[:-1]) * {'s': 1, 'm': 60, 'h': 3600}[d[-1]]
# Initial orchestration minimum: enough time for handshake and two audited writes.
sys.exit(0 if 60 <= seconds <= 86400 else 1)
PY

if ((dry)); then
  cat <<'PLAN'
p1-14: dry run; no files or network changes
1. Verify Linux/root, offline-built binaries, CERT_DIR and an isolated zhlab namespace with public egress.
2. Initialize a fresh synthetic DB with labinject init-db; admin bootstrap; create network and protected pre-auth files.
3. Start only the owned origin on 127.0.0.1:9999 using CERT_DIR; leave the existing connector untouched.
4. Fetch presented public CA certificates for <redacted>; write agent config without controllerURL.
5. Enroll the observed agent and a synthetic grant peer in the namespace through <redacted>; stop daemons cleanly.
6. Run experiment.py observe for P114_DURATION (default 5m); create and revoke an ordinary audited grant during the window.
7. Record fixed results only; update receipt is pending separate instrumentation.
8. Stop/reap owned children; remove temporary synthetic state; compare root networking before/after.
p1-14: real execution blocked pending clarification of required hostname persistence in protected agent state
PLAN
  exit 0
fi

# U223 gap: ADR-113 requires persistence of the supplied origin in three state
# records. The R38 brief prohibits the hostname in ANY file. No opt-in switch
# silently weakens that instruction. Coordinator must resolve it before wiring
# the reviewed orchestration below into this entry point.
fail

# Prepared execution body. Deliberately unreachable until the gap above is
# resolved; keeping it here makes the proposed lab operations reviewable.
run_experiment() {
  [[ $(uname -s) == Linux ]] || fail
  local tool ns=${P114_NAMESPACE:-} script_dir repo bin work= evidence= controller_pid= daemon_pid= probe_pid=
  local node_a node_b network line key cfg sock attempt before= after= node
  [[ "$ns" =~ ^zhlab-[A-Za-z0-9_-]{1,40}$ ]] || fail
  script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
  repo=$(CDPATH= cd -- "$script_dir/../../.." && pwd)
  bin=${P114_BIN_DIR:-$repo/bin}
  for tool in ip nft python3 openssl timeout sha256sum cmp mktemp rm stat; do
    command -v "$tool" >/dev/null || fail
  done
  for tool in zedhub-controller zedhubd zedhub labinject labtls zhlab-streamprobe; do
    [[ -x "$bin/$tool" ]] || fail
  done
  bin=$(CDPATH= cd -- "$bin" && pwd)
  [[ -n ${CERT_DIR:-} && -f "$CERT_DIR/controller.pem" && -f "$CERT_DIR/controller.key" ]] || fail
  # ADR-119: never create root links/routes/rules to get namespace Internet.
  # Operator supplies a reviewed, exclusively reserved zhlab namespace. Refuse
  # an alias for the root namespace even if its name has the right prefix.
  [[ $(stat -Lc %i /proc/self/ns/net) != $(ip netns exec "$ns" stat -Lc %i /proc/self/ns/net) ]] || fail
  ulimit -c 0
  # AB-21: child diagnostics go to /dev/null; only literal result strings are
  # retained. Private node keys remain on this node host, outside evidence.
  exec 3>&1
  exec >/dev/null 2>&1
  result() { printf '%s\n' "$1" >> "$evidence/result.txt"; }
  root_digest() {
    { ip -4 route show table all && ip -6 route show table all && ip -o link show && nft --stateless list ruleset; } | sha256sum
  }
  stop_owned() {
    local var=$1 pid=${!1} i rc=0
    [[ -n "$pid" ]] || return 0
    kill -TERM "$pid" 2>/dev/null || true
    for ((i=0; i<200; i++)); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.05
    done
    if kill -0 "$pid" 2>/dev/null; then kill -KILL "$pid" 2>/dev/null || true; rc=1; fi
    wait "$pid" || rc=1
    printf -v "$var" ''
    return "$rc"
  }
  cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    set +e
    stop_owned probe_pid || rc=1
    stop_owned daemon_pid || rc=1
    stop_owned controller_pid || rc=1
    if [[ -n "$before" && -n "$evidence" ]]; then
      after=$(root_digest) || rc=1
      if [[ "$before" == "$after" ]]; then result 'root_network_unchanged=true'; else result 'root_network_unchanged=false'; rc=1; fi
    fi
    # Paths are exclusively mktemp-created constants; never remove CERT_DIR,
    # the pre-provisioned namespace, or any connector object (ADR-119).
    if [[ -n "$work" ]]; then rm -rf -- "$work" || rc=1; fi
    if [[ -n "$evidence" ]]; then
      if ((rc == 0)); then result 'orchestration=completed'; else result 'orchestration=failed'; fi
    fi
    printf '%s\n' 'p1-14: scoped cleanup finished; inspect fixed result file in /tmp/zhlab-p114-evidence.*' >&3
    exit "$rc"
  }
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  work=$(mktemp -d /tmp/zhlab-p114-state.XXXXXXXX)
  evidence=$(mktemp -d /tmp/zhlab-p114-evidence.XXXXXXXX)
  chmod 700 "$work" "$evidence"
  before=$(root_digest)
  mkdir -m 700 "$work/db" "$work/a" "$work/b"
  "$bin/labtls" -mode=pepper -out="$work/pepper"
  # ADR-080: admin commands must not initialize/migrate an empty database.
  "$bin/labinject" -mode=init-db -db="$work/db/controller.db"
  admin() { timeout --signal=TERM --kill-after=2s 20s "$bin/zedhub-controller" admin "$@" --db "$work/db/controller.db"; }
  admin bootstrap --pepper-file "$work/pepper"
  line=$(admin network create --pepper-file "$work/pepper" --name net1 --ipv4-prefix 100.64.10.0/24)
  local uuid='^id=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}) '
  [[ "$line" =~ $uuid ]] || fail
  network=${BASH_REMATCH[1]}
  for node in a b; do
    line=$(admin preauth-key create --pepper-file "$work/pepper" --network "$network")
    key=${line#*key=}; key=${key%% *}
    [[ "$key" =~ ^zhpa_[A-Za-z0-9_-]{43}$ ]] || fail
    printf '%s\n' "$key" > "$work/$node/preauth"
    chmod 600 "$work/$node/preauth"
    unset key line
  done
  result 'synthetic_db=initialized'
  python3 "$script_dir/experiment.py" origin --binary "$bin/zedhub-controller" \
    --cert-dir "$CERT_DIR" --db "$work/db/controller.db" --pepper-file "$work/pepper" \
    --controller-id controller.zhlab.test &
  controller_pid=$!
  for ((attempt=0; attempt<100; attempt++)); do
    kill -0 "$controller_pid" || fail
    if timeout --signal=TERM --kill-after=2s 5s "$bin/labtls" -mode=probe -ca="$CERT_DIR/controller.pem" -url=https://127.0.0.1:9999/healthz \
      -server-name=controller.zhlab.test -expect-status=200; then break; fi
    sleep 0.1
  done
  ((attempt < 100)) || fail
  result 'origin=ready'
  ip netns exec "$ns" python3 "$script_dir/experiment.py" bundle --hostname "$P114_HOSTNAME" --output "$work/edge-ca.pem"
  result 'edge_bundle=fetched'
  # Two sequential synthetic identities are needed for a non-self grant. Only
  # node A is observed; node B is stopped before the observation (ADR-029).
  for node in a b; do
    cfg="$work/$node/agent.json"; sock="$work/$node/agent.sock"
    python3 - "$cfg" "$work/$node/state" "$work/edge-ca.pem" <<'PY'
import json, os, sys
os.mkdir(sys.argv[2], 0o700)
with open(sys.argv[1], 'x', encoding='utf-8') as f:
    json.dump(dict(controllerID='controller.zhlab.test', caFile=sys.argv[3],
                   stateDir=sys.argv[2], listenPort=51820, interfaceName='zhlab-p114'), f)
PY
    ip netns exec "$ns" "$bin/zedhubd" --config "$cfg" --socket "$sock" &
    daemon_pid=$!
    for ((attempt=0; attempt<100; attempt++)); do
      kill -0 "$daemon_pid" || fail
      [[ ! -S "$sock" ]] || break
      sleep 0.1
    done
    [[ -S "$sock" ]] || fail
    python3 "$script_dir/experiment.py" enroll --binary "$bin/zedhub" --hostname "$P114_HOSTNAME" \
      --namespace "$ns" --socket "$sock" --network "$network" --preauth-key-file "$work/$node/preauth"
    stop_owned daemon_pid || fail
    [[ ! -e "$sock" ]] || fail
  done
  node_a=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["node_id"])' "$work/a/state/identity.json")
  node_b=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["node_id"])' "$work/b/state/identity.json")
  # ADR-091: synthetic numeric endpoints are explicit admin settings. This
  # transport-only probe sends no WireGuard packets and claims no data path.
  admin node set-endpoint "$node_a" --network "$network" --endpoint 192.0.2.1:51820
  admin node set-endpoint "$node_b" --network "$network" --endpoint 192.0.2.2:51820
  result 'agents=enrolled_and_stopped'
  ip netns exec "$ns" python3 "$script_dir/experiment.py" observe --binary "$bin/zhlab-streamprobe" \
    --config "$work/a/agent.json" --duration "$duration" &
  probe_pid=$!
  # Initial timing values, not delivery evidence. The current probe has no
  # snapshot/update receipt channel; see U223 Changes needed elsewhere.
  sleep 20
  kill -0 "$probe_pid" || fail
  admin grant create --network "$network" --source "$node_a" --dest "$node_b"
  result 'grant=created'
  sleep 5
  kill -0 "$probe_pid" || fail
  admin grant revoke --network "$network" --source "$node_a" --dest "$node_b"
  result 'grant=revoked'
  wait "$probe_pid" || { probe_pid=; fail; }
  probe_pid=
  result 'stream=observed'
  result 'update_delivery=not_verified'
  exit 0
}
