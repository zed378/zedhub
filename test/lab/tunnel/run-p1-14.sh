#!/usr/bin/env bash
# P1-14 / ADR-119: synthetic first-stream experiment, never a connector manager.
# Invoke with bash, never bash -x: arbitrary arguments must not enter evidence.
set +x
set +v
set -Eeuo pipefail
umask 077
unset TUNNEL_TOKEN TUNNEL_TOKEN_FILE SSLKEYLOGFILE
unset HISTFILE BASH_ENV ENV
ulimit -c 0

fail() { printf '%s\n' 'p1-14: FAIL' >&2; exit 1; }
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
idle=0
case ${P114_IDLE:-0} in
  0) ;;
  1) idle=1 ;;
  *) fail ;;
esac
verify=0
case ${P114_VERIFY:-0} in
  0) ;;
  1) verify=1 ;;
  *) fail ;;
esac
((idle == 0 || verify == 0)) || fail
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
P114_IDLE=${P114_IDLE:-0} (set to 1 for the five-minute idle keepalive window)
P114_VERIFY=${P114_VERIFY:-0} (set to 1 to wait for snapshot and update receipt signals from the probe; not with P114_IDLE)
1. Verify Linux/root, offline-built binaries and P114_CERT_DIR; create an isolated zhlab namespace with user-mode egress or use P114_NAMESPACE.
2. Initialize a fresh synthetic DB with labinject init-db; admin bootstrap; create network and protected pre-auth files.
3. Start only the owned origin on 127.0.0.1:9999 using P114_CERT_DIR; leave the existing connector untouched.
4. Fetch presented public CA certificates for <redacted>; write the temporary protected agent config with controllerURL.
5. Enroll the observed agent and a synthetic grant peer in the namespace through <redacted>; stop daemons cleanly.
6. Run experiment.py observe for P114_DURATION (default 5m); normal mode creates and revokes an ordinary audited grant during the window.
7. With P114_IDLE=1, create/revoke that grant before observation and leave the stream idle for the window; record idle_window=true.
8. Record fixed results only; P114_VERIFY=1 requires snapshot and grant create/revoke receipt signals for update_delivery=verified; otherwise update_delivery=not_verified.
9. Stop/reap owned children; remove temporary synthetic state; compare root networking before/after.
PLAN
  exit 0
fi

# AB-21: all real-run diagnostics are discarded, including preflight failures.
exec 3>&1
exec >/dev/null 2>&1
trap 'printf "%s\n" "p1-14: FAIL" >&3' EXIT

# R39 clarification: ADR-113 origin persistence is allowed only in ephemeral
# protected agent state, outside the repository and evidence, deleted on exit.
run_experiment() {
  [[ $(uname -s) == Linux ]] || fail
  local tool ns=${P114_NAMESPACE:-} script_dir repo bin work= evidence= controller_pid= daemon_pid= probe_pid=
  local net_pid= egress_pid= own_ns=0 own_dns=0 cert_dir
  local root_inode target_inode holder_inode
  local node_a node_b network line key cfg sock attempt before= after= node
  [[ -z "$ns" || "$ns" =~ ^zhlab-[A-Za-z0-9_-]{1,40}$ ]] || fail
  script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
  repo=$(CDPATH= cd -- "$script_dir/../../.." && pwd)
  bin=${P114_BIN_DIR:-$repo/bin}
  for tool in ip nft python3 openssl timeout sha256sum cmp mktemp rm stat grep sleep mkdir chmod rmdir; do
    command -v "$tool" >/dev/null || fail
  done
  for tool in zedhub-controller zedhubd zedhub labinject labtls zhlab-streamprobe; do
    [[ -x "$bin/$tool" ]] || fail
  done
  bin=$(CDPATH= cd -- "$bin" && pwd)
  cert_dir=${P114_CERT_DIR:-$HOME/zerohub-lab/tunnel}
  [[ -f "$cert_dir/controller.pem" && -f "$cert_dir/controller.key" && -f "$cert_dir/origin-ca.pem" ]] || fail
  if [[ -z "$ns" ]]; then command -v slirp4netns >/dev/null || fail; fi
  # AB-21: child diagnostics go to /dev/null; only literal result strings are
  # retained. Private node keys remain on this node host, outside evidence.
  # BEGIN FIXED EVIDENCE
  result() {
    # AB-21: an allowlist prevents future child/input diagnostics entering evidence.
    case "$1" in
      root_network_unchanged=true|root_network_unchanged=false|orchestration=completed|orchestration=failed|synthetic_db=initialized|origin=ready|edge_bundle=fetched|agents=enrolled_and_stopped|grant=created|grant=revoked|stream=observed|idle_window=true|snapshot_received=true|update_delivery=verified|update_delivery=not_verified|result=PASS|result=FAIL) ;;
      *) return 1 ;;
    esac
    printf '%s\n' "$1" >> "$evidence/result.txt"
  }
  # END FIXED EVIDENCE
  root_digest() {
    { ip -4 route show table all && ip -6 route show table all && ip -o link show && nft --stateless list ruleset; } | sha256sum
  }
  stop_owned() {
    local var=$1 i rc=0
    local pid=${!var}
    [[ -n "$pid" ]] || return 0
    kill -TERM "$pid" 2>/dev/null || true
    for ((i=0; i<200; i++)); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.05
    done
    if kill -0 "$pid" 2>/dev/null; then kill -KILL "$pid" 2>/dev/null || true; rc=1; fi
    local status=0
    wait "$pid" || status=$?
    # P1-14: sleep/slirp terminate by SIGTERM; production daemons exit cleanly.
    [[ "$status" == 0 || ( "$var" =~ ^(net_pid|egress_pid)$ && "$status" == 143 ) ]] || rc=1
    printf -v "$var" ''
    return "$rc"
  }
  cleanup() {
    local original=$? rc=0
    trap - EXIT
    trap '' INT TERM
    set +e
    rc=$original
    stop_owned probe_pid || rc=1
    stop_owned daemon_pid || rc=1
    stop_owned controller_pid || rc=1
    stop_owned egress_pid || rc=1
    stop_owned net_pid || rc=1
    # ADR-119: only this run's successfully created zhlab objects are removed.
    if ((own_ns)); then ip netns delete "$ns" || rc=1; fi
    if ((own_dns)); then
      rm -f -- "/etc/netns/$ns/resolv.conf" || rc=1
      rmdir -- "/etc/netns/$ns" || rc=1
    fi
    if [[ -n "$before" && -n "$evidence" ]]; then
      if after=$(root_digest) && [[ "$before" == "$after" ]]; then
        result 'root_network_unchanged=true' || rc=1
      else
        result 'root_network_unchanged=false'
        rc=1
      fi
    fi
    # Paths are exclusively mktemp-created constants; never remove P114_CERT_DIR,
    # the pre-provisioned namespace, or any connector object (ADR-119).
    if [[ -n "$work" ]]; then rm -rf -- "$work" || rc=1; fi
    if [[ -n "$evidence" ]]; then
      if ((rc == 0)); then
        result 'orchestration=completed' && result 'result=PASS' || rc=1
      fi
      if ((rc != 0)); then
        result 'orchestration=failed'; result 'result=FAIL'
      fi
    fi
    if ((rc == 0)); then printf '%s\n' 'p1-14: PASS' >&3; else printf '%s\n' 'p1-14: FAIL' >&3; fi
    ((original == 0)) || exit "$original"
    exit "$rc"
  }
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  work=$(mktemp -d /tmp/zhlab-p114-state.XXXXXXXX)
  evidence=$(mktemp -d /tmp/zhlab-p114-evidence.XXXXXXXX)
  chmod 700 "$work" "$evidence"
  # AB-21: helper certificate spools also stay under the disposable run owner.
  export TMPDIR="$work"
  before=$(root_digest)
  if [[ -z "$ns" ]]; then
    # R39: user-mode egress needs no root veth, NAT, route or sysctl changes.
    ns="zhlab-p114-${work##*.}"
    # A signal between creation and ownership would leave the object behind on
    # the shared VM, so it waits until both are recorded (ADR-119).
    # BEGIN OWNED OBJECTS
    local pending=0
    trap 'pending=130' INT
    trap 'pending=143' TERM
    ip netns add "$ns"
    own_ns=1
    mkdir -p -- /etc/netns
    mkdir -m 700 -- "/etc/netns/$ns"
    own_dns=1
    trap 'exit 130' INT
    trap 'exit 143' TERM
    ((pending == 0)) || exit "$pending"
    # END OWNED OBJECTS
    printf '%s\n' 'nameserver 10.0.2.3' > "/etc/netns/$ns/resolv.conf"
    ip netns exec "$ns" sleep 86400 &
    net_pid=$!
    # Do not hand slirp a PID until it has entered our namespace: otherwise a
    # scheduling race could configure the root namespace (shared-VM rule).
    for ((attempt=0; attempt<100; attempt++)); do
      kill -0 "$net_pid" || fail
      holder_inode=$(stat -Lc %i "/proc/$net_pid/ns/net") || fail
      target_inode=$(stat -Lc %i "/run/netns/$ns") || fail
      if [[ "$holder_inode" =~ ^[0-9]+$ && "$holder_inode" == "$target_inode" ]]; then break; fi
      sleep 0.1
    done
    ((attempt < 100)) || fail
    # Initial slirp network/DNS defaults; all interface/route writes occur in ns.
    slirp4netns --configure --disable-host-loopback --mtu=1500 "$net_pid" zhlab-egress &
    egress_pid=$!
    for ((attempt=0; attempt<100; attempt++)); do
      kill -0 "$egress_pid" || fail
      if ip -n "$ns" -4 address show dev zhlab-egress | grep -q 'inet '; then break; fi
      sleep 0.1
    done
    ((attempt < 100)) || fail
  fi
  # Refuse a supplied alias for the shared root namespace before agent startup.
  root_inode=$(stat -Lc %i /proc/self/ns/net) || fail
  target_inode=$(ip netns exec "$ns" stat -Lc %i /proc/self/ns/net) || fail
  [[ "$root_inode" =~ ^[0-9]+$ && "$target_inode" =~ ^[0-9]+$ && "$root_inode" != "$target_inode" ]] || fail
  mkdir -m 700 "$work/db" "$work/a" "$work/b"
  timeout --signal=TERM --kill-after=2s 20s "$bin/labtls" -mode=pepper -out="$work/pepper"
  # ADR-080: admin commands must not initialize/migrate an empty database.
  timeout --signal=TERM --kill-after=2s 20s "$bin/labinject" -mode=init-db -db="$work/db/controller.db"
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
    --cert-dir "$cert_dir" --db "$work/db/controller.db" --pepper-file "$work/pepper" \
    --controller-id controller.zhlab.test &
  controller_pid=$!
  for ((attempt=0; attempt<100; attempt++)); do
    kill -0 "$controller_pid" || fail
    if timeout --signal=TERM --kill-after=2s 5s "$bin/labtls" -mode=probe -ca="$cert_dir/origin-ca.pem" -url=https://127.0.0.1:9999/healthz \
      -server-name=controller.zhlab.test -expect-status=200; then break; fi
    sleep 0.1
  done
  ((attempt < 100)) || fail
  result 'origin=ready'
  ip netns exec "$ns" python3 "$script_dir/experiment.py" bundle --output "$work/edge-ca.pem"
  result 'edge_bundle=fetched'
  # Two sequential synthetic identities are needed for a non-self grant. Only
  # node A is observed; node B is stopped before the observation (ADR-029).
  for node in a b; do
    cfg="$work/$node/agent.json"; sock="$work/$node/agent.sock"
    python3 - "$cfg" "$work/$node/state" "$work/edge-ca.pem" "zhlab-t${work##*.}" <<'PY'
import json, os, sys
os.mkdir(sys.argv[2], 0o700)
with open(sys.argv[1], 'x', encoding='utf-8') as f:
    # The interface name is unique per run (ADR-111, as in run-p1-14-direct.sh).
    # AB-21: a protected file, not `up --controller`, so that no process argument
    # shows the hostname to other local users.
    json.dump(dict(controllerURL='https://' + os.environ['P114_HOSTNAME'].lower(),
                   controllerID='controller.zhlab.test', caFile=sys.argv[3],
                   stateDir=sys.argv[2], listenPort=51820, interfaceName=sys.argv[4],
                   portMapping=False), f)
PY
    ip netns exec "$ns" "$bin/zedhubd" --config "$cfg" --socket "$sock" &
    daemon_pid=$!
    for ((attempt=0; attempt<100; attempt++)); do
      kill -0 "$daemon_pid" || fail
      [[ ! -S "$sock" ]] || break
      sleep 0.1
    done
    [[ -S "$sock" ]] || fail
    python3 "$script_dir/experiment.py" enroll --binary "$bin/zedhub" \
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
  if ((idle)); then
    admin grant create --network "$network" --source "$node_a" --dest "$node_b"
    result 'grant=created'
    admin grant revoke --network "$network" --source "$node_a" --dest "$node_b"
    result 'grant=revoked'
  fi
  local signal_args=()
  ((verify)) && signal_args=(--signal-file "$work/signal")
  probe_limit() {
    local seconds=${duration%?}
    case $duration in *m) ((seconds*=60));; *h) ((seconds*=3600));; esac
    # P1-14: streamprobe startup (duration + 15s + 1s), observation, then 20s helper allowance.
    printf '%ss' "$((2 * seconds + 16 + 20))"
  }
  timeout --kill-after=2s "$(probe_limit)" ip netns exec "$ns" python3 "$script_dir/experiment.py" observe --binary "$bin/zhlab-streamprobe" \
    --config "$work/a/agent.json" --duration "$duration" "${signal_args[@]}" &
  probe_pid=$!
  # P1-14 verify mode: wait for receipt signals from the probe instead of fixed
  # delays. Each wait is bounded; a missing signal fails the run.
  signals() { local n=0; [[ -f "$work/signal" ]] && n=$(wc -l < "$work/signal"); echo "${n// /}"; }
  wait_signals() {
    local want=$1 i
    for ((i=0; i<150; i++)); do
      kill -0 "$probe_pid" 2>/dev/null || return 1
      (( $(signals) >= want )) && return 0
      sleep 0.1
    done
    return 1
  }
  # Without P114_VERIFY the fixed delays below are timing values only, not
  # delivery evidence (update_delivery=not_verified).
  if ((verify)); then
    wait_signals 1 || fail
    [[ $(head -n1 "$work/signal") == snapshot ]] || fail
    result 'snapshot_received=true'
    admin grant create --network "$network" --source "$node_a" --dest "$node_b"
    result 'grant=created'
    wait_signals 2 || fail
    admin grant revoke --network "$network" --source "$node_a" --dest "$node_b"
    result 'grant=revoked'
    wait_signals 3 || fail
    result 'update_delivery=verified'
  elif ((idle == 0)); then
    sleep 20
    kill -0 "$probe_pid" || fail
    admin grant create --network "$network" --source "$node_a" --dest "$node_b"
    result 'grant=created'
    sleep 5
    kill -0 "$probe_pid" || fail
    admin grant revoke --network "$network" --source "$node_a" --dest "$node_b"
    result 'grant=revoked'
  fi
  wait "$probe_pid" || { probe_pid=; fail; }
  probe_pid=
  if ((idle)); then result 'idle_window=true'; fi
  result 'stream=observed'
  ((verify)) || result 'update_delivery=not_verified'
  exit 0
}
run_experiment
