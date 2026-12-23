#!/usr/bin/env bash
# P1-14 control run: the same long stream observation as run-p1-14.sh, but the
# agent reaches the origin directly inside a private zhlab- namespace, with no
# Cloudflare tunnel in the path. It separates an edge or connector limit from a
# controller or client limit (ADR-119). It is transport evidence only; it does
# not close ADR-084 or SG-17.
#
# Usage (root, lab VM): sudo P114_CERT_DIR=... P114_BIN_DIR=... [P114_DURATION=5m] bash run-p1-14-direct.sh
# No hostname, token or public network is used. The namespace has loopback only.
set +x
set +v
umask 077
set -euo pipefail

fail() { printf '%s\n' "p1-14-direct: FAIL ($1)" >&2; exit 1; }
[[ $(id -u) == 0 ]] || fail root
duration=${P114_DURATION:-5m}
[[ "$duration" =~ ^[1-9][0-9]{0,4}[smh]$ ]] || fail duration
script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
bin=${P114_BIN_DIR:?set P114_BIN_DIR}
cert_dir=${P114_CERT_DIR:-$HOME/zerohub-lab/tunnel}
for t in zedhub-controller zedhubd zedhub labinject labtls zhlab-streamprobe; do
  [[ -x "$bin/$t" ]] || fail "binary $t"
done
[[ -f "$cert_dir/controller.pem" && -f "$cert_dir/controller.key" && -f "$cert_dir/origin-ca.pem" ]] || fail certs

work= ns= own_ns=0 own_hosts=0
controller_pid= daemon_pid= probe_pid=
stop_owned() {
  local pid=${!1} i status=0
  [[ -n "$pid" ]] || return 0
  kill -TERM "$pid" 2>/dev/null || status=1
  for ((i=0; i<200; i++)); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.05
  done
  if kill -0 "$pid" 2>/dev/null; then
    kill -KILL "$pid" 2>/dev/null || true
    status=1
  fi
  wait "$pid" 2>/dev/null || status=1
  printf -v "$1" ''
  return "$status"
}
cleanup() {
  local rc=$? failed=0
  trap - EXIT
  trap '' INT TERM
  set +e
  stop_owned probe_pid || failed=1
  stop_owned daemon_pid || failed=1
  stop_owned controller_pid || failed=1
  if ((own_ns)); then ip netns delete "$ns" || failed=1; fi
  if ((own_hosts)); then
    rm -f -- "/etc/netns/$ns/hosts" || failed=1
    rmdir -- "/etc/netns/$ns" || failed=1
  fi
  if [[ -n "$work" ]]; then rm -rf -- "$work" || failed=1; fi
  if ((rc == 0)); then
    ((failed == 0)) || fail cleanup
    echo 'p1-14-direct: PASS'
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

work=$(mktemp -d /tmp/zhlab-p114d-state.XXXXXXXX) || fail tempdir
chmod 700 "$work"
ns="zhlab-p114d-${work##*.}"
# A signal between creation and ownership would leave the object behind on the
# shared VM, so it waits until both are recorded (ADR-119).
# BEGIN OWNED OBJECTS
pending=0
trap 'pending=130' INT
trap 'pending=143' TERM
ip netns add "$ns" || fail netns
own_ns=1
mkdir -p -- /etc/netns && mkdir -m 700 -- "/etc/netns/$ns" || fail netns-dir
own_hosts=1
trap 'exit 130' INT
trap 'exit 143' TERM
((pending == 0)) || exit "$pending"
# END OWNED OBJECTS
printf '%s\n' '127.0.0.1 localhost controller.zhlab.test' > "/etc/netns/$ns/hosts"
ip -n "$ns" link set lo up || fail lo

mkdir -m 700 "$work/db" "$work/a" "$work/b"
# The agent validates its CA file like other protected inputs: use an owner-only copy.
install -m 600 -- "$cert_dir/origin-ca.pem" "$work/ca.pem" || fail ca-copy
"$bin/labtls" -mode=pepper -out="$work/pepper" >/dev/null || fail pepper
"$bin/labinject" -mode=init-db -db="$work/db/controller.db" >/dev/null || fail init-db
admin() { timeout --signal=TERM --kill-after=2s 20s "$bin/zedhub-controller" admin "$@" --db "$work/db/controller.db"; }
admin bootstrap --pepper-file "$work/pepper" >/dev/null 2>&1 || fail bootstrap
line=$(admin network create --pepper-file "$work/pepper" --name net1 --ipv4-prefix 100.64.10.0/24 2>/dev/null)
[[ "$line" =~ id=([0-9a-f-]{36})\  ]] || fail network
network=${BASH_REMATCH[1]}
for node in a b; do
  line=$(admin preauth-key create --pepper-file "$work/pepper" --network "$network" 2>/dev/null)
  key=${line#*key=}; key=${key%% *}
  [[ "$key" =~ ^zhpa_[A-Za-z0-9_-]{43}$ ]] || fail preauth
  printf '%s\n' "$key" > "$work/$node/preauth"
  chmod 600 "$work/$node/preauth"
  unset key line
done

ip netns exec "$ns" "$bin/zedhub-controller" serve --listen 127.0.0.1:443 \
  --db "$work/db/controller.db" --controller-id controller.zhlab.test \
  --pepper-file "$work/pepper" --tls-cert "$cert_dir/controller.pem" --tls-key "$cert_dir/controller.key" \
  --source-attribution none >/dev/null 2>&1 &
controller_pid=$!
ready=0
for ((i=0; i<100; i++)); do
  kill -0 "$controller_pid" 2>/dev/null || fail controller-exited
  if ip netns exec "$ns" "$bin/labtls" -mode=probe -ca="$cert_dir/origin-ca.pem" -url=https://127.0.0.1:443/healthz \
    -server-name=controller.zhlab.test -expect-status=200 >/dev/null 2>&1; then ready=1; break; fi
  sleep 0.1
done
((ready)) || fail origin-ready
echo 'origin=ready'

for node in a b; do
  cfg="$work/$node/agent.json"; sock="$work/$node/agent.sock"
  # The userspace WireGuard control socket is named after the interface in a
  # host-wide directory, so concurrent runs need different names (ADR-111).
  python3 - "$cfg" "$work/$node/state" "$work/ca.pem" "zhlab-d${work##*.}" <<'PY' || fail config
import json, os, sys
os.mkdir(sys.argv[2], 0o700)
with open(sys.argv[1], 'x', encoding='utf-8') as f:
    # Like run-p1-14.sh: the address comes from the configuration.
    json.dump(dict(controllerURL='https://controller.zhlab.test', controllerID='controller.zhlab.test', caFile=sys.argv[3],
                   stateDir=sys.argv[2], listenPort=51820, interfaceName=sys.argv[4],
                   portMapping=False), f)
PY
  ip netns exec "$ns" "$bin/zedhubd" --config "$cfg" --socket "$sock" >/dev/null 2>&1 &
  daemon_pid=$!
  for ((i=0; i<100; i++)); do kill -0 "$daemon_pid" 2>/dev/null || fail daemon-exited; [[ -S "$sock" ]] && break; sleep 0.1; done
  [[ -S "$sock" ]] || fail daemon-socket
  ip netns exec "$ns" "$bin/zedhub" up --socket "$sock" \
    --network "$network" --preauth-key-file "$work/$node/preauth" >/dev/null 2>&1 || fail enroll
  stop_owned daemon_pid || fail daemon-stop
done
echo 'agents=enrolled_and_stopped'

node_a=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["node_id"])' "$work/a/state/identity.json")
node_b=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["node_id"])' "$work/b/state/identity.json")
admin node set-endpoint "$node_a" --network "$network" --endpoint 192.0.2.1:51820 >/dev/null 2>&1 || fail endpoint
admin node set-endpoint "$node_b" --network "$network" --endpoint 192.0.2.2:51820 >/dev/null 2>&1 || fail endpoint

started=$(date +%s)
probe_limit() {
  local seconds=${duration%?}
  case $duration in *m) ((seconds*=60));; *h) ((seconds*=3600));; esac
  # P1-14: streamprobe startup (duration + 15s + 1s), observation, then 20s helper allowance.
  printf '%ss' "$((2 * seconds + 16 + 20))"
}
timeout --kill-after=2s "$(probe_limit)" ip netns exec "$ns" "$bin/zhlab-streamprobe" --config "$work/a/agent.json" --duration "$duration" >/dev/null 2>&1 &
probe_pid=$!
sleep 20
kill -0 "$probe_pid" 2>/dev/null || fail probe-early
admin grant create --network "$network" --source "$node_a" --dest "$node_b" >/dev/null 2>&1 || fail grant
sleep 5
admin grant revoke --network "$network" --source "$node_a" --dest "$node_b" >/dev/null 2>&1 || fail revoke
if wait "$probe_pid"; then
  probe_pid=
  echo "stream=observed elapsed_s=$(( $(date +%s) - started ))"
else
  probe_pid=
  echo "stream=ended_early elapsed_s=$(( $(date +%s) - started ))"
  fail stream
fi
