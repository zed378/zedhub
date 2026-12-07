#!/usr/bin/env bash
# P1-14 control run: the same long stream observation as run-p1-14.sh, but the
# agent reaches the origin directly inside a private zhlab- namespace, with no
# Cloudflare tunnel in the path. It separates an edge or connector limit from a
# controller or client limit (ADR-119). It is transport evidence only; it does
# not close ADR-084 or SG-17.
#
# Usage (root, lab VM): sudo P114_CERT_DIR=... P114_BIN_DIR=... [P114_DURATION=5m] bash run-p1-14-direct.sh
# No hostname, token or public network is used. The namespace has loopback only.
umask 077
set -uo pipefail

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

work=$(mktemp -d /tmp/zhlab-p114d-state.XXXXXXXX)
chmod 700 "$work"
ns="zhlab-p114d-${work##*.}"
controller_pid= daemon_pid= probe_pid=
cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  set +e
  for p in "$probe_pid" "$daemon_pid" "$controller_pid"; do
    [[ -n "$p" ]] && { kill -TERM "$p" 2>/dev/null; wait "$p" 2>/dev/null; }
  done
  ip netns delete "$ns" 2>/dev/null
  rm -f -- "/etc/netns/$ns/hosts"; rmdir -- "/etc/netns/$ns" 2>/dev/null; rmdir -- /etc/netns 2>/dev/null
  rm -rf -- "$work"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

ip netns add "$ns" || fail netns
mkdir -p -- /etc/netns && mkdir -m 700 -- "/etc/netns/$ns" || fail netns-dir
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
  python3 - "$cfg" "$work/$node/state" "$work/ca.pem" <<'PY' || fail config
import json, os, sys
os.mkdir(sys.argv[2], 0o700)
with open(sys.argv[1], 'x', encoding='utf-8') as f:
    json.dump(dict(controllerID='controller.zhlab.test', caFile=sys.argv[3],
                   stateDir=sys.argv[2], listenPort=51820, interfaceName='zhlab-p114d'), f)
PY
  ip netns exec "$ns" "$bin/zedhubd" --config "$cfg" --socket "$sock" >/dev/null 2>&1 &
  daemon_pid=$!
  for ((i=0; i<100; i++)); do kill -0 "$daemon_pid" 2>/dev/null || fail daemon-exited; [[ -S "$sock" ]] && break; sleep 0.1; done
  [[ -S "$sock" ]] || fail daemon-socket
  ip netns exec "$ns" "$bin/zedhub" up --socket "$sock" --controller controller.zhlab.test \
    --network "$network" --preauth-key-file "$work/$node/preauth" >/dev/null 2>&1 || fail enroll
  kill -TERM "$daemon_pid"; wait "$daemon_pid" 2>/dev/null; daemon_pid=
done
echo 'agents=enrolled_and_stopped'

node_a=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["node_id"])' "$work/a/state/identity.json")
node_b=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["node_id"])' "$work/b/state/identity.json")
admin node set-endpoint "$node_a" --network "$network" --endpoint 192.0.2.1:51820 >/dev/null 2>&1 || fail endpoint
admin node set-endpoint "$node_b" --network "$network" --endpoint 192.0.2.2:51820 >/dev/null 2>&1 || fail endpoint

started=$(date +%s)
ip netns exec "$ns" "$bin/zhlab-streamprobe" --config "$work/a/agent.json" --duration "$duration" >/dev/null 2>&1 &
probe_pid=$!
sleep 20
kill -0 "$probe_pid" 2>/dev/null || fail probe-early
admin grant create --network "$network" --source "$node_a" --dest "$node_b" >/dev/null 2>&1 || fail grant
sleep 5
admin grant revoke --network "$network" --source "$node_a" --dest "$node_b" >/dev/null 2>&1 || fail revoke
if wait "$probe_pid"; then
  probe_pid=
  echo "stream=observed elapsed_s=$(( $(date +%s) - started ))"
  echo 'p1-14-direct: PASS'
else
  probe_pid=
  echo "stream=ended_early elapsed_s=$(( $(date +%s) - started ))"
  fail stream
fi
