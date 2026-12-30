#!/usr/bin/env bash
# Tests the images and Compose files with a real engine (P4-09 section 21).
# Usage: sudo is needed for files of root: bash test/packages/install/images.sh PACKAGES
# The files run with temporary folders and an empty network in place of those of the
# host, so host networking itself is not covered.
set -u
[[ $# == 1 ]] || { echo 'usage: images.sh PACKAGES' >&2; exit 2; }
I=$(cd "$1" && pwd); compose=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../deploy/compose" && pwd)
work=$(mktemp -d); cd "$work"; mkdir compose; cp "$compose"/*.yaml compose/; bad=0
ok() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; bad=1; fi; }
for r in controller relay; do docker load -q --input $(ls $I/zedhub-${r}_*_amd64.image.tar); done
export ZEDHUB_VERSION=$(basename $(ls $I/zedhub-relay_*_amd64.image.tar) | cut -d_ -f2 | tr '~' '-'); echo "tag $ZEDHUB_VERSION"
for r in controller relay; do ok "$r compose file is valid" "docker compose -f compose/$r.yaml config -q"; done
ok "compose refuses without a version" "! (unset ZEDHUB_VERSION; docker compose -f compose/relay.yaml config -q) 2>/dev/null"
H=$PWD/host; mkdir -p $H/etc $H/controller $H/relay
head -c 32 /dev/urandom > $H/etc/controller.pepper
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=controller.example.invalid -addext subjectAltName=DNS:controller.example.invalid -keyout $H/etc/controller.key -out $H/etc/controller.crt 2>/dev/null
echo '{"stunListen":["127.0.0.1:3478"],"identityDir":"/var/lib/zedhub/relay"}' > $H/etc/relay.json
chmod 600 $H/etc/*; chmod 755 $H/etc; chmod 700 $H/controller $H/relay; sudo chown -R 0:0 $H
# Same files, but with own folders and an empty network, so that nothing of the host is used.
for r in controller relay; do sed "s#source: /etc/zedhub#source: $H/etc#; s#source: /var/lib/zedhub/$r#source: $H/$r#; s#network_mode: host#network_mode: none#; s#^name: .*#name: zhlab-$r#; s#^    pull_policy#    container_name: zhlab-img-$r\n&#" compose/$r.yaml > zhlab-$r.yaml; done
C="docker compose -f zhlab-controller.yaml"; R="docker compose -f zhlab-relay.yaml"
ok "relay prints an identity" "$R run --rm --name zhlab-img-id zedhub-relay --config /etc/zedhub/relay.json --print-identity 2>/dev/null | grep -qE '^[A-Za-z0-9_-]{43}=?$'"
$C up -d 2>&1 | tail -1; $R up -d 2>&1 | tail -1; sleep 4
st() { docker inspect -f '{{.State.Running}} {{.RestartCount}}' zhlab-img-$1; }
for r in controller relay; do ok "$r runs without a restart" "[ \"\$(st $r)\" = 'true 0' ]"; docker logs zhlab-img-$r 2>&1 | tail -2 | cut -c1-160
  p=$(docker inspect -f '{{.State.Pid}}' zhlab-img-$r)
  ok "$r has NET_BIND_SERVICE only, no_new_privs" "sudo grep -q '^CapEff:.0000000000000400' /proc/$p/status && sudo grep -q '^NoNewPrivs:.1' /proc/$p/status"
  ok "$r root is read-only" "sudo grep -qE ' / / ro|^[0-9]+ [0-9]+ [^ ]+ / / ro' /proc/$p/mountinfo || sudo awk '\$5==\"/\"{print \$6}' /proc/$p/mountinfo | grep -q ^ro"
done
ok "admin bootstrap in the container" "$C exec -T zedhub-controller /usr/bin/zedhub-controller admin bootstrap > /dev/null 2>&1"
ok "no shell" "! docker exec zhlab-img-controller /bin/sh -c true 2>/dev/null"
$R kill -s HUP zedhub-relay > /dev/null 2>&1; sleep 1; ok "relay survives HUP" "[ \"\$(st relay)\" = 'true 0' ]"
t=$(date +%s); $C stop > /dev/null 2>&1; $R stop > /dev/null 2>&1; t=$(($(date +%s)-t))
for r in controller relay; do ok "$r stops with code 0" "[ \$(docker inspect -f '{{.State.ExitCode}}' zhlab-img-$r) = 0 ]"; done; echo "stop took $t s"
$C up -d > /dev/null 2>&1; sleep 2; ok "controller starts again on its database" "[ \"\$(st controller)\" = 'true 0' ]"
$C down > /dev/null 2>&1; $R down > /dev/null 2>&1
ok "state stays" "sudo test -s $H/controller/controller.db && sudo test -s $H/relay/identity.key"
sudo mv $H/relay $H/relay2; ok "missing state folder is refused" "! $R up -d > /dev/null 2>&1"; $R down > /dev/null 2>&1; sudo mv $H/relay2 $H/relay
for r in controller relay; do docker image rm localhost/zedhub-$r:$ZEDHUB_VERSION > /dev/null; done
cd /; sudo rm -rf "$work"
echo "bad=$bad"; exit $bad
