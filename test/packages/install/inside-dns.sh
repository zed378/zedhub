#!/usr/bin/env bash
# Runs inside a container of install.sh as root: the agent of the package, the real
# systemd-resolved and a controller on loopback (PG-56). $1 is deb or rpm.
set -u
F=$1; bad=0
ok() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; bad=1; fi; }
wait_for() { for _ in $(seq 60); do eval "$1" && return 0; sleep 0.25; done; return 1; }
dns() { zedhub status --json 2>/dev/null | grep -o '"dnsState": *"[^"]*"' | cut -d'"' -f4; }
wait_for "systemctl is-system-running 2> /dev/null | grep -qE 'running|degraded'"
# Docker mounts its own file over resolv.conf.
umount /etc/resolv.conf; ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
systemctl mask systemd-networkd-wait-online.service NetworkManager-wait-online.service > /dev/null 2>&1
# It started before that link existed and still knows the servers of Docker.
systemctl start dbus.socket; systemctl restart systemd-resolved; . /etc/os-release
echo "== $PRETTY_NAME, $(resolvectl --version | head -1)"
if [ "$F" = deb ]; then dpkg --install /pkg/a/zedhub_*_amd64.deb /pkg/a/zedhub-controller_*_amd64.deb; else rpm --install /pkg/a/zedhub_*_amd64.rpm /pkg/a/zedhub-controller_*_amd64.rpm; fi > /tmp/i.log 2>&1 < /dev/null
command -v zedhub > /dev/null || { cat /tmp/i.log; exit 1; }
cd /etc/zedhub; umask 077; N=controller.example.invalid
head -c 32 /dev/urandom > controller.pepper
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=$N -addext subjectAltName=DNS:$N -keyout controller.key -out controller.crt 2> /dev/null
cp controller.crt controller-ca.crt
echo "{\"controllerURL\":\"https://$N:8443\",\"controllerID\":\"$N\",\"caFile\":\"/etc/zedhub/controller-ca.crt\",\"stateDir\":\"/var/lib/zedhub/agent\",\"portMapping\":false}" > agent.json
umask 022; echo "127.0.0.1 $N" >> /etc/hosts
systemctl start zedhub-controller; wait_for "ss -ltn | grep -q :8443"
D=/var/lib/zedhub/controller/controller.db; A="zedhub-controller admin"
$A bootstrap > /dev/null
net=$($A network create --db $D --pepper-file controller.pepper --name net1 --ipv4-prefix 100.64.10.0/24 | grep -oE '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}' | head -1)
$A dns set --db $D --network "$net" --enable > /dev/null; ok "network with DNS" "[ -n '$net' ]"
umask 077; $A preauth-key create --db $D --pepper-file controller.pepper --network "$net" | grep -oE 'zhpa_[A-Za-z0-9_-]+' | head -1 > /tmp/key; umask 022
now() { resolvectl dns; resolvectl domain; readlink /etc/resolv.conf; }; before=$(now)
systemctl start zedhubd; wait_for "zedhub status > /dev/null 2>&1"
zedhub up --network "$net" --preauth-key-file /tmp/key > /tmp/up 2>&1; r=$?; ok "enrollment" "[ $r = 0 ]"; [ $r = 0 ] || cat /tmp/up
ok "DNS is active through systemd-resolved" "wait_for '[ \"\$(dns)\" = active ]'"; echo "     state: $(dns)"
name=$($A node list --db $D --network "$net" | grep -oE 'name=[a-z0-9-]+' | cut -d= -f2).net1.zedhub.internal
resolvectl dns zedhub0; resolvectl domain zedhub0
ok "own name through the resolver of the system" "resolvectl query --legend=no $name 2>&1 | grep -q 100.64.10."
ok "own name through the C library" "getent ahostsv4 $name | grep -q ^100.64.10."
ok "AB-12 unknown name is refused" "! getent hosts ghost.net1.zedhub.internal"
ok "the agent does not take every query" "! resolvectl domain zedhub0 | grep -qE '~\\.( |\$)' && ! resolvectl default-route zedhub0 | grep -q yes"
ok "resolv.conf stays a link of the system" "[ \"\$(readlink /etc/resolv.conf)\" = ../run/systemd/resolve/stub-resolv.conf ]"
systemctl restart systemd-resolved; echo "     after a restart of resolved: $(resolvectl dns zedhub0 | tr '\n' ' ')"
ok "names work again after a restart of resolved" "wait_for 'getent hosts $name > /dev/null'"
systemctl kill -s KILL zedhubd; sleep 4
ok "AB-17 names work again after a crash of the agent" "wait_for 'getent hosts $name > /dev/null'"
zedhub down > /dev/null; sleep 1
ok "down restores the resolver" "[ \"\$(now)\" = \"\$before\" ]"
ok "no record left" "[ ! -e /var/lib/zedhub/agent/dns-backup.state ]"
zedhub up --network "$net" > /dev/null 2>&1; wait_for '[ "$(dns)" = active ]'; systemctl stop zedhubd
ok "stop restores the resolver" "[ \"\$(now)\" = \"\$before\" ]"
[ $bad = 0 ] || journalctl -u zedhubd -o cat --no-pager | tail -15
echo "bad=$bad"; exit $bad
