#!/usr/bin/env bash
# Runs inside a container of install.sh as root: install, start, upgrade, downgrade,
# removal and purge of the three packages (P4-09 section 21). $1 is deb or rpm.
set -u
F=$1; A=/pkg/a; B=/pkg/b; bad=0
ok() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; bad=1; fi; }
one() { ls $1/$2_*_linux_amd64.$F; }
inst() { if [ $F = deb ]; then DEBIAN_FRONTEND=noninteractive dpkg --install "$@"; else rpm --upgrade --oldpackage "$@"; fi < /dev/null > /tmp/i.log 2>&1; }
act() { systemctl is-active -q $1; }; ena() { systemctl is-enabled -q $1 2>/dev/null; }
pid() { systemctl show -p MainPID --value $1; }
for i in $(seq 30); do s=$(systemctl is-system-running 2>/dev/null); [ "$s" = running ] || [ "$s" = degraded ] && break; sleep 0.5; done
. /etc/os-release; echo "== $PRETTY_NAME, systemd $(systemctl --version | awk 'NR==1{print $2}'), state $s"
systemctl mask --now systemd-networkd-wait-online.service NetworkManager-wait-online.service > /dev/null 2>&1; cp /etc/passwd /tmp/p; cp /etc/group /tmp/g
inst $(one $A zedhub) $(one $A zedhub-controller) $(one $A zedhub-relay); r=$?
ok "install" "[ $r = 0 ]"; [ $r = 0 ] || { cat /tmp/i.log; exit 1; }
ok "no accounts or groups added" "cmp -s /tmp/p /etc/passwd && cmp -s /tmp/g /etc/group"
for u in zedhubd zedhub-controller zedhub-relay; do ok "$u neither enabled nor started" "! ena $u && ! act $u"; done
VA=$(basename $(one $A zedhub) | cut -d_ -f2); VB=$(basename $(one $B zedhub) | cut -d_ -f2)
ok "program reports the package version" "zedhub --version | grep -qF '$VA'"
ok "units verify" "! systemd-analyze verify /usr/lib/systemd/system/zedhub*.service 2>&1 | grep -i zedhub"
cd /etc/zedhub; umask 077
head -c 32 /dev/urandom > controller.pepper
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=controller.example.invalid -addext subjectAltName=DNS:controller.example.invalid -keyout controller.key -out controller.crt 2>/dev/null
cp controller.crt controller-ca.crt
echo '{"controllerURL":"https://controller.example.invalid:8443","controllerID":"controller.example.invalid","caFile":"/etc/zedhub/controller-ca.crt","stateDir":"/var/lib/zedhub/agent","portMapping":false}' > agent.json
echo '{"stunListen":["127.0.0.1:3478"],"identityDir":"/var/lib/zedhub/relay"}' > relay.json
umask 022
echo '127.0.0.1 controller.example.invalid' >> /etc/hosts
install -d -m 0700 /var/lib/zedhub/relay && zedhub-relay --config /etc/zedhub/relay.json --print-identity > /tmp/id
for u in zedhub-controller zedhub-relay zedhubd; do systemctl enable --now $u 2>/dev/null; done; sleep 4
for u in zedhub-controller zedhub-relay zedhubd; do act $u && echo "ok   $u runs" || { echo "FAIL $u runs"; bad=1; journalctl -u $u -n 8 --no-pager -o cat; }; done
ok "no service restarted" "[ \"\$(systemctl show -p NRestarts --value zedhubd zedhub-controller zedhub-relay | sort -u | tr -d '\n')\" = 0 ]"
ok "controller answers TLS 1.3" "echo | openssl s_client -connect 127.0.0.1:8443 -tls1_3 -CAfile controller-ca.crt 2>/dev/null | grep -q 'Verify return code: 0'"
ok "admin bootstrap" "zedhub-controller admin bootstrap > /dev/null 2>&1"
ok "root reads the status" "zedhub status > /tmp/st 2>&1"; head -4 /tmp/st
ok "AB-20 ordinary account refused" "! runuser -u ordinary -- zedhub status > /tmp/su 2>&1"
ok "AB-20 ordinary account cannot read keys" "! runuser -u ordinary -- cat /etc/zedhub/controller.key 2>/dev/null"
ok "state folders are 0700 root" "[ \"$(stat -c '%a %u' /var/lib/zedhub/agent /var/lib/zedhub/controller /var/lib/zedhub/relay | sort -u)\" = '700 0' ]"
systemctl reload zedhub-relay; r=$?; sleep 1; ok "relay reload" "[ $r = 0 ] && act zedhub-relay"
systemctl stop zedhub-relay
sed -i 's/^# Keep secrets/# edited by the operator\n&/' controller.env
sum=$(cat controller.key controller.pepper relay.json /var/lib/zedhub/relay/identity.key | sha256sum)
p1=$(pid zedhub-controller); a1=$(pid zedhubd)
inst $(one $B zedhub) $(one $B zedhub-controller) $(one $B zedhub-relay); r=$?; sleep 3
ok "upgrade" "[ $r = 0 ]"; [ $r = 0 ] || cat /tmp/i.log
ok "upgrade restarts running services" "act zedhub-controller && act zedhubd && [ $p1 != \$(pid zedhub-controller) ] && [ $a1 != \$(pid zedhubd) ]"
ok "upgrade leaves a stopped service stopped" "! act zedhub-relay && ena zedhub-relay"
ok "new version runs" "zedhub --version | grep -qF '$VB'"
ok "edited controller.env kept" "grep -q 'edited by the operator' controller.env"
ok "keys unchanged" "[ \"\$(cat controller.key controller.pepper relay.json /var/lib/zedhub/relay/identity.key | sha256sum)\" = \"$sum\" ]"
mv relay.json relay.off; mv controller.crt crt.off
inst $(one $A zedhub-controller) $(one $A zedhub-relay); r=$?
ok "downgrade succeeds although the service cannot start" "[ $r = 0 ]"; [ $r = 0 ] || cat /tmp/i.log
ok "service state shows the failure" "! act zedhub-controller"
mv relay.off relay.json; mv crt.off controller.crt; systemctl reset-failed zedhub-controller 2>/dev/null; systemctl start zedhub-controller
ok "start after repair" "act zedhub-controller"
if [ $F = deb ]; then dpkg --remove zedhub zedhub-controller zedhub-relay; else rpm --erase zedhub zedhub-controller zedhub-relay; fi > /tmp/r.log 2>&1 < /dev/null; r=$?
ok "removal" "[ $r = 0 ]"; [ $r = 0 ] || cat /tmp/r.log
for u in zedhubd zedhub-controller zedhub-relay; do ok "$u stopped and disabled" "! act $u && ! ena $u"; done
ok "programs gone" "! ls /usr/bin/zedhub* 2>/dev/null"
ok "no process left" "! grep -qsa ^/usr/bin/zedhub /proc/[0-9]*/cmdline"
[ $F = rpm ] && ok "edited controller.env saved as rpmsave" "[ -f controller.env.rpmsave ]" || ok "controller.env kept by remove" "[ -f controller.env ]"
[ $F = deb ] && { dpkg --purge zedhub zedhub-controller zedhub-relay > /tmp/r.log 2>&1; ok "purge removes controller.env" "[ ! -e controller.env ]"; }
ok "keys, database and identity stay" "[ \"\$(cat controller.key controller.pepper relay.json /var/lib/zedhub/relay/identity.key | sha256sum)\" = \"$sum\" ] && [ -s /var/lib/zedhub/controller/controller.db ]"
ok "socket gone" "[ ! -e /run/zedhub/agent.sock ]"
echo "bad=$bad"; exit $bad
