#!/usr/bin/env bash
# Runs inside a container of update.sh as root: an agent from the tarball, then
# the updates of TestHostUpdate and the refusal of the shipped program.
set -u
bad=0
ok() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; bad=1; fi; }
for i in $(seq 30); do s=$(systemctl is-system-running 2>/dev/null); [ "$s" = running ] || [ "$s" = degraded ] && break; sleep 0.5; done
. /etc/os-release; echo "== $PRETTY_NAME, systemd $(systemctl --version | awk 'NR==1{print $2}'), state $s"
install -m 0755 /upd/1.0.0/zedhubd /upd/1.0.0/zedhub /usr/local/bin/
install -D -m 0644 /upd/zedhubd.service /etc/systemd/system/zedhubd.service
install -d /etc/zedhub; cd /etc/zedhub; umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=controller.example.invalid -addext subjectAltName=DNS:controller.example.invalid -keyout /tmp/ca.key -out controller-ca.crt 2>/dev/null
echo '{"controllerURL":"https://controller.example.invalid:8443","controllerID":"controller.example.invalid","caFile":"/etc/zedhub/controller-ca.crt","stateDir":"/var/lib/zedhub/agent","portMapping":false}' > agent.json
systemctl daemon-reload; systemctl enable --now zedhubd 2>/dev/null; sleep 2
ok "agent of the tarball runs" "systemctl is-active -q zedhubd && zedhub status | grep -q '1.0.0'"
before=$(ls -lA --time-style=full-iso /usr/local/bin | sha256sum)
ok "AB-23 shipped program refuses without a signer" "! zedhubd --update /upd/1.2.0 > /tmp/u.log 2>&1"; cat /tmp/u.log
ok "the refusal writes nothing" "[ \"\$(ls -lA --time-style=full-iso /usr/local/bin | sha256sum)\" = \"$before\" ]"
ZEDHUB_UPDATE_HOST_TEST=/upd /upd/install.test -test.run '^TestHostUpdate$' -test.v 2>&1 | tee /tmp/t.log
ok "updates with a real service" "grep -q '^--- PASS: TestHostUpdate' /tmp/t.log"
ok "command line shows the new version" "zedhub status | grep -q '1.2.0'"
echo "bad=$bad"; exit $bad
