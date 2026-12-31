#!/usr/bin/env bash
# Two nodes and a server from the packages, each in a container of another
# distribution, joined by cables (P4-09): S routes between A and B and holds the
# controller and the relay. Run as root on an amd64 Linux host with Docker 28.
# Usage: bash test/packages/install/pair.sh PACKAGES [restore]
# With "restore" it loses the server and recovers it on an empty one from a backup
# (P5-03, AB-22) in place of the path checks.
# The cables go from container to container. The network of the host stays as it is.
set -euo pipefail
[[ ($# == 1 || ${2:-} == restore) && $EUID == 0 ]] || { echo 'usage (as root): pair.sh PACKAGES [restore]' >&2; exit 2; }
p=$(cd "$1" && pwd); here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); bad=0
clean() { for d in s a b; do docker rm --force "zhlab-p$d" > /dev/null 2>&1 || :; docker image rm "zhlab-p$d:pkg" > /dev/null 2>&1 || :; done; }
keep=$(mktemp -d); trap 'clean; rm -rf "$keep"' EXIT
in_() { docker exec -i "zhlab-p$1" "${@:2}"; }
ok() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; bad=1; fi; }
wait_for() { local i; for i in $(seq "$1"); do eval "$2" > /dev/null 2>&1 && return 0; sleep 0.5; done; return 1; }

start() {
    local d=$1 base=$2 prepare='apt-get update && apt-get install -y --no-install-recommends systemd iproute2 openssl ca-certificates nftables netbase age'
    [[ $base != fedora* ]] || prepare='dnf install -y systemd iproute openssl nftables'
    printf 'FROM %s\nRUN %s && rm -f /etc/machine-id && systemctl mask systemd-networkd-wait-online.service NetworkManager-wait-online.service\nCMD ["/usr/lib/systemd/systemd"]\n' "$base" "$prepare" |
        docker build --quiet --tag "zhlab-p$d:pkg" - > /dev/null
    docker run --detach --name "zhlab-p$d" --hostname "zhlab-p$d" --network none --cgroupns private --sysctl net.ipv4.ip_forward=1 \
        --security-opt writable-cgroups=true --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
        --cap-add SYS_ADMIN --cap-add NET_ADMIN --device /dev/net/tun --memory 1g --pids-limit 512 \
        --tmpfs /run --tmpfs /run/lock --tmpfs /tmp --volume "$p:/pkg:ro" --volume "$here/inside-pair.sh:/inside.sh:ro" "zhlab-p$d:pkg" > /dev/null
    wait_for 60 "{ in_ $d systemctl is-system-running || :; } | grep -qE 'running|degraded'" # "degraded" exits with 1
}
start s ubuntu:26.04 & start a debian:13 & start b fedora:43 & wait
cable() { # node, network of the cable
    local s n
    s=$(docker inspect -f '{{.State.Pid}}' zhlab-ps) n=$(docker inspect -f '{{.State.Pid}}' "zhlab-p$1")
    ip link add "zhlab-c$1" netns "$s" type veth peer name eth0 netns "$n"
    nsenter -t "$s" -n sh -c "ip addr add $2.1/24 dev zhlab-c$1 && ip link set zhlab-c$1 up"
    nsenter -t "$n" -n sh -c "ip addr add $2.2/24 dev eth0 && ip link set eth0 up && ip route add default via $2.1"
}
cable a 198.18.1; cable b 198.18.2

in_ s bash /inside.sh server
ok 'the relay listens' "wait_for 20 'in_ s ss -ltn | grep -q :443'"
[[ $bad == 0 ]] || { in_ s journalctl -u zedhub-relay -o cat --no-pager | tail -4; exit 1; }
for n in a b; do
    in_ s cat /etc/zedhub/controller-ca.crt | in_ "$n" sh -c 'cat > /tmp/ca.crt'
    in_ s bash /inside.sh key | in_ "$n" sh -c 'umask 077; cat > /tmp/key'
    in_ "$n" bash /inside.sh node "$(in_ s cat /run/net-id)"
done
field() { in_ "$1" zedhub status --json | grep -oE "\"$2\":\"[^\"]*\"" | head -1 | cut -d'"' -f4; }
A=$(field a nodeID); B=$(field b nodeID); B4=$(in_ b zedhub status --json | grep -oE '100\.64\.10\.[0-9]+' | head -1)
ping_() { in_ a zedhub ping --count 2 --probe-timeout 2s "$1"; }
ok 'AB-03 no rule, no connection' "! ping_ $B4 > /dev/null 2>&1"
in_ s bash /inside.sh admin grant create --network "$(in_ s cat /run/net-id)" --source "$A" --dest "$B" > /dev/null
ok 'ping between the nodes' "wait_for 40 'ping_ $B4'"
ok 'the path becomes direct' "wait_for 60 'ping_ $B4 | grep -qi direct'"; ping_ "$B4" || :
ok 'the other direction stays closed' "! in_ b zedhub ping --count 1 --probe-timeout 2s $A > /dev/null 2>&1"
if [[ ${2:-} == restore ]]; then
    in_ s bash /inside.sh backup; ok 'the backup unit writes a backup' "in_ s sh -c 'ls /var/lib/zedhub/backups/zedhub-*.db.age' > /dev/null"
    ok 'AB-22 no unencrypted copy is left' "! in_ s sh -c 'ls /var/lib/zedhub/controller/*.backup /var/lib/zedhub/controller/*.restore' > /dev/null 2>&1"
    in_ s bash /inside.sh admin network create --name after-backup --ipv4-prefix 100.64.20.0/24 > /dev/null
    # What the operator keeps elsewhere: the backup, the files of /etc/zedhub, the relay state and the offline identity.
    in_ s tar -C / -c etc/zedhub var/lib/zedhub/backups var/lib/zedhub/relay root/identity.txt > "$keep/offline.tar"
    net=$(in_ s cat /run/net-id)
    docker rm --force zhlab-ps > /dev/null; lost=$(date +%s)
    start s ubuntu:26.04; cable a 198.18.1; cable b 198.18.2
    # The packages come first: dpkg stops at a configuration file that is already there.
    in_ s bash /inside.sh programs; in_ s tar -C / -x < "$keep/offline.tar"
    in_ s bash /inside.sh restore
    ok 'the restored controller runs' "wait_for 20 'in_ s ss -ltn | grep -q :8443'"
    list=$(in_ s bash /inside.sh admin network list)
    ok 'the networks are those of the backup' "grep -q net1 <<< \$list && ! grep -q after-backup <<< \$list"
    # Agents keep their last netmap for the offline lease (ADR-045), so traffic goes on.
    # What needs the review is the way back to the controller.
    connected() { in_ "$1" zedhub status | grep -q 'Controller: connected'; }
    ok 'AB-22 no node connects before its review' "sleep 8; ! connected a && ! connected b"
    for id in "$A" "$B"; do in_ s bash /inside.sh admin node enable "$id" --network "$net" > /dev/null; done
    ok 'the nodes connect again without a new enrollment' "wait_for 240 'connected a && connected b && ping_ $B4'"
    echo "recovered $(($(date +%s) - lost)) s after the loss, from an empty container to both nodes connected"
    in_ s nft -f - <<< 'table ip cut { chain f { type filter hook forward priority 0; iifname "zhlab-c*" oifname "zhlab-c*" meta l4proto udp counter drop; }; }'
    ok 'the relay accepts the restored controller' "wait_for 120 'ping_ $B4 | grep -qi relay'"
    ok 'the audit has the restore' "in_ s bash /inside.sh audit | grep -q system.restore"
    for n in a b; do ok "the agent on $n kept running" "[ \"\$(in_ $n systemctl show -p NRestarts --value zedhubd)\" = 0 ]"; done
    [[ $bad == 0 ]] || { for n in a b; do echo "== $n"; in_ "$n" journalctl -u zedhubd -o cat --no-pager | tail -12; done; echo '== s'; in_ s journalctl -u zedhub-relay -u zedhub-controller -u zedhub-controller-backup -o cat --no-pager | tail -20; }
    echo "bad=$bad"; exit "$bad"
fi
# A listener on B proves that the filter refuses, not a missing service.
in_ b systemd-run --quiet --unit=listener openssl s_server -accept 7777 -nocert -cipher ALL@SECLEVEL=0 > /dev/null 2>&1 || :
ok 'the service on B listens' "wait_for 20 'in_ b ss -ltn | grep -q :7777'"
ok 'AB-10 a TCP port without a rule is refused' "! in_ a timeout 3 bash -c '< /dev/tcp/$B4/7777' 2> /dev/null"
# Without UDP between the nodes only the relay is left.
in_ s nft -f - <<< 'table ip cut { chain f { type filter hook forward priority 0; iifname "zhlab-c*" oifname "zhlab-c*" meta l4proto udp counter drop; }; }'
ok 'the relay takes over' "wait_for 80 'ping_ $B4 | grep -qi relay'"; ping_ "$B4" || :
in_ s nft delete table ip cut
ok 'the direct path returns' "wait_for 160 'ping_ $B4 | grep -qi direct'"
in_ s bash /inside.sh admin grant revoke --network "$(in_ s cat /run/net-id)" --source "$A" --dest "$B" > /dev/null
ok 'AB-11 a revoked rule ends the connection' "wait_for 20 '! ping_ $B4'"
for n in s a b; do ok "no service restarted on $n" "[ \"\$(in_ $n systemctl show -p NRestarts --value zedhubd zedhub-controller zedhub-relay | sort -u | tr -d '\n')\" = 0 ]"; done
[[ $bad == 0 ]] || for n in a b; do echo "== $n"; in_ "$n" journalctl -u zedhubd -o cat --no-pager | tail -12; done
[[ $bad == 0 ]] || { echo '== s'; in_ s journalctl -u zedhub-relay -u zedhub-controller -o cat --no-pager | tail -12; }
echo "bad=$bad"; exit "$bad"
