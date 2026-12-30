#!/usr/bin/env bash
# Tests the packages of two versions in containers with systemd (P4-09 section 21).
# Usage: bash test/packages/install/install.sh NEW_PACKAGES OLD_PACKAGES [SUITE]
# SUITE is "packages" (default) or "dns", which tests the agent with the real
# systemd-resolved (PG-56) and needs the wireguard module of the host.
# Needs Docker 28 or later on an amd64 Linux host. The first run downloads base images.
# The containers have no network and see nothing of the host except the packages.
# SYS_ADMIN is for systemd and its sandbox; it is not a privileged container.
set -euo pipefail
suite=${3:-packages} inside=inside.sh more=
[[ $suite != dns ]] || inside=inside-dns.sh more='systemd-resolved dbus'
[[ $# -ge 2 && ( $suite == packages || $suite == dns ) ]] || { echo 'usage: install.sh NEW_PACKAGES OLD_PACKAGES [packages|dns]' >&2; exit 2; }
a=$(cd "$1" && pwd); b=$(cd "$2" && pwd); here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
logs=$(mktemp -d)
names=(debian ubuntu fedora)
clean() {
    for d in "${names[@]}"; do docker rm --force "zhlab-$d" > /dev/null 2>&1 || :; docker image rm "zhlab-$d:pkg" > /dev/null 2>&1 || :; done
    rm -rf "$logs"
}
trap clean EXIT
one() {
    local d=$1 format=deb base prepare
    prepare='apt-get update && apt-get install -y --no-install-recommends systemd iproute2 openssl ca-certificates nftables netbase '$more
    case $d in
        debian) base=debian:13 ;;
        ubuntu) base=ubuntu:26.04 ;;
        fedora) base=fedora:43 format=rpm prepare='dnf install -y systemd iproute openssl nftables '$more ;;
    esac
    printf 'FROM %s\nRUN %s && rm -f /etc/machine-id && useradd -m ordinary\nCMD ["/usr/lib/systemd/systemd"]\n' "$base" "$prepare" |
        docker build --quiet --tag "zhlab-$d:pkg" - > /dev/null
    docker run --detach --name "zhlab-$d" --hostname "zhlab-$d" --network none --cgroupns private \
        --security-opt writable-cgroups=true --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
        --cap-add SYS_ADMIN --cap-add NET_ADMIN --device /dev/net/tun --memory 1g --pids-limit 512 \
        --tmpfs /run --tmpfs /run/lock --tmpfs /tmp \
        --volume "$a:/pkg/a:ro" --volume "$b:/pkg/b:ro" --volume "$here/$inside:/inside.sh:ro" "zhlab-$d:pkg" > /dev/null
    timeout 120 docker exec "zhlab-$d" bash /inside.sh "$format"
}
pids=()
for d in "${names[@]}"; do (set -e; one "$d") > "$logs/$d" 2>&1 & pids+=($!); done
failed=0
for i in "${!names[@]}"; do wait "${pids[$i]}" || { failed=1; echo "FAILED ${names[$i]}"; }; done
cat "$logs"/*
exit "$failed"
