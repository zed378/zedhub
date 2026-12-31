#!/usr/bin/env bash
# Tests zedhubd --update with a real systemd in containers (P5-08, ADR-234).
# Usage: bash test/packages/install/update.sh DIR
# DIR holds the programs of two versions and the test program. Without them the
# script builds them there, which needs Go; the run needs Docker on amd64 Linux.
# The releases carry a synthetic signature that only the test program accepts.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: update.sh DIR' >&2; exit 2; }
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); repo=$(cd "$here/../../.." && pwd)
mkdir -p "$1"; dir=$(cd "$1" && pwd)
if [[ ! -f $dir/install.test ]]; then
    cd "$repo"; export CGO_ENABLED=0 GOOS=linux GOARCH=amd64
    for v in 1.0.0 1.2.0; do for c in zedhubd zedhub; do go build -trimpath -ldflags "-X main.version=$v" -o "$dir/$v/$c" "./cmd/$c"; done; done
    go test -c -trimpath -o "$dir/install.test" ./internal/update/install
    cp deploy/systemd/zedhubd.service "$dir/"
fi
[[ ${BUILD_ONLY:-} == '' ]] || exit 0
names=(debian fedora)
clean() { for d in "${names[@]}"; do docker rm --force "zhlab-upd-$d" > /dev/null 2>&1 || :; docker image rm "zhlab-upd-$d:pkg" > /dev/null 2>&1 || :; done; }
trap clean EXIT
one() {
    local d=$1 base=debian:13 prepare='apt-get update && apt-get install -y --no-install-recommends systemd iproute2 openssl nftables netbase'
    [[ $d != fedora ]] || { base=fedora:43; prepare='dnf install -y systemd iproute openssl nftables'; }
    printf 'FROM %s\nRUN %s && rm -f /etc/machine-id\nCMD ["/usr/lib/systemd/systemd"]\n' "$base" "$prepare" | docker build --quiet --tag "zhlab-upd-$d:pkg" - > /dev/null
    docker run --detach --name "zhlab-upd-$d" --hostname "zhlab-upd-$d" --network none --cgroupns private \
        --security-opt writable-cgroups=true --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
        --cap-add SYS_ADMIN --cap-add NET_ADMIN --device /dev/net/tun --memory 1g --pids-limit 512 \
        --tmpfs /run --tmpfs /run/lock --tmpfs /tmp:exec --volume "$dir:/upd:ro" --volume "$here/inside-update.sh:/inside.sh:ro" "zhlab-upd-$d:pkg" > /dev/null
    timeout 300 docker exec "zhlab-upd-$d" bash /inside.sh
}
failed=0 pids=()
for d in "${names[@]}"; do (set -e; one "$d") > "$dir/$d.log" 2>&1 & pids+=($!); done
for i in "${!names[@]}"; do wait "${pids[$i]}" || { failed=1; echo "FAILED ${names[$i]}"; }; cat "$dir/${names[$i]}.log"; done
exit "$failed"
