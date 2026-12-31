#!/usr/bin/env bash
# Runs inside the containers of pair.sh as root. $1 is the part to do.
set -euo pipefail
N=controller.example.invalid R=relay.example.invalid IP=198.18.1.1 D=/var/lib/zedhub/controller/controller.db
admin() { zedhub-controller admin "$@" --db $D; }
secret() { admin "$@" --pepper-file /etc/zedhub/controller.pepper; }
install_() {
    if command -v dpkg > /dev/null; then dpkg --install /pkg/"$1"_*_amd64.deb; else rpm --install /pkg/"$1"_*_amd64.rpm; fi > /tmp/i.log 2>&1 < /dev/null || { cat /tmp/i.log; exit 1; }
}
leaf() { # name, file
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$1" -addext "subjectAltName=DNS:$1" -addext extendedKeyUsage=serverAuth -keyout "$2.key" 2> /dev/null |
        openssl x509 -req -CA controller-ca.crt -CAkey /tmp/ca.key -CAcreateserial -days 2 -copy_extensions copy -out "$2.crt" 2> /dev/null
}
case $1 in
server)
    . /etc/os-release; echo "server: $PRETTY_NAME, $(nft --version)"
    install_ zedhub-controller; install_ zedhub-relay
    cd /etc/zedhub; umask 077; head -c 32 /dev/urandom > controller.pepper
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj '/CN=test CA' -keyout /tmp/ca.key -out controller-ca.crt 2> /dev/null
    leaf $N controller; leaf $R relay
    install -d -m 0700 controller-relay-keys /var/lib/zedhub/relay
    sed -i 's/--listen 127.0.0.1:8443/--listen 0.0.0.0:8443/' controller.env
    echo "$IP $N" >> /etc/hosts
    # The first start makes the database, which the first relay key needs. The
    # controller refuses an empty key folder, so its option comes after the key.
    systemctl start zedhub-controller; sleep 3
    zedhub-controller admin bootstrap --db $D --pepper-file controller.pepper > /dev/null
    secret relay-key generate --relay-key-dir /etc/zedhub/controller-relay-keys > /dev/null
    sed -i 's#--listen 0.0.0.0:8443#& --relay-key-dir /etc/zedhub/controller-relay-keys#' controller.env
    systemctl restart zedhub-controller
    secret network create --name net1 --ipv4-prefix 100.64.10.0/24 | grep -oE '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}' | head -1 > /run/net-id
    base="\"stunListen\":[\"0.0.0.0:3478\"],\"identityDir\":\"/var/lib/zedhub/relay\""
    echo "{$base}" > relay.json
    key=$(zedhub-relay --config /etc/zedhub/relay.json --print-identity)
    id=$(secret relay add --name relay1 --hostname $R --tls-name $R --tcp-port 443 --udp-stun-port 3478 --ipv4 $IP --identity-key "$key" | grep -oE 'relay_id=[0-9a-f-]+' | cut -d= -f2)
    echo "{$base,\"relayId\":\"$id\",\"controllerId\":\"$N\",\"controllerUrl\":\"https://$N:8443\",\"caFile\":\"/etc/zedhub/controller-ca.crt\",\"relay\":{\"listen\":[\"0.0.0.0:443\"],\"tlsCertFile\":\"/etc/zedhub/relay.crt\",\"tlsKeyFile\":\"/etc/zedhub/relay.key\"}}" > relay.json
    systemctl start zedhub-relay
    ;;
key) secret preauth-key create --network "$(cat /run/net-id)" | grep -oE 'zhpa_[A-Za-z0-9_-]+' | head -1 ;;
admin) shift; admin "$@" ;;
backup)
    umask 077; age-keygen -o /root/identity.txt 2> /dev/null
    age-keygen -y /root/identity.txt > /etc/zedhub/backup-recipients.txt
    systemctl enable --quiet --now zedhub-controller-backup.timer
    systemctl start zedhub-controller-backup.service || { journalctl -u zedhub-controller-backup -o cat --no-pager | tail -5; exit 1; }
    ;;
programs) install_ zedhub-controller; install_ zedhub-relay ;;
restore)
    echo "$IP $N" >> /etc/hosts
    from=$(ls /var/lib/zedhub/backups/zedhub-*.db.age | tail -1)
    admin restore --from "$from" --identity-file /root/identity.txt --check
    admin restore --from "$from" --identity-file /root/identity.txt --yes
    systemctl start zedhub-controller; sleep 2; systemctl start zedhub-relay
    ;;
audit) grep -a -o 'system.restore' $D $D-wal | sort -u ;;
node)
    . /etc/os-release; echo "node: $PRETTY_NAME, $(nft --version)"
    install_ zedhub
    install -m 0644 /tmp/ca.crt /etc/zedhub/controller-ca.crt
    umask 077; echo "{\"controllerURL\":\"https://$N:8443\",\"controllerID\":\"$N\",\"caFile\":\"/etc/zedhub/controller-ca.crt\",\"relayCAFile\":\"/etc/zedhub/controller-ca.crt\",\"stateDir\":\"/var/lib/zedhub/agent\",\"portMapping\":false}" > /etc/zedhub/agent.json
    echo "$IP $N $R" >> /etc/hosts
    systemctl start zedhubd
    for _ in $(seq 40); do zedhub status > /dev/null 2>&1 && break; sleep 0.25; done
    zedhub up --network "$2" --preauth-key-file /tmp/key > /dev/null
    rm /tmp/key
    ;;
esac
