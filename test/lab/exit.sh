#!/usr/bin/env bash
# P4-05 privileged Linux NAT-lab check of exit nodes (ADR-216). Reuses the setup
# of test/lab/relay.sh and the NATs of test/lab/upgrade.sh, and removes all zhlab-
# resources on exit, error or signal. Agent A has its own /etc in its own mount
# namespace, so the resolver of the host stays untouched.
set +x
set -Eeuo pipefail
IFS=$'\n\t'
if [[ "${1:-}" == -h || "${1:-}" == --help ]]; then
  cat <<'USAGE'
Usage: test/lab/exit.sh [--output DIR]
A is a client, B an exit node for both address families and C one for IPv4 only.
All of them reach the same web host. Checks that an exit needs an approval, a rule
and the choice of the user, traffic over a relay and over the direct path, the
networks that an exit refuses, forged sources, the local network, DNS, a missing
address family, a stopped exit, a subnet route over the address of the
controller, a revocation under an open connection, and a killed client.
ZHLAB_BIN_DIR works as in test/lab/relay.sh and must also hold labinject.
USAGE
  exit 0
fi

EXIT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/upgrade.sh
source "$EXIT_DIR/lib/upgrade.sh"
ROOT_RULES_BEFORE=$({ ip rule; ip -6 rule; ip route show table all; readlink -f /etc/resolv.conf; cat /etc/resolv.conf; } | sha256sum)
ZHLAB_RELAY_SETUP_ONLY=1
ZHLAB_RELAY_BUDGET=560
ZHLAB_RESULT_PREFIX=exit
# shellcheck source=relay.sh
source "$EXIT_DIR/relay.sh"
# shellcheck source=lib/acl.sh
source "$EXIT_DIR/lib/acl.sh"

CANARY_HEX="5a484c41422d43414e41525930303031"
IF_A=zhlab-wga
IF_B=zhlab-wgb
NODE_A_V6=$(extract_kv "$NODE_A_INFO" ipv6)
NODE_C_ID=$(extract_node_id "$(lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_C" --json)")

# The web host is behind B, behind C, and on the direct way of A.
WEB4=203.0.113.10 WEB6=2001:db8:200::10 OTHER4=203.0.113.99
WEB_NS="zhlab-$RUN_ID-web"
IF_WB="zhlab-wb-$SHORT_ID" IF_BW="zhlab-bw-$SHORT_ID"
IF_WC="zhlab-wc-$SHORT_ID" IF_CW="zhlab-cw-$SHORT_ID"
IF_WS="zhlab-ws-$SHORT_ID" IF_SW="zhlab-sw-$SHORT_ID"
REFUSED4=(192.0.2.10 10.9.9.9 172.16.9.9 192.168.9.9 169.254.169.254 168.63.129.16 100.100.9.9)
REFUSED6=(2001:db8:50::10 fd00:ec2::254 fd77::9)
new_namespace "$WEB_NS"
lab_ns_exec "$WEB_NS" ip link set lo up
new_veth_pair "$IF_WB" "$IF_BW" "$WEB_NS" "$MEMBER_B_NS"
new_veth_pair "$IF_WC" "$IF_CW" "$WEB_NS" "$MEMBER_C_NS"
new_veth_pair "$IF_WS" "$IF_SW" "$WEB_NS" "$SVC_NS"
# add NS DEV ADDRESS...
add() {
  local ns=$1 dev=$2 address
  shift 2
  for address in "$@"; do
    if [[ $address == *:* ]]; then
      lab_ns_exec "$ns" ip addr add "$address" dev "$dev" nodad
    else
      lab_ns_exec "$ns" ip addr add "$address" dev "$dev"
    fi
  done
}
add "$WEB_NS" "$IF_WB" 192.0.2.10/24 2001:db8:50::10/64
add "$MEMBER_B_NS" "$IF_BW" 192.0.2.1/24 2001:db8:50::1/64
add "$WEB_NS" "$IF_WC" 198.51.100.10/24
add "$MEMBER_C_NS" "$IF_CW" 198.51.100.1/24
add "$WEB_NS" "$IF_WS" 198.18.60.2/24
add "$SVC_NS" "$IF_SW" 198.18.60.1/24
add "$WEB_NS" lo "$WEB4/32" "$OTHER4/32" "$WEB6/128"
for address in "${REFUSED4[@]:1}"; do
  add "$WEB_NS" lo "$address/32"
  lab_ns_exec "$MEMBER_B_NS" ip route add "$address/32" via 192.0.2.10
done
for address in "${REFUSED6[@]:1}"; do
  add "$WEB_NS" lo "$address/128"
  lab_ns_exec "$MEMBER_B_NS" ip -6 route add "$address/128" via 2001:db8:50::10
done
lab_ns_exec "$WEB_NS" ip route add 198.18.0.0/16 via 198.18.60.1
lab_ns_exec "$MEMBER_B_NS" ip route add 203.0.113.0/24 via 192.0.2.10
lab_ns_exec "$MEMBER_B_NS" ip -6 route add 2001:db8:200::/64 via 2001:db8:50::10
lab_ns_exec "$MEMBER_C_NS" ip route add 203.0.113.0/24 via 198.51.100.10
lab_ns_exec "$SVC_NS" ip route add 203.0.113.0/24 via 198.18.60.2
lab_ns_exec "$NAT_A_NS" ip route add 203.0.113.0/24 via 198.18.4.1
lab_ns_exec "$MEMBER_B_NS" sysctl -q -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
lab_ns_exec "$MEMBER_C_NS" sysctl -q -w net.ipv4.ip_forward=1
# The router of A also is its local network and its resolver. It has no way to the
# web host over IPv6, but it counts what would leak there.
add "$MEMBER_A_NS" "$IF_MA" 2001:db8:77::2/64
add "$NAT_A_NS" "$IF_NA_IN" 2001:db8:77::1/64
lab_ns_exec "$MEMBER_A_NS" ip -6 route add default via 2001:db8:77::1
lab_ns_exec "$NAT_A_NS" nft -f - <<NFT
table inet zhlab-leak {
  counter leak { }
  counter dns { }
  chain pre {
    type filter hook prerouting priority -300; policy accept;
    iifname "$IF_NA_IN" ip daddr 203.0.113.0/24 counter name leak
    iifname "$IF_NA_IN" ip6 daddr 2001:db8:200::/64 counter name leak
    iifname "$IF_NA_IN" meta l4proto { tcp, udp } th dport 53 counter name dns
  }
}
NFT
IFS=, eval 'REFUSED4_SET="${REFUSED4[*]}" REFUSED6_SET="${REFUSED6[*]}"'
lab_ns_exec "$WEB_NS" nft -f - <<NFT
table inet zhlab-web {
  counter exit_b { }
  counter exit_c { }
  counter direct { }
  counter overlay { }
  counter refused { }
  chain pre {
    type filter hook prerouting priority -300; policy accept;
    ip saddr 192.0.2.1 counter name exit_b
    ip6 saddr 2001:db8:50::1 meta l4proto { tcp, udp } counter name exit_b
    ip saddr 198.51.100.1 counter name exit_c
    ip saddr 198.18.4.2 counter name direct
    ip saddr 100.64.0.0/10 counter name overlay
    ip6 saddr fd00::/8 counter name overlay
    ip daddr { $REFUSED4_SET } meta l4proto { tcp, udp } counter name refused
    ip6 daddr { $REFUSED6_SET } meta l4proto { tcp, udp } counter name refused
  }
}
NFT

# seen NAME prints a counter of the web host, and leaked one of the router of A.
seen() { counter "$WEB_NS" zhlab-web "$1"; }
leaked() { counter "$NAT_A_NS" zhlab-leak "$1"; }
counter() {
  lab_ns_exec "$1" nft -j list counter inet "$2" "$3" |
    python3 -c 'import json, sys; print(next(o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o))'
}

exits() {
  lab_ns_exec "$SVC_NS" "$BIN_DIR/labinject" -mode=exit-route -db="$CTRL_DB_PATH" -network="$NETWORK_ID" \
    -action="$1" -node="${2:-}" -prefix="${3:-}"
}
exit_state() { exits list | awk -v node="$1" -v prefix="$2" '$1 == node && $2 == prefix { print $3 }'; }

# publish [NODE...] replaces the policy: ping from A to B, and the internet
# through these exits for ping, TCP 8080 and UDP 53 and 5300. A may also reach the
# address of the controller, for a subnet route over it.
publish() {
  local file="$OUTPUT_DIR/policy.json" rules node ends="" kind version=1 peers="\"node:$NODE_B_ID\""
  # The first policy must equal the grant that relay.sh made, so it has no C.
  (($# == 0)) || version=2 peers+=",\"node:$NODE_C_ID\""
  rules="{\"sources\":[\"node:$NODE_A_ID\"],\"destinations\":[$peers],\"protocol\":\"echo\",\"destinationPorts\":[]}"
  for node in "$@"; do ends+=",\"exit:$node\""; done
  if [[ -n "$ends" ]]; then
    for kind in '"echo","destinationPorts":[]' '"tcp","destinationPorts":[8080]' '"udp","destinationPorts":[53,5300]'; do
      rules+=",{\"sources\":[\"node:$NODE_A_ID\"],\"destinations\":[${ends:1}],\"protocol\":$kind}"
    done
  fi
  [[ -z "${ROUTE_RULE:-}" ]] || rules+=",$ROUTE_RULE"
  printf '{"version":%d,"groups":[],"tests":[],"allow":[%s]}\n' "$version" "$rules" > "$file"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/labinject" -mode=publish-policy -db="$CTRL_DB_PATH" -network="$NETWORK_ID" -policy-file="$file"
}

ETC_A="$AGENT_A_DIR/etc"
start_a() {
  lab_ns_spawn "$MEMBER_A_NS" unshare --mount --propagation private \
    bash -c 'mount -t overlay overlay -o "lowerdir=/etc,upperdir=$1,workdir=$1.work" /etc && exec "$2" --config "$3" --socket "$4"' _ \
    "$ETC_A" "$BIN_DIR/zedhubd" "$CFG_A" "$SOCK_A" >> "$OUTPUT_DIR/zedhubd-a.log" 2>&1 &
  DAEMON_A_PID=$!
  relay_wait_for_socket "$SOCK_A" "$DAEMON_A_PID" 15 member-a
}
choose() { lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" exit "$@" --socket "$SOCK_A" --json > "$OUTPUT_DIR/exit-command.json" 2>&1; }
# a_status MODE NEEDLE SECONDS
a_status() { relay_wait_for_status "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" "$OUTPUT_DIR/status-a-exit.json" "$1" "$2" "$3" "exit status"; }
# wait_listed NODE waits until A may use this exit.
wait_listed() {
  local deadline=$((SECONDS + 30))
  while ((SECONDS < deadline)); do
    if choose list && grep -Fq "\"nodeID\":\"$1\"" "$OUTPUT_DIR/exit-command.json"; then return 0; fi
    sleep 0.3
  done
  return 1
}
web() { peer "$MEMBER_A_NS" tcp "$1" 8080 "${2:-16}"; }
# blocked adds a problem if A reaches the web host or tries it past the tunnel.
blocked() {
  local before address
  before="$(leaked leak) $(seen direct)"
  for address in "$WEB4" "$WEB6"; do
    ! web "$address" || PROBLEMS+=" $1-open-$address"
  done
  [[ "$before" == "$(leaked leak) $(seen direct)" ]] || PROBLEMS+=" $1-leak"
}

start_serve() {
  lab_ns_spawn "$2" python3 "$PEER" serve 8080,8081 5300,5301 "$3" > "$OUTPUT_DIR/serve-$1.log" 2>&1 &
  CAPTURE_PIDS+=("$!")
  relay_wait_for_log "$OUTPUT_DIR/serve-$1.log" "$!" 0 ready 5 "listener $1"
}
start_dns() {
  lab_ns_spawn "$2" python3 "$EXIT_DIR/lib/dnspeer.py" "$3" "$4" > "$OUTPUT_DIR/dns-$1.log" 2>&1 &
  CAPTURE_PIDS+=("$!")
  relay_wait_for_log "$OUTPUT_DIR/dns-$1.log" "$!" 0 "previous ready" 5 "resolver $1"
}
start_serve web "$WEB_NS" "$WEB4,$WEB6"
start_serve lan "$NAT_A_NS" 0.0.0.0,::
start_dns web "$WEB_NS" "$WEB4" 192.0.2.81
start_dns lan "$NAT_A_NS" 10.77.4.1 192.0.2.80
name_of() { nsenter --target "$DAEMON_A_PID" --mount --net -- getent ahostsv4 "$1" 2>/dev/null | awk 'NR == 1 { print $1 }'; }

mkdir -m 0755 -- "$ETC_A" "$ETC_A.work"
printf 'hosts: files dns\n' > "$ETC_A/nsswitch.conf"
printf '127.0.0.1 localhost\n' > "$ETC_A/hosts"
printf 'nameserver 10.77.4.1\noptions timeout:2 attempts:1\n' > "$ETC_A/resolv.conf"
chmod 644 -- "$ETC_A"/*
cp -- "$ETC_A/resolv.conf" "$OUTPUT_DIR/resolv-original.txt"
relay_stop_pid "$DAEMON_A_PID" 10 || true
start_a

# An offer alone has no effect (AB-19).
PROBLEMS=
publish
relay_stop_pid "$DAEMON_B_PID" 10 || true
relay_stop_pid "$DAEMON_C_PID" 10 || true
start_agent B advertiseExit '["ipv4","ipv6"]'
start_agent C advertiseExit '["ipv4"]'
relay_wait_for_status "$MEMBER_B_NS" "$SOCK_B" "$DAEMON_B_PID" "$OUTPUT_DIR/status-offer-b.json" present '"exitOfferedState":"accepted"' 30 "offer of b"
relay_wait_for_status "$MEMBER_C_NS" "$SOCK_C" "$DAEMON_C_PID" "$OUTPUT_DIR/status-offer-c.json" present '"exitOfferedState":"accepted"' 30 "offer of c"
relay_wait_for_status "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" "$OUTPUT_DIR/status-a.json" present "\"nodeID\":\"$NODE_B_ID\"" 30 "peer of a"
[[ $(exit_state "$NODE_B_ID" 0.0.0.0/0) == advertised && $(exit_state "$NODE_B_ID" ::/0) == advertised ]] || PROBLEMS+=" state"
choose list && grep -Fq '"exits":[]' "$OUTPUT_DIR/exit-command.json" || PROBLEMS+=" listed"
inject "$MEMBER_A_NS" "$IF_A" "$NODE_A_V4" "$WEB4" tcp-syn 40001 8080
(($(seen exit_b) + $(seen overlay) == 0)) || PROBLEMS+=" reached-web"
# The counters of a leak must see what leaves without an exit.
web "$WEB4" || PROBLEMS+=" direct"
web "$WEB6" || true
(($(seen direct) > 0 && $(leaked leak) > $(seen direct) / 2)) || PROBLEMS+=" counters"
[[ $(name_of www.example.test) == 192.0.2.80 ]] || PROBLEMS+=" resolver"
(($(leaked dns) > 0)) || PROBLEMS+=" dns-counter"
verdict ab19_offer_only "both exits wait for approval, nothing arrived through B, A goes directly"

# An approval without a rule allows nothing (AB-11).
PROBLEMS=
for prefix in 0.0.0.0/0 ::/0; do
  [[ $(exits approve "$NODE_B_ID" "$prefix") == *approved ]] || PROBLEMS+=" approve-$prefix"
done
[[ $(exits approve "$NODE_C_ID" 0.0.0.0/0) == *approved ]] || PROBLEMS+=" approve-c"
sleep 2
if choose set "$NODE_B_ID" --dns "$WEB4"; then PROBLEMS+=" selected"; fi
grep -q "zedhub exit list" "$OUTPUT_DIR/exit-command.json" || PROBLEMS+=" reason"
inject "$MEMBER_A_NS" "$IF_A" "$NODE_A_V4" "$WEB4" tcp-syn 40001 8080
(($(seen exit_b) + $(seen overlay) == 0)) || PROBLEMS+=" reached-web"
web "$WEB4" || PROBLEMS+=" direct"
verdict ab11_approval_only "A cannot select B without a rule, nothing arrived through B"

# Permission alone changes no route: the user of A decides (AB-19).
PROBLEMS=
publish "$NODE_B_ID" "$NODE_C_ID"
wait_listed "$NODE_B_ID" && wait_listed "$NODE_C_ID" || PROBLEMS+=" not-listed"
BEFORE=$(seen direct)
web "$WEB4" || PROBLEMS+=" direct"
(($(seen direct) > BEFORE && $(seen exit_b) == 0)) || PROBLEMS+=" path"
# The resolver of A is in its local network, and no exit can reach that.
if choose set "$NODE_B_ID"; then PROBLEMS+=" selected-without-dns"; fi
grep -q "public resolvers only" "$OUTPUT_DIR/exit-command.json" || PROBLEMS+=" reason"
web "$WEB4" || PROBLEMS+=" direct-after-refusal"
verdict ab19_not_selected "A still goes directly, and a private resolver needs --dns"

check_path() {
  local path=$1 address before direct leak dns
  PROBLEMS=
  direct=$(seen direct) leak=$(leaked leak) dns=$(leaked dns)
  for address in "$WEB4" "$WEB6"; do
    before=$(seen exit_b)
    web "$address" 1000000 || PROBLEMS+=" tcp-$address"
    peer "$MEMBER_A_NS" udp "$address" 5300 || PROBLEMS+=" udp-$address"
    lab_ns_exec "$MEMBER_A_NS" ping -n -c 3 -i 0.2 -W 2 "$address" >/dev/null 2>&1 || PROBLEMS+=" ping-$address"
    (($(seen exit_b) > before)) || PROBLEMS+=" not-through-b-$address"
    ! peer "$MEMBER_A_NS" tcp "$address" 8081 16 || PROBLEMS+=" port-open-$address"
  done
  [[ $(name_of "$path.example.test") == 192.0.2.81 ]] || PROBLEMS+=" resolver"
  [[ "$direct $leak $dns" == "$(seen direct) $(leaked leak) $(leaked dns)" ]] || PROBLEMS+=" leak"
  (($(seen overlay) == 0)) || PROBLEMS+=" overlay-address"
  a_status present '"controllerConnected":true' 5 || PROBLEMS+=" controller"
  verdict "${path}_traffic" "TCP, UDP, ping and DNS through B with its address, nothing past the tunnel"
}

relay_start_capture "$RELAY1_NS" "$IF_R1" "$OUTPUT_DIR/relay-1.pcap" "$OUTPUT_DIR/tcpdump-r1.log"
CAP_R1_PID=$LAST_CAPTURE_PID
relay_start_capture "$RELAY2_NS" "$IF_R2" "$OUTPUT_DIR/relay-2.pcap" "$OUTPUT_DIR/tcpdump-r2.log"
CAP_R2_PID=$LAST_CAPTURE_PID
choose set "$NODE_B_ID" --dns "$WEB4" || lab_die "exit B refused"
a_status present '"exitState":"active"' 20
wait_tcp "$WEB4" 8080 30 || true
BYTES=$(upgrade_relay_bytes)
lab_ns_exec "$MEMBER_A_NS" ping -n -c 20 -i 0.1 -W 2 -s 1000 -p "$CANARY_HEX" "$WEB4" >/dev/null 2>&1 || true
sleep 0.5
BYTES=$(($(upgrade_relay_bytes) - BYTES))
relay_stop_pid "$CAP_R1_PID" 5 || true
relay_stop_pid "$CAP_R2_PID" 5 || true
PROBLEMS=
((BYTES > 40000)) || PROBLEMS+=" relay-bytes=$BYTES"
relay_scan_pcap_canary ZHLAB-CANARY0001 ZHLAB-CANARY "$CANARY_HEX" "$OUTPUT_DIR/relay-1.pcap" "$OUTPUT_DIR/relay-2.pcap" || PROBLEMS+=" plaintext"
verdict ab09_relay_ciphertext "relay_bytes=${BYTES}, no plaintext in the capture of both relays"
check_path relay

upgrade_start_flow "$OUTPUT_DIR/ping-upgrade.txt"
upgrade_unblock_direct
PROBLEMS=
upgrade_wait_event upgraded 1 60 || PROBLEMS+=" no-upgrade"
sleep 1
upgrade_stop_flow
verdict direct_path "both agents use the direct path"
check_path direct

# Packets that a changed client would send: they skip the filter of A.
PROBLEMS=
BEFORE=$(seen refused)
for address in "${REFUSED4[@]}"; do
  expect_drop "$address" "$MEMBER_B_NS" fwd_serve "$MEMBER_A_NS" "$IF_A" "$NODE_A_V4" "$address" tcp-syn 40001 8080
done
for address in "${REFUSED6[@]}"; do
  expect_drop "$address" "$MEMBER_B_NS" fwd_serve "$MEMBER_A_NS" "$IF_A" "$NODE_A_V6" "$address" tcp-syn 40001 8080
done
inject "$MEMBER_A_NS" "$IF_A" "$NODE_A_V4" 192.0.2.1 tcp-syn 40001 8080
(($(seen refused) == BEFORE)) || PROBLEMS+=" reached"
verdict ab18_refused_networks "own, private, metadata and overlay addresses dropped by B in both families"

# An exit cannot open a connection to its client, and cannot be another node.
PROBLEMS=
expect_drop web-syn "$MEMBER_A_NS" route_reply "$MEMBER_B_NS" "$IF_B" "$WEB4" "$NODE_A_V4" tcp-syn 8080 40001
expect_drop overlay "$MEMBER_A_NS" route_in "$MEMBER_B_NS" "$IF_B" 100.64.10.99 "$NODE_A_V4" tcp-syn 8080 40001
expect_drop lan "$MEMBER_A_NS" route_in "$MEMBER_B_NS" "$IF_B" 10.77.4.1 "$NODE_A_V4" tcp-ack 8080 40001
verdict ab03_forged_by_exit "30 packets from B with addresses of the internet, the overlay and the LAN dropped by A"

# The local network is closed unless the user opens it, and never for DNS.
PROBLEMS=
! web 10.77.4.1 || PROBLEMS+=" lan-open"
! web 2001:db8:77::1 || PROBLEMS+=" lan6-open"
choose set "$NODE_B_ID" --dns "$WEB4" --allow-lan || PROBLEMS+=" allow-lan"
wait_tcp 10.77.4.1 8080 10 || PROBLEMS+=" lan-closed"
wait_tcp 2001:db8:77::1 8080 10 || PROBLEMS+=" lan6-closed"
lab_ns_exec "$MEMBER_A_NS" ip route add "$OTHER4/32" via 10.77.4.1
BEFORE="$(seen direct) $(leaked leak) $(leaked dns)"
web "$OTHER4" || PROBLEMS+=" static-route"
peer "$MEMBER_A_NS" udp 10.77.4.1 53 || true
[[ "$BEFORE" == "$(seen direct) $(leaked leak) $(leaked dns)" ]] || PROBLEMS+=" leak"
lab_ns_exec "$MEMBER_A_NS" ip route del "$OTHER4/32" via 10.77.4.1
verdict local_network "closed at first, open with --allow-lan, other routes and DNS stay in the tunnel"

# C carries IPv4 only. A never moves to another exit by itself (AB-19).
PROBLEMS=
choose set "$NODE_C_ID" --dns "$WEB4" || PROBLEMS+=" select-c"
wait_tcp "$WEB4" 8080 30 || PROBLEMS+=" ipv4"
(($(seen exit_c) > 0)) || PROBLEMS+=" not-through-c"
BEFORE="$(seen exit_b) $(leaked leak)"
! web "$WEB6" || PROBLEMS+=" ipv6-open"
a_status present '"exitBlockedFamilies":["ipv6"]' 5 || PROBLEMS+=" status"
relay_stop_pid "$DAEMON_C_PID" 10 || true
blocked stopped
[[ "$BEFORE" == "$(seen exit_b) $(leaked leak)" ]] || PROBLEMS+=" moved"
verdict ab19_no_failover "IPv6 blocked with an IPv4 exit, everything blocked without it, nothing through B"

# A subnet route over the address of the controller must not take the connection
# of the agent into the tunnel (PG-58).
PROBLEMS=
start_agent C advertiseExit '["ipv4"]' advertiseRoutes '["198.18.4.0/24"]'
relay_wait_for_status "$MEMBER_C_NS" "$SOCK_C" "$DAEMON_C_PID" "$OUTPUT_DIR/status-offer-c.json" present '"advertisedState":"accepted"' 30 "route of c"
lab_ns_exec "$SVC_NS" "$BIN_DIR/labinject" -mode=subnet-route -db="$CTRL_DB_PATH" -network="$NETWORK_ID" \
  -action=approve -node="$NODE_C_ID" -prefix=198.18.4.0/24 >/dev/null || PROBLEMS+=" approve"
ROUTE_RULE="{\"sources\":[\"node:$NODE_A_ID\"],\"destinations\":[\"ip:198.18.4.1\"],\"protocol\":\"tcp\",\"destinationPorts\":[443]}"
publish "$NODE_B_ID" "$NODE_C_ID"
for ((i = 0; i < 100; i++)); do
  [[ -z $(lab_ns_exec "$MEMBER_A_NS" ip route show table 5185 198.18.4.0/24) ]] || break
  sleep 0.2
done
((i < 100)) || PROBLEMS+=" no-route"
relay_stop_pid "$CTRL_PID" 10 || true
a_status present '"controllerConnected":false' 20 || PROBLEMS+=" still-connected"
start_controller
a_status present '"controllerConnected":true' 60 || PROBLEMS+=" not-connected"
ROUTE_RULE=
publish "$NODE_B_ID" "$NODE_C_ID"
verdict pg58_controller_behind_route "A connects to the controller again past a route that covers its address"

# A revocation stops an open connection and leaves A blocked (AB-12, AB-13).
PROBLEMS=
wait_listed "$NODE_B_ID" || PROBLEMS+=" not-listed"
choose set "$NODE_B_ID" --dns "$WEB4" || PROBLEMS+=" select-b"
wait_tcp "$WEB4" 8080 30 && wait_tcp "$WEB6" 8080 30 || PROBLEMS+=" no-traffic"
STREAMS=()
for spec in "v4 $WEB4" "v6 $WEB6"; do
  IFS=' ' read -r family address <<< "$spec"
  lab_ns_spawn "$MEMBER_A_NS" python3 "$PEER" stream "$address" 8080 > "$OUTPUT_DIR/stream-$family.log" 2>&1 &
  CAPTURE_PIDS+=("$!")
  STREAMS+=("$!")
done
sleep 2
LEAK=$(leaked leak)
REVOKED=$(python3 -c 'import time; print(time.monotonic())')
for prefix in 0.0.0.0/0 ::/0; do
  [[ $(exits revoke "$NODE_B_ID" "$prefix") == *revoked ]] || PROBLEMS+=" revoke-$prefix"
done
a_status present '"exitState":"revoked"' 20 || PROBLEMS+=" status"
sleep 5
CUT=$(python3 -c 'import time; print(time.monotonic() - 3)')
for pid in "${STREAMS[@]}"; do relay_stop_pid "$pid" 2 || true; done
LAST=0
for family in v4 v6; do
  IFS=' ' read -r total late last < <(awk -v cut="$CUT" -v revoked="$REVOKED" '
    $2 == "answer" { n++; if ($1 > cut) late++; last = $1 }
    END { printf "%d %d %d\n", n, late, (last - revoked) * 1000 }' "$OUTPUT_DIR/stream-$family.log")
  ((total >= 5)) || PROBLEMS+=" $family-never-ran"
  ((late == 0)) || PROBLEMS+=" $family-still-open"
  ((last <= LAST)) || LAST=$last
done
blocked revoked
[[ $LEAK == "$(leaked leak)" ]] || PROBLEMS+=" stream-leak"
! lab_ns_exec "$MEMBER_B_NS" nft list table inet zedhub_filter_nat >/dev/null 2>&1 || PROBLEMS+=" nat-stays"
# A revoked exit needs a new offer, and the agent makes one when it connects.
relay_stop_pid "$DAEMON_B_PID" 10 || true
start_agent B
relay_wait_for_status "$MEMBER_B_NS" "$SOCK_B" "$DAEMON_B_PID" "$OUTPUT_DIR/status-offer-b.json" present '"exitOfferedState":"accepted"' 30 "offer of b" || PROBLEMS+=" offer"
for prefix in 0.0.0.0/0 ::/0; do
  [[ $(exits approve "$NODE_B_ID" "$prefix") == *approved ]] || PROBLEMS+=" approve-$prefix"
done
wait_listed "$NODE_B_ID" || PROBLEMS+=" not-listed-again"
blocked approved-again
choose set "$NODE_B_ID" --dns "$WEB4" || PROBLEMS+=" select-again"
wait_tcp "$WEB4" 8080 30 || PROBLEMS+=" no-traffic-again"
verdict ab13_revocation "connections closed ${LAST} ms after the revocation, blocked until the user selects again"

# A killed client stays blocked, also after a start without a controller (AB-10).
PROBLEMS=
kill -KILL "$DAEMON_A_PID"
wait "$DAEMON_A_PID" 2>/dev/null || true
blocked killed
relay_stop_pid "$CTRL_PID" 10 || true
CTRL_PID=
start_a
blocked no-controller
choose clear || PROBLEMS+=" clear"
web "$WEB4" || PROBLEMS+=" direct"
cmp -s "$ETC_A/resolv.conf" "$OUTPUT_DIR/resolv-original.txt" || PROBLEMS+=" resolv.conf"
[[ $(name_of clear.example.test) == 192.0.2.80 ]] || PROBLEMS+=" resolver"
start_controller
verdict ab10_killed_client "blocked after the kill and after a start without a controller, direct after clear"

# A stopped agent keeps the block, and --clear-exit ends it without a daemon.
PROBLEMS=
wait_listed "$NODE_B_ID" || PROBLEMS+=" not-listed"
choose set "$NODE_B_ID" --dns "$WEB4" || PROBLEMS+=" select"
wait_tcp "$WEB4" 8080 60 || PROBLEMS+=" no-traffic"
relay_stop_pid "$DAEMON_A_PID" 10 || true
blocked stopped
lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhubd" --clear-exit --config "$CFG_A" >/dev/null || PROBLEMS+=" clear-exit"
web "$WEB4" || PROBLEMS+=" direct"
LEFT=$(lab_ns_exec "$MEMBER_A_NS" ip rule; lab_ns_exec "$MEMBER_A_NS" ip -6 rule)
[[ "$LEFT" != *52?0* && "$LEFT" != *51?0* ]] || PROBLEMS+=" rules-left"
start_a
a_status absent exitSelected 10 || PROBLEMS+=" still-selected"
verdict clear_exit "blocked without the daemon, direct after --clear-exit"

if [[ "$ROOT_RULES_BEFORE" == "$({ ip rule; ip -6 rule; ip route show table all; readlink -f /etc/resolv.conf; cat /etc/resolv.conf; } | sha256sum)" ]]; then
  relay_record host_untouched PASS "rules, routes and resolver of the host are unchanged"
else
  relay_record host_untouched FAIL "rules, routes or resolver of the host changed"
fi
if relay_assert_no_secrets; then
  relay_record ab21_no_secrets_in_evidence PASS "no pre-auth key or private key headers in output"
else
  relay_record ab21_no_secrets_in_evidence FAIL "secret pattern detected in output"
fi
((STEP_FAILURES == 0)) || exit 1
