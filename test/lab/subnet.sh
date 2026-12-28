#!/usr/bin/env bash
# P4-04 privileged Linux NAT-lab check of approved subnet routes (ADR-214).
# Reuses the setup of test/lab/relay.sh and the NATs of test/lab/upgrade.sh, and
# removes all zhlab- resources on exit, error or signal.
set +x
set -Eeuo pipefail
IFS=$'\n\t'
if [[ "${1:-}" == -h || "${1:-}" == --help ]]; then
  cat <<'EOF'
Usage: test/lab/subnet.sh [--output DIR]
B is a router for a LAN in its own namespace and A is a client. Checks that a
route needs an approval and a rule, allowed and denied traffic over a relay and
over the direct path, forged sources, connections from the LAN, a conflict with
another router and with a network of the client, a revocation under an open
connection, a changed prefix and a killed router. IPv4 and IPv6. ZHLAB_BIN_DIR
works as in test/lab/relay.sh and must also hold labinject.
EOF
  exit 0
fi

SUBNET_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/upgrade.sh
source "$SUBNET_DIR/lib/upgrade.sh"
ZHLAB_RELAY_SETUP_ONLY=1
ZHLAB_RELAY_BUDGET=540
ZHLAB_RESULT_PREFIX=subnet
# shellcheck source=relay.sh
source "$SUBNET_DIR/relay.sh"
# shellcheck source=lib/acl.sh
source "$SUBNET_DIR/lib/acl.sh"

CANARY_HEX="5a484c41422d43414e41525930303031"
IF_A=zhlab-wga
NODE_A_V6=$(extract_kv "$NODE_A_INFO" ipv6)
NODE_C_ID=$(extract_node_id "$(lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_C" --json)")
NODE_C_INFO=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$NODE_C_ID" --db "$CTRL_DB_PATH" --network "$NETWORK_ID")
NODE_C_V4=$(extract_kv "$NODE_C_INFO" ipv4)
NODE_C_V6=$(extract_kv "$NODE_C_INFO" ipv6)

NET4=192.0.2.0/24 NET6=2001:db8:50::/64
HOST4=192.0.2.10 HOST6=2001:db8:50::10
OTHER4=192.0.2.20 OTHER6=2001:db8:50::20
LAN_NS="zhlab-$RUN_ID-lan"
IF_LAN="zhlab-ln-$SHORT_ID"
IF_LAN_B="zhlab-lb-$SHORT_ID"
new_namespace "$LAN_NS"
lab_ns_exec "$LAN_NS" ip link set lo up
new_veth_pair "$IF_LAN" "$IF_LAN_B" "$LAN_NS" "$MEMBER_B_NS"
lab_ns_exec "$MEMBER_B_NS" sysctl -q -w net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
lab_ns_exec "$MEMBER_B_NS" ip addr add 192.0.2.1/24 dev "$IF_LAN_B"
lab_ns_exec "$MEMBER_B_NS" ip addr add 2001:db8:50::1/64 dev "$IF_LAN_B" nodad
for address in "$HOST4/24" "$OTHER4/24"; do
  lab_ns_exec "$LAN_NS" ip addr add "$address" dev "$IF_LAN"
done
for address in "$HOST6/64" "$OTHER6/64"; do
  lab_ns_exec "$LAN_NS" ip addr add "$address" dev "$IF_LAN" nodad
done
lab_ns_exec "$LAN_NS" ip route add default via 192.0.2.1 dev "$IF_LAN" src "$HOST4"
lab_ns_exec "$LAN_NS" ip -6 route add default via 2001:db8:50::1 dev "$IF_LAN" src "$HOST6"

# routes ACTION [NODE PREFIX]
routes() {
  lab_ns_exec "$SVC_NS" "$BIN_DIR/labinject" -mode=subnet-route -db="$CTRL_DB_PATH" -network="$NETWORK_ID" \
    -action="$1" -node="${2:-}" -prefix="${3:-}"
}

route_state() { routes list | awk -v node="$1" -v prefix="$2" '$1 == node && $2 == prefix { print $3 }'; }

# publish [HOST...] replaces the policy: ping from A to B, and for each host
# behind B also ping, TCP 8080 and UDP 5300.
publish() {
  local file="$OUTPUT_DIR/policy.json" rules hosts rule
  rules="{\"sources\":[\"node:$NODE_A_ID\"],\"destinations\":[\"node:$NODE_B_ID\"],\"protocol\":\"echo\",\"destinationPorts\":[]}"
  if (($#)); then
    hosts=$(printf ',"ip:%s"' "$@")
    for rule in '"echo","destinationPorts":[]' '"tcp","destinationPorts":[8080]' '"udp","destinationPorts":[5300]'; do
      rules+=",{\"sources\":[\"node:$NODE_A_ID\"],\"destinations\":[${hosts:1}],\"protocol\":$rule}"
    done
  fi
  printf '{"version":1,"groups":[],"tests":[],"allow":[%s]}\n' "$rules" > "$file"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/labinject" -mode=publish-policy -db="$CTRL_DB_PATH" -network="$NETWORK_ID" -policy-file="$file"
}

# start_agent NAME [PREFIXES] starts agent A, B or C again, with this JSON list
# of offered prefixes if it is given.
start_agent() {
  local name=$1 ns=MEMBER_$1_NS sock=SOCK_$1 cfg=CFG_$1 pid=DAEMON_$1_PID low=${1,,}
  if (($# > 1)); then
    python3 - "${!cfg}" "$2" <<'PY'
import json, sys
with open(sys.argv[1], "r+") as f:
    config = json.load(f)
    config["advertiseRoutes"] = json.loads(sys.argv[2])
    f.seek(0)
    f.truncate()
    json.dump(config, f)
PY
  fi
  lab_ns_spawn "${!ns}" "$BIN_DIR/zedhubd" --config "${!cfg}" --socket "${!sock}" >> "$OUTPUT_DIR/zedhubd-$low.log" 2>&1 &
  printf -v "$pid" '%s' "$!"
  relay_wait_for_socket "${!sock}" "${!pid}" 10 "member-$low"
}

# offer NAME PREFIXES restarts an agent and waits until the controller has its list.
offer() {
  local ns=MEMBER_$1_NS sock=SOCK_$1 pid=DAEMON_$1_PID low=${1,,}
  relay_stop_pid "${!pid}" 10 || true
  start_agent "$1" "$2"
  relay_wait_for_status "${!ns}" "${!sock}" "${!pid}" "$OUTPUT_DIR/status-offer-$low.json" present '"advertisedState":"accepted"' 30 "offer of $low"
}

# route_of_a PREFIX prints the kernel route of A.
route_of_a() {
  if [[ $1 == *:* ]]; then
    lab_ns_exec "$MEMBER_A_NS" ip -6 route show "$1" proto 99
  else
    lab_ns_exec "$MEMBER_A_NS" ip route show "$1" proto 99
  fi
}

# wait_route PREFIX present|absent SECONDS
wait_route() {
  local deadline=$((SECONDS + $3)) got
  while ((SECONDS < deadline)); do
    got=$(route_of_a "$1")
    if [[ $2 == present && -n "$got" ]] || [[ $2 == absent && -z "$got" ]]; then
      return 0
    fi
    sleep 0.2
  done
  return 1
}

# lan_packets prints how many packets from the overlay reached the LAN.
lan_packets() {
  lab_ns_exec "$LAN_NS" nft -j list table inet zhlab-lan | python3 -c '
import json, sys
print(sum(e["counter"]["packets"] for o in json.load(sys.stdin)["nftables"]
          for e in o.get("rule", {}).get("expr", []) if "counter" in e))'
}

# verdict NAME PASS-TEXT records the step from PROBLEMS.
verdict() {
  if [[ -z "$PROBLEMS" ]]; then
    relay_record "$1" PASS "$2"
  else
    relay_record "$1" FAIL "problems:${PROBLEMS}"
  fi
  check_budget "$1"
}

# The filter of the LAN host drops nothing. It counts what comes from the overlay.
lab_ns_exec "$LAN_NS" nft -f - <<EOF
table inet zhlab-lan {
  chain input {
    type filter hook input priority 0; policy accept;
    ip saddr 100.64.0.0/10 counter
    ip6 saddr fd00::/8 counter
  }
}
EOF

for spec in "a $MEMBER_A_NS" "l $LAN_NS"; do
  IFS=' ' read -r low ns <<< "$spec"
  lab_ns_spawn "$ns" python3 "$PEER" serve 8080,8081 5300,5301 > "$OUTPUT_DIR/serve-$low.log" 2>&1 &
  CAPTURE_PIDS+=("$!")
  relay_wait_for_log "$OUTPUT_DIR/serve-$low.log" "$!" 0 ready 5 "listener $low"
done

# An offer alone has no effect (AB-18), and the agent tells that forwarding is off.
publish
PROBLEMS=
offer B "[\"$NET4\",\"$NET6\"]"
relay_wait_for_status "$MEMBER_B_NS" "$SOCK_B" "$DAEMON_B_PID" "$OUTPUT_DIR/status-forward.json" present '"forwardingOff":["ipv4","ipv6"]' 10 "forwarding state"
lab_ns_exec "$MEMBER_B_NS" sysctl -q -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
relay_wait_for_status "$MEMBER_B_NS" "$SOCK_B" "$DAEMON_B_PID" "$OUTPUT_DIR/status-forward.json" absent forwardingOff 10 "forwarding state"
for prefix in "$NET4" "$NET6"; do
  [[ $(route_state "$NODE_B_ID" "$prefix") == advertised ]] || PROBLEMS+=" state-$prefix"
  [[ -z $(route_of_a "$prefix") ]] || PROBLEMS+=" route-$prefix"
done
inject "$MEMBER_A_NS" "$IF_A" "$NODE_A_V4" "$HOST4" tcp-syn 40001 8080
inject "$MEMBER_A_NS" "$IF_A" "$NODE_A_V6" "$HOST6" tcp-syn 40001 8080
(($(lan_packets) == 0)) || PROBLEMS+=" reached-lan"
verdict ab18_offer_only "both prefixes wait for approval, no route on A, 0 of 20 packets in the LAN"

# An approval alone allows nothing (AB-11).
PROBLEMS=
for prefix in "$NET4" "$NET6"; do
  [[ $(routes approve "$NODE_B_ID" "$prefix") == *approved ]] || PROBLEMS+=" approve-$prefix"
done
sleep 3
for prefix in "$NET4" "$NET6"; do
  [[ -z $(route_of_a "$prefix") ]] || PROBLEMS+=" route-$prefix"
done
inject "$MEMBER_A_NS" "$IF_A" "$NODE_A_V4" "$HOST4" tcp-syn 40001 8080
(($(lan_packets) == 0)) || PROBLEMS+=" reached-lan"
verdict ab11_approval_only "no route on A without a rule, nothing in the LAN"

publish "$HOST4" "$HOST6"
if wait_route "$NET4" present 30 && wait_route "$NET6" present 30 && wait_tcp "$HOST4" 8080 30 && wait_tcp "$HOST6" 8080 30; then
  relay_record routes_active PASS "approved routes with rules carry TCP"
else
  relay_record routes_active FAIL "no connection to the LAN"
  exit 1
fi

check_path() {
  local path=$1 family a c host other denied before after control
  for family in v4 v6; do
    if [[ $family == v4 ]]; then
      a=$NODE_A_V4 c=$NODE_C_V4 host=$HOST4 other=$OTHER4
    else
      a=$NODE_A_V6 c=$NODE_C_V6 host=$HOST6 other=$OTHER6
    fi
    # The LAN has a larger MTU than the tunnel, so the answer of 1 MB also needs
    # the "too big" message that the router sends into the LAN.
    PROBLEMS=
    peer "$MEMBER_A_NS" tcp "$host" 8080 1000000 || PROBLEMS+=" tcp"
    peer "$MEMBER_A_NS" udp "$host" 5300 || PROBLEMS+=" udp"
    lab_ns_exec "$MEMBER_A_NS" ping -n -c 3 -i 0.2 -W 2 "$host" >/dev/null 2>&1 || PROBLEMS+=" ping"
    verdict "${path}_${family}_allowed" "1 MB over TCP, a UDP answer and ping"

    PROBLEMS=
    denied=$(lan_packets)
    ! peer "$MEMBER_A_NS" tcp "$host" 8081 16 || PROBLEMS+=" tcp8081-open"
    ! peer "$MEMBER_A_NS" tcp "$other" 8080 16 || PROBLEMS+=" other-host-open"
    # Packets that a changed agent would send: they skip the filter of A.
    expect_drop port "$MEMBER_B_NS" fwd_serve "$MEMBER_A_NS" "$IF_A" "$a" "$host" tcp-syn 40001 8081
    expect_drop host "$MEMBER_B_NS" fwd_serve "$MEMBER_A_NS" "$IF_A" "$a" "$other" tcp-syn 40001 8080
    expect_drop udp-port "$MEMBER_B_NS" fwd_serve "$MEMBER_A_NS" "$IF_A" "$a" "$host" udp 40001 5301
    denied=$(($(lan_packets) - denied))
    ((denied == 0)) || PROBLEMS+=" reached-lan=$denied"
    verdict "${path}_${family}_denied" "30 packets past the filter of A dropped by B, nothing in the LAN"

    PROBLEMS=
    before="$(arrived tcp 8080 a) $(arrived udp 5300 a)"
    ! peer "$LAN_NS" tcp "$a" 8080 16 || PROBLEMS+=" tcp-open"
    ! peer "$LAN_NS" udp "$a" 5300 || PROBLEMS+=" udp-open"
    [[ "$before" == "$(arrived tcp 8080 a) $(arrived udp 5300 a)" ]] || PROBLEMS+=" reached-a"
    verdict "${path}_${family}_from_lan" "the LAN cannot open a connection to A"

    # WireGuard on B refuses every source but the addresses of A (AB-03).
    PROBLEMS=
    before="$(count "$MEMBER_B_NS" route_serve accept) $(count "$MEMBER_B_NS" fwd_serve drop)"
    inject "$MEMBER_A_NS" "$IF_A" "$c" "$host" tcp-syn 40003 8080
    inject "$MEMBER_A_NS" "$IF_A" "$other" "$host" tcp-syn 40003 8080
    sleep 1
    after="$(count "$MEMBER_B_NS" route_serve accept) $(count "$MEMBER_B_NS" fwd_serve drop)"
    [[ "$before" == "$after" ]] || PROBLEMS+=" before=${before// /,} after=${after// /,}"
    control=$(count "$MEMBER_B_NS" route_serve accept)
    inject "$MEMBER_A_NS" "$IF_A" "$a" "$host" tcp-syn 40003 8080
    sleep 1
    control=$(($(count "$MEMBER_B_NS" route_serve accept) - control))
    ((control >= 10)) || PROBLEMS+=" control=$control"
    verdict "${path}_${family}_forged_source" "0 of 20 forged packets reached the filter, control accepted=${control}"
  done
}

# Direct UDP is blocked, so the relay carries everything, as ciphertext.
relay_start_capture "$RELAY1_NS" "$IF_R1" "$OUTPUT_DIR/relay-1.pcap" "$OUTPUT_DIR/tcpdump-r1.log"
CAP_R1_PID=$LAST_CAPTURE_PID
relay_start_capture "$RELAY2_NS" "$IF_R2" "$OUTPUT_DIR/relay-2.pcap" "$OUTPUT_DIR/tcpdump-r2.log"
CAP_R2_PID=$LAST_CAPTURE_PID
BYTES=$(upgrade_relay_bytes)
PROBLEMS=
lab_ns_exec "$MEMBER_A_NS" ping -n -c 20 -i 0.1 -W 2 -s 1000 -p "$CANARY_HEX" "$HOST4" >/dev/null 2>&1 || PROBLEMS+=" ping"
sleep 0.5
BYTES=$(($(upgrade_relay_bytes) - BYTES))
relay_stop_pid "$CAP_R1_PID" 5 || true
relay_stop_pid "$CAP_R2_PID" 5 || true
((BYTES > 40000)) || PROBLEMS+=" relay-bytes=$BYTES"
relay_scan_pcap_canary ZHLAB-CANARY0001 ZHLAB-CANARY "$CANARY_HEX" "$OUTPUT_DIR/relay-1.pcap" "$OUTPUT_DIR/relay-2.pcap" || PROBLEMS+=" plaintext"
verdict relay_ciphertext "relay_bytes=${BYTES}, no plaintext in the capture of both relays"
check_path relay

upgrade_start_flow "$OUTPUT_DIR/ping-upgrade.txt"
upgrade_unblock_direct
PROBLEMS=
upgrade_wait_event upgraded 1 60 || PROBLEMS+=" no-upgrade"
sleep 1
upgrade_stop_flow
verdict direct_path "both agents use the direct path"
check_path direct

# Another node offers a part of the prefix. It cannot take over (ADR-214).
PROBLEMS=
offer C '["192.0.2.0/25"]'
[[ $(routes approve "$NODE_C_ID" 192.0.2.0/25) == conflict ]] || PROBLEMS+=" approved"
[[ $(route_state "$NODE_C_ID" 192.0.2.0/25) == advertised ]] || PROBLEMS+=" state"
peer "$MEMBER_A_NS" tcp "$HOST4" 8080 16 || PROBLEMS+=" traffic"
verdict router_conflict "approval of the overlapping prefix refused, traffic still uses B"

# A network of the client itself wins over the route.
PROBLEMS=
lab_ns_exec "$MEMBER_A_NS" ip link add zhlab-own type dummy
lab_ns_exec "$MEMBER_A_NS" ip addr add 192.0.2.77/28 dev zhlab-own
lab_ns_exec "$MEMBER_A_NS" ip link set zhlab-own up
START=$(relay_now_ms)
wait_route "$NET4" absent 90 || PROBLEMS+=" route-stays"
GONE=$(($(relay_now_ms) - START))
relay_wait_for_status "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" "$OUTPUT_DIR/status-conflict.json" present "\"routeConflicts\":[\"$NET4\"]" 10 "route conflict"
[[ $(lab_ns_exec "$MEMBER_A_NS" ip route get 192.0.2.66) == *zhlab-own* ]] || PROBLEMS+=" own-network"
peer "$MEMBER_A_NS" tcp "$HOST6" 8080 16 || PROBLEMS+=" ipv6"
lab_ns_exec "$MEMBER_A_NS" ip link del zhlab-own
wait_route "$NET4" present 90 || PROBLEMS+=" route-missing"
wait_tcp "$HOST4" 8080 10 || PROBLEMS+=" traffic"
verdict client_conflict "route removed after ${GONE} ms, and back when the network of A went away"

# A revocation stops an open connection. The other family stays open.
PROBLEMS=
STREAMS=()
for spec in "v4 $HOST4" "v6 $HOST6"; do
  IFS=' ' read -r family address <<< "$spec"
  lab_ns_spawn "$MEMBER_A_NS" python3 "$PEER" stream "$address" 8080 > "$OUTPUT_DIR/stream-$family.log" 2>&1 &
  CAPTURE_PIDS+=("$!")
  STREAMS+=("$!")
done
sleep 2
REVOKED=$(python3 -c 'import time; print(time.monotonic())')
[[ $(routes revoke "$NODE_B_ID" "$NET4") == *revoked ]] || PROBLEMS+=" revoke"
wait_route "$NET4" absent 20 || PROBLEMS+=" route-stays"
sleep 6
CUT=$(python3 -c 'import time; print(time.monotonic() - 3)')
sleep 1
for pid in "${STREAMS[@]}"; do relay_stop_pid "$pid" 2 || true; done
for family in v4 v6; do
  IFS=' ' read -r total late last < <(awk -v cut="$CUT" -v revoked="$REVOKED" '
    $2 == "answer" { n++; if ($1 > cut) late++; last = $1 }
    END { printf "%d %d %d\n", n, late, (last - revoked) * 1000 }' "$OUTPUT_DIR/stream-$family.log")
  ((total >= 5)) || PROBLEMS+=" $family-never-ran"
  if [[ $family == v4 ]]; then
    ((late == 0)) || PROBLEMS+=" v4-still-open"
    LAST=$last
  else
    ((late > 0)) || PROBLEMS+=" v6-stopped"
  fi
done
BEFORE=$(lan_packets)
inject "$MEMBER_A_NS" "$IF_A" "$NODE_A_V4" "$HOST4" tcp-ack 40005 8080
sleep 1
(($(lan_packets) == BEFORE)) || PROBLEMS+=" reached-lan"
verdict ab12_revocation "IPv4 connection closed ${LAST} ms after the revocation, IPv6 stayed open"

# A changed prefix needs a new approval, also a narrower one.
PROBLEMS=
offer B '["192.0.2.0/25","2001:db8:50::/65"]'
wait_route "$NET6" absent 20 || PROBLEMS+=" old-route"
for spec in "$NET4 revoked" "$NET6 withdrawn" "192.0.2.0/25 advertised" "2001:db8:50::/65 advertised"; do
  IFS=' ' read -r prefix state <<< "$spec"
  [[ $(route_state "$NODE_B_ID" "$prefix") == "$state" ]] || PROBLEMS+=" $prefix-not-$state"
done
! peer "$MEMBER_A_NS" tcp "$HOST6" 8080 16 || PROBLEMS+=" open-before-approval"
for prefix in 192.0.2.0/25 2001:db8:50::/65; do
  [[ $(routes approve "$NODE_B_ID" "$prefix") == *approved ]] || PROBLEMS+=" approve-$prefix"
done
wait_tcp "$HOST4" 8080 30 || PROBLEMS+=" ipv4"
wait_tcp "$HOST6" 8080 30 || PROBLEMS+=" ipv6"
verdict ab18_changed_prefix "old routes ended, traffic only after the new approval"

# After a kill the router forwards nothing until it has a fresh view (ADR-057).
PROBLEMS=
kill -KILL "$DAEMON_B_PID"
wait "$DAEMON_B_PID" 2>/dev/null || true
relay_stop_pid "$CTRL_PID" 10 || true
CTRL_PID=
BEFORE=$(lan_packets)
start_agent B
for _ in 1 2 3; do
  inject "$MEMBER_A_NS" "$IF_A" "$NODE_A_V4" "$HOST4" tcp-syn 40001 8080
  inject "$MEMBER_A_NS" "$IF_A" "$NODE_A_V6" "$HOST6" tcp-syn 40001 8080
  sleep 1
done
(($(lan_packets) == BEFORE)) || PROBLEMS+=" reached-lan"
start_controller
wait_tcp "$HOST4" 8080 90 || PROBLEMS+=" ipv4"
wait_tcp "$HOST6" 8080 30 || PROBLEMS+=" ipv6"
verdict ab10_killed_router "0 of 60 packets forwarded without a controller, traffic back with it"

if relay_assert_no_secrets; then
  relay_record ab21_no_secrets_in_evidence PASS "no pre-auth key or private key headers in output"
else
  relay_record ab21_no_secrets_in_evidence FAIL "secret pattern detected in output"
fi
((STEP_FAILURES == 0)) || exit 1
