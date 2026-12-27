#!/usr/bin/env bash
# Helpers of test/lab/roam.sh. Sourced after lib/upgrade.sh.

ROAM_HOME_ADDR=10.77.4.2
ROAM_HOME_GW=10.77.4.1
ROAM_HOME2_ADDR=10.77.4.3
ROAM_AWAY_ADDR=10.78.4.2
ROAM_AWAY_GW=10.78.4.1
ROAM_AWAY_IP=198.18.23.2
ROAM_HOME2_PORT=51830

# roam_setup adds a second router for A, which has no address there yet, and
# counters of the direct traffic between B and each public address of A.
roam_setup() {
  ROAM_NAT_NS="zhlab-${RUN_ID}-roam-nat"
  IF_MR="zhlab-mr-$SHORT_ID"
  local inner="zhlab-nr-$SHORT_ID" outer="zhlab-er-$SHORT_ID" service="zhlab-sr-$SHORT_ID"
  new_namespace "$ROAM_NAT_NS"
  new_veth_pair "$IF_MR" "$inner" "$MEMBER_A_NS" "$ROAM_NAT_NS"
  new_veth_pair "$outer" "$service" "$ROAM_NAT_NS" "$SVC_NS"
  lab_ns_exec "$ROAM_NAT_NS" ip link set lo up
  lab_ns_exec "$ROAM_NAT_NS" ip addr add "$ROAM_AWAY_GW/24" dev "$inner"
  lab_ns_exec "$ROAM_NAT_NS" ip addr add "$ROAM_AWAY_IP/24" dev "$outer"
  lab_ns_exec "$ROAM_NAT_NS" ip route add 198.18.0.0/16 via 198.18.23.1 dev "$outer"
  lab_ns_exec "$ROAM_NAT_NS" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null
  lab_ns_exec "$SVC_NS" ip addr add 198.18.23.1/24 dev "$service"
  lab_ns_exec "$ROAM_NAT_NS" nft -f - <<EOF
table ip zhlab-${RUN_ID}-nat-r {
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    oifname "$outer" ip saddr 10.78.4.0/24 meta l4proto { tcp, udp } snat to ${ROAM_AWAY_IP}
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    iifname "$inner" oifname "$outer" ip saddr 10.78.4.0/24 meta l4proto { tcp, udp } accept
    ct state established,related accept
  }
}
EOF
  upgrade_open_nat "$ROAM_NAT_NS" "zhlab-${RUN_ID}-nat-r" "$outer" 10.78.4.0/24 "$ROAM_AWAY_IP"
  # The router still holds the port of the first address, so the second one gets
  # another port.
  lab_ns_exec "$NAT_A_NS" nft -f - <<EOF
insert rule ip zhlab-${RUN_ID}-4 postrouting oifname "$IF_NA_EXT" ip saddr ${ROAM_HOME2_ADDR} udp sport 51820 snat to ${UPGRADE_A_IP}:${ROAM_HOME2_PORT}
insert rule ip zhlab-${RUN_ID}-punch input iifname "$IF_NA_EXT" udp dport ${ROAM_HOME2_PORT} drop
EOF
  # Only pings of the test exceed 500 bytes.
  lab_ns_exec "$SVC_NS" nft -f - <<EOF
table ip zhlab-${RUN_ID}-roam {
  counter home_to_b { }
  counter home_from_b { }
  counter home2_to_b { }
  counter home2_from_b { }
  counter away_to_b { }
  counter away_from_b { }
  counter c_direct { }
  chain forward {
    type filter hook forward priority -15; policy accept;
    udp length <= 500 accept
    ip saddr ${UPGRADE_A_IP} udp sport 51820 ip daddr ${UPGRADE_B_IP} counter name home_to_b
    ip daddr ${UPGRADE_A_IP} udp dport 51820 ip saddr ${UPGRADE_B_IP} counter name home_from_b
    ip saddr ${UPGRADE_A_IP} udp sport ${ROAM_HOME2_PORT} ip daddr ${UPGRADE_B_IP} counter name home2_to_b
    ip daddr ${UPGRADE_A_IP} udp dport ${ROAM_HOME2_PORT} ip saddr ${UPGRADE_B_IP} counter name home2_from_b
    ip saddr ${ROAM_AWAY_IP} udp sport 51820 ip daddr ${UPGRADE_B_IP} counter name away_to_b
    ip daddr ${ROAM_AWAY_IP} udp dport 51820 ip saddr ${UPGRADE_B_IP} counter name away_from_b
    ip saddr ${UPGRADE_C_IP} meta l4proto udp counter name c_direct
    ip daddr ${UPGRADE_C_IP} meta l4proto udp counter name c_direct
  }
}
EOF
}

# date of uutils coreutils drops leading zeros of %3N, so .079 s became .792 s.
roam_epoch_ms() {
  local us=${EPOCHREALTIME//[!0-9]/}
  printf '%s\n' "${us%???}"
}

# roam_move INTERFACE ADDRESS GATEWAY replaces the only uplink of A. T0 is the
# time before the change and T1 after it.
roam_move() {
  T0=$(roam_epoch_ms)
  lab_ns_exec "$MEMBER_A_NS" ip -4 addr flush dev "$IF_MA"
  lab_ns_exec "$MEMBER_A_NS" ip -4 addr flush dev "$IF_MR"
  lab_ns_exec "$MEMBER_A_NS" ip addr add "$2/24" dev "$1"
  lab_ns_exec "$MEMBER_A_NS" ip route replace default via "$3" dev "$1"
  T1=$(roam_epoch_ms)
}

roam_changes() {
  awk '/event=network/ && /reason=changed/ { n++ } END { print n + 0 }' "$OUTPUT_DIR/zedhubd-a.log"
}

# roam_start_flow NAME starts pings from A to B and to C.
roam_start_flow() {
  FLOW_B="$OUTPUT_DIR/ping-$1-b.txt"
  FLOW_C="$OUTPUT_DIR/ping-$1-c.txt"
  lab_ns_spawn "$MEMBER_A_NS" ping -n -D -i 0.2 -s 1000 -p "$CANARY_HEX" "$NODE_B_V4" > "$FLOW_B" 2>&1 &
  FLOW_B_PID=$!
  lab_ns_spawn "$MEMBER_A_NS" ping -n -D -i 0.2 -s 1000 -p "$CANARY_HEX" "$NODE_C_V4" > "$FLOW_C" 2>&1 &
  FLOW_C_PID=$!
}

roam_stop_flow() {
  local pid
  for pid in "${FLOW_B_PID:-}" "${FLOW_C_PID:-}"; do
    [[ -n "$pid" ]] || continue
    kill -INT "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  FLOW_B_PID=
  FLOW_C_PID=
}

# roam_first_answer FILE prints the milliseconds from T0 to the first answer
# after T1, or -1.
roam_first_answer() {
  awk -F '[][]' -v t0="$T0" -v t1="$T1" '
    / bytes from / && $2 * 1000 > t1 { printf "%d\n", $2 * 1000 - t0; found = 1; exit }
    END { if (!found) print -1 }' "$1"
}

# roam_wait_answers SECONDS sets ANY_B_MS and ANY_C_MS.
roam_wait_answers() {
  local deadline=$((SECONDS + $1))
  while :; do
    ANY_B_MS=$(roam_first_answer "$FLOW_B")
    ANY_C_MS=$(roam_first_answer "$FLOW_C")
    ((ANY_B_MS >= 0 && ANY_C_MS >= 0)) && return 0
    ((SECONDS < deadline)) || return 1
    sleep 0.2
  done
}

roam_counter() {
  lab_ns_exec "$SVC_NS" nft list counter ip "zhlab-${RUN_ID}-roam" "$1" | awk '$1 == "packets" { print $2 }'
}

# roam_wait_direct PLACE SECONDS waits until both directions of the flow to B use
# the public address of PLACE for one second. It sets DIRECT_MS, counted from T0.
roam_wait_direct() {
  local place=$1 deadline=$((SECONDS + $2)) to from to2 from2
  to=$(roam_counter "${place}_to_b")
  from=$(roam_counter "${place}_from_b")
  while ((SECONDS < deadline)); do
    sleep 1
    to2=$(roam_counter "${place}_to_b")
    from2=$(roam_counter "${place}_from_b")
    DIRECT_MS=$(($(roam_epoch_ms) - T0))
    ((to2 - to >= 4 && from2 - from >= 4)) && return 0
    to=$to2
    from=$from2
  done
  return 1
}

# roam_check STEP PLACE measures one move against the targets of ADR-189.
roam_check() {
  local step=$1 place=$2 direct=1 changes
  roam_wait_answers 40 || true
  roam_wait_direct "$place" 60 || direct=0
  changes=$(($(roam_changes) - CHANGES_BEFORE))
  local detail="any_path_ms=${ANY_B_MS} direct_ms=${DIRECT_MS} relay_only_peer_ms=${ANY_C_MS} changes_seen=${changes}"
  if ((direct == 1 && changes >= 1 && ANY_B_MS >= 0 && ANY_B_MS <= 15000 && ANY_C_MS >= 0 && ANY_C_MS <= 15000 && DIRECT_MS <= 45000)); then
    relay_record "$step" PASS "$detail"
  else
    relay_record "$step" FAIL "direct=${direct} $detail"
  fi
}
