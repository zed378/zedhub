#!/usr/bin/env bash
# Helpers of test/lab/upgrade.sh. Sourced after lib/common.sh and lib/relay.sh.

UPGRADE_A_IP=198.18.4.2
UPGRADE_B_IP=198.18.21.2
UPGRADE_C_IP=198.18.22.2

# Gives A and B a port-restricted NAT that keeps the agent port. C stays symmetric.
relay_topology_hook() {
  upgrade_open_nat "$NAT_A_NS" "zhlab-${RUN_ID}-4" "$IF_NA_EXT" 10.77.4.0/24 "$UPGRADE_A_IP"
  upgrade_open_nat "$NAT_B_NS" "zhlab-${RUN_ID}-nat-b" "$IF_NB_EXT" 10.77.21.0/24 "$UPGRADE_B_IP"
  # Without its own port for A, Linux may reuse the STUN mapping, and C would not
  # be symmetric.
  lab_ns_exec "$NAT_C_NS" nft insert rule ip "zhlab-${RUN_ID}-nat-c" postrouting oifname "$IF_NC_EXT" \
    ip saddr 10.77.22.0/24 ip daddr "$UPGRADE_A_IP" meta l4proto udp snat to "${UPGRADE_C_IP}:42003"
  # Only pings of the test exceed 500 bytes, so probes and handshakes do not count.
  # "sent" counts before the block of relay.sh, "passed" after it.
  lab_ns_exec "$SVC_NS" nft -f - <<EOF
table ip zhlab-${RUN_ID}-count {
  counter ab_sent { }
  counter ab_passed { }
  counter ac_sent { }
  set ac_ports { type inet_service; flags dynamic; size 1024; }
  chain sent {
    type filter hook forward priority -20; policy accept;
    ip saddr { ${UPGRADE_A_IP}, ${UPGRADE_B_IP} } ip daddr { ${UPGRADE_A_IP}, ${UPGRADE_B_IP} } udp length > 500 counter name ab_sent
    ip saddr { ${UPGRADE_A_IP}, ${UPGRADE_C_IP} } ip daddr { ${UPGRADE_A_IP}, ${UPGRADE_C_IP} } udp length > 500 counter name ac_sent
    ip saddr ${UPGRADE_A_IP} ip daddr ${UPGRADE_C_IP} meta l4proto udp add @ac_ports { udp dport }
  }
  chain passed {
    type filter hook forward priority -5; policy accept;
    ip saddr { ${UPGRADE_A_IP}, ${UPGRADE_B_IP} } ip daddr { ${UPGRADE_A_IP}, ${UPGRADE_B_IP} } udp length > 500 counter name ab_passed
  }
}
EOF
}

# The input drop keeps an early packet of the peer from claiming the mapping in
# conntrack, which would move the outbound port.
upgrade_open_nat() {
  local ns=$1 table=$2 ext_if=$3 net=$4 public=$5
  lab_ns_exec "$ns" nft -f - <<EOF
insert rule ip ${table} postrouting oifname "${ext_if}" ip saddr ${net} udp sport 51820 snat to ${public}:51820
table ip zhlab-${RUN_ID}-punch {
  chain input {
    type filter hook input priority 0; policy accept;
    iifname "${ext_if}" udp dport 51820 drop
  }
}
EOF
}

upgrade_block_direct() {
  lab_ns_exec "$SVC_NS" nft -f - <<EOF
table ip zhlab-${RUN_ID}-block-direct {
  chain forward {
    type filter hook forward priority -10; policy accept;
    ip saddr ${UPGRADE_A_IP} ip daddr ${UPGRADE_B_IP} ip protocol udp counter drop
    ip saddr ${UPGRADE_B_IP} ip daddr ${UPGRADE_A_IP} ip protocol udp counter drop
  }
}
EOF
}

upgrade_unblock_direct() {
  lab_ns_exec "$SVC_NS" nft delete table ip "zhlab-${RUN_ID}-block-direct"
}

upgrade_counter() {
  lab_ns_exec "$SVC_NS" nft list counter ip "zhlab-${RUN_ID}-count" "$1" | awk '$1 == "packets" { print $2 }'
}

upgrade_relay_bytes() {
  local r1 t1 r2 t2
  read -r r1 t1 < <(relay_iface_bytes "$RELAY1_NS" "$IF_R1")
  read -r r2 t2 < <(relay_iface_bytes "$RELAY2_NS" "$IF_R2")
  printf '%d\n' $((r1 + t1 + r2 + t2))
}

# upgrade_events LOG REASON prints how often the agent logged this path change.
upgrade_events() {
  awk -v reason="$2" '/path_select/ && index($0, reason) { n++ } END { print n + 0 }' "$1"
}

# upgrade_wait_event REASON COUNT SECONDS waits until both agents logged it and
# sets EVENT_A_MS and EVENT_B_MS.
upgrade_wait_event() {
  local reason=$1 count=$2 deadline=$((SECONDS + $3))
  EVENT_A_MS=
  EVENT_B_MS=
  while ((SECONDS < deadline)); do
    if [[ -z "$EVENT_A_MS" ]] && (($(upgrade_events "$OUTPUT_DIR/zedhubd-a.log" "$reason") >= count)); then
      EVENT_A_MS=$(relay_now_ms)
    fi
    if [[ -z "$EVENT_B_MS" ]] && (($(upgrade_events "$OUTPUT_DIR/zedhubd-b.log" "$reason") >= count)); then
      EVENT_B_MS=$(relay_now_ms)
    fi
    [[ -n "$EVENT_A_MS" && -n "$EVENT_B_MS" ]] && return 0
    sleep 0.1
  done
  return 1
}

# upgrade_burst sends 20 large pings and sets the changes of the counters.
upgrade_burst() {
  local sent passed bytes
  sent=$(upgrade_counter ab_sent)
  passed=$(upgrade_counter ab_passed)
  bytes=$(upgrade_relay_bytes)
  BURST_COUNT=$((${BURST_COUNT:-0} + 1))
  local log="$OUTPUT_DIR/ping-burst-${BURST_COUNT}.txt"
  lab_ns_exec "$MEMBER_A_NS" ping -n -D -c 20 -i 0.1 -W 2 -s 1000 -p "$CANARY_HEX" "$NODE_B_V4" > "$log" 2>&1 || true
  BURST_REPLIES=$(awk -F ' ' '/ received/ { print $4 }' "$log")
  BURST_REPLIES=${BURST_REPLIES:-0}
  BURST_SENT=$(($(upgrade_counter ab_sent) - sent))
  BURST_PASSED=$(($(upgrade_counter ab_passed) - passed))
  BURST_RELAY=$(($(upgrade_relay_bytes) - bytes))
}

upgrade_start_flow() {
  FLOW_LOG=$1
  lab_ns_spawn "$MEMBER_A_NS" ping -n -i 0.2 -s 1000 -p "$CANARY_HEX" "$NODE_B_V4" > "$FLOW_LOG" 2>&1 &
  FLOW_PID=$!
}

# upgrade_stop_flow sets FLOW_LOST and FLOW_GAP_MS, the longest run of lost pings.
upgrade_stop_flow() {
  kill -INT "$FLOW_PID" 2>/dev/null || true
  wait "$FLOW_PID" 2>/dev/null || true
  FLOW_PID=
  IFS=' ' read -r FLOW_LOST FLOW_GAP_MS < <(awk '
    match($0, /icmp_seq=[0-9]+/) && / bytes from / {
      seq = substr($0, RSTART + 9, RLENGTH - 9) + 0
      if (seq > last + 1) { lost += seq - last - 1; if (seq - last - 1 > gap) gap = seq - last - 1 }
      if (seq > last) last = seq
    }
    END { print lost + 0, gap * 200 }' "$FLOW_LOG")
}

# upgrade_forge sends packets that seem to come from B: random bytes, a handshake
# and transport data with a valid header.
upgrade_forge() {
  lab_ns_exec "$SVC_NS" python3 - "$UPGRADE_B_IP" "$UPGRADE_A_IP" <<'PY'
import os, socket, struct, sys

src, dst = (socket.inet_aton(a) for a in sys.argv[1:3])
raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
heads = [b"", struct.pack("<I", 1), struct.pack("<I", 4) + os.urandom(4) + bytes(8)]
for i in range(60):
    head = heads[i % 3]
    data = head + os.urandom(300 - len(head))
    udp = struct.pack("!HHHH", 51820, 51820, 8 + len(data), 0) + data
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), i, 0, 64, 17, 0, src, dst)
    raw.sendto(ip + udp, (sys.argv[2], 0))
PY
}
