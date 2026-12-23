#!/usr/bin/env bash
# Helpers of test/lab/portmap.sh. Sourced after lib/upgrade.sh.

PORTMAP_PORT=47000
PORTMAP_C_IP=10.77.22.2

# portmap_events ACTION prints how often the router service logged it for C.
portmap_events() {
  awk -v a="$1" '$1 == a { n++ } END { print n + 0 }' "$PORTMAP_EVENTS"
}

portmap_wait_event() {
  local action=$1 deadline=$((SECONDS + $2))
  while ((SECONDS < deadline)); do
    (($(portmap_events "$action") > 0)) && return 0
    sleep 0.05
  done
  return 1
}

# portmap_apply MODE follows the events file and changes the NAT of C, because
# the router service itself has no access to the firewall.
portmap_apply() {
  local mode=$1 seen=0 total line action port ip inner _
  while :; do
    total=$(awk 'END { print NR }' "$PORTMAP_EVENTS")
    while ((seen < total)); do
      seen=$((seen + 1))
      line=$(sed -n "${seen}p" "$PORTMAP_EVENTS")
      IFS=' ' read -r action port ip inner _ <<< "$line"
      case "$action" in
        add) portmap_forward "$mode" "$port" "$ip" "$inner" ;;
        delete) lab_ns_exec "$NAT_C_NS" nft delete table ip "zhlab-${RUN_ID}-map" || true ;;
      esac
    done
    sleep 0.02
  done
}

# PCP and NAT-PMP routers also send from the mapped port (RFC 6887 section 11.1).
# Many UPnP routers only forward, so that mode has no source rule.
portmap_forward() {
  local mode=$1 port=$2 ip=$3 inner=$4 source=
  [[ "$mode" == upnp ]] ||
    source="oifname \"$IF_NC_EXT\" ip saddr $ip udp sport $inner snat to ${UPGRADE_C_IP}:${port}"
  lab_ns_exec "$NAT_C_NS" nft -f - <<EOF
table ip zhlab-${RUN_ID}-map {
  chain prerouting {
    type nat hook prerouting priority -100; policy accept;
    iifname "$IF_NC_EXT" udp dport $port dnat to ${ip}:${inner}
  }
  chain postrouting {
    type nat hook postrouting priority 90; policy accept;
    $source
  }
}
EOF
}

# portmap_fresh_nat drops the flows C left behind, so that every step starts from
# a known state. The probes of C would keep them alive.
portmap_fresh_nat() {
  lab_ns_exec "$NAT_C_NS" python3 "$PORTMAP_DIR/lib/ctdump.py" flush || lab_die "cannot flush conntrack of C"
}

# portmap_old_flow makes the router remember a flow of C to A on another port.
portmap_old_flow() {
  lab_ns_exec "$MEMBER_C_NS" python3 -c 'import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 51820))
s.sendto(b"old", (sys.argv[1], 51820))' "$UPGRADE_A_IP" || lab_die "cannot create the old flow of C"
}

# portmap_start MODE LEASE [NAME] starts the router service and then the agent of
# C. NAME (default MODE) names their log files.
portmap_start() {
  local mode=$1 lease=$2 name=${3:-$1}
  PORTMAP_EVENTS="$OUTPUT_DIR/portmapd-$name.events"
  LOG_C="$OUTPUT_DIR/zedhubd-c-$name.log"
  : > "$PORTMAP_EVENTS"
  lab_ns_spawn "$NAT_C_NS" "$PORTMAPD" -mode "$mode" -listen 10.77.22.1 -external "$UPGRADE_C_IP" \
    -events "$PORTMAP_EVENTS" -lease "$lease" -external-port "$PORTMAP_PORT" > "$OUTPUT_DIR/portmapd-$name.log" 2>&1 &
  PORTMAPD_PID=$!
  portmap_wait_event ready 5 || lab_die "router service did not start in mode $mode"
  portmap_apply "$mode" &
  APPLY_PID=$!
  lab_ns_spawn "$MEMBER_C_NS" "$BIN_DIR/zedhubd" --config "$CFG_C" --socket "$SOCK_C" > "$LOG_C" 2>&1 &
  DAEMON_C_PID=$!
  relay_wait_for_status "$MEMBER_C_NS" "$SOCK_C" "$DAEMON_C_PID" "$OUTPUT_DIR/status-c-$name.json" present "\"nodeID\":\"$NODE_A_ID\"" 20 "member-c view of a ($name)"
}

# portmap_stop stops the agent first, so that it can delete its mapping.
portmap_stop() {
  local t0
  t0=$(relay_now_ms)
  relay_stop_pid "$DAEMON_C_PID" 10 || true
  STOP_MS=$(($(relay_now_ms) - t0))
  DAEMON_C_PID=
  sleep 0.2 # lets portmap_apply see the deletion
  portmap_stop_router
}

portmap_stop_router() {
  relay_stop_pid "${APPLY_PID:-}" 2 || true
  relay_stop_pid "${PORTMAPD_PID:-}" 5 || true
  APPLY_PID=
  PORTMAPD_PID=
}

# portmap_burst COUNT sends large pings from A to C and sets the counter changes.
portmap_burst() {
  local count=$1 sent bytes log
  sent=$(upgrade_counter ac_sent)
  bytes=$(upgrade_relay_bytes)
  log="$OUTPUT_DIR/ping-c.txt"
  lab_ns_exec "$MEMBER_A_NS" ping -n -c "$count" -i 0.1 -W 2 -s 1000 -p "$CANARY_HEX" "$NODE_C_V4" > "$log" 2>&1 || true
  BURST_REPLIES=$(awk -F ' ' '/ received/ { print $4 }' "$log")
  BURST_REPLIES=${BURST_REPLIES:-0}
  BURST_SENT=$(($(upgrade_counter ac_sent) - sent))
  BURST_RELAY=$(($(upgrade_relay_bytes) - bytes))
}

# portmap_wait_direct SECONDS waits until pings use the direct path both ways.
portmap_wait_direct() {
  local deadline=$((SECONDS + $1)) t0
  t0=$(relay_now_ms)
  while ((SECONDS < deadline)); do
    portmap_burst 3
    DIRECT_MS=$(($(relay_now_ms) - t0))
    ((BURST_REPLIES == 3 && BURST_SENT == 6)) && return 0
    sleep 0.3
  done
  return 1
}
