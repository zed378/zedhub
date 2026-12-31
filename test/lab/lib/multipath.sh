#!/usr/bin/env bash
# Helpers for PG-53(c), sourced after lib/proxy.sh.

# internal/agent/path/select.go:14-25, path/pairs.go:15-17 and prober/limits.go:48-70.
HOLD=5 COOLDOWN=15 TICK=1 PROBE_TIMEOUT=2 KEEPALIVE=25
# lib/roam.sh:139-169 and ADR-189. The direct limit also bounds setup and switch waits.
ANY_LIMIT_MS=15000 DIRECT_LIMIT_MS=45000
CAPTURE_IFACES=()

multipath_cleanup() {
  local rc=$? pid i
  trap '' HUP INT TERM
  set +e
  if ((rc != 0 && STEP_FAILURES == 0)); then
    relay_record "$STEP" FAIL "lab command exited with status $rc"
  fi
  for pid in "$FLOW_PID" "$DAEMON_A_PID" "$DAEMON_B_PID" "${CAPTURE_PIDS[@]}" "$RELAY_PID" "$CTRL_PID"; do
    relay_stop_pid "$pid" 10 || true
  done
  if [[ -n $FIXTURE_DIR ]]; then rm -rf -- "$FIXTURE_DIR" || rc=1; fi
  for ((i=${#NAMESPACES[@]}-1; i>=0; i--)); do
    ip netns del "${NAMESPACES[i]}" || rc=1
  done
  if ((rc != 0 && STEP_FAILURES == 0)); then relay_record cleanup FAIL 'could not remove lab fixtures or namespaces'; fi
  printf 'test-lab: %s evidence: %s\n' "$RUN_TAG" "$OUTPUT_DIR"
  exit "$rc"
}

multipath_topology() {
  local ns i name
  for ns in "$SVC_NS" "$MEMBER_A_NS" "$MEMBER_B_NS"; do new_namespace "$ns"; done
  # Each member has only a host route to the server, never to the other service LAN.
  lab_ns_exec "$SVC_NS" ip addr add "$SERVER_IP/32" dev lo
  for i in 1 2; do
    if ((i == 1)); then ns=$MEMBER_A_NS; name=a; else ns=$MEMBER_B_NS; name=b; fi
    new_veth_pair "zhlab-${name}s" "zhlab-s$name" "$ns" "$SVC_NS"
    lab_ns_exec "$SVC_NS" ip addr add "198.18.$i.1/30" dev "zhlab-s$name"
    lab_ns_exec "$ns" ip addr add "198.18.$i.2/30" dev "zhlab-${name}s"
    lab_ns_exec "$ns" ip route add "$SERVER_IP/32" via "198.18.$i.1" dev "zhlab-${name}s"

    new_veth_pair "zhlab-a$i" "zhlab-b$i" "$MEMBER_A_NS" "$MEMBER_B_NS"
    lab_ns_exec "$MEMBER_A_NS" ip addr add "10.77.$i.1/30" dev "zhlab-a$i"
    lab_ns_exec "$MEMBER_B_NS" ip addr add "10.77.$i.2/30" dev "zhlab-b$i"
  done
  # Test inputs, not targets. See TestPathSelect_DirectToDirectHysteresis and
  # TestPathSelect_SwitchNeedsLastingGainAndCooldown in path/select_test.go.
  delay_link 1 100
  delay_link 2 200
}

# A single delayed egress adds the same RTT to probes initiated at either end.
delay_link() {
  lab_ns_exec "$MEMBER_A_NS" tc qdisc replace dev "zhlab-a$1" root netem delay "${2}ms"
}

# Drop on input so the capture still sees the unanswered checks. Keep ARP warm:
# a fresh resolution would add another netem delay to the next probe.
interrupt_trial() {
  local ns iface
  for ns in "$MEMBER_A_NS" "$MEMBER_B_NS"; do
    if [[ $ns == "$MEMBER_A_NS" ]]; then iface=zhlab-a2; else iface=zhlab-b2; fi
    lab_ns_exec "$ns" nft -f - <<EOF
table ip $RUN_TAG-trial {
  chain input {
    type filter hook input priority -10; policy accept;
    iifname "$iface" udp dport 51820 drop
  }
}
EOF
  done
}

# The return needs a probe of each agent on link 1 inside the cooldown, but those
# probes keep a fixed 25 s rhythm that depends on the setup. Link 2 is retried at
# about 12.8, 16.8 and 22.8 s after the trial began (prober.go:1137-1148) and goes
# dormant after that. Print how much longer to block it, so that the switch comes
# at a time when both probes fall into the cooldown.
trial_pause() {
  link_packets 1 disco > "$OUTPUT_DIR/plan-1.txt"
  link_packets 2 disco > "$OUTPUT_DIR/plan-2.txt"
  python3 - "$OUTPUT_DIR" "$CHALLENGE" "$HOLD" "$COOLDOWN" "$KEEPALIVE" <<'PY'
import pathlib, sys

root = pathlib.Path(sys.argv[1])
challenge, hold, cooldown, period = map(float, sys.argv[2:])
def rows(link):
    return [(float(t), who) for t, who in map(str.split, (root / f'plan-{link}.txt').read_text().splitlines())]

began = min(t for t, _ in rows(2) if t >= challenge)
probes = rows(1)
last = max(t for t, _ in probes)
cycle = [(t, who) for t, who in probes if t > last - period + 1]
for pause, retry in (('0', 12.8), ('3.5', 16.8), ('9.5', 22.8)):
    switch = began + retry + hold
    # wait_direct_link needs up to 2.5 s to see the switch.
    low, high = switch + 2.5, switch + cooldown - 0.5
    due = [who for t, who in cycle for k in (1, 2) if low <= t + k * period <= high]
    if due.count('a') >= 2 and due.count('b') >= 2:
        print(pause)
        break
else:
    sys.exit('no retry of link 2 fits the probe rhythm of link 1')
PY
}

forwarded_bytes() {
  relay_metric "$SVC_NS" "$RELAY_METRICS" 'zedhub_relay_forwarded_bytes_total{reason="sent"}'
}

capture_link() {
  local ns=$MEMBER_A_NS i=${#CAPTURE_IFACES[@]} log="$OUTPUT_DIR/tcpdump-$1.log"
  if [[ $1 == zhlab-bs ]]; then ns=$MEMBER_B_NS; fi
  CAPTURE_IFACES+=("$1")
  spawn "CAPTURE_PIDS[$i]" "$ns" tcpdump -nn -p --immediate-mode -U -s 0 -i "$1" -w - \
    > "$OUTPUT_DIR/$1.pcap" 2> "$log"
  relay_wait_for_log "$log" "${CAPTURE_PIDS[i]}" 0 'listening on' 5 tcpdump
}

# lib/matrix.sh:104-116 (WG transport type 4), lib/roam.sh:47-59 (large echo),
# internal/disco/wire.go:29,46 (126-byte ZHD1 envelope plus 8-byte UDP header).
link_packets() {
  local link=$1 prefix="10.77.$1" filter
  case $2 in
    wg) filter='udp[8:4] = 0x04000000 and udp[4:2] > 500' ;;
    disco) filter='udp[8:4] = 0x5a484431 and udp[4:2] = 134' ;;
    *) lab_die 'invalid packet class'; return 1 ;;
  esac
  lab_ns_exec "$MEMBER_A_NS" tcpdump -tt -nn -q -r - \
    "ip and udp src port 51820 and udp dst port 51820 and host $prefix.1 and host $prefix.2 and $filter" \
    < "$OUTPUT_DIR/zhlab-a$link.pcap" 2>> "$OUTPUT_DIR/decode.log" |
    awk -v a="$prefix.1.51820" -v b="$prefix.2.51820" '
      $3 != a && $3 != b { exit 1 }
      { print $1, ($3 == a ? "a" : "b") }'
}

packet_counts() {
  link_packets "$1" "$2" | awk -v since="$3" '
    $1 >= since { n[$2]++ }
    END { printf "%d\t%d\n", n["a"], n["b"] }'
}

# Ping and Pong look alike on the wire. Each peer's normal keepalive round
# contributes one packet each way (prober.go:898-944, disco/manager.go:893-931).
wait_probes() {
  local deadline=$((SECONDS + KEEPALIVE + PROBE_TIMEOUT + TICK)) counts ab ba
  while ((SECONDS < deadline)); do
    counts=$(packet_counts "$1" disco "$2")
    read -r ab ba <<< "$counts"
    if ((ab >= 2 && ba >= 2)); then return 0; fi
    sleep 0.2
  done
  proxy_fail "missing fresh bidirectional probes on link $1"
}

wait_direct_link() {
  local link=$1 limit=$2 start=${3:-} since now counts ab ba other_ab other_ba
  if [[ -z $start ]]; then start=$(relay_now_ms); fi
  while :; do
    since=$EPOCHREALTIME
    sleep 1
    counts=$(packet_counts "$link" wg "$since")
    read -r ab ba <<< "$counts"
    counts=$(packet_counts "$((3 - link))" wg "$since")
    read -r other_ab other_ba <<< "$counts"
    now=$(relay_now_ms)
    DIRECT_MS=$((now - start))
    SAMPLE="wg_ab=$ab wg_ba=$ba other_ab=$other_ab other_ba=$other_ba"
    ((DIRECT_MS <= limit)) || proxy_fail "link=$link direct_ms=$DIRECT_MS limit_ms=$limit $SAMPLE"
    # One second at five pings/s, as in lib/roam.sh:139-155.
    if ((ab >= 4 && ba >= 4 && other_ab == 0 && other_ba == 0)); then return 0; fi
  done
}

# tcpdump, ping -D and the UTC agent log share the VM wall clock. Bound elapsed
# waits separately with the monotonic clock (lib/relay.sh:49-52).
mark() {
  MARK=$EPOCHREALTIME
  printf '%s\t%s\n' "$1" "$MARK" >> "$OUTPUT_DIR/timeline.txt"
}

flow_counts() {
  awk -v reply=" bytes from $NODE_B_V4:" '
    index($0, reply) && match($0, /icmp_seq=[0-9]+/) {
      seq = substr($0, RSTART + 9, RLENGTH - 9) + 0
      if (!seen[seq]++) replies++
      if (seq > last) last = seq
    }
    END { if (!replies) exit 1; printf "%d\t%d\n", last, last - replies }' "$FLOW_LOG"
}

begin_flow_window() {
  local counts
  counts=$(flow_counts)
  read -r START_SEQ START_LOST <<< "$counts"
  WINDOW_START=$(relay_now_ms)
}

# Bracket the window with replies, so a silent tail cannot count as zero loss.
finish_flow_window() {
  local counts seq lost now
  flow_reply 5
  counts=$(flow_counts)
  read -r seq lost <<< "$counts"
  now=$(relay_now_ms)
  FLOW_RESULT="elapsed_ms=$((now - WINDOW_START)) pings=$((seq - START_SEQ)) lost_pings=$((lost - START_LOST))"
  ((seq > START_SEQ && lost >= START_LOST)) || proxy_fail "invalid running flow: $FLOW_RESULT"
  # upgrade.sh:72-85 requires lossless planned changes.
  [[ ${1:-} == allow-loss || $lost == "$START_LOST" ]] || proxy_fail "$FLOW_RESULT"
}

check_captures() {
  local i iface pcap leaked scan
  for i in "${!CAPTURE_IFACES[@]}"; do
    iface=${CAPTURE_IFACES[i]}
    stop "CAPTURE_PIDS[$i]"
    pcap=$OUTPUT_DIR/$iface.pcap
    grep -Eq '^0 packets dropped by kernel$' "$OUTPUT_DIR/tcpdump-$iface.log" || proxy_fail "incomplete capture on $iface"
    scan=$(relay_scan_pcap_canary ZHLAB-CANARY0001 ZHLAB-CANARY "$CANARY_HEX" "$pcap") || proxy_fail "empty, invalid or leaking capture on $iface"
    leaked=$(lab_ns_exec "$SVC_NS" tcpdump -nn -r - 'net 100.64.10.0/24 or icmp[0] = 8 or icmp[0] = 0' \
      < "$pcap" 2>> "$OUTPUT_DIR/tcpdump-$iface.log" | awk 'END {print NR}')
    ((leaked == 0)) || proxy_fail "plaintext overlay or ICMP echo on $iface"
    printf '%s %s\n' "$iface" "$scan" >> "$OUTPUT_DIR/captures.txt"
  done
}

check_selections() {
  local link kind
  for link in 1 2; do
    for kind in wg disco; do
      link_packets "$link" "$kind" > "$OUTPUT_DIR/$kind-$link.txt"
    done
  done
  # select.go:115-125 records switchedAt only on direct-to-direct changes.
  # Lines 155-177 forbid even starting the next trial until cooldown ends.
  python3 - "$OUTPUT_DIR" "$HOLD" "$COOLDOWN" "$PROBE_TIMEOUT" <<'PY' | tee -a "$OUTPUT_DIR/result.txt"
import datetime, pathlib, sys

root = pathlib.Path(sys.argv[1])
hold, cooldown, timeout = map(int, sys.argv[2:])
check_after = hold - timeout
marks = {name: float(ts) for name, ts in (line.split() for line in (root / 'timeline.txt').read_text().splitlines())}

def require(ok, why):
    if not ok:
        sys.exit(why)

def packets(kind, link, sender):
    rows = (root / f'{kind}-{link}.txt').read_text().splitlines()
    return [float(ts) for ts, src in map(str.split, rows) if src == sender]

for member, peer in [('a', 'b'), ('b', 'a')]:
    changes = []
    for line in (root / f'zedhubd-{member}.log').read_text().splitlines():
        if 'event=path_select ' not in line:
            continue
        fields = dict(word.split('=', 1) for word in line.split() if '=' in word)
        at = datetime.datetime.fromisoformat(fields['time'].replace('Z', '+00:00')).timestamp()
        if marks['initial'] <= at < marks['failure']:
            require(fields['reason'] == 'switched', f'{member}: unexpected path change during direct traffic')
            changes.append(at)
    require(len(changes) == 2, f'{member}: expected exactly two direct switches, got {len(changes)}')
    first, second = changes
    require(marks['restored'] < first < marks['reverse'] < second, f'{member}: switch outside its phase')
    one, two = (packets('wg', link, member) for link in (1, 2))
    require(not any(marks['initial'] <= t < first for t in two), f'{member}: premature data on link 2')
    require(not any(marks['reverse'] <= t < second for t in one), f'{member}: premature return to link 1')
    require(not any(t >= marks['blocked'] for t in one), f'{member}: traffic on failed link')

    # An incoming disco frame is the earliest possible confirmation. The log
    # names neither the endpoint nor the RTT (bootstrap/events_agent.go:199-204).
    p1, p2 = (packets('disco', link, peer) for link in (1, 2))
    for probes in (p1, p2):
        require(any(t < marks['initial'] for t in probes), f'{member}: missing initial probe')
        require(sum(marks['small'] <= t <= marks['challenge'] - hold for t in probes) >= 2,
                f'{member}: no full sub-threshold trial window after fresh probes')
    pulse = [t for t in p2 if marks['challenge'] <= t < marks['interrupted']]
    require(pulse and marks['interrupted'] - pulse[0] < check_after, f'{member}: missed trial interruption')
    require(any(marks['interrupted'] <= t < marks['restored'] for t in p2), f'{member}: no unanswered check')
    trial = [t for t in p2 if marks['restored'] <= t <= first]
    # The UTC event time is truncated to milliseconds (events_utc_agent_test.go:23).
    require(trial and round(first * 1000) - int(trial[0] * 1000) >= hold * 1000 and trial[-1] - trial[0] >= check_after,
            f'{member}: switch without a lasting gain and fresh trial probe')
    early = [t for t in p1 if marks['reverse'] <= t < first + cooldown]
    require(len(early) >= 2, f'{member}: no fresh challenge during cooldown')
    require(second - first >= cooldown + hold, f'{member}: skipped cooldown or subsequent hold')
    require(any(first + cooldown + check_after <= t <= second for t in p1), f'{member}: missing return trial check')
    print(f'member={member} restore_to_switch_ms={(first-marks["restored"])*1000:.0f} '
          f'probe_to_switch_ms={(first-trial[0])*1000:.0f} reverse_to_switch_ms={(second-marks["reverse"])*1000:.0f} '
          f'challenge_after_switch_ms={(early[0]-first)*1000:.0f} between_switches_ms={(second-first)*1000:.0f}')
PY
}
