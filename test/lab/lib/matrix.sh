#!/usr/bin/env bash
# P2-11 M1. Sourced by matrix.sh after the candidate and upgrade helpers.

matrix_budget() {
  ((SECONDS < RUN_DEADLINE)) || lab_die 'matrix run exceeded its time budget'
}

matrix_stop_services() {
  local pid
  for pid in "${DAEMON_PIDS[@]}" "${RELAY_PIDS[@]}" "$CTRL_PID"; do
    relay_stop_pid "$pid" 10 || true
  done
  DAEMON_PIDS=() RELAY_PIDS=() CTRL_PID=
}

matrix_cleanup() {
  local rc=$? pid links=false rules=false
  trap '' INT TERM
  set +e
  if ((rc != 0)) && [[ -n "$MATRIX_STEP" ]]; then
    relay_record "$MATRIX_STEP" FAIL "lab command exited with status ${rc} after $((SECONDS - MATRIX_START))s"
  fi
  for pid in "${WORKERS[@]}"; do kill -TERM "$pid" 2>/dev/null; done
  for pid in "${WORKERS[@]}"; do wait "$pid" 2>/dev/null; done
  for pid in "${CAPTURE_PIDS[@]}"; do relay_stop_capture "$pid"; done
  matrix_stop_services
  if [[ -n "$FIXTURE_DIR" ]]; then rm -rf -- "$FIXTURE_DIR" || rc=1; fi
  if ip -o link show > "$OUTPUT_DIR/root-links.after.txt" &&
      cmp -s "$OUTPUT_DIR/root-links.before.txt" "$OUTPUT_DIR/root-links.after.txt"; then links=true; fi
  if nft --stateless list ruleset | sha256sum > "$OUTPUT_DIR/root-nft.after.sha256" &&
      cmp -s "$OUTPUT_DIR/root-nft.before.sha256" "$OUTPUT_DIR/root-nft.after.sha256"; then rules=true; fi
  if [[ $links != true || $rules != true ]]; then
    relay_record step6_host_state FAIL "root_links_unchanged=$links root_nft_unchanged=$rules"
    rc=1
  else
    relay_record step6_host_state PASS 'root links and stateless nftables unchanged'
  fi
  printf 'root_links_unchanged=%s\nroot_nft_unchanged=%s\nstep_failures=%d\n' \
    "$links" "$rules" "$STEP_FAILURES" > "$OUTPUT_DIR/matrix-summary.txt" || rc=1
  (exit "$rc")
  cleanup
}

matrix_topology() {
  local i n idx profile label ns iface svc
  local -a transit
  MEMBER_NS=() MEMBER_IF=() MEMBER_PUB=() ROUTERS=() RELAY_NS=() RELAY_IF=()
  lab_ns_exec "$SVC_NS" ip link set lo up
  for i in "${!MEMBER_NAMES[@]}"; do
    n=$((i % 5 + 1))
    profile=${PROFILES[n-1]}
    if ((i < 5)); then
      idx=$n label=$profile
      cand_patch_run_profile_tcp "$profile" "$idx" "${RELAY_IPS[0]}"
      lab_ns_exec "$RUN_TAG-$label-member" ip link set lo up
      lab_ns_exec "$RUN_TAG-$label-nat" ip link set lo up
    else
      idx=$((10 + n)) label="$profile-2"
      transit=()
      if [[ $profile == cgnat ]]; then transit=(172.31.15.0/24 172.31.15.1 172.31.15.2); fi
      cand_setup_extra_profile "$label" "$profile" "$idx" "10.78.$n.2" "10.78.$n.0/24" "10.78.$n.1" \
        "198.18.$idx.2" "198.18.$idx.1" "${RELAY_IPS[0]}" "${transit[@]}"
    fi
    MEMBER_NS+=("$RUN_TAG-$label-member")
    MEMBER_IF+=("zhlab-m$idx-$SHORT_ID")
    MEMBER_PUB+=("198.18.$idx.2")
    ROUTERS+=("$RUN_TAG-$label-nat")
    if [[ $profile == cgnat ]]; then
      ROUTERS+=("$RUN_TAG-$label-provider")
      lab_ns_exec "$RUN_TAG-$label-provider" ip link set lo up
    elif [[ $profile == symmetric ]]; then
      # The second STUN destination must not borrow the peer mapping (ADR-184).
      lab_ns_exec "$RUN_TAG-$label-nat" nft insert rule ip "$RUN_TAG-$idx" postrouting \
        oifname "zhlab-e$idx-$SHORT_ID" ip daddr "${RELAY_IPS[1]}" udp dport 3478 snat to "198.18.$idx.2:42002"
    fi
  done
  for i in 0 1; do
    n=$((i + 1))
    ns="$RUN_TAG-relay$n" iface="zhlab-r$n-$SHORT_ID" svc="zhlab-t$n-$SHORT_ID"
    RELAY_NS+=("$ns") RELAY_IF+=("$iface")
    new_namespace "$ns"
    lab_ns_exec "$ns" ip link set lo up
    new_veth_pair "$iface" "$svc" "$ns" "$SVC_NS"
    lab_ns_exec "$ns" ip addr add "${RELAY_IPS[i]}/24" dev "$iface"
    lab_ns_exec "$ns" ip route add 198.18.0.0/16 via "198.18.3$n.1" dev "$iface"
    lab_ns_exec "$SVC_NS" ip addr add "198.18.3$n.1/24" dev "$svc"
  done
  # Keep the home relay deterministic as in relay.sh (P2-06 §07).
  lab_ns_exec "${RELAY_NS[0]}" tc qdisc add dev "${RELAY_IF[0]}" root netem delay 80ms
  printf '%s\n' "${NAMESPACES[@]}" > "$OUTPUT_DIR/namespaces.txt"
}

matrix_router_rules() {
  local ns
  for ns in "${ROUTERS[@]}"; do
    # Ignore counters and the live contacted_ips elements, not their rules (ADR-027).
    # nft adds the number of elements as a comment.
    lab_ns_exec "$ns" nft --stateless --terse list ruleset | sed -E 's/[[:space:]]*# count [0-9]+$//'
  done
}

matrix_counters() {
  local i j a b table="$RUN_TAG-count"
  # WireGuard transport type 4, excluding the 32-byte empty keepalive (AB-10).
  {
    echo "add table ip $table"
    echo "add chain ip $table forward { type filter hook forward priority -5; policy accept; }"
    for i in {0..9}; do
      a=${MEMBER_PUB[i]}
      echo "add counter ip $table tls$i"
      echo "add rule ip $table forward ip saddr $a ip daddr { ${RELAY_IPS[0]}, ${RELAY_IPS[1]} } tcp dport 443 ip length > 500 counter name tls$i"
      for j in {0..9}; do
        if ((i / 5 == j / 5)); then continue; fi
        b=${MEMBER_PUB[j]}
        echo "add counter ip $table wg${i}_${j}"
        echo "add rule ip $table forward ip saddr $a ip daddr $b udp length > 40 @th,64,32 0x04000000 counter name wg${i}_${j}"
      done
    done
  } | lab_ns_exec "$SVC_NS" nft -f -
}

matrix_binaries() {
  if [[ -n "${ZHLAB_BIN_DIR:-}" ]]; then
    BIN_DIR=$ZHLAB_BIN_DIR
  else
    BIN_DIR="$FIXTURE_DIR/bin"
    mkdir -m 0700 -- "$BIN_DIR"
    (cd -- "$REPO_ROOT" && GOPROXY=off go build -trimpath -o "$BIN_DIR/" ./cmd/{zedhub-controller,zedhubd,zedhub,zedhub-relay})
  fi
}

matrix_admin() {
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin "$@" --db "$CTRL_DB_PATH" 2>/dev/null
}

matrix_services() {
  local ca="$FIXTURE_DIR/ca" ctrl="$FIXTURE_DIR/controller" keys="$FIXTURE_DIR/relay-keys"
  local i name ns ip base pub out id log
  CA_CERT="$ca.crt" PEPPER_FILE="$FIXTURE_DIR/pepper.key"
  CTRL_DB_PATH="$FIXTURE_DIR/controller-db/controller.db"
  mkdir -m 0700 -- "$FIXTURE_DIR/controller-db" "$keys"
  relay_make_ca "$CA_CERT" "$ca.key" "$ca.ext"
  relay_issue_leaf_cert "$CA_CERT" "$ca.key" "$ca.srl" "$ctrl.crt" "$ctrl.key" "$CTRL_IP" "$CTRL_ID"
  openssl rand -out "$PEPPER_FILE" 32
  log="$OUTPUT_DIR/controller-serve.log"
  lab_ns_spawn "$SVC_NS" "$BIN_DIR/zedhub-controller" serve --controller-id "$CTRL_ID" \
    --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --relay-key-dir "$keys" --tls-cert "$ctrl.crt" \
    --tls-key "$ctrl.key" --listen "$CTRL_IP:443" --source-attribution direct-tcp > "$log" 2>&1 &
  CTRL_PID=$!
  relay_wait_for_log "$log" "$CTRL_PID" 0 'zedhub-controller listening on' 15 controller
  matrix_admin bootstrap --pepper-file "$PEPPER_FILE" >/dev/null
  matrix_admin relay-key generate --pepper-file "$PEPPER_FILE" --relay-key-dir "$keys" >/dev/null
  out=$(matrix_admin network create --pepper-file "$PEPPER_FILE" --name net1 --ipv4-prefix 100.64.10.0/24)
  [[ $out =~ (^|[[:space:]])id=([0-9a-f-]{36})[[:space:]] ]] || lab_die 'network creation failed'
  NETWORK_ID=${BASH_REMATCH[2]}
  for i in 0 1; do
    name="relay$((i + 1))" ns=${RELAY_NS[i]} ip=${RELAY_IPS[i]}
    base="$FIXTURE_DIR/$name" log="$OUTPUT_DIR/relay-$((i + 1)).log"
    relay_issue_leaf_cert "$CA_CERT" "$ca.key" "$ca.srl" "$base.crt" "$base.key" "$ip" "$name.zhlab.test"
    relay_write_init_config "$base-init.json" "$ip:3478" "$base-id"
    pub=$(lab_ns_exec "$ns" "$BIN_DIR/zedhub-relay" --config "$base-init.json" --print-identity 2>/dev/null)
    out=$(matrix_admin relay add --pepper-file "$PEPPER_FILE" --name "$name" --hostname "$ip" \
      --tls-name "$name.zhlab.test" --tcp-port 443 --udp-stun-port 3478 --ipv4 "$ip" --identity-key "$pub")
    [[ $out =~ relay_id=([0-9a-f-]{36}) ]] || lab_die 'relay registration failed'
    id=${BASH_REMATCH[1]}
    relay_write_config "$base.json" "$ip:3478" "$base-id" "$id" "$CTRL_ID" "$CTRL_URL" "$CA_CERT" \
      "$ip:443" "$base.crt" "$base.key"
    lab_ns_spawn "$ns" "$BIN_DIR/zedhub-relay" --config "$base.json" > "$log" 2>&1 &
    RELAY_PIDS+=("$!")
    relay_wait_for_log "$log" "${RELAY_PIDS[i]}" 0 'event=start outcome=success reason=none' 15 "$name"
  done
  rm -f -- "$ca.key" "$ca.ext" "$ca.srl"
}

matrix_join() {
  local i rc=0
  for i in "${!WORKERS[@]}"; do
    wait "${WORKERS[i]}" || rc=1
    unset 'WORKERS[i]'
  done
  WORKERS=()
  return "$rc"
}

matrix_agents() {
  local i name dir cfg line key info
  SOCKS=() LOGS=() NODE_IDS=() NODE_V4=()
  for i in "${!MEMBER_NAMES[@]}"; do
    name=${MEMBER_NAMES[i]}
    dir="$FIXTURE_DIR/$name"
    mkdir -m 0700 -- "$dir"
    cfg="$dir/agent.json"
    relay_write_agent_config "$cfg" "$CTRL_URL" "$CTRL_ID" "$CA_CERT" "$CA_CERT" "$dir/state" 40000 "zhlab-wg-$name"
    # ADR-187 defaults to enabled; these fixtures measure only the NAT profiles.
    line=$(<"$cfg")
    printf '%s,"portMapping":false}\n' "${line%\}}" > "$cfg"
    line=$(matrix_admin preauth-key create --pepper-file "$PEPPER_FILE" --network "$NETWORK_ID")
    key=${line#*key=}; key=${key%% *}
    [[ $key == zhpa_* ]] || lab_die 'preauth-key creation failed'
    printf '%s\n' "$key" > "$dir/enroll.key"
    SOCKS+=("$dir/agent.sock") LOGS+=("$OUTPUT_DIR/zedhubd-$name.log")
    lab_ns_spawn "${MEMBER_NS[i]}" "$BIN_DIR/zedhubd" --config "$cfg" --socket "${SOCKS[i]}" > "${LOGS[i]}" 2>&1 &
    DAEMON_PIDS+=("$!")
  done
  for i in "${!MEMBER_NAMES[@]}"; do
    relay_wait_for_socket "${SOCKS[i]}" "${DAEMON_PIDS[i]}" 15 "member-${MEMBER_NAMES[i]}"
    lab_ns_spawn "${MEMBER_NS[i]}" "$BIN_DIR/zedhub" up --socket "${SOCKS[i]}" --controller "$CTRL_URL" \
      --network "$NETWORK_ID" --preauth-key-file "$FIXTURE_DIR/${MEMBER_NAMES[i]}/enroll.key" --json >/dev/null 2>&1 &
    WORKERS+=("$!")
  done
  matrix_join || lab_die 'agent enrollment failed'
  for i in "${!MEMBER_NAMES[@]}"; do
    rm -f -- "$FIXTURE_DIR/${MEMBER_NAMES[i]}/enroll.key"
    info=$(lab_ns_exec "${MEMBER_NS[i]}" "$BIN_DIR/zedhub" status --socket "${SOCKS[i]}" --json 2>/dev/null)
    [[ $info =~ \"nodeID\":\"([0-9a-f-]{36})\" ]] || lab_die 'missing enrolled node'
    NODE_IDS+=("${BASH_REMATCH[1]}")
    info=$(matrix_admin node get "${NODE_IDS[i]}" --network "$NETWORK_ID")
    [[ $info =~ ipv4=(100\.64\.10\.[0-9]+) ]] || lab_die 'missing overlay assignment'
    NODE_V4+=("${BASH_REMATCH[1]}")
  done
}

matrix_capture() {
  local i name
  PCAPS=()
  for i in "${!MEMBER_NAMES[@]}"; do
    name=${MEMBER_NAMES[i]}
    PCAPS+=("$OUTPUT_DIR/member-$name.pcap")
    relay_start_capture "${MEMBER_NS[i]}" "${MEMBER_IF[i]}" "${PCAPS[i]}" "$OUTPUT_DIR/tcpdump-$name.log"
  done
  for i in 0 1; do
    name="relay-$((i + 1))"
    PCAPS+=("$OUTPUT_DIR/$name.pcap")
    relay_start_capture "${RELAY_NS[i]}" "${RELAY_IF[i]}" "$OUTPUT_DIR/$name.pcap" "$OUTPUT_DIR/tcpdump-$name.log"
  done
}

matrix_round() {
  local round=$1 i j a b
  local -a dest=() upgrades=() admissions=()
  # Stop the ADR-185 trial clock from starting during grant propagation. STUN
  # and TLS stay reachable; the routers themselves never change.
  lab_ns_exec "$SVC_NS" nft -f - 2>/dev/null <<EOF
table ip $RUN_TAG-block-direct {
  chain forward {
    type filter hook forward priority -10; policy accept;
    ip saddr 198.18.0.0/20 ip daddr 198.18.0.0/20 ip protocol udp drop
  }
}
EOF
  for i in {0..9}; do
    upgrades[i]=$(upgrade_events "${LOGS[i]}" reason=upgraded)
    admissions[i]=$(lab_count_matches -F 'event=relay_path outcome=success reason=up' "${LOGS[i]}")
  done
  # Group symmetric/port-restricted and its transpose in one 60 s window.
  for i in {0..4}; do
    j=$((5 + (round + 5 - i) % 5))
    dest[i]=$j
    matrix_admin grant create --network "$NETWORK_ID" --source "${NODE_IDS[i]}" --dest "${NODE_IDS[j]}" >/dev/null
  done
  for i in {0..9}; do
    relay_wait_for_status "${MEMBER_NS[i]}" "${SOCKS[i]}" "${DAEMON_PIDS[i]}" "$FIXTURE_DIR/view-$i.json" \
      present '"path":"relay"' 15 "member-${MEMBER_NAMES[i]}" &
    WORKERS+=("$!")
  done
  # Still measure and report every pair if the initial relay view is late.
  matrix_join || true
  upgrade_unblock_direct
  for i in {0..4}; do
    j=${dest[i]}
    a=${MEMBER_NAMES[i]} b=${MEMBER_NAMES[j]}
    matrix_probe "$i" "$j" > "$FIXTURE_DIR/$a-$b.tsv" &
    WORKERS+=("$!")
  done
  # A missing worker row is a pair failure, never an omitted sample.
  matrix_join || true
  # AB-21 path events have no peer ID. Retire the entire matching before the
  # next grant so even a relay-up transition belongs to exactly one peer.
  for i in {0..4}; do
    j=${dest[i]}
    matrix_admin grant revoke --network "$NETWORK_ID" --source "${NODE_IDS[i]}" --dest "${NODE_IDS[j]}" >/dev/null
  done
  for i in {0..9}; do
    relay_wait_for_status "${MEMBER_NS[i]}" "${SOCKS[i]}" "${DAEMON_PIDS[i]}" "$FIXTURE_DIR/view-$i.json" \
      present '"peers":[]' 15 "member-${MEMBER_NAMES[i]}" &
    WORKERS+=("$!")
  done
  matrix_join || lab_die 'previous peer view still present'
}

matrix_counter() {
  local count
  count=$(upgrade_counter "$1") || return 1
  [[ $count =~ ^[0-9]+$ ]] || { lab_die 'missing packet counter'; return 1; }
  printf '%s\n' "$count"
}

# Keep ping output in memory: the raw replies contain overlay addresses (AB-21).
matrix_ping() {
  local count=$1 text first tx rx rc=0
  text=$(lab_ns_exec "${MEMBER_NS[i]}" ping -n -D -i 0.2 -W 1 -s 1000 -p "$CANARY_HEX" \
    -c "$count" "${NODE_V4[j]}" 2>/dev/null) || rc=$?
  IFS=$'\t' read -r first tx rx < <(awk '
    / bytes from / && !first { first=$1; gsub(/[^0-9]/, "", first) }
    /packets transmitted/ { tx=$1; rx=$4 }
    END { printf "%s\t%d\t%d\n", first ? first : 0, tx, rx }' <<< "$text")
  if ((rc > 1 || tx != count)); then valid=0; fi
  if ((first_us == 0 && first > 0)); then first_us=$first; fi
  sent=$((sent + tx))
  replies=$((replies + rx))
  last_rx=$rx
}

matrix_cli_path() {
  local cmd=$1 src=$2 dst=$3
  local -a args=(--socket "${SOCKS[src]}" --json --timeout 2s)
  if [[ $cmd == ping ]]; then args+=(--count 1 "${NODE_IDS[dst]}"); fi
  lab_ns_exec "${MEMBER_NS[src]}" "$BIN_DIR/zedhub" "$cmd" "${args[@]}" 2>/dev/null |
    python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
    if sys.argv[1] == "ping":
        if data["transmitted"] != 1 or data["received"] != 1:
            sys.exit(1)
        path = data["path"]
    else:
        peer, = data["peers"]
        if peer["nodeID"] != sys.argv[2] or not data["gateOpen"]:
            sys.exit(1)
        path = peer["path"]
    if path not in ("direct", "relay", "none"):
        sys.exit(1)
    print(path)
except (ValueError, TypeError, KeyError, RecursionError):
    sys.exit(1)
' "$cmd" "${NODE_IDS[dst]}"
}

matrix_probe() {
  trap 'exit 143' TERM
  local i=$1 j=$2 start deadline first_us=0 sent=0 replies=0 last_rx=0 valid=1
  local ua ub ra rb f0 r0 t0 t1 fwd rev tls_a tls_b ping_path status_a status_b
  # ping -D and tcpdump use the same VM wall clock. Bound the wait separately.
  deadline=$(relay_now_ms)
  deadline=$((deadline + 60000))
  start=$EPOCHREALTIME
  start=${start/./}
  while :; do
    matrix_ping 5
    if (($(relay_now_ms) >= deadline || SECONDS >= RUN_DEADLINE)); then break; fi
    ua=$(upgrade_events "${LOGS[i]}" reason=upgraded)
    ub=$(upgrade_events "${LOGS[j]}" reason=upgraded)
    if ((ua > upgrades[i] && ub > upgrades[j])); then
      fwd=$(matrix_counter "wg${i}_${j}")
      rev=$(matrix_counter "wg${j}_${i}")
      if ((fwd && rev)); then break; fi
    fi
  done

  # An early direct packet alone cannot prove which path carried the final burst.
  f0=$(matrix_counter "wg${i}_${j}")
  r0=$(matrix_counter "wg${j}_${i}")
  t0=$(matrix_counter "tls$i")
  t1=$(matrix_counter "tls$j")
  matrix_ping 10
  if ((last_rx != 10)); then valid=0; fi
  fwd=$(matrix_counter "wg${i}_${j}")
  rev=$(matrix_counter "wg${j}_${i}")
  tls_a=$(matrix_counter "tls$i")
  tls_b=$(matrix_counter "tls$j")
  ping_path=$(matrix_cli_path ping "$i" "$j") || ping_path=error
  status_a=$(matrix_cli_path status "$i" "$j") || status_a=error
  status_b=$(matrix_cli_path status "$j" "$i") || status_b=error
  ua=$(upgrade_events "${LOGS[i]}" reason=upgraded)
  ub=$(upgrade_events "${LOGS[j]}" reason=upgraded)
  ra=$(lab_count_matches -F 'event=relay_path outcome=success reason=up' "${LOGS[i]}")
  rb=$(lab_count_matches -F 'event=relay_path outcome=success reason=up' "${LOGS[j]}")
  local -a fields=("$start" "$first_us" "$replies" "$sent" "$valid" "$ping_path" "$status_a" "$status_b"
    "$((ua - upgrades[i]))" "$((ub - upgrades[j]))" "$((ra - admissions[i]))" "$((rb - admissions[j]))"
    "$((fwd - f0))" "$((rev - r0))" "$((tls_a - t0))" "$((tls_b - t1))")
  local IFS=$'\t'
  printf '%s\n' "${fields[*]}"
}

matrix_report() {
  local pair a b expected observed answer direct replies sent result evidence summary
  local matrix="$OUTPUT_DIR/matrix.tsv" passed=0
  DIRECT_OK=0
  cand_expected_matrix_tsv "$FIXTURE_DIR/expected.tsv"
  lab_ns_exec "$SVC_NS" nft -j list table ip "$RUN_TAG-count" > "$FIXTURE_DIR/counters.json"
  python3 - "$OUTPUT_DIR" "${MEMBER_NAMES[@]}" "${PROFILES[@]}" "${MEMBER_PUB[@]}" <<'PY'
import csv, json, math, subprocess, sys
from decimal import Decimal
from pathlib import Path

root = Path(sys.argv[1])
tmp = root / 'fixtures'
names, profiles, public = sys.argv[2:12], sys.argv[12:17], sys.argv[17:]
with (tmp / 'expected.tsv').open() as f:
    paths = {tuple(sorted((r['profile_a'], r['profile_b']))): {'open': 'direct', 'closed': 'relay'}[r['expected']]
             for r in csv.DictReader(f, delimiter='\t')}
with (tmp / 'counters.json').open() as f:
    counters = {c['name']: c['packets'] for obj in json.load(f)['nftables'] if (c := obj.get('counter'))}

# Read the first data timestamp in each direction, not the poll time or a
# handshake. The other NAT's public address is visible on this member uplink.
def first_packet(i, j, direction):
    expr = f'ip and {direction} host {public[j]} and udp[4:2] > 40 and udp[8:4] = 0x04000000'
    p = subprocess.run(['tcpdump', '-nn', '-tt', '-c', '1', '-r', root / f'member-{names[i]}.pcap', expr],
                       capture_output=True, timeout=5, check=True)
    if p.stdout:
        return int(Decimal(p.stdout.split()[0].decode('ascii')) * 1000000)
    return None

def elapsed(start, timestamp):
    return (timestamp - start + 999) // 1000 if timestamp and timestamp >= start else -1

def measure(i, j, pair, expected):
    raw = (tmp / (pair + '.tsv')).read_text().split()
    if len(raw) != 16:
        return 'unknown', -1, -1, 0, 0, 'FAIL', 'missing worker evidence'
    start, first, replies, sent, valid = map(int, raw[:5])
    ping, src, dst = raw[5:8]
    ua, ub, ra, rb, burst_a, burst_b, tls_a, tls_b = map(int, raw[8:])
    fwd, rev = counters[f'wg{i}_{j}'], counters[f'wg{j}_{i}']
    packets = [ts for d in ('src', 'dst') if (ts := first_packet(i, j, d)) is not None]
    answer = elapsed(start, first)
    direct = elapsed(start, min(packets, default=None))
    observed = 'unknown'
    if burst_a >= 10 and burst_b >= 10 and len(packets) == 2:
        observed = 'direct'
    elif fwd == rev == 0 and not packets and min(tls_a, tls_b) > 0:
        observed = 'relay'
    elif fwd or rev or packets:
        observed = 'mixed'
    ok = valid and sent > 0 and answer >= 0 and ping == src == dst == observed == expected
    if expected == 'direct':
        ok = ok and min(ua, ub) > 0 and direct >= 0 and elapsed(start, max(packets)) <= 60000
    else:
        ok = ok and min(ra, rb) > 0 and ua == ub == 0 and replies == sent
    evidence = (f'start_us={start} wg={fwd}/{rev} burst_wg={burst_a}/{burst_b} burst_tls={tls_a}/{tls_b} '
                f'upgraded={ua}/{ub} relay_up={ra}/{rb} ping={ping} status={src}/{dst}')
    return observed, answer, direct, replies, sent, 'PASS' if ok else 'FAIL', evidence

samples = []
with (root / 'matrix.tsv').open('w', newline='') as f:
    rows = csv.writer(f, delimiter='\t', lineterminator='\n')
    rows.writerow(['pair', 'profile_a', 'profile_b', 'expected', 'observed', 'first_answer_ms',
                   'direct_ms', 'replies', 'sent', 'result', 'evidence'])
    for i, a in enumerate(profiles):
        for j, b in enumerate(profiles, 5):
            pair = names[i] + '-' + names[j]
            expected = paths[tuple(sorted((a, b)))]
            try:
                row = measure(i, j, pair, expected)
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                row = 'unknown', -1, -1, 0, 0, 'FAIL', 'unreadable packet or worker evidence'
            rows.writerow([pair, a, b, expected, *row])
            if expected == row[0] == 'direct' and row[2] >= 0:
                samples.append(row[2])

samples.sort()
with (tmp / 'timing.txt').open('w') as f:
    if samples:
        p50, p95 = [samples[math.ceil(len(samples) * p) - 1] for p in (0.50, 0.95)]
        comparison = 'target met' if p95 <= 10000 else 'target missed'
        print(f'samples={len(samples)} p50_ms={p50} p95_ms={p95} ADR-126 target_ms=10000 {comparison}', file=f)
    else:
        print('samples=0 p50_ms=unavailable p95_ms=unavailable ADR-126 target_ms=10000 unmeasured', file=f)
PY
  while IFS=$'\t' read -r pair a b expected observed answer direct replies sent result evidence; do
    if [[ $pair == pair ]]; then continue; fi
    relay_record "pair_$pair" "$result" "$a->$b expected=$expected observed=$observed first_answer_ms=$answer direct_ms=$direct replies=$replies/$sent $evidence"
    if [[ $result == PASS ]]; then
      passed=$((passed + 1))
      if [[ $expected == direct ]]; then DIRECT_OK=$((DIRECT_OK + 1)); fi
    fi
  done < "$matrix"
  summary=$(<"$FIXTURE_DIR/timing.txt")
  result=FAIL
  if ((passed == 25 && DIRECT_OK == 20)); then result=PASS; fi
  relay_record "$MATRIX_STEP" "$result" "pairs=$passed/25 direct=$DIRECT_OK/20 $summary"
}

matrix_logs_clean() {
  local log
  for log in "${LOGS[@]}" "$OUTPUT_DIR/controller-serve.log" "$OUTPUT_DIR"/relay-{1,2}.log; do
    [[ -s $log ]] || return 1
  done
  lab_grep_absent -Ei \
    -e '([0-9]{1,3}\.){3}[0-9]{1,3}|[[:xdigit:]]*::[[:xdigit:]]*|([[:xdigit:]]{1,4}:){4}' \
    -e '[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}|[[:xdigit:]]{32,}' \
    -e '[A-Za-z0-9+/_-]{43,}|zhpa_|BEGIN [A-Z ]*KEY|ZHLAB-CANARY' "$OUTPUT_DIR"/*.log
}
