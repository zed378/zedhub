#!/usr/bin/env bash
# P1-13 Scenario S5: grant revocation, late reply drop, node disable/remove
# with reconnect refusal (AB-02/AB-11/AB-12/AB-13), and ADR-031 IP non-reuse
# verified by enrolling Node E. Sourced by test/lab/overlay/run.sh.

# P1-13 / ADR-055: peer publication can precede gate reopening.
s5_wait_connected_view() {
  local ns=$1 sock=$2 out=$3 mode=$4 peer=$5 label=$6
  local extra=()
  [[ "$mode" != absent ]] || extra+=('"peers":[]')
  overlay_wait_for_status "$ns" "$sock" "$out" "$mode" "$peer" "$label" \
    '"controllerConnected":true' '"gateOpen":true' "${extra[@]}"
}

extract_kv_field() {
  local line=$1 key=$2
  local pat="(^|[[:space:]])${key}=([^[:space:]]+)"
  [[ $line =~ $pat ]] || { lab_die "S5: could not parse ${key} from output"; return 1; }
  printf '%s\n' "${BASH_REMATCH[2]}"
}

get_network_policy_revision() {
  local out
  out=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin network get net1 --db "$CTRL_DB_PATH") || return 1
  extract_kv_field "$out" "policy_revision"
}

wait_for_log_after_line() {
  local ns=$1 log_path=$2 start_line=$3 needle=$4 label=$5 attempt deadline=$((SECONDS + 90))
  # ADR-046 permits up to 60s backoff plus the handshake; 90s initial wait.
  for ((attempt=0; attempt<450 && SECONDS<deadline; attempt++)); do
    assert_daemon_alive "$ns" "$label"
    if [[ -f "$log_path" ]] && awk -v n="$start_line" -v pat="$needle" 'NR > n && index($0, pat) > 0 {found=1; exit} END {exit !found}' "$log_path"; then
      return 0
    fi
    sleep 0.2
  done
  lab_die "$label: timed out waiting for '$needle' after line $start_line in $log_path"
}

# A listing that does not show the set proves nothing about its elements.
s5_set_is_empty() {
  [[ $1 == *"set $2 {"* && $1 != *'elements ='* ]]
}

assert_nft_sets_empty() {
  local ns=$1 label=$2 set_name contents
  shift 2
  for set_name in "$@"; do
    # AB-11/12: a failed nft read is not proof that authorization was removed.
    contents=$(lab_ns_exec "$ns" timeout 2s nft list set inet zedhub_filter "$set_name") || {
      lab_die "$label: could not read nft set $set_name"; return 1;
    }
    s5_set_is_empty "$contents" "$set_name" || {
      lab_die "$label: nft set $set_name is unexpectedly non-empty"; return 1;
    }
  done
}

wait_for_nft_sets_empty() {
  local ns=$1 label=$2 attempt set_name contents empty deadline=$((SECONDS + 15))
  shift 2
  for ((attempt=0; attempt<75 && SECONDS<deadline; attempt++)); do
    assert_daemon_alive "$ns" "$label"
    empty=1
    for set_name in "$@"; do
      contents=$(lab_ns_exec "$ns" timeout 2s nft list set inet zedhub_filter "$set_name") || {
        lab_die "$label: could not read nft set $set_name"; return 1;
      }
      s5_set_is_empty "$contents" "$set_name" || empty=0
    done
    [[ $empty -eq 1 ]] && return 0
    sleep 0.2
  done
  lab_die "$label: timed out waiting for empty nft sets"
}

# AB-02/13: keep the daemon's one control client as the only subscriber.
# A CLI deadline alone proves no rejection; require the fixed auth category
# from a fresh attempt after down/up, plus a closed gate and disconnected status.
s5_assert_reconnect_refused() {
  local label=$1 start_line rc
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/zedhub" down --socket "$SOCK_B" > "$OUTPUT_DIR/s5-${label}-down-b.log"
  start_line=$(awk 'END{print NR}' "$OUTPUT_DIR/zedhubd-b.log")
  set +e
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/zedhub" up --socket "$SOCK_B" --timeout 3s \
    > "$OUTPUT_DIR/s5-${label}-up-b.log" 2>&1
  rc=$?
  set -e
  # The 3s client deadline is shorter than ADR-110's 60s readiness deadline.
  [[ $rc -eq 4 || $rc -eq 7 ]] || lab_die "S5 $label B up expected NOT_CONNECTED/deadline, got $rc"
  wait_for_log_after_line "$REACHABLE_B_NS" "$OUTPUT_DIR/zedhubd-b.log" "$start_line" \
    'event=control_attempt outcome=failure reason=auth_failed detail=auth_failed' "S5 $label B fresh authentication refused"
  overlay_wait_for_status "$REACHABLE_B_NS" "$SOCK_B" "$OUTPUT_DIR/s5-${label}-up-status-b.json" \
    present '"controllerConnected":false' "S5 $label B remains disconnected" '"gateOpen":false'
  grep -Fq '"gateOpen":false' "$OUTPUT_DIR/s5-${label}-up-status-b.json" || lab_die "S5 $label B reopened gate"
}

# Send one synthetic IPv4 ICMP Echo Reply (type=0, code=0) from reachable-b
# toward Node A's overlay IP; python3 is required by this scenario (AB-11).
send_late_echo_reply_v4() {
  local src_ip=$1 dst_ip=$2
  command -v python3 >/dev/null 2>&1 || return 1
  lab_ns_exec "$REACHABLE_B_NS" python3 - "$src_ip" "$dst_ip" <<'PY'
import errno, socket, struct, sys

src, dst = sys.argv[1], sys.argv[2]
ident, seq = 0x5155, 1
payload = b"zedhub-s5-late-0"

def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff

hdr = struct.pack("!BBHHH", 0, 0, 0, ident, seq)
pkt = struct.pack("!BBHHH", 0, 0, checksum(hdr + payload), ident, seq) + payload
sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
try:
    sock.settimeout(2)
    sock.bind((src, 0))
    try:
        sock.sendto(pkt, (dst, 0))
    except OSError as exc:
        # Linux returns EPERM when the nftables output hook drops the packet (inject_linux.go:152).
        if exc.errno != errno.EPERM:
            raise
finally:
    sock.close()
PY
}

# P1-13: reciprocal visibility can arrive before the second grant. Wait for
# every required directional filter set before probing or revoking.
s5_wait_for_nft_sets_nonempty() {
  local ns=$1 label=$2 attempt set_name contents ready deadline=$((SECONDS + 15))
  shift 2
  for ((attempt=0; attempt<75 && SECONDS<deadline; attempt++)); do
    assert_daemon_alive "$ns" "$label"
    ready=1
    for set_name in "$@"; do
      contents=$(lab_ns_exec "$ns" timeout 2s nft list set inet zedhub_filter "$set_name") || {
        lab_die "$label: could not read nft set $set_name"; return 1;
      }
      if ! grep -Fq 'elements =' <<<"$contents"; then ready=0; fi
    done
    [[ $ready -eq 1 ]] && return 0
    sleep 0.2
  done
  lab_die "$label: timed out waiting for non-empty nft sets ($*)"
}

nft_echo_out_drops() {
  local ns=$1 contents
  contents=$(lab_ns_exec "$ns" timeout 2s nft list chain inet zedhub_filter echo_out) || return 1
  printf '%s\n' "$contents" | \
    awk '/counter packets [0-9]+ bytes [0-9]+ drop/ {for (i=1; i<=NF; i++) if ($i == "packets") {sum += $(i+1); seen=1}} END {if (!seen) exit 1; print sum+0}'
}

run_s5_revocation() {
  local node_a_info node_b_info node_c_info node_e_info
  local node_a_v4 node_a_v6 node_b_v4 node_b_v6 node_c_v4 node_c_v6 node_e_v4 node_e_v6
  local rev_before rev_after rc b_log_lines
  local drops_before drops_after
  local net_info_after

  # AB-11: this scenario must not silently skip its late-reply assertion.
  lab_require_commands python3 timeout
  assert_daemon_alive "$MEMBER_A_NS" "S5 precondition A"
  assert_daemon_alive "$REACHABLE_B_NS" "S5 precondition B"

  node_a_info=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$NODE_A_ID" --db "$CTRL_DB_PATH" --network net1)
  node_b_info=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$NODE_B_ID" --db "$CTRL_DB_PATH" --network net1)
  node_c_info=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$NODE_C_ID" --db "$CTRL_DB_PATH" --network net1)
  node_a_v4=$(extract_kv_field "$node_a_info" "ipv4")
  node_a_v6=$(extract_kv_field "$node_a_info" "ipv6")
  node_b_v4=$(extract_kv_field "$node_b_info" "ipv4")
  node_b_v6=$(extract_kv_field "$node_b_info" "ipv6")
  node_c_v4=$(extract_kv_field "$node_c_info" "ipv4")
  node_c_v6=$(extract_kv_field "$node_c_info" "ipv6")

  # Part (a): grant revocation (A -> B), live-set flush, and late reply rejection (AB-11, AB-12).
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 1 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-pre-revoke-ping-v4.log"
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv6 --count 1 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-pre-revoke-ping-v6.log"

  rev_before=$(get_network_policy_revision)
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant revoke \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_A_ID" --dest "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-grant-revoke.log"
  grep -Fq 'state=revoked' "$OUTPUT_DIR/s5-grant-revoke.log" || lab_die "S5 grant revoke did not report state=revoked"
  rev_after=$(get_network_policy_revision)
  (( rev_after > rev_before )) || lab_die "S5 grant revoke did not increment policy_revision ($rev_before -> $rev_after)"

  s5_wait_connected_view "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s5-revoke-status-a.json" absent "\"nodeID\":\"$NODE_B_ID\"" "S5 A drops B on grant revoke"
  grep -Fq '"peers":[]' "$OUTPUT_DIR/s5-revoke-status-a.json" || lab_die "S5 A peers not empty after grant revoke (AB-12)"
  grep -Fq '"gateOpen":true' "$OUTPUT_DIR/s5-revoke-status-a.json" || lab_die "S5 A gate closed unexpectedly after grant revoke"

  s5_wait_connected_view "$REACHABLE_B_NS" "$SOCK_B" "$OUTPUT_DIR/s5-revoke-status-b.json" absent "\"nodeID\":\"$NODE_A_ID\"" "S5 B drops A on grant revoke"
  grep -Fq '"peers":[]' "$OUTPUT_DIR/s5-revoke-status-b.json" || lab_die "S5 B peers not empty after grant revoke (AB-12)"

  lab_ns_exec "$MEMBER_A_NS" ip route show dev zhlab-wga > "$OUTPUT_DIR/s5-revoke-routes-a.txt"
  lab_ns_exec "$MEMBER_A_NS" ip -6 route show dev zhlab-wga >> "$OUTPUT_DIR/s5-revoke-routes-a.txt"
  awk '!/^fe80::\/64 / && !/proto kernel/ {bad=1} END {exit bad}' "$OUTPUT_DIR/s5-revoke-routes-a.txt" || \
    lab_die "S5 A retained peer route after grant revoke"
  wait_for_nft_sets_empty "$MEMBER_A_NS" "S5 grant revoke A" live4 live6 peer4 peer6 grant_out4 grant_out6
  wait_for_nft_sets_empty "$REACHABLE_B_NS" "S5 grant revoke B" live4 live6 peer4 peer6 grant_in4 grant_in6

  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 1 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-ping-revoked-id.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 6 ]] || lab_die "S5 ping to revoked B by ID expected exit 6, got $rc"

  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 1 "$node_b_v4" \
    > "$OUTPUT_DIR/s5-ping-revoked-ip.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 6 ]] || lab_die "S5 ping to revoked B by IP expected exit 6, got $rc"

  # Also test revoking A -> B while B -> A remains active: A keeps B in peer4,
  # flushes live4/grant_out4, refuses A -> B ping (POLICY_DENIED), and B's egress
  # filter drops an unsolicited/late B -> A Echo Reply (AB-11, AB-12).
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_B_ID" --dest "$NODE_A_ID" \
    > "$OUTPUT_DIR/s5-grant-b-to-a.log"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_A_ID" --dest "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-regrant-a-to-b.log"
  s5_wait_connected_view "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s5-both-status-a.json" present "\"nodeID\":\"$NODE_B_ID\"" "S5 A sees B with both grants"
  s5_wait_connected_view "$REACHABLE_B_NS" "$SOCK_B" "$OUTPUT_DIR/s5-both-status-b.json" present "\"nodeID\":\"$NODE_A_ID\"" "S5 B sees A with both grants"
  s5_wait_for_nft_sets_nonempty "$MEMBER_A_NS" "S5 A both grants installed" grant_out4 grant_out6 grant_in4 grant_in6
  s5_wait_for_nft_sets_nonempty "$REACHABLE_B_NS" "S5 B both grants installed" grant_out4 grant_out6 grant_in4 grant_in6
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 1 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-both-ping-a-to-b.log"

  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant revoke \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_A_ID" --dest "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-partial-revoke-a-to-b.log"
  wait_for_nft_sets_empty "$MEMBER_A_NS" "S5 partial revoke A" live4 live6 grant_out4 grant_out6
  wait_for_nft_sets_empty "$REACHABLE_B_NS" "S5 partial revoke B" live4 live6 grant_in4 grant_in6
  assert_nft_sets_empty "$MEMBER_A_NS" "S5 partial revoke A" live4 live6 grant_out4 grant_out6
  assert_nft_sets_empty "$REACHABLE_B_NS" "S5 partial revoke B" live4 live6 grant_in4 grant_in6

  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 1 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-ping-partial-revoked.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 6 ]] || lab_die "S5 ping A->B after partial revoke expected exit 6 (POLICY_DENIED), got $rc"

  drops_before=$(nft_echo_out_drops "$REACHABLE_B_NS")
  send_late_echo_reply_v4 "$node_b_v4" "$node_a_v4"
  # AB-11: inject once, then poll observation; retries must not inject more faults.
  local attempt deadline=$((SECONDS + 15))
  drops_after=$drops_before
  for ((attempt=0; attempt<75 && SECONDS<deadline; attempt++)); do
    assert_daemon_alive "$REACHABLE_B_NS" "S5 late reply drop"
    drops_after=$(nft_echo_out_drops "$REACHABLE_B_NS")
    (( drops_after > drops_before )) && break
    sleep 0.2
  done
  (( drops_after > drops_before )) || \
    lab_die "S5 late B->A echo reply was not dropped by echo_out filter ($drops_before -> $drops_after)"

  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant revoke \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_B_ID" --dest "$NODE_A_ID" \
    > "$OUTPUT_DIR/s5-revoke-b-to-a.log"
  s5_wait_connected_view "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s5-clean-status-a.json" absent "\"nodeID\":\"$NODE_B_ID\"" "S5 A clean before Part b"
  echo "overlay_s5_grant_revoke=passed" >> "$OUTPUT_DIR/result.txt"

  # Part (b): re-grant A -> B, then admin node disable B -> stream cut, reconnect refusal (AB-02/AB-13),
  # active <-> disabled check, and terminal admin node remove B.
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_A_ID" --dest "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-partb-grant.log"
  s5_wait_connected_view "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s5-partb-status-a.json" present "\"nodeID\":\"$NODE_B_ID\"" "S5 A sees B before disable"
  s5_wait_connected_view "$REACHABLE_B_NS" "$SOCK_B" "$OUTPUT_DIR/s5-partb-status-b.json" present "\"nodeID\":\"$NODE_A_ID\"" "S5 B sees A before disable"
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 2 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-partb-ping.log"

  b_log_lines=$(awk 'END{print NR}' "$OUTPUT_DIR/zedhubd-b.log")
  rev_before=$(get_network_policy_revision)
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node disable "$NODE_B_ID" \
    --db "$CTRL_DB_PATH" --network net1 > "$OUTPUT_DIR/s5-node-disable-b.log"
  grep -Fq 'state=disabled' "$OUTPUT_DIR/s5-node-disable-b.log" || lab_die "S5 node disable B did not report state=disabled"
  rev_after=$(get_network_policy_revision)
  (( rev_after > rev_before )) || lab_die "S5 node disable B did not increment policy_revision"

  s5_wait_connected_view "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s5-disable-status-a.json" absent "\"nodeID\":\"$NODE_B_ID\"" "S5 A drops disabled B"
  grep -Fq '"peers":[]' "$OUTPUT_DIR/s5-disable-status-a.json" || lab_die "S5 A peers not empty after B disabled (AB-12)"
  wait_for_nft_sets_empty "$MEMBER_A_NS" "S5 disabled B on A" live4 live6 peer4 peer6 grant_out4 grant_out6

  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 1 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-ping-disabled-b.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 6 ]] || lab_die "S5 ping to disabled B expected exit 6, got $rc"

  wait_for_status_json "$REACHABLE_B_NS" "$SOCK_B" "$OUTPUT_DIR/s5-disable-status-b.json" present '"controllerConnected":false' "S5 disabled B control stream disconnected"
  wait_for_log_after_line "$REACHABLE_B_NS" "$OUTPUT_DIR/zedhubd-b.log" "$b_log_lines" 'event=control_attempt outcome=failure reason=auth_failed detail=auth_failed' "S5 disabled B stream cut"
  s5_assert_reconnect_refused disabled

  # Exercise disabled -> active recovery, then terminal active -> removed tombstone.
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/zedhub" down --socket "$SOCK_B" > "$OUTPUT_DIR/s5-reenable-down-b.log"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node enable "$NODE_B_ID" \
    --db "$CTRL_DB_PATH" --network net1 > "$OUTPUT_DIR/s5-node-enable-b.log"
  grep -Fq 'state=active' "$OUTPUT_DIR/s5-node-enable-b.log" || lab_die "S5 node enable B did not report state=active"
  # ADR-040: consumed attempts stay counted for up to 60 s (4 per machine,
  # initial value), so reconnect loops while B was disabled can make the
  # controller refuse B's first attempts after re-enable. Retry within a bound
  # longer than the attempt lifetime instead of reading one result.
  local reenable_ok=0 reenable_try
  for reenable_try in $(seq 1 8); do
    if lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/zedhub" up --socket "$SOCK_B" --json > "$OUTPUT_DIR/s5-reenable-up-b.json" 2>/dev/null &&
      grep -Fq '"state":"connected"' "$OUTPUT_DIR/s5-reenable-up-b.json"; then
      reenable_ok=1
      break
    fi
    if ((reenable_try < 8)); then sleep 10; fi
  done
  (( reenable_ok == 1 )) || lab_die "S5 re-enabled B did not reconnect within the ADR-040 attempt lifetime"
  s5_wait_connected_view "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s5-reenable-status-a.json" present "\"nodeID\":\"$NODE_B_ID\"" "S5 A sees re-enabled B"
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 2 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-reenable-ping.log"

  b_log_lines=$(awk 'END{print NR}' "$OUTPUT_DIR/zedhubd-b.log")
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node remove "$NODE_B_ID" \
    --db "$CTRL_DB_PATH" --network net1 > "$OUTPUT_DIR/s5-node-remove-b.log"
  grep -Fq 'state=removed' "$OUTPUT_DIR/s5-node-remove-b.log" || lab_die "S5 node remove B did not report state=removed"

  s5_wait_connected_view "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s5-remove-status-a.json" absent "\"nodeID\":\"$NODE_B_ID\"" "S5 A drops removed B"
  grep -Fq '"peers":[]' "$OUTPUT_DIR/s5-remove-status-a.json" || lab_die "S5 A peers not empty after B removed (AB-12)"
  set +e
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 1 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-ping-removed-b.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 6 ]] || lab_die "S5 ping to removed B expected exit 6, got $rc"

  wait_for_status_json "$REACHABLE_B_NS" "$SOCK_B" "$OUTPUT_DIR/s5-remove-status-b.json" present '"controllerConnected":false' "S5 removed B control stream disconnected"
  wait_for_log_after_line "$REACHABLE_B_NS" "$OUTPUT_DIR/zedhubd-b.log" "$b_log_lines" 'event=control_attempt outcome=failure reason=auth_failed detail=auth_failed' "S5 removed B stream cut"
  s5_assert_reconnect_refused removed

  # Terminal tombstone checks: removed node cannot be re-enabled or targeted by grants.
  set +e
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node enable "$NODE_B_ID" \
    --db "$CTRL_DB_PATH" --network net1 > "$OUTPUT_DIR/s5-enable-removed-b.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 4 ]] || lab_die "S5 admin node enable on removed B expected exit 4, got $rc"

  set +e
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_A_ID" --dest "$NODE_B_ID" \
    > "$OUTPUT_DIR/s5-grant-removed-b.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 4 ]] || lab_die "S5 grant create targeting removed B expected exit 4, got $rc"
  echo "overlay_s5_node_revocation=passed" >> "$OUTPUT_DIR/result.txt"

  # Part (c): ADR-031 non-reuse verified by enrolling Node E.
  MEMBER_E_NS="$RUN_TAG-member-e"
  AGENT_E_DIR="$OUTPUT_DIR/agent-e"
  SOCK_E="$AGENT_E_DIR/agent.sock"
  CFG_E="$AGENT_E_DIR/agent.json"
  KEY_E_FILE="$FIXTURE_DIR/k_e.key"
  IF_ME="zhlab-e3-$SHORT_ID"
  IF_SVC_E="zhlab-s4-$SHORT_ID"

  mkdir -m 700 -p -- "$AGENT_E_DIR"
  new_namespace "$MEMBER_E_NS"
  new_veth_pair "$IF_ME" "$IF_SVC_E" "$MEMBER_E_NS" "$SVC_NS"
  lab_ns_exec "$MEMBER_E_NS" ip addr add 198.18.13.2/24 dev "$IF_ME"
  lab_ns_exec "$MEMBER_E_NS" ip route add default via 198.18.13.1 dev "$IF_ME"
  lab_ns_exec "$SVC_NS" ip addr add 198.18.13.1/24 dev "$IF_SVC_E"

  issue_preauth_key net1 "$KEY_E_FILE" "node-e"
  write_agent_config "$CFG_E" "$AGENT_E_DIR/state" 51820 zhlab-wge

  lab_ns_spawn "$MEMBER_E_NS" "$BIN_DIR/zedhubd" --config "$CFG_E" --socket "$SOCK_E" \
    > "$OUTPUT_DIR/zedhubd-e.log" 2>&1 &
  DAEMON_E_PID=$!
  OWNED_PIDS+=("$DAEMON_E_PID")
  wait_for_socket "$SOCK_E" "$DAEMON_E_PID" "member-e" "$OUTPUT_DIR/zedhubd-e.log"

  # AB-21: scan before saving, so rejected output never becomes an artifact.
  local up_e_json
  up_e_json=$(lab_ns_exec "$MEMBER_E_NS" "$BIN_DIR/zedhub" up \
    --socket "$SOCK_E" --controller "$CTRL_URL" --network "$NETWORK_ID" --preauth-key-file "$KEY_E_FILE" --json)
  p115_safe_output "$up_e_json" "$KEY_E_FILE" "$OUTPUT_DIR/s5-up-e.json"
  grep -Fq '"state":"connected"' "$OUTPUT_DIR/s5-up-e.json" || lab_die "S5 zedhub up E did not report connected state"

  lab_ns_exec "$MEMBER_E_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_E" --json > "$OUTPUT_DIR/s5-status-e.json"
  NODE_E_ID=$(extract_node_id "$(< "$OUTPUT_DIR/s5-status-e.json")")
  [[ "$NODE_E_ID" != "$NODE_A_ID" && "$NODE_E_ID" != "$NODE_B_ID" && "$NODE_E_ID" != "$NODE_C_ID" ]] || \
    lab_die "S5 Node E did not receive a distinct node ID"

  node_e_info=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$NODE_E_ID" --db "$CTRL_DB_PATH" --network net1)
  printf '%s\n' "$node_e_info" > "$OUTPUT_DIR/s5-node-e-get.log"
  node_e_v4=$(extract_kv_field "$node_e_info" "ipv4")
  node_e_v6=$(extract_kv_field "$node_e_info" "ipv6")
  [[ "$node_e_v4" != "$node_b_v4" && "$node_e_v6" != "$node_b_v6" ]] || \
    lab_die "S5 ADR-031 violation: Node E reused removed Node B address ($node_e_v4 / $node_e_v6)"
  [[ "$node_e_v4" != "$node_a_v4" && "$node_e_v4" != "$node_c_v4" ]] || \
    lab_die "S5 Node E collided with existing IPv4 address ($node_e_v4)"
  [[ "$node_e_v6" != "$node_a_v6" && "$node_e_v6" != "$node_c_v6" ]] || \
    lab_die "S5 Node E collided with existing IPv6 address ($node_e_v6)"

  net_info_after=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin network get net1 --db "$CTRL_DB_PATH")
  printf '%s\n' "$net_info_after" > "$OUTPUT_DIR/s5-network-after.log"
  [[ $(extract_kv_field "$net_info_after" nodes_active) == 3 ]] || lab_die "S5 expected nodes_active=3 after Node E enrollment"
  [[ $(extract_kv_field "$net_info_after" nodes_removed) == 1 ]] || lab_die "S5 expected nodes_removed=1 after Node B removal"

  # Confirm Node E operates cleanly as a replacement peer with A before S8 teardown.
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node set-endpoint "$NODE_E_ID" \
    --db "$CTRL_DB_PATH" --network net1 --endpoint 198.18.13.2:51820 > "$OUTPUT_DIR/s5-set-endpoint-e.log"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_A_ID" --dest "$NODE_E_ID" > "$OUTPUT_DIR/s5-grant-a-to-e.log"
  s5_wait_connected_view "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s5-e-status-a.json" present "\"nodeID\":\"$NODE_E_ID\"" "S5 A sees E"
  s5_wait_connected_view "$MEMBER_E_NS" "$SOCK_E" "$OUTPUT_DIR/s5-e-status-e.json" present "\"nodeID\":\"$NODE_A_ID\"" "S5 E sees A"
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 2 "$NODE_E_ID" \
    > "$OUTPUT_DIR/s5-ping-a-to-e-v4.log"
  grep -Fq '2 probes transmitted, 2 replies matched' "$OUTPUT_DIR/s5-ping-a-to-e-v4.log" || \
    lab_die "S5 IPv4 ping A->E did not match 2/2 replies"

  # ADR-162: exercise --reset-identity on Node E before its final teardown.
  run_identity_reset

  s8_down_member "$MEMBER_E_NS" "$SOCK_E" zhlab-wge e s5
  stop_daemon_clean DAEMON_E_PID "$SOCK_E" "member-e"

  echo "overlay_s5_revocation=passed" >> "$OUTPUT_DIR/result.txt"
}
