#!/usr/bin/env bash
# P1-13 Scenario S6: controller restart with continuous A -> B ping,
# offline-lease continuity (ADR-045, AC-07), bounded reconnect backoff
# (ADR-046), history_epoch transition observation (ADR-030), and
# post-reconnect verification without permission widening.
# Sourced by test/lab/overlay/run.sh.

# Read ADR-089 v2 install.state committed metadata.
# Offsets from internal/agent/state/record.go:
#   [0:8]   magic ZHNMAP\0\0
#   [8:10]  format_version (0002)
#   [10]    pending (00|01)
#   [11]    has_committed (00|01)
#   [232:240] committed policy_revision (uint64 BE)
#   [240:248] committed history_epoch (uint64 BE)
#   [248:256] committed seq (uint64 BE)
s6_read_install_state_meta() {
  local state_file=$1 raw hdr meta
  [[ -f "$state_file" ]] || { lab_die "S6: missing install.state: $state_file"; return 1; }
  # ADR-089 atomically replaces this file. Read once so header and metadata
  # cannot come from different installations across two opens.
  raw=$(od -An -v -tx1 -N 256 "$state_file" | tr -d ' \n') || return 1
  hdr=${raw:0:24}
  [[ ${#hdr} -eq 24 ]] || { lab_die "S6: truncated install.state header in $state_file"; return 1; }
  [[ "${hdr:0:16}" == "5a484e4d41500000" ]] || { lab_die "S6: unexpected install.state magic in $state_file"; return 1; }
  [[ "${hdr:16:4}" == "0002" ]] || { lab_die "S6: unexpected install.state version (${hdr:16:4}) in $state_file"; return 1; }
  meta=${raw:464:48}
  [[ ${#meta} -eq 48 ]] || { lab_die "S6: truncated install.state committed metadata in $state_file"; return 1; }
  printf '%s %s %s %s %s\n' "${hdr:20:2}" "${hdr:22:2}" "${meta:0:16}" "${meta:16:16}" "${meta:32:16}"
}

s6_wait_for_committed_epoch() {
  local state_file=$1 forbidden_epoch=$2 label=$3 attempt line pending has_committed rev epoch seq
  for ((attempt=0; attempt<75; attempt++)); do
    line=$(s6_read_install_state_meta "$state_file") || return 1
    IFS=' ' read -r pending has_committed rev epoch seq <<<"$line"
    if [[ "$pending" == "00" && "$has_committed" == "01" && "$epoch" != "0000000000000000" ]]; then
      if [[ -z "$forbidden_epoch" || "$epoch" != "$forbidden_epoch" ]]; then
        printf '%s %s %s\n' "$rev" "$epoch" "$seq"
        return 0
      fi
    fi
    sleep 0.2
  done
  lab_die "$label: timed out waiting for committed history_epoch (last: pending=$pending has_committed=$has_committed epoch=$epoch)"
}

# After its snapshot (seq 1) a node gets a delta when a peer publishes addresses, so
# seq has to equal the applies since the last authentication (ADR-030, ADR-180).
s6_wait_for_seq_from_one() {
  local state_file=$1 log_path=$2 label=$3 attempt line pending has_committed rev epoch seq applies
  for ((attempt=0; attempt<75; attempt++)); do
    line=$(s6_read_install_state_meta "$state_file") || return 1
    IFS=' ' read -r pending has_committed rev epoch seq <<<"$line"
    applies=$(awk '/state=authenticating/ {n=0} /event=apply outcome=success/ {n++} END {print n+0}' "$log_path")
    if [[ "$pending" == "00" && "$has_committed" == "01" ]] && (( applies > 0 && 16#$seq == applies )); then
      return 0
    fi
    sleep 0.2
  done
  lab_die "$label: seq $seq does not match $applies applies since the reconnect"
}

s6_wait_for_status_needles() {
  local ns=$1 sock_path=$2 out_file=$3 max_attempts=$4 label=$5
  shift 5
  local attempt rc status_json needle ok deadline=$((SECONDS + max_attempts / 5))
  for ((attempt=0; attempt<max_attempts && SECONDS<deadline; attempt++)); do
    assert_daemon_alive "$ns" "$label"
    set +e
    status_json=$(lab_ns_exec "$ns" "$BIN_DIR/zedhub" status --socket "$sock_path" --timeout 2s --json 2>&1)
    rc=$?
    set -e
    printf '%s\n' "$status_json" > "$out_file"
    if [[ $rc -eq 0 ]]; then
      ok=1
      for needle in "$@"; do
        if ! grep -Fq "$needle" "$out_file"; then
          ok=0
          break
        fi
      done
      if [[ $ok -eq 1 ]]; then
        return 0
      fi
    fi
    sleep 0.2
  done
  lab_die "$label: timed out waiting for status needles ($*)"
}

s6_set_ping_phase() {
  local phase_file=$1 phase=$2 tmp_file
  tmp_file="${phase_file}.tmp"
  printf '%s\n' "$phase" > "$tmp_file"
  mv -f -- "$tmp_file" "$phase_file"
}

s6_ping_worker() {
  local stop_file=$1 phase_file=$2 log_file=$3
  local seq=0 phase out rc tx rx rtt
  trap 'exit 143' TERM INT
  while [[ ! -e "$stop_file" ]]; do
    # $$ is the runner: a worker that outlives it must not keep probing.
    kill -0 "$$" 2>/dev/null || return 1
    seq=$((seq + 1))
    # No phase counter would include a probe without a known phase.
    phase=$(cat "$phase_file") || return 1
    [[ -n "$phase" ]] || return 1
    set +e
    out=$(lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" \
      --timeout 2s --ipv4 --count 1 --probe-timeout 500ms --json "$NODE_B_ID" 2>&1)
    rc=$?
    set -e
    tx=0
    rx=0
    rtt="0"
    if [[ $out =~ \"transmitted\":([0-9]+) ]]; then
      tx=${BASH_REMATCH[1]}
    fi
    if [[ $out =~ \"received\":([0-9]+) ]]; then
      rx=${BASH_REMATCH[1]}
    fi
    if [[ $out =~ \"rttAvgMs\":([0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?) ]]; then
      rtt=${BASH_REMATCH[1]}
    fi
    printf 'seq=%d phase=%s rc=%d transmitted=%d received=%d rtt_avg_ms=%s\n' \
      "$seq" "$phase" "$rc" "$tx" "$rx" "$rtt" >> "$log_file" || return 1
    if [[ -e "$stop_file" ]]; then
      break
    fi
    sleep 0.2
  done
}

s6_wait_for_phase_probes() {
  local log_file=$1 phase=$2 min_ok=$3 max_attempts=$4 label=$5
  local attempt ok_count
  for ((attempt=0; attempt<max_attempts; attempt++)); do
    assert_daemon_alive "$MEMBER_A_NS" "$label"
    assert_daemon_alive "$REACHABLE_B_NS" "$label"
    ok_count=$(awk -v p="phase=$phase" \
      '$2 == p && $3 == "rc=0" && $4 == "transmitted=1" && $5 == "received=1" {c++} END {print c+0}' \
      "$log_file" 2>/dev/null || printf '0\n')
    if (( ok_count >= min_ok )); then
      return 0
    fi
    sleep 0.2
  done
  lab_die "$label: timed out waiting for $min_ok successful probes in phase=$phase (got $ok_count)"
}

s6_stop_ping_worker() {
  local pid_var=$1 stop_file=$2 pid attempt rc=0
  pid=${!pid_var}
  if [[ -z "$pid" ]]; then
    return 0
  fi
  : > "$stop_file"
  # One probe takes at most 2 s; 10 s (initial value) covers the last one.
  for ((attempt=0; attempt<200; attempt++)); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.05
  done
  if ((attempt == 200)); then
    lab_die "S6 ping worker did not stop in time"
    return 1
  fi
  wait "$pid" 2>/dev/null || rc=$?
  drop_owned_pid "$pid"
  printf -v "$pid_var" ''
  [[ $rc -eq 0 ]] || { lab_die "S6 ping worker failed"; return 1; }
}

s6_wait_for_log_needle_after() {
  local ns=$1 log_path=$2 start_line=$3 needle=$4 max_attempts=$5 label=$6 attempt
  for ((attempt=0; attempt<max_attempts; attempt++)); do
    assert_daemon_alive "$ns" "$label"
    if [[ -f "$log_path" ]] && awk -v n="$start_line" -v pat="$needle" 'NR > n && index($0, pat) > 0 {found=1; exit} END {exit !found}' "$log_path"; then
      return 0
    fi
    sleep 0.2
  done
  lab_die "$label: timed out waiting for '$needle' after line $start_line in $log_path"
}

# An address of a peer can arrive as a delta after the snapshot, and each install
# closes the gate for a moment (ADR-055, ADR-180). Zero loss is only fair once no
# agent installs anymore: 3 s without a new apply, at most 30 s (initial values).
s6_wait_for_applies_to_settle() {
  local label=$1 attempt count last="" quiet=0
  shift
  for ((attempt=0; attempt<150; attempt++)); do
    count=$(awk '/event=apply outcome=success/ {n++} END {print n+0}' "$@") || return 1
    if [[ "$count" == "$last" ]]; then
      quiet=$((quiet + 1))
      (( quiet < 15 )) || return 0
    else
      quiet=0
      last=$count
    fi
    sleep 0.2
  done
  lab_die "$label: agents still install updates after 30 s"
}

# Prints "a b other" for a phase. A closed gate at A refuses the send, so nothing is
# transmitted; a sent probe without an answer met the closed gate at B.
s6_count_lost_by_agent() {
  awk -v p="phase=$2" '
    $2 != p || ($3 == "rc=0" && $4 == "transmitted=1" && $5 == "received=1") {next}
    $4 == "transmitted=0" && $5 == "received=0" {a++; next}
    $4 == "transmitted=1" && $5 == "received=0" {b++; next}
    {other++}
    END {print a+0, b+0, other+0}' "$1"
}

s6_count_applies_after() {
  awk -v n="$2" 'NR > n && /event=apply outcome=success/ {c++} END {print c+0}' "$1"
}

# ADR-231 (initial value): each install closes the gate for a moment, so an agent
# may lose one probe for each install that its log shows, and never more than two.
s6_assert_reconnect_loss() {
  local applies_a=$3 applies_b=$4 lost_a lost_b lost_other line
  line=$(s6_count_lost_by_agent "$1" reconnecting) || return 1
  IFS=' ' read -r lost_a lost_b lost_other <<<"$line"
  echo "reconnecting_lost_a=$lost_a reconnecting_lost_b=$lost_b reconnecting_lost_other=$lost_other reconnecting_applies_a=$applies_a reconnecting_applies_b=$applies_b" >> "$2"
  (( lost_a <= 2 && lost_a <= applies_a && lost_b <= 2 && lost_b <= applies_b && lost_other == 0 )) || \
    lab_die "S6 reconnecting ping lost $lost_a at A with $applies_a installs, $lost_b at B with $applies_b installs, $lost_other unexplained (ADR-231 budget: one for each install, at most 2 at each agent)"
}

s6_assert_log_slice() {
  local log_path=$1 start_line=$2 label=$3
  local slice
  slice=$(awk -v n="$start_line" 'NR > n {print}' "$log_path")
  printf '%s\n' "$slice" > "$OUTPUT_DIR/s6-events-${label}.log"
  grep -Fq 'state=backoff' <<<"$slice" || lab_die "S6 $label: missing state=backoff event across controller restart"
  grep -Fq 'state=authenticating' <<<"$slice" || lab_die "S6 $label: missing state=authenticating event on reconnect"
  grep -Fq 'state=connected' <<<"$slice" || lab_die "S6 $label: missing state=connected event after reconnect"
  grep -Eq 'event=apply outcome=success([[:space:]]|$)' <<<"$slice" || lab_die "S6 $label: missing successful apply after reconnect"
  if ! lab_grep_absent -E 'reason=(conflicting_duplicate|policy_integrity|sequence|lease_expired|isolation_failed)' <<<"$slice"; then
    lab_die "S6 $label: unexpected integrity or expiry error during controller restart (see $OUTPUT_DIR/s6-events-${label}.log)"
  fi
  # ADR-029 permits the installation barrier; errors/unknown containment do not.
  if ! lab_grep_absent -E 'event=apply outcome=failure|event=gate state=unknown|event=gate state=closed reason=(apply_failed|integrity|lease_expired|lease_check_failed|down)' <<<"$slice"; then
    lab_die "S6 $label: failed apply or unexpected gate closure during controller restart"
  fi
}

run_s6_controller_restart() {
  lab_require_commands od tr

  local state_a="$AGENT_A_DIR/state/install.state"
  local state_b="$AGENT_B_DIR/state/install.state"
  local state_c="$AGENT_C_DIR/state/install.state"
  local meta_a_before meta_b_before meta_c_before meta_a_after meta_b_after meta_c_after
  local rev_a_before epoch_a_before seq_a_before
  local rev_b_before epoch_b_before seq_b_before
  local rev_c_before epoch_c_before seq_c_before
  local rev_a_after epoch_a_after seq_a_after
  local rev_b_after epoch_b_after seq_b_after
  local rev_c_after epoch_c_after seq_c_after
  local a_log_lines b_log_lines ready_before ready_after rc
  local ping_log="$OUTPUT_DIR/s6-continuous-ping.log"
  local ping_phase="$OUTPUT_DIR/s6-ping-phase.txt"
  local ping_stop="$OUTPUT_DIR/s6-ping.stop"
  local s6_ping_pid=""
  local applies_a applies_b
  local pre_total pre_ok down_total down_ok reconn_total reconn_ok reconn_lost post_total post_ok

  # Precondition check: A <-> B must be active and connected before stopping controller.
  s6_wait_for_status_needles "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s6-pre-status-a.json" 75 \
    "S6 precondition A" '"state":"connected"' '"controllerConnected":true' '"gateOpen":true' "\"nodeID\":\"$NODE_B_ID\""
  s6_wait_for_status_needles "$REACHABLE_B_NS" "$SOCK_B" "$OUTPUT_DIR/s6-pre-status-b.json" 75 \
    "S6 precondition B" '"state":"connected"' '"controllerConnected":true' '"gateOpen":true' "\"nodeID\":\"$NODE_A_ID\""

  meta_a_before=$(s6_wait_for_committed_epoch "$state_a" "" "S6 A pre-restart install.state")
  meta_b_before=$(s6_wait_for_committed_epoch "$state_b" "" "S6 B pre-restart install.state")
  meta_c_before=$(s6_wait_for_committed_epoch "$state_c" "" "S6 C pre-restart install.state")
  IFS=' ' read -r rev_a_before epoch_a_before seq_a_before <<<"$meta_a_before"
  IFS=' ' read -r rev_b_before epoch_b_before seq_b_before <<<"$meta_b_before"
  IFS=' ' read -r rev_c_before epoch_c_before seq_c_before <<<"$meta_c_before"
  # ADR-114: only the high 32-bit serve base is shared by subscribers.
  [[ "${epoch_a_before:0:8}" == "${epoch_b_before:0:8}" && "${epoch_a_before:0:8}" == "${epoch_c_before:0:8}" &&
     "$epoch_a_before" != "$epoch_b_before" && "$epoch_a_before" != "$epoch_c_before" && "$epoch_b_before" != "$epoch_c_before" &&
     "${epoch_a_before:0:8}" != "00000000" && "${epoch_a_before:8:8}" != "00000000" && "${epoch_b_before:8:8}" != "00000000" && "${epoch_c_before:8:8}" != "00000000" ]] || \
    lab_die "S6 pre-restart epochs do not have one nonzero base and distinct nonzero subscription counters"

  {
    echo "pre_a_rev=$rev_a_before pre_a_epoch=$epoch_a_before pre_a_seq=$seq_a_before"
    echo "pre_b_rev=$rev_b_before pre_b_epoch=$epoch_b_before pre_b_seq=$seq_b_before"
    echo "pre_c_rev=$rev_c_before pre_c_epoch=$epoch_c_before pre_c_seq=$seq_c_before"
  } > "$OUTPUT_DIR/s6-state-before.txt"

  a_log_lines=$(awk 'END{print NR}' "$OUTPUT_DIR/zedhubd-a.log")
  b_log_lines=$(awk 'END{print NR}' "$OUTPUT_DIR/zedhubd-b.log")
  ready_before=$(lab_count_matches 'zedhub-controller listening on' "$OUTPUT_DIR/controller-serve.log")

  rm -f -- "$ping_stop" "$ping_log"
  : > "$ping_log"
  s6_set_ping_phase "$ping_phase" "pre_restart"
  s6_ping_worker "$ping_stop" "$ping_phase" "$ping_log" &
  s6_ping_pid=$!
  OWNED_PIDS+=("$s6_ping_pid")

  s6_wait_for_phase_probes "$ping_log" "pre_restart" 3 75 "S6 pre_restart ping"

  # Stop controller: established WireGuard tunnels must remain open on the last netmap (AC-07, ADR-045).
  s6_set_ping_phase "$ping_phase" "controller_down"
  stop_controller

  s6_wait_for_status_needles "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s6-offline-status-a.json" 75 \
    "S6 A offline-lease" '"state":"offline-lease"' '"controllerConnected":false' '"gateOpen":true' "\"nodeID\":\"$NODE_B_ID\""
  s6_wait_for_status_needles "$REACHABLE_B_NS" "$SOCK_B" "$OUTPUT_DIR/s6-offline-status-b.json" 75 \
    "S6 B offline-lease" '"state":"offline-lease"' '"controllerConnected":false' '"gateOpen":true' "\"nodeID\":\"$NODE_A_ID\""
  s6_wait_for_status_needles "$MEMBER_C_NS" "$SOCK_C" "$OUTPUT_DIR/s6-offline-status-c.json" 75 \
    "S6 C offline-lease" '"state":"offline-lease"' '"controllerConnected":false' '"gateOpen":true' '"peers":[]'

  s6_wait_for_phase_probes "$ping_log" "controller_down" 3 75 "S6 controller_down ping"

  # Restart controller: agents reconnect under ADR-046 full-jitter backoff (<= 60s),
  # authenticate with fresh P1-07 challenges, and reconcile a fresh NetmapSnapshot
  # carrying a new history_epoch (ADR-030).
  s6_set_ping_phase "$ping_phase" "reconnecting"
  start_controller
  ready_after=$(lab_count_matches 'zedhub-controller listening on' "$OUTPUT_DIR/controller-serve.log")
  (( ready_after > ready_before )) || lab_die "S6 controller restart did not log a new ready line"

  # Allow up to 90s for ADR-046 1s-60s full-jitter backoff + 15s handshake + apply.
  s6_wait_for_status_needles "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s6-reconnect-status-a.json" 450 \
    "S6 A reconnect" '"state":"connected"' '"controllerConnected":true' '"gateOpen":true' "\"nodeID\":\"$NODE_B_ID\""
  s6_wait_for_status_needles "$REACHABLE_B_NS" "$SOCK_B" "$OUTPUT_DIR/s6-reconnect-status-b.json" 450 \
    "S6 B reconnect" '"state":"connected"' '"controllerConnected":true' '"gateOpen":true' "\"nodeID\":\"$NODE_A_ID\""
  s6_wait_for_status_needles "$MEMBER_C_NS" "$SOCK_C" "$OUTPUT_DIR/s6-reconnect-status-c.json" 450 \
    "S6 C reconnect" '"state":"connected"' '"controllerConnected":true' '"gateOpen":true' '"peers":[]'

  meta_a_after=$(s6_wait_for_committed_epoch "$state_a" "$epoch_a_before" "S6 A post-restart install.state")
  meta_b_after=$(s6_wait_for_committed_epoch "$state_b" "$epoch_b_before" "S6 B post-restart install.state")
  meta_c_after=$(s6_wait_for_committed_epoch "$state_c" "$epoch_c_before" "S6 C post-restart install.state")
  IFS=' ' read -r rev_a_after epoch_a_after seq_a_after <<<"$meta_a_after"
  IFS=' ' read -r rev_b_after epoch_b_after seq_b_after <<<"$meta_b_after"
  IFS=' ' read -r rev_c_after epoch_c_after seq_c_after <<<"$meta_c_after"

  {
    echo "post_a_rev=$rev_a_after post_a_epoch=$epoch_a_after post_a_seq=$seq_a_after"
    echo "post_b_rev=$rev_b_after post_b_epoch=$epoch_b_after post_b_seq=$seq_b_after"
    echo "post_c_rev=$rev_c_after post_c_epoch=$epoch_c_after post_c_seq=$seq_c_after"
  } > "$OUTPUT_DIR/s6-state-after.txt"

  [[ "${epoch_a_after:0:8}" > "${epoch_a_before:0:8}" && "${epoch_b_after:0:8}" > "${epoch_b_before:0:8}" && "${epoch_c_after:0:8}" > "${epoch_c_before:0:8}" ]] || \
    lab_die "S6 durable serve base did not increase across controller restart"
  [[ "${epoch_a_after:0:8}" == "${epoch_b_after:0:8}" && "${epoch_a_after:0:8}" == "${epoch_c_after:0:8}" &&
     "$epoch_a_after" != "$epoch_b_after" && "$epoch_a_after" != "$epoch_c_after" && "$epoch_b_after" != "$epoch_c_after" &&
     "${epoch_a_after:8:8}" != "00000000" && "${epoch_b_after:8:8}" != "00000000" && "${epoch_c_after:8:8}" != "00000000" ]] || \
    lab_die "S6 post-restart epochs do not have one base and distinct nonzero subscription counters"
  s6_wait_for_seq_from_one "$state_a" "$OUTPUT_DIR/zedhubd-a.log" "S6 A post-restart seq"
  s6_wait_for_seq_from_one "$state_b" "$OUTPUT_DIR/zedhubd-b.log" "S6 B post-restart seq"
  s6_wait_for_seq_from_one "$state_c" "$OUTPUT_DIR/zedhubd-c.log" "S6 C post-restart seq"
  # A node that was not party to an earlier grant change may hold an older revision
  # until the fresh snapshot; require no regression and one common revision after
  # the restart (ADR-030, ADR-067).
  if [[ "$rev_a_after" != "$rev_b_after" || "$rev_a_after" != "$rev_c_after" ]] ||
     [[ "$rev_a_after" < "$rev_a_before" || "$rev_b_after" < "$rev_b_before" || "$rev_c_after" < "$rev_c_before" ]]; then
    lab_die "S6 policy_revision regressed or differs across nodes after restart (A: $rev_a_before->$rev_a_after B: $rev_b_before->$rev_b_after C: $rev_c_before->$rev_c_after)"
  fi

  # control.Client sets StateConnected before HandleNetmap finishes Step 5 OpenGate,
  # so wait for apply completion in both logs before capturing final reconnect status
  # or ending the reconnecting phase.
  s6_wait_for_log_needle_after "$MEMBER_A_NS" "$OUTPUT_DIR/zedhubd-a.log" "$a_log_lines" "event=apply outcome=success" 75 "S6 A post-restart apply"
  s6_wait_for_log_needle_after "$REACHABLE_B_NS" "$OUTPUT_DIR/zedhubd-b.log" "$b_log_lines" "event=apply outcome=success" 75 "S6 B post-restart apply"
  s6_wait_for_status_needles "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s6-reconnect-status-a.json" 75 \
    "S6 A post-apply reconnect" '"state":"connected"' '"controllerConnected":true' '"gateOpen":true' "\"nodeID\":\"$NODE_B_ID\""
  s6_wait_for_status_needles "$REACHABLE_B_NS" "$SOCK_B" "$OUTPUT_DIR/s6-reconnect-status-b.json" 75 \
    "S6 B post-apply reconnect" '"state":"connected"' '"controllerConnected":true' '"gateOpen":true' "\"nodeID\":\"$NODE_A_ID\""

  s6_wait_for_phase_probes "$ping_log" "reconnecting" 1 75 "S6 reconnecting ping"
  s6_wait_for_applies_to_settle "S6 post-restart updates" "$OUTPUT_DIR/zedhubd-a.log" "$OUTPUT_DIR/zedhubd-b.log"
  applies_a=$(s6_count_applies_after "$OUTPUT_DIR/zedhubd-a.log" "$a_log_lines")
  applies_b=$(s6_count_applies_after "$OUTPUT_DIR/zedhubd-b.log" "$b_log_lines")
  s6_set_ping_phase "$ping_phase" "post_restart"
  s6_wait_for_phase_probes "$ping_log" "post_restart" 4 75 "S6 post_restart ping"
  s6_stop_ping_worker s6_ping_pid "$ping_stop"

  pre_total=$(awk '$2=="phase=pre_restart" {c++} END {print c+0}' "$ping_log")
  pre_ok=$(awk '$2=="phase=pre_restart" && $3=="rc=0" && $4=="transmitted=1" && $5=="received=1" {c++} END {print c+0}' "$ping_log")
  down_total=$(awk '$2=="phase=controller_down" {c++} END {print c+0}' "$ping_log")
  down_ok=$(awk '$2=="phase=controller_down" && $3=="rc=0" && $4=="transmitted=1" && $5=="received=1" {c++} END {print c+0}' "$ping_log")
  reconn_total=$(awk '$2=="phase=reconnecting" {c++} END {print c+0}' "$ping_log")
  reconn_ok=$(awk '$2=="phase=reconnecting" && $3=="rc=0" && $4=="transmitted=1" && $5=="received=1" {c++} END {print c+0}' "$ping_log")
  reconn_lost=$((reconn_total - reconn_ok))
  post_total=$(awk '$2=="phase=post_restart" {c++} END {print c+0}' "$ping_log")
  post_ok=$(awk '$2=="phase=post_restart" && $3=="rc=0" && $4=="transmitted=1" && $5=="received=1" {c++} END {print c+0}' "$ping_log")

  {
    echo "# Observed S6 continuous ping measurements (not performance SLAs per Hard rule 14 / PG-05)"
    echo "pre_restart_total=$pre_total pre_restart_ok=$pre_ok"
    echo "controller_down_total=$down_total controller_down_ok=$down_ok"
    echo "reconnecting_total=$reconn_total reconnecting_ok=$reconn_ok reconnecting_lost=$reconn_lost"
    echo "post_restart_total=$post_total post_restart_ok=$post_ok"
  } > "$OUTPUT_DIR/s6-ping-summary.txt"

  (( pre_total >= 3 && pre_ok == pre_total )) || \
    lab_die "S6 pre_restart ping loss observed ($pre_ok/$pre_total)"
  (( down_total >= 3 && down_ok == down_total )) || \
    lab_die "S6 controller_down ping loss observed during offline lease ($down_ok/$down_total, AC-07)"
  s6_assert_reconnect_loss "$ping_log" "$OUTPUT_DIR/s6-ping-summary.txt" "$applies_a" "$applies_b"
  (( post_total >= 4 && post_ok == post_total )) || \
    lab_die "S6 post_restart ping loss observed ($post_ok/$post_total)"

  # Verify direct IPv4 and IPv6 traffic, minimal visibility, and narrow routes after reconcile.
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 4 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s6-post-ping-v4.log"
  grep -Fq '4 probes transmitted, 4 replies matched' "$OUTPUT_DIR/s6-post-ping-v4.log" || \
    lab_die "S6 post-restart IPv4 ping A->B did not match 4/4 replies"
  grep -Fq 'via direct WireGuard' "$OUTPUT_DIR/s6-post-ping-v4.log" || \
    lab_die "S6 post-restart IPv4 ping A->B did not report direct WireGuard"

  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv6 --count 4 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s6-post-ping-v6.log"
  grep -Fq '4 probes transmitted, 4 replies matched' "$OUTPUT_DIR/s6-post-ping-v6.log" || \
    lab_die "S6 post-restart IPv6 ping A->B did not match 4/4 replies"

  # AC-07: controller restart must not widen permissions or leak Node C.
  set +e
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_B" --ipv4 --count 1 "$NODE_A_ID" \
    > "$OUTPUT_DIR/s6-post-reverse-ping-b-to-a.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 6 ]] || lab_die "S6 reverse ping B->A unexpectedly succeeded or failed with $rc (want 6, AC-07)"
  lab_grep_absent -F "$NODE_C_ID" "$OUTPUT_DIR/s6-reconnect-status-a.json" || lab_die "S6 A leaked Node C after restart (AB-12)"
  lab_grep_absent -F "$NODE_C_ID" "$OUTPUT_DIR/s6-reconnect-status-b.json" || lab_die "S6 B leaked Node C after restart (AB-12)"

  tunnel_routes "$MEMBER_A_NS" zhlab-wga > "$OUTPUT_DIR/s6-post-routes-a.txt"
  awk '!/^fe80::\/64 / && ($1 == "default" || $1 ~ /\//) {bad=1} END {exit bad}' "$OUTPUT_DIR/s6-post-routes-a.txt" || \
    lab_die "S6 Node A installed wide route after restart (Hard rule 6)"
  lab_ns_exec "$MEMBER_A_NS" nft list table inet zedhub_filter > "$OUTPUT_DIR/s6-post-nft-a.txt"

  tunnel_routes "$REACHABLE_B_NS" zhlab-wgb > "$OUTPUT_DIR/s6-post-routes-b.txt"
  awk '!/^fe80::\/64 / && ($1 == "default" || $1 ~ /\//) {bad=1} END {exit bad}' "$OUTPUT_DIR/s6-post-routes-b.txt" || \
    lab_die "S6 Node B installed wide route after restart (Hard rule 6)"
  lab_ns_exec "$REACHABLE_B_NS" nft list table inet zedhub_filter > "$OUTPUT_DIR/s6-post-nft-b.txt"

  probe_controller_surfaces "$MEMBER_A_NS" "s6-member-a"
  probe_controller_surfaces "$REACHABLE_B_NS" "s6-reachable-b"

  s6_assert_log_slice "$OUTPUT_DIR/zedhubd-a.log" "$a_log_lines" "a"
  s6_assert_log_slice "$OUTPUT_DIR/zedhubd-b.log" "$b_log_lines" "b"

  echo "overlay_s6_controller_restart=passed" >> "$OUTPUT_DIR/result.txt"
}
