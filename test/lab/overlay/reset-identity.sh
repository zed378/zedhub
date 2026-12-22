#!/usr/bin/env bash
# ADR-162 / PG-48: overlay lab scenario for zedhubd --reset-identity.
# Sourced by test/lab/overlay/run.sh and called from s5.sh while Node E is
# connected, immediately before the final teardown of Node E.

reset_socket_id() {
  python3 -c 'import os, sys
try:
    st = os.lstat(sys.argv[1])
except FileNotFoundError:
    sys.exit(0)
print("%d:%d" % (st.st_dev, st.st_ino))' "$1"
}

# localapi unlinks a stale root-owned socket before binding a new one (ADR-059).
# Wait until either the socket inode changes or status connects cleanly, so a
# stale socket left by a SIGKILLed daemon cannot satisfy readiness.
reset_wait_for_socket() {
  local ns=$1 sock_path=$2 var_name=$3 stale_sock_id=$4 label=$5 log_path=$6
  local pid=${!var_name} attempt rc cur_sock_id="" deadline=$((SECONDS + 15))
  for ((attempt=0; attempt<200 && SECONDS<deadline; attempt++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      rc=0
      wait "$pid" 2>/dev/null || rc=$?
      drop_owned_pid "$pid"
      printf -v "$var_name" ''
      lab_die "$label: zedhubd exited ($rc) before opening socket $sock_path (see $log_path)"
    fi
    if [[ -S "$sock_path" ]]; then
      cur_sock_id=$(reset_socket_id "$sock_path")
      if [[ -n "$cur_sock_id" && "$cur_sock_id" != "$stale_sock_id" ]]; then
        return 0
      fi
      # Also handle the rare case where the filesystem reuses the unlinked inode.
      if lab_ns_exec "$ns" timeout 2s "$BIN_DIR/zedhub" status --socket "$sock_path" --timeout 1s --json >/dev/null 2>&1; then
        return 0
      fi
    fi
    sleep 0.05
  done
  lab_die "$label: zedhubd socket readiness timed out: $sock_path (see $log_path)"
}

reset_sha256_value() {
  local sum
  sum=$(sha256sum "$1")
  printf '%s\n' "${sum%% *}"
}

run_identity_reset() {
  lab_require_commands timeout sha256sum awk grep python3

  local state_dir="$AGENT_E_DIR/state"
  local old_node_id="$NODE_E_ID"
  local old_info old_v4 old_v6
  local h_identity_before h_machine_before h_node_before h_disco_before
  local h_identity_after h_machine_after h_node_after h_disco_after
  local state_entries_before state_entries_after
  local e_log_lines rc old_pid attempt stale_sock_id=""
  local marker_log="$OUTPUT_DIR/reset-identity-pending-daemon.log"
  local new_key_file="$FIXTURE_DIR/k_e_reset.key"
  local up_out new_node_id new_info new_v4 new_v6 f
  local -a tracked_files=(
    identity.json
    enrollment-pending.json
    install.state
    install-state.hmac.key
    machine.key
    node.key
    disco.key
    identity-reset.pending
  )

  assert_daemon_alive "$MEMBER_E_NS" "reset-identity precondition E"
  [[ -n "$old_node_id" ]] || lab_die "reset-identity: NODE_E_ID is empty"

  old_info=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$old_node_id" --db "$CTRL_DB_PATH" --network net1)
  old_v4=$(extract_kv_field "$old_info" "ipv4")
  old_v6=$(extract_kv_field "$old_info" "ipv6")

  # Keep hashes strictly in shell variables; never write key bytes or hashes to OUTPUT_DIR (AB-21).
  h_identity_before=$(reset_sha256_value "$state_dir/identity.json")
  h_machine_before=$(reset_sha256_value "$state_dir/machine.key")
  h_node_before=$(reset_sha256_value "$state_dir/node.key")
  h_disco_before=$(reset_sha256_value "$state_dir/disco.key")

  # (a) Reset must refuse while the daemon holds agent.lock (ADR-111, ADR-162).
  rc=0
  lab_ns_exec "$MEMBER_E_NS" timeout 20s "$BIN_DIR/zedhubd" --reset-identity --config "$CFG_E" \
    > "$OUTPUT_DIR/reset-identity-while-running.log" 2>&1 || rc=$?
  [[ $rc -eq 1 ]] || lab_die "reset-identity: expected exit 1 while daemon running, got $rc"
  assert_daemon_alive "$MEMBER_E_NS" "reset-identity daemon alive after refusal"

  h_identity_after=$(reset_sha256_value "$state_dir/identity.json")
  h_machine_after=$(reset_sha256_value "$state_dir/machine.key")
  h_node_after=$(reset_sha256_value "$state_dir/node.key")
  h_disco_after=$(reset_sha256_value "$state_dir/disco.key")
  [[ "$h_identity_after" == "$h_identity_before" ]] || lab_die "reset-identity: identity.json changed while daemon running"
  [[ "$h_machine_after" == "$h_machine_before" ]] || lab_die "reset-identity: machine.key changed while daemon running"
  [[ "$h_node_after" == "$h_node_before" ]] || lab_die "reset-identity: node.key changed while daemon running"
  [[ "$h_disco_after" == "$h_disco_before" ]] || lab_die "reset-identity: disco.key changed while daemon running"

  # (b) & (d) Remove Node E on the controller and prove the removed identity is refused.
  e_log_lines=$(awk 'END{print NR}' "$OUTPUT_DIR/zedhubd-e.log")
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node remove "$old_node_id" \
    --db "$CTRL_DB_PATH" --network net1 > "$OUTPUT_DIR/reset-identity-node-remove-e.log"
  grep -Fq 'state=removed' "$OUTPUT_DIR/reset-identity-node-remove-e.log" || \
    lab_die "reset-identity: admin node remove E did not report state=removed"
  wait_for_log_after_line "$MEMBER_E_NS" "$OUTPUT_DIR/zedhubd-e.log" "$e_log_lines" \
    'event=control_attempt outcome=failure reason=auth_failed' "reset-identity E auth_failed after remove"

  # (c) Crash only Node E's daemon with SIGKILL to leave stale host state (ADR-162).
  old_pid=$DAEMON_E_PID
  [[ -n "$old_pid" ]] || lab_die "reset-identity: DAEMON_E_PID is empty before SIGKILL"
  kill -KILL "$old_pid" 2>/dev/null || lab_die "reset-identity: failed to send SIGKILL to E daemon (pid=$old_pid)"
  for ((attempt=0; attempt<200; attempt++)); do
    if ! kill -0 "$old_pid" 2>/dev/null; then
      break
    fi
    sleep 0.05
  done
  if kill -0 "$old_pid" 2>/dev/null; then
    lab_die "reset-identity: E daemon (pid=$old_pid) did not exit after SIGKILL"
  fi
  rc=0
  wait "$old_pid" 2>/dev/null || rc=$?
  drop_owned_pid "$old_pid"
  DAEMON_E_PID=
  [[ $rc -eq 137 ]] || lab_die "reset-identity: expected SIGKILL exit 137 for E daemon, got $rc"

  if [[ -S "$SOCK_E" ]]; then
    stale_sock_id=$(reset_socket_id "$SOCK_E")
  fi

  # (e) Daemon must fail closed when identity-reset.pending exists (ADR-162).
  [[ ! -e "$state_dir/identity-reset.pending" && ! -L "$state_dir/identity-reset.pending" ]] || \
    lab_die "reset-identity: identity-reset.pending unexpectedly existed before step (e)"
  (umask 0077; : > "$state_dir/identity-reset.pending")
  chmod 0600 "$state_dir/identity-reset.pending"
  state_entries_before=$(python3 -c 'import os, sys; print("\n".join(sorted(os.listdir(sys.argv[1]))))' "$state_dir")

  rc=0
  lab_ns_exec "$MEMBER_E_NS" timeout --kill-after=2s 20s "$BIN_DIR/zedhubd" --config "$CFG_E" --socket "$SOCK_E" \
    > "$marker_log" 2>&1 || rc=$?
  [[ $rc -eq 1 ]] || lab_die "reset-identity: daemon with pending marker expected exit 1, got $rc"
  grep -Fq 'identity reset incomplete' "$marker_log" || \
    lab_die "reset-identity: daemon with pending marker did not report 'identity reset incomplete'"

  state_entries_after=$(python3 -c 'import os, sys; print("\n".join(sorted(os.listdir(sys.argv[1]))))' "$state_dir")
  [[ "$state_entries_after" == "$state_entries_before" ]] || \
    lab_die "reset-identity: daemon with pending marker changed state directory entries"

  h_identity_after=$(reset_sha256_value "$state_dir/identity.json")
  h_machine_after=$(reset_sha256_value "$state_dir/machine.key")
  h_node_after=$(reset_sha256_value "$state_dir/node.key")
  h_disco_after=$(reset_sha256_value "$state_dir/disco.key")
  [[ "$h_identity_after" == "$h_identity_before" ]] || lab_die "reset-identity: identity.json changed during pending-marker refusal"
  [[ "$h_machine_after" == "$h_machine_before" ]] || lab_die "reset-identity: machine.key changed during pending-marker refusal"
  [[ "$h_node_after" == "$h_node_before" ]] || lab_die "reset-identity: node.key changed during pending-marker refusal"
  [[ "$h_disco_after" == "$h_disco_before" ]] || lab_die "reset-identity: disco.key changed during pending-marker refusal"

  # (f) Repeat/run the reset now that the daemon is stopped; all identity files must be gone.
  rc=0
  lab_ns_exec "$MEMBER_E_NS" timeout 20s "$BIN_DIR/zedhubd" --reset-identity --config "$CFG_E" \
    > "$OUTPUT_DIR/reset-identity-run.log" 2>&1 || rc=$?
  [[ $rc -eq 0 ]] || lab_die "reset-identity: expected exit 0 after stopping daemon, got $rc"

  for f in "${tracked_files[@]}"; do
    [[ ! -e "$state_dir/$f" && ! -L "$state_dir/$f" ]] || \
      lab_die "reset-identity: $f remained after reset"
  done

  # (g) Start the daemon again (stale socket may still exist), re-enroll with a new key,
  # and confirm a new node ID and new overlay addresses (ADR-031, ADR-162).
  lab_ns_spawn "$MEMBER_E_NS" "$BIN_DIR/zedhubd" --config "$CFG_E" --socket "$SOCK_E" \
    >> "$OUTPUT_DIR/zedhubd-e.log" 2>&1 &
  DAEMON_E_PID=$!
  OWNED_PIDS+=("$DAEMON_E_PID")
  reset_wait_for_socket "$MEMBER_E_NS" "$SOCK_E" DAEMON_E_PID "$stale_sock_id" "reset-identity member-e" "$OUTPUT_DIR/zedhubd-e.log"

  issue_preauth_key net1 "$new_key_file" "node-e-reset"
  # AB-21: scan before saving, so rejected output never becomes an artifact.
  rc=0
  up_out=$(lab_ns_exec "$MEMBER_E_NS" timeout 65s "$BIN_DIR/zedhub" up \
    --socket "$SOCK_E" --network "$NETWORK_ID" --preauth-key-file "$new_key_file" \
    --timeout 60s --json 2>&1) || rc=$?
  p115_safe_output "$up_out" "$new_key_file" "$OUTPUT_DIR/reset-identity-up-e.json"
  [[ $rc -eq 0 ]] || lab_die "reset-identity: zedhub up E after reset exited $rc"
  grep -Fq '"state":"connected"' "$OUTPUT_DIR/reset-identity-up-e.json" || \
    lab_die "reset-identity: zedhub up E after reset did not report connected state"

  lab_ns_exec "$MEMBER_E_NS" timeout 10s "$BIN_DIR/zedhub" status --socket "$SOCK_E" --json \
    > "$OUTPUT_DIR/reset-identity-status-e.json"
  new_node_id=$(extract_node_id "$(< "$OUTPUT_DIR/reset-identity-status-e.json")")
  [[ "$new_node_id" != "$old_node_id" ]] || \
    lab_die "reset-identity: re-enrolled Node E reused old node ID"
  [[ "$new_node_id" != "$NODE_A_ID" && "$new_node_id" != "$NODE_B_ID" && "$new_node_id" != "$NODE_C_ID" ]] || \
    lab_die "reset-identity: re-enrolled Node E collided with another node ID"

  new_info=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node get "$new_node_id" --db "$CTRL_DB_PATH" --network net1)
  printf '%s\n' "$new_info" > "$OUTPUT_DIR/reset-identity-node-e-get.log"
  new_v4=$(extract_kv_field "$new_info" "ipv4")
  new_v6=$(extract_kv_field "$new_info" "ipv6")
  [[ "$new_v4" != "$old_v4" && "$new_v6" != "$old_v6" ]] || \
    lab_die "reset-identity: ADR-031 violation: re-enrolled Node E reused old address ($old_v4/$old_v6 -> $new_v4/$new_v6)"

  NODE_E_ID="$new_node_id"

  # (h) Set endpoint, grant A -> E, and verify IPv4 ping A -> E matches 2/2 replies.
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin node set-endpoint "$NODE_E_ID" \
    --db "$CTRL_DB_PATH" --network net1 --endpoint 198.18.13.2:51820 > "$OUTPUT_DIR/reset-identity-set-endpoint-e.log"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_A_ID" --dest "$NODE_E_ID" > "$OUTPUT_DIR/reset-identity-grant-a-to-e.log"
  s5_wait_connected_view "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/reset-identity-status-a.json" present "\"nodeID\":\"$NODE_E_ID\"" "reset-identity A sees new E"
  s5_wait_connected_view "$MEMBER_E_NS" "$SOCK_E" "$OUTPUT_DIR/reset-identity-status-e-with-a.json" present "\"nodeID\":\"$NODE_A_ID\"" "reset-identity new E sees A"
  lab_ns_exec "$MEMBER_A_NS" timeout 15s "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 2 "$NODE_E_ID" \
    > "$OUTPUT_DIR/reset-identity-ping-a-to-e-v4.log"
  grep -Fq '2 probes transmitted, 2 replies matched' "$OUTPUT_DIR/reset-identity-ping-a-to-e-v4.log" || \
    lab_die "reset-identity: IPv4 ping A->E did not match 2/2 replies"

  # (i) Record scenario pass marker.
  echo "overlay_identity_reset=passed" >> "$OUTPUT_DIR/result.txt"
}
