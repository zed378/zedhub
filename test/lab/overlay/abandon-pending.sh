#!/usr/bin/env bash
# P1-13 / PG-39 / ADR-117/143: sourced by run.sh during S1, before member-c
# owns an overlay. Only existing zhlab- namespace helpers and owned PIDs are used.
run_abandon_pending() {
  lab_require_commands timeout strace
  local dir="$FIXTURE_DIR/abandon" sock cfg bad fresh rc old_op new_op tracer attempt
  mkdir -m 0700 -- "$dir"
  sock="$dir/agent.sock"
  cfg="$dir/agent.json"
  bad="$dir/rejected.key"
  fresh="$dir/fresh.key"
  # ADR-117/AB-01: well-formed synthetic but unissued credential. Refusal must
  # leave a real durable pending operation without granting an identity.
  (umask 0077; printf 'zhpa_%043d\n' 0 > "$bad")
  write_agent_config "$cfg" "$dir/state" 51821 zhlab-wgp
  lab_ns_spawn "$MEMBER_C_NS" "$BIN_DIR/zedhubd" --config "$cfg" --socket "$sock" \
    > "$OUTPUT_DIR/abandon-daemon.log" 2>&1 &
  DAEMON_C_PID=$!
  OWNED_PIDS+=("$DAEMON_C_PID")
  wait_for_socket "$sock" "$DAEMON_C_PID" "abandon member-c" "$OUTPUT_DIR/abandon-daemon.log"

  # ADR-047/110: these bounded stage/CLI deadlines are initial values, not an SLA.
  rc=0
  lab_ns_exec "$MEMBER_C_NS" timeout 20s "$BIN_DIR/zedhub" up --socket "$sock" \
    --network "$NETWORK_2_ID" --preauth-key-file "$bad" --timeout 15s --json \
    > "$OUTPUT_DIR/abandon-initial-refusal.log" 2>&1 || rc=$?
  [[ $rc -eq 5 ]] || lab_die "abandon: unissued credential did not fail enrollment"
  [[ -f "$dir/state/enrollment-pending.json" && ! -e "$dir/state/identity.json" ]] || \
    lab_die "abandon: refusal did not leave only a pending enrollment"
  old_op=$(python3 "$SCRIPT_DIR/abandon-pending.py" operation "$dir/state/enrollment-pending.json")
  wait_for_status_json "$MEMBER_C_NS" "$sock" "$OUTPUT_DIR/abandon-before.json" \
    present '"state":"down"' "abandon idle pending"

  # ADR-143: abandonment normally ends before a status request can see it. Hold
  # only the daemon's removal of the pending file for 2 s (initial value), so the
  # unmodified binary stays in the state while the observer polls.
  strace -f -p "$DAEMON_C_PID" -P enrollment-pending.json -e trace=unlinkat \
    -e inject=unlinkat:delay_enter=2s -o "$OUTPUT_DIR/abandon-hold.log" \
    2> "$OUTPUT_DIR/abandon-hold-attach.log" &
  tracer=$!
  OWNED_PIDS+=("$tracer")
  for ((attempt=0; attempt<100; attempt++)); do
    kill -0 "$tracer" 2>/dev/null || lab_die "abandon: could not trace the daemon"
    if grep -q 'attached' "$OUTPUT_DIR/abandon-hold-attach.log"; then break; fi
    sleep 0.1
  done
  ((attempt < 100)) || lab_die "abandon: tracing did not start"

  # A second refused enrollment exposes the new operation without publishing an
  # identity. The observer records ADR-143 only if actually seen; it never
  # equates a missed transient state with passing live evidence.
  lab_ns_exec "$MEMBER_C_NS" python3 "$SCRIPT_DIR/abandon-pending.py" observe \
    "$BIN_DIR/zedhub" "$sock" "$NETWORK_2_ID" "$bad" \
    > "$OUTPUT_DIR/abandon-observation.json" || lab_die "abandon: command or status observation failed"
  # SIGTERM makes strace detach and leaves the daemon running. SIGINT would be
  # ignored: a non-interactive shell starts background jobs that way.
  kill -TERM "$tracer" 2>/dev/null || lab_die "abandon: tracing ended early"
  # PG-49: 10 s (initial value). A held removal lasts 2 s, so a tracer that is
  # still alive after that is stuck; the EXIT cleanup owns it.
  for ((attempt=0; attempt<100; attempt++)); do
    kill -0 "$tracer" 2>/dev/null || break
    sleep 0.1
  done
  ((attempt < 100)) || lab_die "abandon: tracing did not end"
  wait "$tracer" || true
  drop_owned_pid "$tracer"
  grep -Fq 'DELAYED' "$OUTPUT_DIR/abandon-hold.log" || lab_die "abandon: the removal was not held"
  [[ -f "$dir/state/enrollment-pending.json" && ! -e "$dir/state/identity.json" ]] || \
    lab_die "abandon: retry did not leave an unenrolled pending operation"
  new_op=$(python3 "$SCRIPT_DIR/abandon-pending.py" operation "$dir/state/enrollment-pending.json")
  [[ -n "$old_op" && -n "$new_op" && "$old_op" != "$new_op" ]] || \
    lab_die "abandon: old client operation was reused"
  wait_for_status_json "$MEMBER_C_NS" "$sock" "$OUTPUT_DIR/abandon-after.json" \
    present '"state":"down"' "abandon status cleared"
  rc=0
  grep -Fq '"abandoning":true' "$OUTPUT_DIR/abandon-after.json" || rc=$?
  [[ $rc -ne 0 ]] || lab_die "abandon: optional status remained set"
  [[ $rc -eq 1 ]] || lab_die "abandon: could not read final status"

  issue_preauth_key net2 "$fresh" "abandon-fresh"
  lab_ns_exec "$MEMBER_C_NS" timeout 65s "$BIN_DIR/zedhub" up --socket "$sock" \
    --network "$NETWORK_2_ID" --preauth-key-file "$fresh" --timeout 60s --json \
    > "$OUTPUT_DIR/abandon-reenrolled.json" || lab_die "abandon: fresh enrollment failed"
  grep -Fq '"state":"connected"' "$OUTPUT_DIR/abandon-reenrolled.json" || \
    lab_die "abandon: fresh enrollment did not report connected"
  [[ -f "$dir/state/identity.json" && ! -e "$dir/state/enrollment-pending.json" ]] || \
    lab_die "abandon: successful enrollment did not finish pending publication"
  # Refuse identity reset after success (ADR-117). No second node may be created.
  rc=0
  lab_ns_exec "$MEMBER_C_NS" timeout 20s "$BIN_DIR/zedhub" up --abandon-pending \
    --socket "$sock" --network "$NETWORK_2_ID" --preauth-key-file "$fresh" --timeout 15s --json \
    > "$OUTPUT_DIR/abandon-enrolled-refusal.log" 2>&1 || rc=$?
  [[ $rc -eq 2 ]] || lab_die "abandon: enrolled identity reset was not refused"
  s8_down_member "$MEMBER_C_NS" "$sock" zhlab-wgp c abandon
  stop_daemon_clean DAEMON_C_PID "$sock" "abandon member-c"
  assert_no_secrets_in_output
  grep -Fq '"abandoning_observed": true' "$OUTPUT_DIR/abandon-observation.json" || \
    lab_die "abandon: status abandoning was not observed while the removal was held"
  echo 'overlay_abandon_pending_lifecycle=passed' >> "$OUTPUT_DIR/result.txt"
  echo 'overlay_abandon_pending_status=passed' >> "$OUTPUT_DIR/result.txt"
}
