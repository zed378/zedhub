#!/usr/bin/env bash
# P1-15 / ADR-113 / AB-01/21: sourced during S1 before member-c owns an
# overlay. Temporary state is under the runner's trap-owned private fixtures.

p115_safe_output() {
  local output=$1 key_file=$2 artifact=$3
  local rc=0
  grep -Eq 'zhpa_|SYNTHETIC_SECRET_|BEGIN [A-Z ]*PRIVATE KEY' <<<"$output" || rc=$?
  if [[ $rc == 1 ]]; then
    rc=0
    grep -Fqf "$key_file" <<<"$output" || rc=$?
  fi
  if [[ $rc == 0 ]]; then
    lab_die "P1-15: secret detected in command output (AB-21)"
    return 1
  elif [[ $rc != 1 ]]; then
    lab_die "P1-15: command output scan failed (AB-21)"
    return 1
  fi
  printf '%s\n' "$output" > "$artifact"
}

run_p115_omitted_controller_url() {
  lab_require_commands timeout python3
  P115_STARTED=1
  P115_PASSED=0
  local dir="$FIXTURE_DIR/zhlab-p115" sock cfg key_file output rc identity_hash
  local table="zhlab-p115-$SHORT_ID" different_url="https://$CTRL_IP:444"
  mkdir -m 0700 -- "$dir"
  sock="$dir/agent.sock"
  cfg="$dir/agent.json"
  key_file="$dir/enroll.key"
  mkdir -m 0700 -- "$dir/state"
  # ADR-113 keeps cryptographic trust configured even when the address is absent.
  (umask 0077; cat > "$cfg" <<EOF
{"controllerID":"$CTRL_ID","caFile":"$CERT_FILE","stateDir":"$dir/state","listenPort":51824,"interfaceName":"zhlab-wg115a"}
EOF
  )
  issue_preauth_key net2 "$key_file" "p115-omitted"
  lab_ns_spawn "$MEMBER_C_NS" "$BIN_DIR/zedhubd" --config "$cfg" --socket "$sock" \
    > "$OUTPUT_DIR/p115-omitted-daemon.log" 2>&1 &
  DAEMON_C_PID=$!
  OWNED_PIDS+=("$DAEMON_C_PID")
  wait_for_socket "$sock" "$DAEMON_C_PID" "P1-15 omitted address" "$OUTPUT_DIR/p115-omitted-daemon.log"

  # ADR-113: no address in config or flags must fail before pending publication.
  rc=0
  output=$(lab_ns_exec "$MEMBER_C_NS" timeout 20s "$BIN_DIR/zedhub" up \
    --socket "$sock" --network "$NETWORK_2_ID" --preauth-key-file "$key_file" \
    --timeout 15s --json 2>&1) || rc=$?
  p115_safe_output "$output" "$key_file" "$OUTPUT_DIR/p115-missing-address.log"
  [[ $rc -eq 2 ]] || lab_die "P1-15: missing controller address did not exit 2"
  grep -Fxq 'zedhub up: daemon rejected an invalid or unsupported operation' "$OUTPUT_DIR/p115-missing-address.log" || \
    lab_die "P1-15: missing address was not refused by the daemon"
  [[ ! -e "$dir/state/enrollment-pending.json" && ! -e "$dir/state/identity.json" ]] || \
    lab_die "P1-15: missing controller address published enrollment state"

  rc=0
  output=$(lab_ns_exec "$MEMBER_C_NS" timeout 65s "$BIN_DIR/zedhub" up \
    --socket "$sock" --controller "$CTRL_URL" --network "$NETWORK_2_ID" \
    --preauth-key-file "$key_file" --timeout 60s --json 2>&1) || rc=$?
  p115_safe_output "$output" "$key_file" "$OUTPUT_DIR/p115-enrolled.json"
  [[ $rc -eq 0 ]] || lab_die "P1-15: enrollment with supplied address failed"
  grep -Fq '"state":"connected"' "$OUTPUT_DIR/p115-enrolled.json" || \
    lab_die "P1-15: enrollment did not report connected (ADR-110)"
  wait_for_status_json "$MEMBER_C_NS" "$sock" "$OUTPUT_DIR/p115-connected.json" \
    present '"gateOpen":true' "P1-15 enrollment gate open"
  [[ -f "$dir/state/identity.json" && ! -e "$dir/state/enrollment-pending.json" ]] || \
    lab_die "P1-15: enrollment did not finish identity publication"
  # Read only the public binding; never copy identity/key state into evidence.
  python3 -c 'import json,os,stat,sys; p=sys.argv[1]; d=json.load(open(p)); sys.exit(0 if d.get("controller_url")==sys.argv[2] and d.get("network_id")==sys.argv[3] and os.stat(p).st_uid==0 and stat.S_IMODE(os.stat(p).st_mode)==0o600 else 1)' \
    "$dir/state/identity.json" "$CTRL_URL" "$NETWORK_2_ID" || \
    lab_die "P1-15: identity address binding or custody is incorrect"
  identity_hash=$(sha256sum "$dir/state/identity.json")
  s8_down_member "$MEMBER_C_NS" "$sock" zhlab-wg115a c p115-first
  stop_daemon_clean DAEMON_C_PID "$sock" "P1-15 first daemon"

  # ADR-109/113: a new process must reuse the durable address without flags/key.
  lab_ns_spawn "$MEMBER_C_NS" "$BIN_DIR/zedhubd" --config "$cfg" --socket "$sock" \
    > "$OUTPUT_DIR/p115-restarted-daemon.log" 2>&1 &
  DAEMON_C_PID=$!
  OWNED_PIDS+=("$DAEMON_C_PID")
  wait_for_socket "$sock" "$DAEMON_C_PID" "P1-15 restart" "$OUTPUT_DIR/p115-restarted-daemon.log"
  rc=0
  output=$(lab_ns_exec "$MEMBER_C_NS" timeout 65s "$BIN_DIR/zedhub" up \
    --socket "$sock" --timeout 60s --json 2>&1) || rc=$?
  p115_safe_output "$output" "$key_file" "$OUTPUT_DIR/p115-reused-address.json"
  [[ $rc -eq 0 ]] || lab_die "P1-15: stored address reuse failed"
  grep -Fq '"state":"connected"' "$OUTPUT_DIR/p115-reused-address.json" || \
    lab_die "P1-15: stored address reuse did not report connected"
  [[ $(sha256sum "$dir/state/identity.json") == "$identity_hash" ]] || \
    lab_die "P1-15: restart changed the durable identity"
  s8_down_member "$MEMBER_C_NS" "$sock" zhlab-wg115a c p115-restart
  stop_daemon_clean DAEMON_C_PID "$sock" "P1-15 restarted daemon"

  # A second fresh daemon pins the configured origin. Count all outbound TCP
  # (including attempts to the configured origin) to prove AB-01 early refusal.
  cfg="$dir/configured.json"
  sock="$dir/configured.sock"
  key_file="$dir/conflict.key"
  write_agent_config "$cfg" "$dir/configured-state" 51825 zhlab-wg115b
  issue_preauth_key net2 "$key_file" "p115-conflict"
  lab_ns_exec "$MEMBER_C_NS" nft -f - <<EOF
table inet $table {
  counter attempts { }
  chain output {
    type filter hook output priority 0; policy accept;
    meta l4proto tcp counter name attempts
  }
}
EOF
  lab_ns_spawn "$MEMBER_C_NS" "$BIN_DIR/zedhubd" --config "$cfg" --socket "$sock" \
    > "$OUTPUT_DIR/p115-configured-daemon.log" 2>&1 &
  DAEMON_C_PID=$!
  OWNED_PIDS+=("$DAEMON_C_PID")
  wait_for_socket "$sock" "$DAEMON_C_PID" "P1-15 configured address" "$OUTPUT_DIR/p115-configured-daemon.log"
  rc=0
  output=$(lab_ns_exec "$MEMBER_C_NS" timeout 20s "$BIN_DIR/zedhub" up \
    --socket "$sock" --controller "$different_url" --network "$NETWORK_2_ID" \
    --preauth-key-file "$key_file" --timeout 15s --json 2>&1) || rc=$?
  p115_safe_output "$output" "$key_file" "$OUTPUT_DIR/p115-conflicting-address.log"
  [[ $rc -eq 2 ]] || lab_die "P1-15: conflicting controller address did not exit 2"
  grep -Fxq 'zedhub up: daemon rejected an invalid or unsupported operation' "$OUTPUT_DIR/p115-conflicting-address.log" || \
    lab_die "P1-15: conflicting address was not refused by the daemon"
  [[ ! -e "$dir/configured-state/enrollment-pending.json" && ! -e "$dir/configured-state/identity.json" ]] || \
    lab_die "P1-15: controller conflict published enrollment state"
  stop_daemon_clean DAEMON_C_PID "$sock" "P1-15 configured daemon"
  lab_ns_exec "$MEMBER_C_NS" nft -j list counter inet "$table" attempts \
    > "$OUTPUT_DIR/p115-network-attempts.json"
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); c=[x["counter"] for x in d["nftables"] if "counter" in x]; sys.exit(0 if len(c)==1 and c[0].get("packets")==0 and c[0].get("bytes")==0 else 1)' \
    "$OUTPUT_DIR/p115-network-attempts.json" || \
    lab_die "P1-15: controller conflict attempted network use"
  lab_ns_exec "$MEMBER_C_NS" nft delete table inet "$table"
  assert_no_secrets_in_output
  # Only this mkdir-created directory is removed here; on any failure the
  # runner trap stops OWNED_PIDS, deletes its namespaces and removes fixtures.
  rm -rf -- "$FIXTURE_DIR/zhlab-p115"
  P115_PASSED=1
  echo 'overlay_p115_omitted_controller_url=passed' >> "$OUTPUT_DIR/result.txt"
}
