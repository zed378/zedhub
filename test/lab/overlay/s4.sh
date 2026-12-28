#!/usr/bin/env bash
# P1-13 Scenario S4 (ping denied, protocol & spoof rejection, barrier/revision/version failures).
# Sourced by test/lab/overlay/run.sh; uses only zhlab-scoped namespaces, links, and tables.

s4_extract_ips() {
  local json_text=$1
  local v4_pat='"addresses":\[[^]]*"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/32"'
  local v6_pat='"addresses":\[[^]]*"([0-9a-f:]+)/128"'
  [[ $json_text =~ $v4_pat ]] || lab_die "S4: could not parse IPv4 address from status JSON"
  local v4=${BASH_REMATCH[1]}
  [[ $json_text =~ $v6_pat ]] || lab_die "S4: could not parse IPv6 address from status JSON"
  local v6=${BASH_REMATCH[1]}
  printf '%s %s\n' "$v4" "$v6"
}

s4_json_uint() {
  local json_text=$1 field=$2 pat
  pat="\"$field\":([0-9]+)"
  [[ $json_text =~ $pat ]] || { lab_die "S4: missing uint field in JSON"; return 1; }
  printf '%s\n' "${BASH_REMATCH[1]}"
}

s4_nft_status() {
  local ns=$1 ifname=$2
  lab_ns_exec "$ns" "$BIN_DIR/labinject" -mode=nft-status -ifname="$ifname"
}

s4_expect_ping_exit6() {
  local ns=$1 sock=$2 family_flag=$3 target=$4 log_file=$5 label=$6
  local rc=0 out
  set +e
  out=$(lab_ns_exec "$ns" "$BIN_DIR/zedhub" ping --socket "$sock" "$family_flag" --count 1 --probe-timeout 500ms "$target" 2>&1)
  rc=$?
  set -e
  printf '%s\n' "$out" > "$log_file"
  [[ $rc -eq 6 ]] || lab_die "S4: expected zedhub ping exit 6"
}

s4_wait_for_counter_inc() {
  local ns=$1 ifname=$2 field=$3 before_val=$4 accept_field=$5 before_accept=$6 label=$7
  local attempt cur_json cur_val cur_acc
  for ((attempt=0; attempt<30; attempt++)); do
    cur_json=$(s4_nft_status "$ns" "$ifname")
    cur_val=$(s4_json_uint "$cur_json" "$field")
    cur_acc=$(s4_json_uint "$cur_json" "$accept_field")
    if (( cur_acc > before_accept )); then
      lab_die "S4: accept counter unexpectedly increased during drop check"
    fi
    if (( cur_val > before_val )); then
      return 0
    fi
    sleep 0.05
  done
  lab_die "S4: timed out waiting for drop counter increase"
}

s4_wait_for_accept_inc() {
  local ns=$1 ifname=$2 accept_field=$3 before_accept=$4 label=$5
  local attempt cur_json cur_acc
  for ((attempt=0; attempt<30; attempt++)); do
    cur_json=$(s4_nft_status "$ns" "$ifname")
    cur_acc=$(s4_json_uint "$cur_json" "$accept_field")
    if (( cur_acc > before_accept )); then
      return 0
    fi
    sleep 0.05
  done
  lab_die "S4: timed out waiting for accept counter increase"
}

s4_inject_expect_drop() {
  local tx_ns=$1 tx_if=$2 rx_ns=$3 rx_if=$4 src=$5 dst=$6 kind=$7 drop_field=$8 accept_field=$9 label=${10}
  local id=${11:-48879} seq=${12:-29233}
  local before before_drop before_acc
  before=$(s4_nft_status "$rx_ns" "$rx_if")
  before_drop=$(s4_json_uint "$before" "$drop_field")
  before_acc=$(s4_json_uint "$before" "$accept_field")
  lab_ns_exec "$tx_ns" "$BIN_DIR/labinject" -mode=send-tun \
    -ifname="$tx_if" -src="$src" -dst="$dst" -kind="$kind" -id="$id" -seq="$seq"
  s4_wait_for_counter_inc "$rx_ns" "$rx_if" "$drop_field" "$before_drop" "$accept_field" "$before_acc" "$label"
}

s4_wait_file() {
  local file_path=$1 pid=$2 label=$3 attempt
  for ((attempt=0; attempt<100; attempt++)); do
    if [[ -f "$file_path" ]]; then
      return 0
    fi
    if [[ -n "$pid" ]] && ! kill -0 "$pid" 2>/dev/null; then
      lab_die "S4: helper process exited before readiness"
    fi
    sleep 0.05
  done
  lab_die "S4: timed out waiting for helper readiness"
}

# s4_wait_exit waits at most 20 s (initial value) and requires the wanted exit
# status, so a helper that failed after readiness does not count as stopped.
s4_wait_exit() {
  local pid=$1 want=$2 attempt rc=0
  for ((attempt=0; attempt<400; attempt++)); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.05
  done
  if ((attempt == 400)); then
    lab_die "S4: process did not exit in time"
    return 1
  fi
  wait "$pid" 2>/dev/null || rc=$?
  drop_owned_pid "$pid"
  [[ $rc -eq $want ]] || { lab_die "S4: process exited with an unexpected status"; return 1; }
}

s4_stop_pid() {
  local pid=$1
  [[ -n "$pid" ]] || return 0
  kill -TERM "$pid" 2>/dev/null || true
  s4_wait_exit "$pid" 0
}

s4_setup_ctrl_db() {
  local db_path=$1 net_name=$2 ipv4_prefix=$3 key_out=$4 log_prefix=$5
  local old_umask net_line key_line raw_key
  local network_pattern='^id=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}) '
  old_umask=$(umask)
  umask 0077
  "$BIN_DIR/labinject" -mode=init-db -db="$db_path"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin bootstrap \
    --db "$db_path" --pepper-file "$PEPPER_FILE" > "${log_prefix}-bootstrap.log"
  net_line=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin network create \
    --db "$db_path" --pepper-file "$PEPPER_FILE" --name "$net_name" --ipv4-prefix "$ipv4_prefix")
  printf '%s\n' "$net_line" > "${log_prefix}-network.log"
  [[ $net_line =~ $network_pattern ]] || {
    umask "$old_umask"
    lab_die "S4(e): could not parse network UUID"
  }
  S4E_NET_ID=${BASH_REMATCH[1]}
  key_line=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin preauth-key create \
    --db "$db_path" --pepper-file "$PEPPER_FILE" --network "$net_name")
  raw_key=${key_line#*key=}; raw_key=${raw_key%% *}
  if [[ "$raw_key" != zhpa_* ]]; then
    umask "$old_umask"
    lab_die "S4(e): unexpected preauth-key format"
  fi
  printf '%s\n' "$raw_key" > "$key_out"
  chmod 0600 "$key_out"
  umask "$old_umask"
}

s4_run_e_subtests() {
  local s4e_ctrl_ns="$RUN_TAG-s4e-ctrl"
  local s4e_ns="$RUN_TAG-s4e"
  local if_ctrl="zhlab-c4-$SHORT_ID"
  local if_agent="zhlab-a4-$SHORT_ID"
  local s4e_ip="198.18.14.1"
  local s4e_url="https://$s4e_ip:443"
  local s4e_cert="$FIXTURE_DIR/s4e-ctrl.crt"
  local s4e_key="$FIXTURE_DIR/s4e-ctrl.key"
  local real_nft
  real_nft=$(command -v nft)

  new_namespace "$s4e_ctrl_ns"
  new_namespace "$s4e_ns"
  new_veth_pair "$if_ctrl" "$if_agent" "$s4e_ctrl_ns" "$s4e_ns"
  lab_ns_exec "$s4e_ctrl_ns" ip addr add 198.18.14.1/24 dev "$if_ctrl"
  lab_ns_exec "$s4e_ns" ip addr add 198.18.14.2/24 dev "$if_agent"
  lab_ns_exec "$s4e_ns" ip route add default via 198.18.14.1 dev "$if_agent"

  "$BIN_DIR/labtls" -mode=tls -cert="$s4e_cert" -key="$s4e_key" -ip="$s4e_ip" -dns="$CTRL_ID"

  # E1: Refused nftables version (!= 1.1.6, ADR-106): pre-existing open gate must
  # be closed by at most one close-only command, leaving unrelated tables intact.
  local ver_dir="$OUTPUT_DIR/s4e-ver"
  local ver_db="$ver_dir/ctrl.db"
  local ver_key="$FIXTURE_DIR/s4e-ver.key"
  local ver_cfg="$ver_dir/agent.json"
  local ver_sock="$ver_dir/agent.sock"
  local ver_trigger="$ver_dir/delta.trigger"
  local ver_ready="$ver_dir/ctrl.ready"
  local ver_done="$ver_dir/fault.sent"
  local ver_ctrl_pid ver_daemon_pid rc=0
  mkdir -m 0700 -p -- "$ver_dir" "$ver_dir/state" "$ver_dir/fakebin"
  s4_setup_ctrl_db "$ver_db" "net4a" "100.64.40.0/24" "$ver_key" "$ver_dir/admin"
  cat > "$ver_cfg" <<EOF
{"controllerURL":"$s4e_url","controllerID":"$CTRL_ID","caFile":"$s4e_cert","stateDir":"$ver_dir/state","listenPort":51821,"interfaceName":"zhlab-wg4a"}
EOF
  chmod 0600 "$ver_cfg"

  lab_ns_spawn "$s4e_ctrl_ns" "$BIN_DIR/labinject" -mode=fault-controller \
    -listen="$s4e_ip:443" -controller-id="$CTRL_ID" -db="$ver_db" -pepper-file="$PEPPER_FILE" \
    -tls-cert="$s4e_cert" -tls-key="$s4e_key" -trigger-file="$ver_trigger" \
    -ready-file="$ver_ready" -done-file="$ver_done" -fault-mode=valid-delta \
    > "$ver_dir/ctrl.log" 2>&1 &
  ver_ctrl_pid=$!
  OWNED_PIDS+=("$ver_ctrl_pid")
  s4_wait_file "$ver_ready" "$ver_ctrl_pid" "S4(e1) fault-controller"

  lab_ns_spawn "$s4e_ns" "$BIN_DIR/zedhubd" --config "$ver_cfg" --socket "$ver_sock" \
    > "$ver_dir/zedhubd-init.log" 2>&1 &
  ver_daemon_pid=$!
  S4E_NS_ACTIVE=$s4e_ns S4E_DAEMON_PID=$ver_daemon_pid
  OWNED_PIDS+=("$ver_daemon_pid")
  wait_for_socket "$ver_sock" "$ver_daemon_pid" "s4e-ver-init" "$ver_dir/zedhubd-init.log"
  lab_ns_exec "$s4e_ns" "$BIN_DIR/zedhub" up --socket "$ver_sock" \
    --controller "$s4e_url" --network "$S4E_NET_ID" --preauth-key-file "$ver_key" --json \
    > "$ver_dir/up.json"
  wait_for_status_json "$s4e_ns" "$ver_sock" "$ver_dir/status-open.json" present '"gateOpen":true' "S4(e1) initial gate open"
  local e1_ips e1_v4 e1_v6
  e1_ips=$(s4_extract_ips "$(< "$ver_dir/status-open.json")")
  e1_v4=${e1_ips%% *}; e1_v6=${e1_ips##* }

  lab_ns_exec "$s4e_ns" "$real_nft" add table inet zhlab_unrelated
  kill -KILL "$ver_daemon_pid" 2>/dev/null || true
  s4_wait_exit "$ver_daemon_pid" 137 || return 1
  rm -f -- "$ver_sock"
  s4_stop_pid "$ver_ctrl_pid"

  cat > "$ver_dir/fakebin/nft" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf 'ARGS:%s\n' "\$*" >> "$ver_dir/nft-calls.log"
if [[ "\${1:-}" == "--version" ]]; then
  echo 'nftables v1.0.9 (Old Doc)'
  exit 0
fi
if [[ "\${1:-}" == "-f" && "\${2:-}" == "-" ]]; then
  body=\$(cat)
  printf 'STDIN:%s\n' "\$body" >> "$ver_dir/nft-calls.log"
  printf '%s\n' "\$body" | "$real_nft" -f -
  exit \$?
fi
exit 1
EOF
  chmod 0755 "$ver_dir/fakebin/nft"

  set +e
  # A daemon that wrongly keeps running must fail the check, not stall the lab.
  lab_ns_exec "$s4e_ns" timeout --kill-after=2s 30s env PATH="$ver_dir/fakebin:$PATH" "$BIN_DIR/zedhubd" \
    --config "$ver_cfg" --socket "$ver_sock" > "$ver_dir/zedhubd-refused.log" 2>&1
  rc=$?
  set -e
  [[ $rc -eq 1 ]] || lab_die "S4(e1) refused nftables version expected exit 1"
  [[ ! -e "$ver_sock" ]] || lab_die "S4(e1) zedhubd opened socket despite refused nftables version"
  [[ $(lab_count_matches '^STDIN:' "$ver_dir/nft-calls.log") -eq 1 ]] || \
    lab_die "S4(e1) expected exactly 1 close-only nft -f call (ADR-106)"
  grep -Fq 'STDIN:flush set inet zedhub_filter gate_open' "$ver_dir/nft-calls.log" || \
    lab_die "S4(e1) close-only nft call did not flush gate_open (ADR-106)"
  lab_grep_absent -E '^ARGS:(.* )?-j( |$)' "$ver_dir/nft-calls.log" || {
    lab_die "S4(e1) unexpectedly performed nft -j readback on refused version (ADR-106)"
    return 1
  }
  lab_ns_exec "$s4e_ns" "$real_nft" list table inet zhlab_unrelated > "$ver_dir/unrelated-after.txt"
  local e1_nft_after e1_gate_drops_before e1_gate_drops_after e1_acc_before e1_acc_after
  e1_nft_after=$(s4_nft_status "$s4e_ns" zhlab-wg4a)
  grep -Fq '"gate_open":[]' <<<"$e1_nft_after" || lab_die "S4(e1) gate_open was not closed"

  # Prove closed gate drops traffic when interface exists.
  lab_ns_exec "$s4e_ns" ip link add zhlab-wg4a type veth peer name zhlab-wg4p
  lab_ns_exec "$s4e_ns" ip link set zhlab-wg4a up
  lab_ns_exec "$s4e_ns" ip link set zhlab-wg4p up
  lab_ns_exec "$s4e_ns" ip addr add "$e1_v4/32" dev zhlab-wg4a
  lab_ns_exec "$s4e_ns" ip addr add "$e1_v6/128" dev zhlab-wg4a
  lab_ns_exec "$s4e_ns" ip route add 100.64.20.250/32 dev zhlab-wg4a
  e1_gate_drops_before=$(s4_json_uint "$e1_nft_after" gate_drops)
  e1_acc_before=$(s4_json_uint "$e1_nft_after" echo_out_accepts)
  lab_ns_exec "$s4e_ns" "$BIN_DIR/labinject" -mode=send-egress \
    -ifname=zhlab-wg4a -src="$e1_v4" -dst=100.64.20.250 -kind=echo-req -expect-drop
  e1_nft_after=$(s4_nft_status "$s4e_ns" zhlab-wg4a)
  e1_gate_drops_after=$(s4_json_uint "$e1_nft_after" gate_drops)
  e1_acc_after=$(s4_json_uint "$e1_nft_after" echo_out_accepts)
  (( e1_gate_drops_after > e1_gate_drops_before )) || lab_die "S4(e1) closed gate did not drop egress packet"
  (( e1_acc_after == e1_acc_before )) || lab_die "S4(e1) closed gate incremented echo_out_accepts"
  lab_ns_exec "$s4e_ns" ip link del zhlab-wg4a
  lab_ns_exec "$s4e_ns" "$real_nft" delete table inet zedhub_filter
  lab_ns_exec "$s4e_ns" "$real_nft" delete table inet zhlab_unrelated

  # E2: Barrier install error (Step 2 ReplaceSets fails after Step 1 closes gate_open).
  local bar_dir="$OUTPUT_DIR/s4e-bar"
  local bar_db="$bar_dir/ctrl.db"
  local bar_key="$FIXTURE_DIR/s4e-bar.key"
  local bar_cfg="$bar_dir/agent.json"
  local bar_sock="$bar_dir/agent.sock"
  local bar_trigger="$bar_dir/delta.trigger"
  local bar_fail="$bar_dir/fail.trigger"
  local bar_ready="$bar_dir/ctrl.ready"
  local bar_done="$bar_dir/fault.sent"
  local bar_ctrl_pid bar_daemon_pid
  mkdir -m 0700 -p -- "$bar_dir" "$bar_dir/state" "$bar_dir/fakebin"
  s4_setup_ctrl_db "$bar_db" "net4b" "100.64.41.0/24" "$bar_key" "$bar_dir/admin"
  cat > "$bar_cfg" <<EOF
{"controllerURL":"$s4e_url","controllerID":"$CTRL_ID","caFile":"$s4e_cert","stateDir":"$bar_dir/state","listenPort":51822,"interfaceName":"zhlab-wg4b"}
EOF
  chmod 0600 "$bar_cfg"

  cat > "$bar_dir/fakebin/nft" <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [[ "\${1:-}" == "-f" && "\${2:-}" == "-" ]]; then
  body=\$(cat)
  if [[ -f "$bar_fail" ]] && grep -Fq 'flush set inet zedhub_filter self4' <<<"\$body"; then
    rm -f -- "$bar_fail"
    echo "injected barrier ReplaceSets failure" >&2
    exit 1
  fi
  printf '%s\n' "\$body" | "$real_nft" -f -
  exit \$?
fi
exec "$real_nft" "\$@"
EOF
  chmod 0755 "$bar_dir/fakebin/nft"

  lab_ns_spawn "$s4e_ctrl_ns" "$BIN_DIR/labinject" -mode=fault-controller \
    -listen="$s4e_ip:443" -controller-id="$CTRL_ID" -db="$bar_db" -pepper-file="$PEPPER_FILE" \
    -tls-cert="$s4e_cert" -tls-key="$s4e_key" -trigger-file="$bar_trigger" \
    -ready-file="$bar_ready" -done-file="$bar_done" -fault-mode=valid-delta \
    > "$bar_dir/ctrl.log" 2>&1 &
  bar_ctrl_pid=$!
  OWNED_PIDS+=("$bar_ctrl_pid")
  s4_wait_file "$bar_ready" "$bar_ctrl_pid" "S4(e2) fault-controller"

  lab_ns_spawn "$s4e_ns" env PATH="$bar_dir/fakebin:$PATH" "$BIN_DIR/zedhubd" \
    --config "$bar_cfg" --socket "$bar_sock" > "$bar_dir/zedhubd.log" 2>&1 &
  bar_daemon_pid=$!
  S4E_NS_ACTIVE=$s4e_ns S4E_DAEMON_PID=$bar_daemon_pid
  OWNED_PIDS+=("$bar_daemon_pid")
  wait_for_socket "$bar_sock" "$bar_daemon_pid" "s4e-bar" "$bar_dir/zedhubd.log"
  lab_ns_exec "$s4e_ns" "$BIN_DIR/zedhub" up --socket "$bar_sock" \
    --controller "$s4e_url" --network "$S4E_NET_ID" --preauth-key-file "$bar_key" --json \
    > "$bar_dir/up.json"
  wait_for_status_json "$s4e_ns" "$bar_sock" "$bar_dir/status-open.json" present '"gateOpen":true' "S4(e2) initial gate open"

  : > "$bar_fail"
  : > "$bar_trigger"
  s4_wait_file "$bar_done" "$bar_ctrl_pid" "S4(e2) delta sent"
  wait_for_status_json "$s4e_ns" "$bar_sock" "$bar_dir/status-closed.json" present '"gateOpen":false' "S4(e2) gate closed on barrier error"
  # status stops reporting an open gate when the apply starts, before the kernel
  # gate closes. The marker goes away in Step 2, so Step 1 is complete by then.
  local e2_nft_after e2_link_out e2_wait
  for ((e2_wait=0; e2_wait<100; e2_wait++)); do
    [[ -e "$bar_fail" ]] || break
    sleep 0.05
  done
  # Only the injected failure removes this marker; another cause must not pass.
  [[ ! -e "$bar_fail" ]] || { lab_die "S4(e2) injected barrier failure was not consumed"; return 1; }
  e2_nft_after=$(s4_nft_status "$s4e_ns" zhlab-wg4b)
  grep -Fq '"gate_open":[]' <<<"$e2_nft_after" || lab_die "S4(e2) gate_open stayed open after barrier failure"
  # The gate closes at barrier Step 1; isolation (link down) follows the failed
  # Step 2, so poll for it instead of reading the link once (ADR-055).
  local e2_attempt
  for ((e2_attempt=0; e2_attempt<100; e2_attempt++)); do
    e2_link_out=$(lab_ns_exec "$s4e_ns" ip link show dev zhlab-wg4b)
    if lab_grep_absent -E '<([^>]*,)?UP(,|>)' <<<"$e2_link_out"; then break; fi
    sleep 0.05
  done
  ((e2_attempt < 100)) || { lab_die "S4(e2) zhlab-wg4b remained UP after Isolate"; return 1; }

  stop_daemon_clean bar_daemon_pid "$bar_sock" "s4e-bar"
  s4_stop_pid "$bar_ctrl_pid"
  if lab_ns_exec "$s4e_ns" "$real_nft" list table inet zedhub_filter >/dev/null 2>&1; then
    lab_ns_exec "$s4e_ns" "$real_nft" delete table inet zedhub_filter
  fi

  # E3: policy_revision integrity mismatch (same policy_revision with altered effective policy, ADR-051).
  local rev_dir="$OUTPUT_DIR/s4e-rev"
  local rev_db="$rev_dir/ctrl.db"
  local rev_key="$FIXTURE_DIR/s4e-rev.key"
  local rev_cfg="$rev_dir/agent.json"
  local rev_sock="$rev_dir/agent.sock"
  local rev_trigger="$rev_dir/delta.trigger"
  local rev_ready="$rev_dir/ctrl.ready"
  local rev_done="$rev_dir/fault.sent"
  local rev_ctrl_pid rev_daemon_pid
  mkdir -m 0700 -p -- "$rev_dir" "$rev_dir/state"
  s4_setup_ctrl_db "$rev_db" "net4c" "100.64.42.0/24" "$rev_key" "$rev_dir/admin"
  cat > "$rev_cfg" <<EOF
{"controllerURL":"$s4e_url","controllerID":"$CTRL_ID","caFile":"$s4e_cert","stateDir":"$rev_dir/state","listenPort":51823,"interfaceName":"zhlab-wg4c"}
EOF
  chmod 0600 "$rev_cfg"

  lab_ns_spawn "$s4e_ctrl_ns" "$BIN_DIR/labinject" -mode=fault-controller \
    -listen="$s4e_ip:443" -controller-id="$CTRL_ID" -db="$rev_db" -pepper-file="$PEPPER_FILE" \
    -tls-cert="$s4e_cert" -tls-key="$s4e_key" -trigger-file="$rev_trigger" \
    -ready-file="$rev_ready" -done-file="$rev_done" -fault-mode=same-rev-conflict \
    > "$rev_dir/ctrl.log" 2>&1 &
  rev_ctrl_pid=$!
  OWNED_PIDS+=("$rev_ctrl_pid")
  s4_wait_file "$rev_ready" "$rev_ctrl_pid" "S4(e3) fault-controller"

  lab_ns_spawn "$s4e_ns" "$BIN_DIR/zedhubd" --config "$rev_cfg" --socket "$rev_sock" \
    > "$rev_dir/zedhubd.log" 2>&1 &
  rev_daemon_pid=$!
  S4E_NS_ACTIVE=$s4e_ns S4E_DAEMON_PID=$rev_daemon_pid
  OWNED_PIDS+=("$rev_daemon_pid")
  wait_for_socket "$rev_sock" "$rev_daemon_pid" "s4e-rev" "$rev_dir/zedhubd.log"
  lab_ns_exec "$s4e_ns" "$BIN_DIR/zedhub" up --socket "$rev_sock" \
    --controller "$s4e_url" --network "$S4E_NET_ID" --preauth-key-file "$rev_key" --json \
    > "$rev_dir/up.json"
  wait_for_status_json "$s4e_ns" "$rev_sock" "$rev_dir/status-open.json" present '"gateOpen":true' "S4(e3) initial gate open"
  local e3_ips e3_v4 rev_log_lines rev_attempt rev_slice rev_logged=0
  e3_ips=$(s4_extract_ips "$(< "$rev_dir/status-open.json")")
  e3_v4=${e3_ips%% *}

  rev_log_lines=$(awk 'END{print NR}' "$rev_dir/zedhubd.log")
  : > "$rev_trigger"
  s4_wait_file "$rev_done" "$rev_ctrl_pid" "S4(e3) conflict delta sent"
  # Wait for the event log after CloseGateOnExpiry completes rather than racing
  # views.Detach() in OnIntegrityError (views_linux.go:36-39 / events_linux.go:220-224).
  for ((rev_attempt=0; rev_attempt<75; rev_attempt++)); do
    assert_daemon_alive "$s4e_ns" "S4(e3) policy_revision conflict log"
    rev_slice=$(awk -v n="$rev_log_lines" 'NR > n {print}' "$rev_dir/zedhubd.log")
    if grep -Fq 'event=apply outcome=failure reason=policy_integrity' <<<"$rev_slice" && \
       grep -Fq 'event=gate state=closed reason=integrity' <<<"$rev_slice"; then
      rev_logged=1
      break
    fi
    sleep 0.2
  done
  [[ $rev_logged -eq 1 ]] || lab_die "S4(e3) timed out waiting for policy_integrity and closed gate events"
  wait_for_status_json "$s4e_ns" "$rev_sock" "$rev_dir/status-closed.json" present '"gateOpen":false' "S4(e3) gate closed on policy_revision conflict"

  local e3_nft e3_gate_before e3_gate_after e3_acc_before e3_acc_after
  e3_nft=$(s4_nft_status "$s4e_ns" zhlab-wg4c)
  grep -Fq '"gate_open":[]' <<<"$e3_nft" || lab_die "S4(e3) gate_open stayed open after policy_revision conflict"
  e3_gate_before=$(s4_json_uint "$e3_nft" gate_drops)
  e3_acc_before=$(s4_json_uint "$e3_nft" echo_out_accepts)
  lab_ns_exec "$s4e_ns" "$BIN_DIR/labinject" -mode=send-egress \
    -ifname=zhlab-wg4c -src="$e3_v4" -dst=100.64.20.250 -kind=echo-req -expect-drop
  e3_nft=$(s4_nft_status "$s4e_ns" zhlab-wg4c)
  e3_gate_after=$(s4_json_uint "$e3_nft" gate_drops)
  e3_acc_after=$(s4_json_uint "$e3_nft" echo_out_accepts)
  (( e3_gate_after > e3_gate_before )) || lab_die "S4(e3) closed gate did not drop egress probe"
  (( e3_acc_after == e3_acc_before )) || lab_die "S4(e3) closed gate incremented echo_out_accepts"

  stop_daemon_clean rev_daemon_pid "$rev_sock" "s4e-rev"
  S4E_NS_ACTIVE=
  S4E_DAEMON_PID=
  s4_stop_pid "$rev_ctrl_pid"

  lab_delete_namespace "$s4e_ns"
  lab_delete_namespace "$s4e_ctrl_ns"
}

run_s4_ping_denied() {
  local repo_root ips_a ips_b ips_c
  local a_v4 a_v6 b_v4 b_v6 c_v4 c_v6
  repo_root=$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd)
  if [[ ! -x "$BIN_DIR/labinject" ]]; then
    (cd "$repo_root" && go build -trimpath -o "$BIN_DIR/labinject" ./test/lab/overlay/inject)
  fi

  ips_a=$(s4_extract_ips "$(< "$OUTPUT_DIR/s1-status-a.json")")
  ips_b=$(s4_extract_ips "$(< "$OUTPUT_DIR/s1-status-b.json")")
  ips_c=$(s4_extract_ips "$(< "$OUTPUT_DIR/s1-status-c.json")")
  a_v4=${ips_a%% *}; a_v6=${ips_a##* }
  b_v4=${ips_b%% *}; b_v6=${ips_b##* }
  c_v4=${ips_c%% *}; c_v6=${ips_c##* }

  # S4(a): B -> A ping denied (CLI exit 6 + raw egress filter drop).
  s4_expect_ping_exit6 "$REACHABLE_B_NS" "$SOCK_B" "--ipv4" "$NODE_A_ID" "$OUTPUT_DIR/s4a-ping-b-to-a-id-v4.log" "S4(a) B->A ID IPv4"
  s4_expect_ping_exit6 "$REACHABLE_B_NS" "$SOCK_B" "--ipv6" "$NODE_A_ID" "$OUTPUT_DIR/s4a-ping-b-to-a-id-v6.log" "S4(a) B->A ID IPv6"
  s4_expect_ping_exit6 "$REACHABLE_B_NS" "$SOCK_B" "--ipv4" "$a_v4" "$OUTPUT_DIR/s4a-ping-b-to-a-ip-v4.log" "S4(a) B->A IP IPv4"
  s4_expect_ping_exit6 "$REACHABLE_B_NS" "$SOCK_B" "--ipv6" "$a_v6" "$OUTPUT_DIR/s4a-ping-b-to-a-ip-v6.log" "S4(a) B->A IP IPv6"

  local b_before b_drop_before b_acc_before
  b_before=$(s4_nft_status "$REACHABLE_B_NS" zhlab-wgb)
  b_drop_before=$(s4_json_uint "$b_before" echo_out_drops)
  b_acc_before=$(s4_json_uint "$b_before" echo_out_accepts)
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/labinject" -mode=send-egress \
    -ifname=zhlab-wgb -src="$b_v4" -dst="$a_v4" -kind=echo-req -expect-drop
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/labinject" -mode=send-egress \
    -ifname=zhlab-wgb -src="$b_v6" -dst="$a_v6" -kind=echo-req -expect-drop
  s4_wait_for_counter_inc "$REACHABLE_B_NS" zhlab-wgb echo_out_drops "$b_drop_before" echo_out_accepts "$b_acc_before" "S4(a) raw B->A egress drop"

  # S4(b): A -> C (ungranted peer) and C -> A/B ping denied with exit 6.
  s4_expect_ping_exit6 "$MEMBER_A_NS" "$SOCK_A" "--ipv4" "$NODE_C_ID" "$OUTPUT_DIR/s4b-ping-a-to-c-id-v4.log" "S4(b) A->C ID IPv4"
  s4_expect_ping_exit6 "$MEMBER_A_NS" "$SOCK_A" "--ipv6" "$NODE_C_ID" "$OUTPUT_DIR/s4b-ping-a-to-c-id-v6.log" "S4(b) A->C ID IPv6"
  s4_expect_ping_exit6 "$MEMBER_A_NS" "$SOCK_A" "--ipv4" "$c_v4" "$OUTPUT_DIR/s4b-ping-a-to-c-ip-v4.log" "S4(b) A->C IP IPv4"
  s4_expect_ping_exit6 "$MEMBER_A_NS" "$SOCK_A" "--ipv6" "$c_v6" "$OUTPUT_DIR/s4b-ping-a-to-c-ip-v6.log" "S4(b) A->C IP IPv6"
  s4_expect_ping_exit6 "$MEMBER_C_NS" "$SOCK_C" "--ipv4" "$NODE_A_ID" "$OUTPUT_DIR/s4b-ping-c-to-a-v4.log" "S4(b) C->A ID IPv4"
  s4_expect_ping_exit6 "$MEMBER_C_NS" "$SOCK_C" "--ipv4" "$NODE_B_ID" "$OUTPUT_DIR/s4b-ping-c-to-b-v4.log" "S4(b) C->B ID IPv4"

  # S4(c): Positive control proving raw AF_PACKET TUN injection reaches B's echo_in accept.
  local pos_before pos_acc
  pos_before=$(s4_nft_status "$REACHABLE_B_NS" zhlab-wgb)
  pos_acc=$(s4_json_uint "$pos_before" echo_in_accepts)
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/labinject" -mode=send-tun \
    -ifname=zhlab-wga -src="$a_v4" -dst="$b_v4" -kind=echo-req -id=16720 -seq=1
  s4_wait_for_accept_inc "$REACHABLE_B_NS" zhlab-wgb echo_in_accepts "$pos_acc" "S4(c) positive TUN v4 control"
  pos_before=$(s4_nft_status "$REACHABLE_B_NS" zhlab-wgb)
  pos_acc=$(s4_json_uint "$pos_before" echo_in_accepts)
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/labinject" -mode=send-tun \
    -ifname=zhlab-wga -src="$a_v6" -dst="$b_v6" -kind=echo-req -id=16720 -seq=2
  s4_wait_for_accept_inc "$REACHABLE_B_NS" zhlab-wgb echo_in_accepts "$pos_acc" "S4(c) positive TUN v6 control"

  # S4(c): Denied packets injected A -> B over WireGuard, dropped by B's receiving nftables filter.
  local kind
  for kind in echo-rep echo-req-badcode icmp-err-unreach icmp-err-frag icmp-err-time icmp-err-param; do
    s4_inject_expect_drop "$MEMBER_A_NS" zhlab-wga "$REACHABLE_B_NS" zhlab-wgb "$a_v4" "$b_v4" "$kind" echo_in_drops echo_in_accepts "S4(c) A->B IPv4 $kind"
  done
  for kind in frag-first frag-trailing; do
    s4_inject_expect_drop "$MEMBER_A_NS" zhlab-wga "$REACHABLE_B_NS" zhlab-wgb "$a_v4" "$b_v4" "$kind" pre_frag_drops echo_in_accepts "S4(c) A->B IPv4 $kind"
  done
  for kind in echo-rep echo-req-badcode icmp-err-unreach icmp-err-frag icmp-err-time icmp-err-param; do
    s4_inject_expect_drop "$MEMBER_A_NS" zhlab-wga "$REACHABLE_B_NS" zhlab-wgb "$a_v6" "$b_v6" "$kind" echo_in_drops echo_in_accepts "S4(c) A->B IPv6 $kind"
  done
  for kind in frag-atomic frag-first frag-trailing ext-hop-frag ext-destopts; do
    s4_inject_expect_drop "$MEMBER_A_NS" zhlab-wga "$REACHABLE_B_NS" zhlab-wgb "$a_v6" "$b_v6" "$kind" pre_frag_drops echo_in_accepts "S4(c) A->B IPv6 $kind"
  done
  # Without a rule for them, TCP and UDP end in their own chains (ADR-204).
  local src dst
  for src in "$a_v4" "$a_v6"; do
    dst=$b_v4
    [[ $src == "$a_v4" ]] || dst=$b_v6
    s4_inject_expect_drop "$MEMBER_A_NS" zhlab-wga "$REACHABLE_B_NS" zhlab-wgb "$src" "$dst" tcp-syn tcp_in_drops tcp_in_accepts "S4(c) A->B tcp-syn"
    s4_inject_expect_drop "$MEMBER_A_NS" zhlab-wga "$REACHABLE_B_NS" zhlab-wgb "$src" "$dst" udp udp_in_drops udp_in_accepts "S4(c) A->B udp"
  done

  # S4(c): Denied packets injected B -> A over WireGuard, dropped by A's receiving nftables filter.
  s4_inject_expect_drop "$REACHABLE_B_NS" zhlab-wgb "$MEMBER_A_NS" zhlab-wga "$b_v4" "$a_v4" echo-rep echo_in_drops echo_in_accepts "S4(c) B->A IPv4 unsolicited reply"
  s4_inject_expect_drop "$REACHABLE_B_NS" zhlab-wgb "$MEMBER_A_NS" zhlab-wga "$b_v6" "$a_v6" echo-rep echo_in_drops echo_in_accepts "S4(c) B->A IPv6 unsolicited reply"
  s4_inject_expect_drop "$REACHABLE_B_NS" zhlab-wgb "$MEMBER_A_NS" zhlab-wga "$b_v4" "$a_v4" echo-req echo_in_drops echo_in_accepts "S4(c) B->A IPv4 reverse echo-req"
  s4_inject_expect_drop "$REACHABLE_B_NS" zhlab-wgb "$MEMBER_A_NS" zhlab-wga "$b_v6" "$a_v6" echo-req echo_in_drops echo_in_accepts "S4(c) B->A IPv6 reverse echo-req"

  # S4(c): Live-request matched-reply validation (wrong id, wrong seq, wrong family,
  # matched positive control, reply-never-grants-initiation, stale-revision reply).
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/labinject" -mode=send-egress \
    -ifname=zhlab-wga -src="$a_v4" -dst="$b_v4" -kind=echo-req -id=16720 -seq=10
  sleep 0.15
  local a_live_snap a_live4 a_acc_before a_drop_before
  a_live_snap=$(s4_nft_status "$MEMBER_A_NS" zhlab-wga)
  a_live4=$(s4_json_uint "$a_live_snap" live4)
  (( a_live4 >= 1 )) || lab_die "S4(c) A live4 did not record outbound Echo Request"

  # Wrong ID (16721 != 16720)
  a_drop_before=$(s4_json_uint "$a_live_snap" echo_in_drops)
  a_acc_before=$(s4_json_uint "$a_live_snap" echo_in_accepts)
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/labinject" -mode=send-tun \
    -ifname=zhlab-wgb -src="$b_v4" -dst="$a_v4" -kind=echo-rep -id=16721 -seq=10
  s4_wait_for_counter_inc "$MEMBER_A_NS" zhlab-wga echo_in_drops "$a_drop_before" echo_in_accepts "$a_acc_before" "S4(c) B->A wrong-id Echo Reply"

  # Wrong Seq (11 != 10)
  a_live_snap=$(s4_nft_status "$MEMBER_A_NS" zhlab-wga)
  a_drop_before=$(s4_json_uint "$a_live_snap" echo_in_drops)
  a_acc_before=$(s4_json_uint "$a_live_snap" echo_in_accepts)
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/labinject" -mode=send-tun \
    -ifname=zhlab-wgb -src="$b_v4" -dst="$a_v4" -kind=echo-rep -id=16720 -seq=11
  s4_wait_for_counter_inc "$MEMBER_A_NS" zhlab-wga echo_in_drops "$a_drop_before" echo_in_accepts "$a_acc_before" "S4(c) B->A wrong-seq Echo Reply"

  # Wrong Family (IPv6 reply for IPv4-only live request 16720/10)
  a_live_snap=$(s4_nft_status "$MEMBER_A_NS" zhlab-wga)
  a_drop_before=$(s4_json_uint "$a_live_snap" echo_in_drops)
  a_acc_before=$(s4_json_uint "$a_live_snap" echo_in_accepts)
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/labinject" -mode=send-tun \
    -ifname=zhlab-wgb -src="$b_v6" -dst="$a_v6" -kind=echo-rep -id=16720 -seq=10
  s4_wait_for_counter_inc "$MEMBER_A_NS" zhlab-wga echo_in_drops "$a_drop_before" echo_in_accepts "$a_acc_before" "S4(c) B->A wrong-family Echo Reply"

  # Matched positive control, then immediate reverse Echo Request proving reply never grants initiation (ADR-043).
  a_live_snap=$(s4_nft_status "$MEMBER_A_NS" zhlab-wga)
  a_acc_before=$(s4_json_uint "$a_live_snap" echo_in_accepts)
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/labinject" -mode=send-tun \
    -ifname=zhlab-wgb -src="$b_v4" -dst="$a_v4" -kind=echo-rep -id=16720 -seq=10
  s4_wait_for_accept_inc "$MEMBER_A_NS" zhlab-wga echo_in_accepts "$a_acc_before" "S4(c) B->A matched Echo Reply positive control"
  s4_inject_expect_drop "$REACHABLE_B_NS" zhlab-wgb "$MEMBER_A_NS" zhlab-wga "$b_v4" "$a_v4" echo-req echo_in_drops echo_in_accepts "S4(c) reply never grants reverse initiation"

  # Prior-revision Echo Reply: establish and verify live4 tuple (16736/1), bump A's
  # policy_revision via temporary A->C grant (flushing live4 in the deny barrier and
  # resetting A's WireGuard peer table via ReplacePeers), re-establish A<->B WireGuard
  # transport using a distinct tuple (16737/1), verify exact stale reply (16736/1)
  # drops in echo_in, then revoke A->C cleanly.
  a_live_snap=$(s4_nft_status "$MEMBER_A_NS" zhlab-wga)
  a_acc_before=$(s4_json_uint "$a_live_snap" echo_in_accepts)
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/labinject" -mode=send-egress \
    -ifname=zhlab-wga -src="$a_v4" -dst="$b_v4" -kind=echo-req -id=16736 -seq=1
  s4_wait_for_accept_inc "$MEMBER_A_NS" zhlab-wga echo_in_accepts "$a_acc_before" "S4(c) pre-barrier live reply (16736/1)"
  a_live_snap=$(s4_nft_status "$MEMBER_A_NS" zhlab-wga)
  a_live4=$(s4_json_uint "$a_live_snap" live4)
  (( a_live4 >= 1 )) || lab_die "S4(c) A live4 did not record pre-barrier tuple 16736/1"

  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_A_ID" --dest "$NODE_C_ID" \
    > "$OUTPUT_DIR/s4c-temp-grant-create.log"
  wait_for_status_json "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s4c-status-a-with-c.json" present "\"nodeID\":\"$NODE_C_ID\"" "S4(c) temporary A->C grant"
  # The barrier closes the gate while an apply runs (ADR-055); the peer list can
  # change before the gate reopens, so wait for the reopened gate.
  wait_for_status_json "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s4c-status-a-with-c.json" present '"gateOpen":true' "S4(c) Node A gate reopened after temporary A->C grant"
  wait_for_status_json "$REACHABLE_B_NS" "$SOCK_B" "$OUTPUT_DIR/s4c-status-b-with-c.json" present '"gateOpen":true' "S4(c) B gateOpen after A->C grant"
  a_live_snap=$(s4_nft_status "$MEMBER_A_NS" zhlab-wga)
  grep -Fq '"gate_open":["zhlab-wga"]' <<<"$a_live_snap" || \
    lab_die "S4(c) A nft gate_open not open after A->C grant"
  a_live4=$(s4_json_uint "$a_live_snap" live4)
  (( a_live4 == 0 )) || lab_die "S4(c) A live4 was not flushed across policy_revision barrier"

  # Re-establish A<->B WireGuard session and B's learned return endpoint using a
  # distinct tuple (16737/1) so the stale tuple (16736/1) stays absent from live4.
  a_acc_before=$(s4_json_uint "$a_live_snap" echo_in_accepts)
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/labinject" -mode=send-egress \
    -ifname=zhlab-wga -src="$a_v4" -dst="$b_v4" -kind=echo-req -id=16737 -seq=1
  s4_wait_for_accept_inc "$MEMBER_A_NS" zhlab-wga echo_in_accepts "$a_acc_before" "S4(c) post-barrier WireGuard prime (16737/1)"
  a_live_snap=$(s4_nft_status "$MEMBER_A_NS" zhlab-wga)
  a_live4=$(s4_json_uint "$a_live_snap" live4)
  (( a_live4 >= 1 )) || lab_die "S4(c) A live4 did not record post-barrier prime tuple 16737/1"
  a_acc_before=$(s4_json_uint "$a_live_snap" echo_in_accepts)
  lab_ns_exec "$REACHABLE_B_NS" "$BIN_DIR/labinject" -mode=send-tun \
    -ifname=zhlab-wgb -src="$b_v4" -dst="$a_v4" -kind=echo-rep -id=16737 -seq=1
  s4_wait_for_accept_inc "$MEMBER_A_NS" zhlab-wga echo_in_accepts "$a_acc_before" "S4(c) post-barrier B->A send-tun positive control (16737/1)"

  s4_inject_expect_drop "$REACHABLE_B_NS" zhlab-wgb "$MEMBER_A_NS" zhlab-wga "$b_v4" "$a_v4" echo-rep echo_in_drops echo_in_accepts "S4(c) stale-revision Echo Reply" 16736 1

  lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant revoke \
    --db "$CTRL_DB_PATH" --network net1 --source "$NODE_A_ID" --dest "$NODE_C_ID" \
    > "$OUTPUT_DIR/s4c-temp-grant-revoke.log"
  wait_for_status_json "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s4c-status-a-restored.json" absent "\"nodeID\":\"$NODE_C_ID\"" "S4(c) restore A->B only"
  wait_for_status_json "$MEMBER_A_NS" "$SOCK_A" "$OUTPUT_DIR/s4c-status-a-restored.json" present '"gateOpen":true' "S4(c) Node A gate reopened after revoking temporary A->C grant"

  # S4(d): Spoofed tunnel source IPs (C's IPs and unassigned IPs) injected A -> B must
  # traverse as encrypted WireGuard transport UDP and be dropped by B's WireGuard AllowedIPs (AB-03).
  local obs_ready="$OUTPUT_DIR/s4d-obs.ready"
  local obs_stop="$OUTPUT_DIR/s4d-obs.stop"
  local obs_out="$OUTPUT_DIR/s4d-observe.json"
  local obs_pid b_nft_before b_nft_after obs_json
  rm -f -- "$obs_ready" "$obs_stop" "$obs_out"
  b_nft_before=$(s4_nft_status "$REACHABLE_B_NS" zhlab-wgb)

  lab_ns_spawn "$REACHABLE_B_NS" "$BIN_DIR/labinject" -mode=observe \
    -underlay-if="$IF_RB" -overlay-if=zhlab-wgb -wg-port=51820 \
    -spoof-srcs="$c_v4,100.64.10.254,$c_v6,fd00:dead::99" \
    -ready-file="$obs_ready" -stop-file="$obs_stop" -out="$obs_out" -duration=15s \
    > "$OUTPUT_DIR/s4d-observe.log" 2>&1 &
  obs_pid=$!
  OWNED_PIDS+=("$obs_pid")
  s4_wait_file "$obs_ready" "$obs_pid" "S4(d) observer"

  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/labinject" -mode=send-tun \
    -ifname=zhlab-wga -src="$c_v4" -dst="$b_v4" -kind=echo-req -id=16740 -seq=1
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/labinject" -mode=send-tun \
    -ifname=zhlab-wga -src=100.64.10.254 -dst="$b_v4" -kind=echo-req -id=16740 -seq=2
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/labinject" -mode=send-tun \
    -ifname=zhlab-wga -src="$c_v6" -dst="$b_v6" -kind=echo-req -id=16740 -seq=3
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/labinject" -mode=send-tun \
    -ifname=zhlab-wga -src=fd00:dead::99 -dst="$b_v6" -kind=echo-req -id=16740 -seq=4
  sleep 0.25
  : > "$obs_stop"
  s4_wait_exit "$obs_pid" 0

  obs_json=$(< "$obs_out")
  local tx_cnt spoof_cnt ovl_v4 ovl_v6
  tx_cnt=$(s4_json_uint "$obs_json" underlay_transport)
  spoof_cnt=$(s4_json_uint "$obs_json" overlay_spoof_matches)
  ovl_v4=$(s4_json_uint "$obs_json" overlay_ingress_v4)
  ovl_v6=$(s4_json_uint "$obs_json" overlay_ingress_v6)
  (( tx_cnt >= 4 )) || lab_die "S4(d) expected >= 4 encrypted WireGuard transport packets on underlay"
  (( spoof_cnt == 0 && ovl_v4 == 0 && ovl_v6 == 0 )) || \
    lab_die "S4(d) spoofed inner packet leaked past WireGuard AllowedIPs onto zhlab-wgb"
  b_nft_after=$(s4_nft_status "$REACHABLE_B_NS" zhlab-wgb)
  local fld fld_before fld_after
  for fld in pre_frag_drops in_filter_drops echo_in_drops echo_in_accepts tcp_in_drops tcp_in_accepts udp_in_drops udp_in_accepts; do
    fld_before=$(s4_json_uint "$b_nft_before" "$fld") || return 1
    fld_after=$(s4_json_uint "$b_nft_after" "$fld") || return 1
    if [[ -z $fld_before || $fld_before != "$fld_after" ]]; then
      lab_die "S4(d) B nftables counter changed during spoof burst"
      return 1
    fi
  done

  # S4(e): Barrier install error, policy_revision mismatch, and refused nftables version.
  s4_run_e_subtests

  # Confirm S4 left A->B overlay healthy for S5/S6.
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --ipv4 --count 1 "$NODE_B_ID" \
    > "$OUTPUT_DIR/s4-post-check-ping.log"
  echo "overlay_s4_ping_denied=passed" >> "$OUTPUT_DIR/result.txt"
}
