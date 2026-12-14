#!/usr/bin/env bash
# P1-13 / ADR-055: poll complete status snapshots across installation barriers.
# Sourced by run.sh before S5; no listener or network object is created here.
overlay_wait_for_status() {
  local ns=$1 sock=$2 out=$3 mode=$4 needle=$5 label=$6
  shift 6
  local attempt json rc required ready deadline=$((SECONDS + 15))
  for ((attempt=0; attempt<75 && SECONDS<deadline; attempt++)); do
    assert_daemon_alive "$ns" "$label"
    rc=0
    json=$(lab_ns_exec "$ns" "$BIN_DIR/zedhub" status --socket "$sock" --timeout 2s --json 2>&1) || rc=$?
    printf '%s\n' "$json" > "$out"
    if [[ $rc -eq 0 ]]; then
      ready=1
      case "$mode" in
        present) grep -Fq "$needle" "$out" || ready=0 ;;
        absent)
          grep -Fq -- "$needle" "$out" || rc=$?
          if [[ $rc == 0 ]]; then
            ready=0
          elif [[ $rc != 1 ]]; then
            lab_die "$label: status scan failed"
            return 1
          fi ;;
        *) lab_die "$label: unknown status check mode" ;;
      esac
      for required in "$@"; do
        grep -Fq "$required" "$out" || ready=0
      done
      [[ $ready -eq 0 ]] || return 0
    fi
    sleep 0.2
  done
  lab_die "$label: timed out waiting for complete status ($mode: $needle; $*)"
}

s8_no_match() {
  local rc=0
  grep "$@" || rc=$?
  case $rc in
    0) return 1 ;;
    1) return 0 ;;
    *) return 2 ;;
  esac
}

s8_resources_absent() {
  local ifname=$1 route_pattern="(^|[[:space:]])dev $1([[:space:]]|$)"
  s8_no_match -Fq ": $ifname:" <<<"$2" &&
    s8_no_match -Fxq 'table inet zedhub_filter' <<<"$3" &&
    s8_no_match -Eq "$route_pattern" <<<"$4" &&
    s8_no_match -Eq "$route_pattern" <<<"$5"
}

# P1-13 / ADR-109: down preserves daemon/socket but removes all overlay resources.
s8_down_member() {
  local ns=$1 sock=$2 ifname=$3 member=$4 prefix=${5:-s8}
  local attempt links tables routes routes6 deadline rc
  lab_ns_exec "$ns" "$BIN_DIR/zedhub" down --socket "$sock" --timeout 15s > "$OUTPUT_DIR/${prefix}-down-${member}.log"
  grep -Fq 'Overlay is down' "$OUTPUT_DIR/${prefix}-down-${member}.log" || lab_die "S8 $member did not confirm overlay down"
  overlay_wait_for_status "$ns" "$sock" "$OUTPUT_DIR/${prefix}-status-${member}-down.json" \
    present '"state":"down"' "S8 $member reports overlay down" \
    '"controllerConnected":false' '"gateOpen":false' '"peers":[]'
  [[ -S "$sock" ]] || lab_die "S8 $member down removed local socket (ADR-109)"
  deadline=$((SECONDS + 15))
  for ((attempt=0; attempt<75 && SECONDS<deadline; attempt++)); do
    assert_daemon_alive "$ns" "S8 $member teardown"
    # A command failure is not evidence of absence (AB-11/12). List successfully,
    # then test absence; all reads stay within the member's zhlab namespace.
    links=$(lab_ns_exec "$ns" timeout 2s ip -o link show) || lab_die "S8 $member link read failed"
    tables=$(lab_ns_exec "$ns" timeout 2s nft list tables) || lab_die "S8 $member nft read failed"
    routes=$(lab_ns_exec "$ns" timeout 2s ip -4 route show table all) || lab_die "S8 $member IPv4 route read failed"
    routes6=$(lab_ns_exec "$ns" timeout 2s ip -6 route show table all) || lab_die "S8 $member IPv6 route read failed"
    rc=0
    s8_resources_absent "$ifname" "$links" "$tables" "$routes" "$routes6" || rc=$?
    if [[ $rc == 0 ]]; then
      return 0
    elif [[ $rc != 1 ]]; then
      lab_die "S8 $member teardown scan failed"
      return 1
    fi
    sleep 0.2
  done
  lab_die "S8 $member overlay resources remained after down"
}

run_s8_teardown() {
  lab_require_commands timeout
  s8_down_member "$MEMBER_A_NS" "$SOCK_A" zhlab-wga a
  s8_down_member "$REACHABLE_B_NS" "$SOCK_B" zhlab-wgb b
  s8_down_member "$MEMBER_C_NS" "$SOCK_C" zhlab-wgc c
  lab_ns_exec "$NAT_A_NS" timeout 2s nft list table ip "zhlab-${RUN_ID}-nat-a" >/dev/null || \
    lab_die "S8 NAT A table missing after agent teardown"
  if [[ -n "$DAEMON_E_PID" ]]; then
    s8_down_member "$MEMBER_E_NS" "$SOCK_E" zhlab-wge e
    stop_daemon_clean DAEMON_E_PID "$SOCK_E" "member-e"
  fi
  stop_daemon_clean DAEMON_A_PID "$SOCK_A" "member-a"
  stop_daemon_clean DAEMON_B_PID "$SOCK_B" "reachable-b"
  stop_daemon_clean DAEMON_C_PID "$SOCK_C" "member-c"
  stop_controller
  assert_scenario_workers_stopped "S8 final teardown"
  assert_no_secrets_in_output
  echo "overlay_s8_teardown=passed" >> "$OUTPUT_DIR/result.txt"
}
