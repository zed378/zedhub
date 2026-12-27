#!/usr/bin/env bash

netcheck_cleanup() {
  local rc="$?"
  trap '' INT TERM
  set +e
  if ((rc != 0 && STEP_FAILURES == 0)); then
    relay_record "$NETCHECK_STEP" FAIL "lab command exited with status ${rc}"
  fi
  relay_stop_pid "$FLOW_PID" 2 || true
  (exit "$rc")
  relay_cleanup
}

netcheck_fail() {
  relay_record "$NETCHECK_STEP" FAIL "$1"
  exit 1
}

relay_topology_hook() {
  trap netcheck_cleanup EXIT
  RUN_DEADLINE=$((NETCHECK_START + ZHLAB_RELAY_BUDGET))
  lab_require_commands timeout

  relay_record() {
    source "$NETCHECK_DIR/lib/relay.sh"
    if [[ "$1" == step1_setup && "$2" == PASS ]]; then
      check_budget "$1"
      set -- "$1" "$2" 'controller, two relays, A full-cone and B symmetric enrolled, grant A->B active'
    fi
    relay_record "$@"
  }

  upgrade_open_nat "$NAT_A_NS" "zhlab-${RUN_ID}-4" "$IF_NA_EXT" 10.77.4.0/24 "$UPGRADE_A_IP"
  lab_ns_exec "$NAT_A_NS" nft -f - <<EOF
insert rule ip zhlab-${RUN_ID}-4 prerouting iifname "${IF_NA_EXT}" ip daddr ${UPGRADE_A_IP} udp dport 51820 dnat to 10.77.4.2:51820
insert rule ip zhlab-${RUN_ID}-4 forward iifname "${IF_NA_EXT}" oifname "${IF_NA_IN}" ip daddr 10.77.4.2 udp dport 51820 ct status dnat accept
EOF
  lab_ns_exec "$NAT_B_NS" nft insert rule ip "zhlab-${RUN_ID}-nat-b" postrouting oifname "$IF_NB_EXT" \
    ip saddr 10.77.21.0/24 ip daddr "$UPGRADE_A_IP" meta l4proto udp snat to "${UPGRADE_B_IP}:42003"
}

netcheck_block_relay_udp() {
  lab_ns_exec "$SVC_NS" nft -f - <<EOF
table ip zhlab-${RUN_ID}-netcheck {
  counter relay1_udp { }
  counter relay2_udp { }
  chain forward {
    type filter hook forward priority -10; policy accept;
    ip saddr ${UPGRADE_A_IP} ip daddr ${RELAY1_IP} ip protocol udp counter name relay1_udp drop
    ip saddr ${UPGRADE_A_IP} ip daddr ${RELAY2_IP} ip protocol udp counter name relay2_udp drop
  }
}
EOF
}

netcheck_round() {
  local ns="$1" sock="$2" mode="$3" public="$4" start elapsed result summary rc=0 counter drops
  start=$(relay_now_ms)
  result=$(lab_ns_exec "$ns" timeout -k 1s 10s "$BIN_DIR/zedhub" netcheck --socket "$sock" --json 2>/dev/null) || rc="$?"
  elapsed=$(($(relay_now_ms) - start))
  ((rc == 0 && elapsed <= 10000)) || netcheck_fail "exit=${rc} elapsed_ms=${elapsed}"
  summary=$(netcheck_validate "$mode" "$public" <<< "$result") || netcheck_fail "${summary:-invalid netcheck JSON} elapsed_ms=${elapsed}"
  if [[ "$mode" == blocked ]]; then
    for counter in relay1_udp relay2_udp; do
      drops=$(lab_ns_exec "$SVC_NS" nft list counter ip "zhlab-${RUN_ID}-netcheck" "$counter" | awk '$1 == "packets" { print $2 }')
      [[ "$drops" =~ ^[1-9][0-9]*$ ]] || netcheck_fail 'missing UDP drops for a relay'
      summary+=" ${counter}_drops=${drops}"
    done
  fi
  check_budget "$NETCHECK_STEP"
  relay_record "$NETCHECK_STEP" PASS "${summary} exit=0 elapsed_ms=${elapsed}"
}

netcheck_validate() {
  python3 -c '
import json, math, sys

mode, public, first, second = sys.argv[1:]

def require(ok, reason):
    if not ok:
        print(reason)
        sys.exit(1)

try:
    data = json.load(sys.stdin)
    if mode != "blocked":
        ipv4 = data["ipv4"]
        host, _, port = ipv4["address"].rpartition(":")
        require(host == public and port.isdecimal() and 0 < int(port) <= 65535, "wrong IPv4 endpoint")
        mapping = ipv4["mapping"]
        if mode == "symmetric":
            require(mapping in ("port-dependent", "address-dependent"), "wrong symmetric mapping")
            print("mapping=" + mapping + " public_address=matched")
            sys.exit(0)
        require(mapping == "endpoint-independent", "wrong full-cone mapping")
    relays = data["relays"]
    require(len(relays) == 2 and {r["relayID"] for r in relays} == {first, second}, "wrong relay set")
    require(data["homeRelayState"] == "connected", "home relay disconnected")
    if mode == "blocked":
        require(data["udp"] == "unreachable", "UDP not reported unreachable")
        require(all(r["answered"] is False for r in relays), "unexpected UDP answer")
        print("udp=unreachable answers=0 home=connected")
    else:
        require(data["udp"] == "reachable", "UDP not reported reachable")
        require(data["controllerConnected"] is True, "controller disconnected")
        require(all(type(r["home"]) is bool for r in relays), "invalid home flag")
        require([r["relayID"] for r in relays if r["home"]] == [data["homeRelay"]], "wrong home relay")
        for relay in relays:
            require(relay["answered"] is True, "missing relay answer")
            ms = relay["latencyMs"]
            require(type(ms) in (int, float) and math.isfinite(ms) and ms > 0, "missing relay latency")
        print("udp=reachable mapping=endpoint-independent public_address=matched timed_answers=2 home=connected controller=connected")
except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
    sys.exit(1)
' "$1" "$2" "$RELAY1_ID" "$RELAY2_ID"
}

netcheck_path() {
  local event="$1" path="$2" limit="$3" remaining=$((RUN_DEADLINE - SECONDS))
  local ping_file="$OUTPUT_DIR/ping-${path}.json" status_file="$OUTPUT_DIR/status-${path}.json"
  if ((limit > remaining)); then limit="$remaining"; fi
  upgrade_wait_event "$event" 1 "$limit" || netcheck_fail "both agents did not report ${event} within ${limit}s"
  lab_ns_exec "$MEMBER_A_NS" ping -n -c 1 -W 2 -s 1000 -p "$CANARY_HEX" "$NODE_B_V4" >/dev/null 2>&1 ||
    netcheck_fail 'canary ping received no reply'
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" ping --socket "$SOCK_A" --json --count 1 --timeout 5s "$NODE_B_ID" > "$ping_file" 2>/dev/null ||
    netcheck_fail 'zedhub ping failed'
  lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_A" --json --timeout 2s > "$status_file" 2>/dev/null ||
    netcheck_fail 'zedhub status failed'
  python3 - "$ping_file" "$status_file" "$NODE_B_ID" "$path" <<'PY' || netcheck_fail "ping or peer status did not confirm ${path}"
import json, sys

ping_file, status_file, peer, expected = sys.argv[1:]
try:
    with open(ping_file) as f:
        ping = json.load(f)
    with open(status_file) as f:
        peers = json.load(f)["peers"]
    paths = [p["path"] for p in peers if p["nodeID"] == peer]
    if ping["received"] != 1 or ping["path"] != expected or paths != [expected]:
        sys.exit(1)
except (OSError, ValueError, KeyError, TypeError, RecursionError):
    sys.exit(1)
PY
  check_budget "$NETCHECK_STEP"
  relay_record "$NETCHECK_STEP" PASS "event=${event} ping=${path} peer_status=${path} replies=1"
}

netcheck_hygiene() {
  local capture
  lab_grep_absent -Ei '198\.18\.|10\.77\.|[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}' \
    "$OUTPUT_DIR"/zedhubd-{a,b,c}.log || netcheck_fail 'address or identifier in agent logs, or unreadable logs'
  lab_grep_absent -Fi -e '198.18.' -e '10.77.' -e "$RELAY1_ID" -e "$RELAY2_ID" \
    "$OUTPUT_DIR"/status-{a,b,direct,relay}.json "$OUTPUT_DIR"/ping-{direct,relay}.json ||
    netcheck_fail 'underlay or relay disclosed in peer diagnostics, or unreadable evidence'
  relay_assert_no_secrets || netcheck_fail 'secret scan failed'
  for capture in member-a member-b relay-1 relay-2; do
    relay_scan_pcap_canary ZHLAB-CANARY0001 ZHLAB-CANARY "$CANARY_HEX" "$OUTPUT_DIR/$capture.pcap" >/dev/null ||
      netcheck_fail "${capture} capture empty, invalid or contains plaintext"
  done
}
