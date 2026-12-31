#!/usr/bin/env bash
# PG-49(a): the end of the offline lease with real tunnels (AB-13, ADR-045, ADR-241).
# Reuses the setup of test/lab/relay.sh and removes all zhlab- resources on exit,
# error or signal.
set +x
set -Eeuo pipefail
IFS=$'\n\t'
if [[ "${1:-}" == -h || "${1:-}" == --help ]]; then
  cat <<'USAGE'
Usage: test/lab/lease.sh [--output DIR]
Stops the controller while three members exchange traffic and checks that a
member stops at the end of its signed lease, and not earlier or later. Runs for
about 2 minutes. ZHLAB_BIN_DIR works as in test/lab/relay.sh.

No clock changes and all programs are the normal ones. A lease ends 5 minutes
before the node key does, so the lab moves the end of one key in its own
database while the controller is stopped.
USAGE
  exit 0
fi

LEASE_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ZHLAB_RELAY_SETUP_ONLY=1
ZHLAB_RELAY_BUDGET=420
ZHLAB_RESULT_PREFIX=lease
# shellcheck source=relay.sh
source "$LEASE_DIR/relay.sh"

KEY_MARGIN=300 # DefaultKeyExpiryMargin of the controller (ADR-045)
LEASE_SECONDS=45
# A may stop up to 2.5 s early, because the gate rounds down to whole seconds, and
# never more than one check of 1 s late. B takes A out 5 s before the end (ADR-205).
EARLY_MS=2500 LATE_MS=1000 PEER_LEAD_MS=5000
# Agents wait up to 60 s before they try the controller again.
RECOVERY_SECONDS=90

fail() {
  relay_record "$1" FAIL "$2"
  exit 1
}

# key_end NODE [NEW_END] prints the end of the current node key, after setting it.
# The controller must be stopped.
key_end() {
  [[ -z "$CTRL_PID" ]] || lab_die 'the controller must be stopped'
  python3 - "$CTRL_DB_PATH" "$@" <<'PY'
import sqlite3
import sys
import uuid

db = sqlite3.connect(sys.argv[1])
node = uuid.UUID(sys.argv[2]).bytes
current = "FROM node_public_keys WHERE node_id = ? AND superseded_at IS NULL"
if len(sys.argv) > 3:
    with db:
        done = db.execute("UPDATE node_public_keys SET expires_at = ? WHERE node_id = ? "
                          "AND superseded_at IS NULL", (int(sys.argv[3]), node))
        if done.rowcount != 1:
            sys.exit("no current key")
        # Agents refuse a changed view under an old policy revision (ADR-051).
        db.execute("UPDATE networks SET policy_revision = policy_revision + 1 "
                   "WHERE network_id = (SELECT network_id FROM nodes WHERE node_id = ?)", (node,))
print(db.execute("SELECT expires_at " + current, (node,)).fetchone()[0])
PY
}

stop_controller() {
  relay_stop_pid "$CTRL_PID" 15 || lab_die 'the controller did not stop cleanly'
  CTRL_PID=
}

status_field() {
  lab_ns_exec "$1" "$BIN_DIR/zedhub" status --socket "$2" --timeout 2s --json |
    python3 -c 'import json, sys; print(json.dumps(json.load(sys.stdin)[sys.argv[1]]))' "$3"
}

# wait_field NS SOCKET FIELD VALUE SECONDS
wait_field() {
  local deadline=$((SECONDS + $5))
  while ((SECONDS < deadline)); do
    [[ $(status_field "$1" "$2" "$3" 2>/dev/null) == "$4" ]] && return 0
    sleep 0.2
  done
  return 1
}

wait_ping() {
  local deadline=$((SECONDS + $3))
  while ((SECONDS < deadline)); do
    lab_ns_exec "$1" ping -n -c 1 -W 1 "$2" >/dev/null 2>&1 && return 0
    sleep 0.2
  done
  return 1
}

start_flow() {
  lab_ns_spawn "$1" stdbuf -oL ping -n -D -i 0.2 "$NODE_B_V4" > "$2" 2>&1 &
  CAPTURE_PIDS+=("$!") # relay_cleanup stops these first.
}

# answers FILE FROM_MS TO_MS counts the answers in a part of the flow.
answers() {
  awk -F '[][]' -v from="$2" -v to="$3" \
    '/ bytes from / && $2 * 1000 >= from && $2 * 1000 < to { n++ } END { print n + 0 }' "$1"
}

# last_sent PCAP prints when the last echo request left the interface.
last_sent() {
  tcpdump -tt -n -r "$1" 'icmp[icmptype] == icmp-echo' 2>/dev/null |
    awk '{ last = $1 * 1000 } END { printf "%d\n", last }'
}

last_answer() {
  awk -F '[][]' '/ bytes from / { last = $2 * 1000 } END { printf "%d\n", last }' "$1"
}

wall_ms() { python3 -c 'import time; print(int(time.time() * 1000))'; }

gate_is_empty() {
  lab_ns_exec "$1" nft -j list set inet zedhub_filter gate_open | python3 -c '
import json
import sys

gate, = [item["set"] for item in json.load(sys.stdin)["nftables"] if "set" in item]
sys.exit(1 if gate.get("elem") else 0)'
}

node_id_of() {
  extract_node_id "$(lab_ns_exec "$1" "$BIN_DIR/zedhub" status --socket "$2" --json)"
}

# C also reaches B, so that the end of A's lease shows on A alone.
NODE_C_ID=$(node_id_of "$MEMBER_C_NS" "$SOCK_C")
lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin grant create \
  --db "$CTRL_DB_PATH" --network "$NETWORK_ID" --source "$NODE_C_ID" --dest "$NODE_B_ID" >/dev/null
wait_ping "$MEMBER_A_NS" "$NODE_B_V4" 30 || fail step2_short_lease 'A does not reach B'
wait_ping "$MEMBER_C_NS" "$NODE_B_V4" 30 || fail step2_short_lease 'C does not reach B'

stop_controller
KEY_END=$(key_end "$NODE_A_ID")
LEASE_END=$(($(date +%s) + LEASE_SECONDS))
key_end "$NODE_A_ID" $((LEASE_END + KEY_MARGIN)) >/dev/null
start_controller
wait_field "$MEMBER_A_NS" "$SOCK_A" leaseExpires "$LEASE_END" 45 ||
  fail step2_short_lease 'A did not install the short lease'
wait_field "$MEMBER_B_NS" "$SOCK_B" controllerConnected true 20 ||
  fail step2_short_lease 'B did not reconnect'
LEASE_B=$(status_field "$MEMBER_B_NS" "$SOCK_B" leaseExpires)
((LEASE_B > LEASE_END + 3600)) || fail step2_short_lease 'the lease of B is short too'
FLOW_A="$OUTPUT_DIR/ping-a-b.txt" FLOW_C="$OUTPUT_DIR/ping-c-b.txt"
wait_ping "$MEMBER_A_NS" "$NODE_B_V4" 20 || fail step2_short_lease 'A does not reach B after the restart'
wait_ping "$MEMBER_C_NS" "$NODE_B_V4" 20 || fail step2_short_lease 'C does not reach B after the restart'
stop_controller
relay_start_capture "$MEMBER_A_NS" zhlab-wga "$OUTPUT_DIR/tunnel-a.pcap" "$OUTPUT_DIR/tcpdump-wga.log"
start_flow "$MEMBER_A_NS" "$FLOW_A"
start_flow "$MEMBER_C_NS" "$FLOW_C"
OUTAGE_MS=$(wall_ms)
END_MS=$((LEASE_END * 1000))
LEFT_MS=$((END_MS - OUTAGE_MS))
((LEFT_MS >= 15000)) || fail step2_short_lease "only $LEFT_MS ms of the lease are left"
relay_record step2_short_lease PASS "controller stopped with $LEFT_MS ms of the signed lease left"

while (($(wall_ms) < END_MS + 10000)); do sleep 0.5; done
SENT_MS=$(($(last_sent "$OUTPUT_DIR/tunnel-a.pcap") - END_MS))
DETAIL="last_packet_ms=$SENT_MS from the end of the lease, allowed -$EARLY_MS to $LATE_MS"
if ((SENT_MS >= -EARLY_MS && SENT_MS <= LATE_MS)); then
  relay_record step3_sender_stops PASS "$DETAIL"
else
  relay_record step3_sender_stops FAIL "$DETAIL"
fi
LAST_MS=$(($(last_answer "$FLOW_A") - END_MS))
BEFORE=$(answers "$FLOW_A" "$OUTAGE_MS" "$END_MS")
WANT=$(((LEFT_MS - PEER_LEAD_MS) / 200 * 8 / 10))
DETAIL="answers=$BEFORE wanted=$WANT last_answer_ms=$LAST_MS from the end of the lease"
if ((BEFORE >= WANT && LAST_MS >= -PEER_LEAD_MS - 1000 && LAST_MS <= LATE_MS)); then
  relay_record step3_traffic_until_end PASS "$DETAIL"
else
  relay_record step3_traffic_until_end FAIL "$DETAIL"
fi
if gate_is_empty "$MEMBER_A_NS" && [[ $(status_field "$MEMBER_A_NS" "$SOCK_A" gateOpen) == false ]]; then
  relay_record step3_gate_closed PASS 'the kernel set and the status of A agree'
else
  relay_record step3_gate_closed FAIL 'the gate of A is open after the end of the lease'
fi
AFTER=$(answers "$FLOW_C" "$END_MS" $((END_MS + 10000)))
if ((AFTER >= 40)) && [[ $(status_field "$MEMBER_B_NS" "$SOCK_B" gateOpen) == true ]]; then
  relay_record step4_others_continue PASS "C got $AFTER answers from B in the 10 s after the lease of A"
else
  relay_record step4_others_continue FAIL "C got $AFTER answers from B in the 10 s after the lease of A"
fi

# The lease of B is valid for hours, but a new process has only the disk to trust.
relay_stop_pid "$DAEMON_B_PID" 15 || lab_die 'B did not stop cleanly'
rm -f -- "$SOCK_B"
lab_ns_spawn "$MEMBER_B_NS" "$BIN_DIR/zedhubd" --config "$CFG_B" --socket "$SOCK_B" >> "$OUTPUT_DIR/zedhubd-b.log" 2>&1 &
DAEMON_B_PID=$!
relay_wait_for_socket "$SOCK_B" "$DAEMON_B_PID" 10 member-b
RESTART_MS=$(wall_ms)
sleep 10
AFTER=$(answers "$FLOW_C" "$RESTART_MS" "$(wall_ms)")
if ((AFTER == 0)) && [[ $(status_field "$MEMBER_B_NS" "$SOCK_B" gateOpen) == false ]]; then
  relay_record step5_restart_offline PASS 'B stays closed after a restart without the controller'
else
  relay_record step5_restart_offline FAIL "B answered $AFTER times after a restart without the controller"
fi

key_end "$NODE_A_ID" "$KEY_END" >/dev/null
START_MS=$(relay_now_ms)
start_controller
if wait_ping "$MEMBER_A_NS" "$NODE_B_V4" "$RECOVERY_SECONDS" && wait_ping "$MEMBER_C_NS" "$NODE_B_V4" "$RECOVERY_SECONDS"; then
  relay_record step6_recovery PASS "A and C reach B again after $(($(relay_now_ms) - START_MS)) ms"
else
  relay_record step6_recovery FAIL "no answer within $RECOVERY_SECONDS s after the controller returned"
fi

if relay_assert_no_secrets; then
  relay_record ab21_no_secrets PASS 'no key in the output'
else
  relay_record ab21_no_secrets FAIL 'secret pattern in the output'
fi
