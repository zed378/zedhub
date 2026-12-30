#!/usr/bin/env bash
# P4-08 privileged Linux NAT-lab exercise of the alert rules (ADR-221). Reuses the
# setup of test/lab/relay.sh and removes all zhlab- resources on exit, error or
# signal.
set +x
set -Eeuo pipefail
IFS=$'\n\t'
if [[ "${1:-}" == -h || "${1:-}" == --help ]]; then
  cat <<'EOF'
Usage: ZHLAB_PROMETHEUS=/path/to/prometheus test/lab/alerts.sh [--output DIR]
Causes real faults in a controller and a relay and checks that a real Prometheus
reports the matching alert and no other one. Runs for about 10 minutes, because
the relay state stays valid for 5 minutes after the controller stops.

Prometheus uses a copy of deploy/prometheus/zedhub-alerts.yml with all windows
divided by 12 and a scrape each second. Thresholds are not changed.
ZHLAB_BIN_DIR works as in test/lab/relay.sh and must also hold relayrefuse
and labinject.
EOF
  exit 0
fi

ALERTS_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/common.sh
source "$ALERTS_DIR/lib/common.sh"
PROMETHEUS=${ZHLAB_PROMETHEUS:-}
[[ "$PROMETHEUS" == /* && -f "$PROMETHEUS" && -x "$PROMETHEUS" ]] || lab_die "ZHLAB_PROMETHEUS must be the absolute path of a Prometheus binary"
lab_require_commands prlimit

# The rule asks for more than 14 days, and lab certificates normally last one.
ZHLAB_CERT_DAYS=30
relay_fixture_hook() {
  ZHLAB_CERT_DAYS=1 relay_issue_leaf_cert "$CA_CERT" "$CA_KEY" "$CA_SRL" \
    "$FIXTURE_DIR/short.crt" "$FIXTURE_DIR/short.key" "$RELAY2_IP" "$RELAY2_TLS_NAME"
}
ZHLAB_RELAY_SETUP_ONLY=1
ZHLAB_RELAY_BUDGET=900
ZHLAB_RESULT_PREFIX=alerts
# shellcheck source=relay.sh
source "$ALERTS_DIR/relay.sh"

if [[ -n "${ZHLAB_BIN_DIR:-}" ]]; then
  for tool in relayrefuse labinject; do
    [[ -x "$BIN_DIR/$tool" ]] || lab_die "missing executable in ZHLAB_BIN_DIR: $tool"
  done
else
  (cd -- "$REPO_ROOT" && go build -trimpath -o "$BIN_DIR/relayrefuse" ./test/lab/cmd/relayrefuse)
  (cd -- "$REPO_ROOT" && go build -trimpath -o "$BIN_DIR/labinject" ./test/lab/overlay/inject)
fi

ALERT_URL=http://127.0.0.1:9090/api/v1/alerts

# start_prometheus NS JOB ADDRESS NAME
start_prometheus() {
  local ns=$1 job=$2 address=$3 dir="$OUTPUT_DIR/prometheus-$4"
  mkdir -m 0700 -- "$dir"
  python3 - "$REPO_ROOT/deploy/prometheus/zedhub-alerts.yml" "$dir/rules.yml" <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
text, count = re.subn(r"\b(\d+)m\b", lambda m: f"{int(m[1]) * 5}s", text)
if count < 10:
    sys.exit("the rules have no windows to scale")
open(sys.argv[2], "w", encoding="utf-8").write(text)
PY
  cat > "$dir/prometheus.yml" <<EOF
global:
  scrape_interval: 1s
  scrape_timeout: 1s
  evaluation_interval: 1s
rule_files: [rules.yml]
scrape_configs:
  - job_name: $job
    static_configs:
      - targets: ["$address"]
EOF
  lab_ns_spawn "$ns" "$PROMETHEUS" --config.file="$dir/prometheus.yml" --storage.tsdb.path="$dir/data" \
    --web.listen-address=127.0.0.1:9090 > "$OUTPUT_DIR/prometheus-$4.log" 2>&1 &
  CAPTURE_PIDS+=("$!") # relay_cleanup stops these first.
}

# firing NS prints the names of all alerts that fire, one on each line.
firing() {
  lab_ns_exec "$1" curl -sf --max-time 3 "$ALERT_URL" | python3 -c '
import json
import sys

alerts = json.load(sys.stdin)["data"]["alerts"]
print("\n".join(sorted({a["labels"]["alertname"] for a in alerts if a["state"] == "firing"})))'
}

ALLOWED=()
# expect_alert STEP NS ALERT SECONDS waits for ALERT and refuses any alert that no
# step has caused so far.
expect_alert() {
  local step=$1 ns=$2 alert=$3 limit=$4 start now extra
  ALLOWED+=("$alert")
  start=$(relay_now_ms)
  local deadline=$((SECONDS + limit))
  while ((SECONDS < deadline)); do
    now=$(firing "$ns") || now=
    if grep -Fxq -- "$alert" <<< "$now"; then
      extra=$(unexpected)
      if [[ -n "$extra" ]]; then
        relay_record "$step" FAIL "also firing: ${extra//$'\n'/ }"
      else
        relay_record "$step" PASS "$alert after $(($(relay_now_ms) - start)) ms"
      fi
      return 0
    fi
    sleep 0.5
  done
  relay_record "$step" FAIL "$alert did not fire within $limit s"
}

expect_clear() {
  local step=$1 ns=$2 alert=$3 limit=$4 start now
  start=$(relay_now_ms)
  local deadline=$((SECONDS + limit))
  while ((SECONDS < deadline)); do
    if now=$(firing "$ns") && ! grep -Fxq -- "$alert" <<< "$now"; then
      relay_record "$step" PASS "$alert ended after $(($(relay_now_ms) - start)) ms"
      return 0
    fi
    sleep 0.5
  done
  relay_record "$step" FAIL "$alert still fires after $limit s"
}

unexpected() {
  { firing "$SVC_NS"; firing "$RELAY2_NS"; } | grep -Fxv -f <(printf '%s\n' "${ALLOWED[@]-none}") | grep . || true
}

# Step 2: the cost of scraping. TCP from A to B crosses relay 2, because the
# topology drops UDP between them. Two rounds with and two without a scrape.
throughput() {
  local pid
  lab_ns_spawn "$MEMBER_B_NS" python3 -c '
import socket
import sys
import time

server = socket.create_server((sys.argv[1], 5001))
server.settimeout(20)
conn, _ = server.accept()
conn.settimeout(20)
total, start = 0, time.monotonic()
while data := conn.recv(1 << 16):
    total += len(data)
print(f"{total * 8 / (time.monotonic() - start) / 1e6:.1f}")' "$NODE_B_V4" > "$OUTPUT_DIR/throughput.tmp" &
  pid=$!
  sleep 1
  lab_ns_exec "$MEMBER_A_NS" python3 -c '
import socket
import sys
import time

conn = socket.create_connection((sys.argv[1], 5001), timeout=20)
end, block = time.monotonic() + 6, bytes(1 << 16)
while time.monotonic() < end:
    conn.sendall(block)' "$NODE_B_V4"
  wait "$pid"
  cat "$OUTPUT_DIR/throughput.tmp"
}
for _ in {1..100}; do
  lab_ns_exec "$MEMBER_A_NS" ping -n -c 1 -W 1 "$NODE_B_V4" >/dev/null 2>&1 && break
  sleep 0.2
done
# The grant of the setup allows ping only. The first policy must repeat it (ADR-201).
publish() {
  local file="$OUTPUT_DIR/policy.json" rule rules=
  local ends="\"sources\":[\"node:$NODE_A_ID\"],\"destinations\":[\"node:$NODE_B_ID\"]"
  for rule in "$@"; do
    rules+="${rules:+,}{$ends,$rule}"
  done
  printf '{"version":1,"groups":[],"tests":[],"allow":[%s]}\n' "$rules" > "$file"
  lab_ns_exec "$SVC_NS" "$BIN_DIR/labinject" -mode=publish-policy -db="$CTRL_DB_PATH" -network="$NETWORK_ID" -policy-file="$file"
}
ECHO_RULE='"protocol":"echo","destinationPorts":[]'
publish "$ECHO_RULE"
publish "$ECHO_RULE" '"protocol":"tcp","destinationPorts":[5001]'
# Nothing listens yet, so a refused connection shows that both filters admit it.
lab_ns_exec "$MEMBER_A_NS" python3 -c '
import socket
import sys
import time

for _ in range(30):
    try:
        socket.create_connection((sys.argv[1], 5001), timeout=1)
    except ConnectionRefusedError:
        sys.exit()
    except OSError:
        time.sleep(0.2)
sys.exit(1)' "$NODE_B_V4" || lab_die "the TCP policy is not in force"
PLAIN=() SCRAPED=()
for _ in 1 2; do
  PLAIN+=("$(throughput)")
  lab_ns_spawn "$RELAY2_NS" bash -c 'while :; do curl -s --max-time 3 "http://$0/metrics" >/dev/null; sleep 1; done' "$RELAY_METRICS" &
  SCRAPER=$!
  SCRAPED+=("$(throughput)")
  relay_stop_pid "$SCRAPER" 5 || true
done
if (IFS=$' \n'; awk -v v="${PLAIN[*]} ${SCRAPED[*]}" 'BEGIN { n = split(v, a, " "); for (i in a) if (a[i] <= 0) exit 1; exit n != 4 }'); then
  relay_record step2_throughput PASS "$(IFS=' '; echo "mbit_plain=${PLAIN[*]} mbit_scraped=${SCRAPED[*]}")"
else
  relay_record step2_throughput FAIL "a transfer over the relay failed"
fi

# Step 3: a healthy system causes no alert, longer than the longest scaled window.
start_prometheus "$SVC_NS" zedhub-controller "$CTRL_METRICS" controller
start_prometheus "$RELAY2_NS" zedhub-relay "$RELAY_METRICS" relay
sleep 60
EXTRA=$(unexpected)
HEALTHY=$(for ns in "$SVC_NS" "$RELAY2_NS"; do
  lab_ns_exec "$ns" curl -sf --max-time 3 'http://127.0.0.1:9090/api/v1/targets?state=active' | grep -o '"health":"up"' || true
done | wc -l)
if [[ -z "$EXTRA" && "$HEALTHY" -eq 2 ]]; then
  relay_record step3_quiet PASS "no alert in 60 s, both targets are up"
else
  relay_record step3_quiet FAIL "targets_up=$HEALTHY firing: ${EXTRA//$'\n'/ }"
fi

# Step 4: refused tokens (AB-08).
lab_ns_exec "$MEMBER_C_NS" "$BIN_DIR/relayrefuse" --addr "$RELAY2_IP:443" --server-name "$RELAY2_TLS_NAME" --ca "$CA_CERT" --count 60 > "$OUTPUT_DIR/relayrefuse.log" 2>&1 &
REFUSE_PID=$!
expect_alert step4_refused_tokens "$RELAY2_NS" ZedhubRelayAbuse 40
wait "$REFUSE_PID" || relay_record step4_client FAIL "the relay did not refuse each token"
expect_clear step4_ends "$RELAY2_NS" ZedhubRelayAbuse 80

# Step 5: a file limit just above the present use.
OPEN_FILES=$(relay_metric "$RELAY2_NS" "$RELAY_METRICS" zedhub_process_open_files)
FILES_BEFORE=$(prlimit --pid "$RELAY2_PID" --nofile --noheadings --output SOFT | tr -d ' ')
prlimit --pid "$RELAY2_PID" --nofile="$((OPEN_FILES + 2)):"
expect_alert step5_files "$RELAY2_NS" ZedhubFilesNearlyExhausted 30
prlimit --pid "$RELAY2_PID" --nofile="$FILES_BEFORE:"
expect_clear step5_ends "$RELAY2_NS" ZedhubFilesNearlyExhausted 30

# Step 6: a certificate that ends in a day, loaded without a restart.
cp -- "$FIXTURE_DIR/short.crt" "$R2_CERT"
cp -- "$FIXTURE_DIR/short.key" "$R2_KEY"
kill -HUP "$RELAY2_PID"
expect_alert step6_certificate "$RELAY2_NS" ZedhubRelayCertificateExpiring 30

# Step 7: another process holds the write lock of the database.
python3 - "$CTRL_DB_PATH" <<'PY' &
import signal
import sqlite3
import sys

db = sqlite3.connect(sys.argv[1], isolation_level=None, timeout=10)
db.execute("BEGIN IMMEDIATE")
signal.sigwait({signal.SIGTERM})
db.execute("ROLLBACK")
PY
LOCK_PID=$!
CAPTURE_PIDS+=("$LOCK_PID")
expect_alert step7_database "$SVC_NS" ZedhubDatabaseUnavailable 60
relay_stop_pid "$LOCK_PID" 5 || true
expect_clear step7_ends "$SVC_NS" ZedhubDatabaseUnavailable 60

# Step 8: B is gone, so the relay has no receiver for the traffic of A.
relay_stop_pid "$DAEMON_B_PID" 10 || true
DAEMON_B_PID=
lab_ns_spawn "$MEMBER_A_NS" ping -n -i 0.1 "$NODE_B_V4" >/dev/null 2>&1 &
PING_PID=$!
CAPTURE_PIDS+=("$PING_PID")
expect_alert step8_drops "$RELAY2_NS" ZedhubRelayDrops 60
relay_stop_pid "$PING_PID" 5 || true

# Step 9: the relay stops and starts again.
relay_stop_pid "$RELAY2_PID" 10 || true
RELAY2_PID=
expect_alert step9_relay_down "$RELAY2_NS" ZedhubComponentDown 40
start_relay_proc "$RELAY2_NS" "$R2_CFG" "$OUTPUT_DIR/relay-2.log" RELAY2_PID "relay2"
expect_clear step9_ends "$RELAY2_NS" ZedhubComponentDown 40

# Step 10: the controller stops. The relay keeps its state for 5 minutes.
relay_stop_pid "$CTRL_PID" 10 || true
CTRL_PID=
expect_alert step10_controller_down "$SVC_NS" ZedhubComponentDown 40
expect_alert step10_relay_state "$RELAY2_NS" ZedhubRelayStale 340

if relay_assert_no_secrets; then
  relay_record ab21_no_secrets_in_evidence PASS "no pre-auth key or private key headers in output"
fi
((STEP_FAILURES == 0)) || exit 1
