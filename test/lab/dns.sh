#!/usr/bin/env bash
# P3-09 privileged Linux NAT-lab check of internal DNS (ADR-209). Agent A runs in
# its own mount namespace with its own /etc, so the resolver of the host stays
# untouched. Reuses test/lab/run.sh (ZHLAB_TOPOLOGY_ONLY=1) and the helpers of
# test/lab/lib/relay.sh; removes all zhlab- resources on exit, error or signal.
set +x
set -Eeuo pipefail
IFS=$'\n\t'
if [[ "${1:-}" == -h || "${1:-}" == --help ]]; then
  cat <<'EOF'
Usage: test/lab/dns.sh [--output DIR]
Runs one controller, two small DNS servers, and agents A and B in zhlab-
namespaces. Checks that DNS off changes nothing, that names, reverse lookups,
split routes and other names go to the right place, that a hidden peer and a
missing name look the same, that A restores its resolv.conf after "down" and
after a crash, and that B leaves the resolver of the host alone.
Set ZHLAB_BIN_DIR to reuse prebuilt binaries (zedhub-controller, zedhubd,
zedhub); otherwise they are built.
EOF
  exit 0
fi

DNS_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$DNS_DIR/../.." && pwd)
# shellcheck source=lib/common.sh
source "$DNS_DIR/lib/common.sh"
# shellcheck source=lib/relay.sh
source "$DNS_DIR/lib/relay.sh"

OUTPUT_DIR=
while (($#)); do
  case "$1" in
    --output) (($# >= 2)) || lab_die "--output requires a directory"; OUTPUT_DIR=$2; shift ;;
    -h|--help) exit 0 ;;
    *) lab_die "unknown argument: $1" ;;
  esac
  shift
done

[[ $(uname -s) == Linux ]] || lab_die "requires Linux on the dedicated lab VM"
lab_require_commands ip nft go openssl python3 tcpdump tc ss ping awk grep cmp sha256sum wc unshare nsenter getent
[[ $(id -u) -eq 0 ]] || lab_die "requires root on the dedicated lab VM"
[[ -r /proc/self/ns/net ]] || lab_die "kernel network namespace support is unavailable"

if [[ -n "${ZHLAB_BIN_DIR:-}" ]]; then
  relay_valid_bin_dir "$ZHLAB_BIN_DIR"
fi

if [[ -n "$OUTPUT_DIR" ]]; then
  relay_validate_output_dir "$OUTPUT_DIR"
  for existing in "$OUTPUT_DIR"/dns-*.txt "$OUTPUT_DIR"/result.txt "$OUTPUT_DIR"/manifest.txt; do
    if [[ -e "$existing" || -L "$existing" ]]; then
      lab_die "existing dns lab evidence: use a fresh output directory"
    fi
  done
  (umask 077; mkdir -p -- "$OUTPUT_DIR")
  OUTPUT_DIR=$(cd -P -- "$OUTPUT_DIR" && pwd)
fi

ZHLAB_RESULT_PREFIX=dns
FIXTURE_DIR=
FIXTURE_DIR_OWNED=0
CTRL_PID=
UPSTREAM_PID=
DAEMON_A_PID=
DAEMON_B_PID=
STEP_FAILURES=0
DNS_CLEANED=0
ROOT_LINKS_OK=false
ROOT_NFT_OK=false

dns_cleanup() {
  local status=$?
  trap '' INT TERM
  [[ $DNS_CLEANED -eq 1 ]] && return "$status"
  DNS_CLEANED=1
  set +e

  local pid
  for pid in "$DAEMON_A_PID" "$DAEMON_B_PID"; do
    relay_stop_pid "$pid" 10 || true
  done
  relay_stop_pid "$UPSTREAM_PID" 5 || true
  relay_stop_pid "$CTRL_PID" 10 || true

  if [[ "$FIXTURE_DIR_OWNED" == 1 && -n "$FIXTURE_DIR" && -d "$FIXTURE_DIR" ]]; then
    rm -rf -- "$FIXTURE_DIR" || { ((status != 0)) || status=1; }
  fi

  if [[ -n "${OUTPUT_DIR:-}" && -f "$OUTPUT_DIR/root-links.before.txt" ]]; then
    ip -o link show > "$OUTPUT_DIR/root-links.after.txt" || { ((status != 0)) || status=1; }
    nft --stateless list ruleset | sha256sum > "$OUTPUT_DIR/root-nft.after.sha256" || { ((status != 0)) || status=1; }
    if cmp -s "$OUTPUT_DIR/root-links.before.txt" "$OUTPUT_DIR/root-links.after.txt"; then
      ROOT_LINKS_OK=true
    else
      echo "test-lab-dns: root links changed during run" >&2
      ((status != 0)) || status=1
    fi
    if cmp -s "$OUTPUT_DIR/root-nft.before.sha256" "$OUTPUT_DIR/root-nft.after.sha256"; then
      ROOT_NFT_OK=true
    else
      echo "test-lab-dns: root nftables ruleset changed during run" >&2
      ((status != 0)) || status=1
    fi
    printf 'root_links_unchanged=%s\nroot_nft_unchanged=%s\nstep_failures=%d\n' \
      "$ROOT_LINKS_OK" "$ROOT_NFT_OK" "$STEP_FAILURES" > "$OUTPUT_DIR/dns-summary.txt" || true
  fi

  if ((STEP_FAILURES > 0 && status == 0)); then
    status=1
  fi
  if declare -F cleanup >/dev/null 2>&1; then
    (exit "$status")
    cleanup
  fi
  exit "$status"
}

trap dns_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ -n "$OUTPUT_DIR" ]]; then
  set -- --output "$OUTPUT_DIR"
else
  set --
fi
ZHLAB_TOPOLOGY_ONLY=1
# shellcheck source=run.sh
source "$DNS_DIR/run.sh"
[[ -n "${RUN_ID:-}" && -n "${SVC_NS:-}" && -n "${OUTPUT_DIR:-}" ]] || lab_die "topology setup did not initialize run state"
trap dns_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

relay_validate_output_dir "$OUTPUT_DIR"
chmod 700 -- "$OUTPUT_DIR"
OUTPUT_DIR=$(cd -P -- "$OUTPUT_DIR" && pwd)
ip -o link show > "$OUTPUT_DIR/root-links.before.txt"
nft --stateless list ruleset | sha256sum > "$OUTPUT_DIR/root-nft.before.sha256"
: > "$OUTPUT_DIR/result.txt"

RUN_DEADLINE=$((SECONDS + ${ZHLAB_DNS_BUDGET:-300}))
check_budget() {
  local label=$1
  ((SECONDS < RUN_DEADLINE)) || { relay_record "$label" "FAIL" "run exceeded its time budget"; exit 1; }
}

SHORT_ID=${RUN_ID:0:5}
MEMBER_A_NS="zhlab-$RUN_ID-symmetric-member"
NAT_A_NS="zhlab-$RUN_ID-symmetric-nat"
IF_NA_IN="zhlab-n4-$SHORT_ID"
IF_NA_EXT="zhlab-e4-$SHORT_ID"
lab_ns_exec "$NAT_A_NS" nft -f - <<EOF
add rule ip zhlab-${RUN_ID}-4 postrouting oifname "${IF_NA_EXT}" ip saddr 10.77.4.0/24 meta l4proto { tcp, udp } snat to 198.18.4.2
insert rule ip zhlab-${RUN_ID}-4 forward iifname "${IF_NA_IN}" oifname "${IF_NA_EXT}" ip saddr 10.77.4.0/24 meta l4proto tcp accept
EOF

# No traffic between A and B is needed here, so B shares the namespace of the servers.
MEMBER_B_NS=$SVC_NS
for ns in "$MEMBER_A_NS" "$NAT_A_NS" "$SVC_NS"; do
  lab_ns_exec "$ns" ip link set lo up
done

FIXTURE_DIR="$OUTPUT_DIR/fixtures"
mkdir -m 0700 -- "$FIXTURE_DIR"
FIXTURE_DIR_OWNED=1

if [[ -n "${ZHLAB_BIN_DIR:-}" ]]; then
  BIN_DIR="$ZHLAB_BIN_DIR"
else
  BIN_DIR="$FIXTURE_DIR/bin"
  mkdir -m 0700 -- "$BIN_DIR"
  (
    cd -- "$REPO_ROOT"
    go build -trimpath -o "$BIN_DIR/zedhub-controller" ./cmd/zedhub-controller
    go build -trimpath -o "$BIN_DIR/zedhubd" ./cmd/zedhubd
    go build -trimpath -o "$BIN_DIR/zedhub" ./cmd/zedhub
  )
fi

CTRL_IP="198.18.4.1"
CTRL_ID="controller.zhlab.test"
CTRL_URL="https://${CTRL_IP}:443"

CA_CERT="$FIXTURE_DIR/ca.crt"
CA_KEY="$FIXTURE_DIR/ca.key"
CA_EXT="$FIXTURE_DIR/ca.ext"
CA_SRL="$FIXTURE_DIR/ca.srl"
CTRL_CERT="$FIXTURE_DIR/controller.crt"
CTRL_KEY="$FIXTURE_DIR/controller.key"
PEPPER_FILE="$FIXTURE_DIR/pepper.key"

relay_make_ca "$CA_CERT" "$CA_KEY" "$CA_EXT"
relay_issue_leaf_cert "$CA_CERT" "$CA_KEY" "$CA_SRL" "$CTRL_CERT" "$CTRL_KEY" "$CTRL_IP" "$CTRL_ID"
rm -f -- "$CA_KEY" "$CA_EXT" "$CA_SRL"
(umask 077; openssl rand -out "$PEPPER_FILE" 32 >/dev/null 2>&1; chmod 600 -- "$PEPPER_FILE")

CTRL_DB_DIR="$OUTPUT_DIR/controller-db"
CTRL_DB_PATH="$CTRL_DB_DIR/controller.db"
RELAY_KEY_DIR="$FIXTURE_DIR/relay-keys"
AGENT_A_DIR="$OUTPUT_DIR/agent-a"
AGENT_B_DIR="$OUTPUT_DIR/agent-b"
mkdir -m 0700 -- "$CTRL_DB_DIR" "$RELAY_KEY_DIR" "$AGENT_A_DIR" "$AGENT_B_DIR"

{
  echo "run_id=$RUN_ID"
  echo "kernel=$(uname -sr)"
  echo "nft=$(nft --version 2>&1)"
  echo "synthetic_only=true"
  echo "portMapping=false"
  echo "budget_seconds=300"
} > "$OUTPUT_DIR/manifest.txt"

dns_write_agent_config() {
  local path=$1 state_dir=$2 ifname=$3
  (
    umask 077
    mkdir -m 0700 -p -- "$state_dir"
    # Keep router port mapping off as in the other NAT-lab scripts (ADR-187).
    printf '{"controllerURL":"%s","controllerID":"%s","caFile":"%s","relayCAFile":"%s","stateDir":"%s","listenPort":51820,"interfaceName":"%s","portMapping":false}\n' \
      "$CTRL_URL" "$CTRL_ID" "$CA_CERT" "$CA_CERT" "$state_dir" "$ifname" > "$path"
    chmod 600 -- "$path"
  )
}

extract_uuid_field() {
  local text=$1 key=$2 pat
  pat="(^|[[:space:]])${key}=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})([[:space:]]|$)"
  [[ $text =~ $pat ]] || { lab_die "could not parse $key"; return 1; }
  printf '%s\n' "${BASH_REMATCH[2]}"
}

extract_kv() {
  local text=$1 key=$2 pat
  pat="(^|[[:space:]])${key}=([^[:space:]]+)"
  [[ $text =~ $pat ]] || { lab_die "could not parse $key"; return 1; }
  printf '%s\n' "${BASH_REMATCH[2]}"
}

extract_node_id() {
  local text=$1 pat='"nodeID":"([0-9a-f-]+)"'
  [[ $text =~ $pat ]] || { lab_die "could not parse nodeID"; return 1; }
  printf '%s\n' "${BASH_REMATCH[1]}"
}

issue_preauth_key() {
  local out_file=$1 raw line
  (
    umask 077
    line=$(lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin preauth-key create \
      --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --network "$NETWORK_ID") || lab_die "preauth-key create failed"
    raw=${line#*key=}; raw=${raw%% *}
    [[ "$raw" == zhpa_* ]] || lab_die "unexpected preauth-key format"
    printf '%s\n' "$raw" > "$out_file"
    chmod 600 -- "$out_file"
  )
}

start_controller() {
  local start_line=0
  [[ -f "$OUTPUT_DIR/controller-serve.log" ]] && start_line=$(awk 'END{print NR}' "$OUTPUT_DIR/controller-serve.log")
  lab_ns_spawn "$SVC_NS" "$BIN_DIR/zedhub-controller" serve \
    --controller-id "$CTRL_ID" \
    --db "$CTRL_DB_PATH" \
    --pepper-file "$PEPPER_FILE" \
    --relay-key-dir "$RELAY_KEY_DIR" \
    --tls-cert "$CTRL_CERT" \
    --tls-key "$CTRL_KEY" \
    --listen "${CTRL_IP}:443" \
    --source-attribution direct-tcp \
    >> "$OUTPUT_DIR/controller-serve.log" 2>&1 &
  CTRL_PID=$!
  relay_wait_for_log "$OUTPUT_DIR/controller-serve.log" "$CTRL_PID" "$start_line" "zedhub-controller listening on" 15 "controller"
}

# Two synthetic DNS servers: port 53 is the resolver that A had before, port 5353
# serves the split route. Each writes the names that reach it.
UPSTREAM_LOG="$OUTPUT_DIR/dns-upstream.txt"
UPSTREAM_PY="$FIXTURE_DIR/upstream.py"
cat > "$UPSTREAM_PY" <<'PY'
import socket, struct, sys, threading

def serve(port, address, tag):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((sys.argv[1], port))
    print(f"{tag} ready", flush=True)
    while True:
        q, peer = s.recvfrom(4096)
        labels, i = [], 12
        while q[i]:
            labels.append(q[i + 1:i + 1 + q[i]].decode("ascii", "replace"))
            i += q[i] + 1
        end = i + 5
        qtype = struct.unpack("!H", q[i + 1:i + 3])[0]
        print(f"{tag} {'.'.join(labels).lower()}", flush=True)
        answers = b""
        if qtype == 1:
            answers = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(address)
        s.sendto(q[:2] + struct.pack("!HHHHH", 0x8180, 1, 1 if answers else 0, 0, 0) + q[12:end] + answers, peer)

threading.Thread(target=serve, args=(5353, "192.0.2.53", "split"), daemon=True).start()
serve(53, "192.0.2.80", "previous")
PY

SOCK_A="$AGENT_A_DIR/agent.sock"
SOCK_B="$AGENT_B_DIR/agent.sock"
CFG_A="$AGENT_A_DIR/agent.json"
CFG_B="$AGENT_B_DIR/agent.json"
ETC_A="$AGENT_A_DIR/etc"
ORIGINAL_A="$OUTPUT_DIR/dns-resolv-original.txt"
NAME_B=lab-b
DOMAIN=net1.zedhub.internal

# A sees the /etc of the host, but its changes stay in $ETC_A: an overlay mount in
# a mount namespace of its own.
start_agent_a() {
  lab_ns_spawn "$MEMBER_A_NS" unshare --mount --propagation private \
    bash -c 'mount -t overlay overlay -o "lowerdir=/etc,upperdir=$1,workdir=$1.work" /etc && exec "$2" --config "$3" --socket "$4"' _ \
    "$ETC_A" "$BIN_DIR/zedhubd" "$CFG_A" "$SOCK_A" >> "$OUTPUT_DIR/zedhubd-a.log" 2>&1 &
  DAEMON_A_PID=$!
  relay_wait_for_socket "$SOCK_A" "$DAEMON_A_PID" 15 "member-a"
}

in_a() { nsenter --target "$DAEMON_A_PID" --mount --net -- "$@"; }
ctl() { lab_ns_exec "$SVC_NS" "$BIN_DIR/zedhub-controller" admin "$@"; }
address_of() { in_a getent ahostsv4 "$1" 2>/dev/null | awk 'NR==1{print $1}'; }

# expect_address waits until name has the address; "" means that it has none.
expect_address() {
  local name=$1 want=$2 deadline=$((SECONDS + ${3:-20})) got=
  while ((SECONDS < deadline)); do
    got=$(address_of "$name") || true
    [[ "$got" == "$want" ]] && return 0
    sleep 0.3
  done
  REASON="$name: got '${got}', want '${want}'"
  return 1
}

# wait_state waits for the DNS state of an agent.
wait_state() {
  relay_wait_for_status "$1" "$2" "$3" "$OUTPUT_DIR/dns-status.txt" present "\"dnsState\":\"$4\"" 30 "DNS state $4"
}

host_resolver() {
  { readlink /etc/resolv.conf || true; sha256sum < /etc/resolv.conf; resolvectl dns 2>/dev/null || true; } | sha256sum
}

enroll() {
  local ns=$1 sock=$2 key=$3
  issue_preauth_key "$key"
  lab_ns_exec "$ns" "$BIN_DIR/zedhub" up --socket "$sock" --controller "$CTRL_URL" --network "$NETWORK_ID" \
    --preauth-key-file "$key" --json > /dev/null
  rm -f -- "$key"
}

# Step 1: controller, DNS servers, two agents and a grant. DNS is still off.
HOST_BEFORE=$(host_resolver)
start_controller
ctl bootstrap --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" >/dev/null
NETWORK_ID=$(extract_uuid_field "$(ctl network create --db "$CTRL_DB_PATH" --pepper-file "$PEPPER_FILE" --name net1 --ipv4-prefix 100.64.10.0/24)" id)
lab_ns_spawn "$SVC_NS" python3 "$UPSTREAM_PY" "$CTRL_IP" > "$UPSTREAM_LOG" 2>&1 &
UPSTREAM_PID=$!
relay_wait_for_log "$UPSTREAM_LOG" "$UPSTREAM_PID" 0 "previous ready" 10 "DNS servers"

mkdir -m 0755 -- "$ETC_A" "$ETC_A.work"
printf 'hosts: files dns\n' > "$ETC_A/nsswitch.conf"
printf '127.0.0.1 localhost\n' > "$ETC_A/hosts"
printf '# resolver of the lab\nnameserver %s\noptions timeout:2 attempts:1\n' "$CTRL_IP" > "$ETC_A/resolv.conf"
chmod 644 -- "$ETC_A"/*
cp -- "$ETC_A/resolv.conf" "$ORIGINAL_A"
dns_write_agent_config "$CFG_A" "$AGENT_A_DIR/state" zhlab-wga
dns_write_agent_config "$CFG_B" "$AGENT_B_DIR/state" zhlab-wgb
start_agent_a
lab_ns_spawn "$MEMBER_B_NS" "$BIN_DIR/zedhubd" --config "$CFG_B" --socket "$SOCK_B" > "$OUTPUT_DIR/zedhubd-b.log" 2>&1 &
DAEMON_B_PID=$!
relay_wait_for_socket "$SOCK_B" "$DAEMON_B_PID" 15 "member-b"
enroll "$MEMBER_A_NS" "$SOCK_A" "$FIXTURE_DIR/k_a.key"
enroll "$MEMBER_B_NS" "$SOCK_B" "$FIXTURE_DIR/k_b.key"
NODE_A_ID=$(extract_node_id "$(lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_A" --json)")
NODE_B_ID=$(extract_node_id "$(lab_ns_exec "$MEMBER_B_NS" "$BIN_DIR/zedhub" status --socket "$SOCK_B" --json)")
NODE_B_V4=$(extract_kv "$(ctl node get "$NODE_B_ID" --db "$CTRL_DB_PATH" --network "$NETWORK_ID")" ipv4)
ctl node rename "$NODE_B_ID" --name "$NAME_B" --db "$CTRL_DB_PATH" --network "$NETWORK_ID" >/dev/null
ctl grant create --db "$CTRL_DB_PATH" --network "$NETWORK_ID" --source "$NODE_A_ID" --dest "$NODE_B_ID" >/dev/null
relay_wait_for_status "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" "$OUTPUT_DIR/status-a-peer.json" present "\"nodeID\":\"$NODE_B_ID\"" 20 "member-a peer view"
wait_state "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" disabled
if cmp -s "$ORIGINAL_A" "$ETC_A/resolv.conf" && [[ "$(address_of www.example.test)" == 192.0.2.80 ]]; then
  relay_record step1_off PASS "DNS off: resolv.conf unchanged, the previous resolver answers"
else
  relay_record step1_off FAIL "DNS off changed the resolver"
fi

# Step 2: DNS on. Every kind of name goes to its own place.
check_budget step2_names
ctl dns set --db "$CTRL_DB_PATH" --network "$NETWORK_ID" --enable --route "corp.example=${CTRL_IP}:5353" > "$OUTPUT_DIR/dns-set.txt"
wait_state "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" active
REASON=
if expect_address "$NAME_B.$DOMAIN" "$NODE_B_V4" && expect_address www.corp.example 192.0.2.53 &&
  expect_address other.example.test 192.0.2.80 && expect_address "missing.$DOMAIN" "" 3; then
  REVERSE=$(in_a getent hosts "$NODE_B_V4" | awk '{print $2}') || true
  [[ "$REVERSE" == "$NAME_B.$DOMAIN" ]] || REASON="reverse lookup gave '$REVERSE'"
fi
grep -Fq 'split www.corp.example' "$UPSTREAM_LOG" || REASON="${REASON:-the split server saw no query}"
if grep -Eq 'zedhub\.internal|in-addr\.arpa|previous .*corp\.example' "$UPSTREAM_LOG"; then
  REASON="a private name left the host"
fi
if [[ -z "$REASON" ]]; then
  relay_record step2_names PASS "peer, reverse, split and other names answered; no private name reached an upstream"
else
  relay_record step2_names FAIL "$REASON"
fi

# Step 3: a rename and a lost grant take effect. Hidden and missing look the same.
check_budget step3_hidden
REASON=
ctl node rename "$NODE_B_ID" --name lab-b2 --db "$CTRL_DB_PATH" --network "$NETWORK_ID" >/dev/null
if expect_address "lab-b2.$DOMAIN" "$NODE_B_V4"; then
  expect_address "$NAME_B.$DOMAIN" "" 5 || true
fi
cat > "$FIXTURE_DIR/ask.py" <<'PY'
import socket, struct, sys
def ask(name):
    q = struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0)
    for l in name.split("."):
        q += bytes([len(l)]) + l.encode()
    q += b"\0" + struct.pack("!HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(q, ("127.0.0.55", 53))
    r = s.recv(4096)
    return r[:12] + r[len(q):], r[3] & 15
hidden, missing = ask(sys.argv[1]), ask(sys.argv[2])
sys.exit(0 if hidden == missing and hidden[1] == 3 else 1)
PY
if [[ -z "$REASON" ]]; then
  ctl grant revoke --db "$CTRL_DB_PATH" --network "$NETWORK_ID" --source "$NODE_A_ID" --dest "$NODE_B_ID" >/dev/null
  if expect_address "lab-b2.$DOMAIN" "" 20 && ! in_a python3 "$FIXTURE_DIR/ask.py" "lab-b2.$DOMAIN" "absent.$DOMAIN"; then
    REASON="a hidden name differs from a missing one"
  fi
fi
if [[ -z "$REASON" ]]; then
  relay_record step3_hidden PASS "rename took effect; a hidden peer gives the same NXDOMAIN as a missing name"
else
  relay_record step3_hidden FAIL "$REASON"
fi

# Step 4: "down" gives the resolver back byte for byte.
check_budget step4_down
MANAGED=false
grep -Fq 'managed by zedhubd' "$ETC_A/resolv.conf" && MANAGED=true
lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" down --socket "$SOCK_A" --json > /dev/null
if [[ "$MANAGED" == true ]] && cmp -s "$ORIGINAL_A" "$ETC_A/resolv.conf" && [[ ! -e "$AGENT_A_DIR/state/dns-backup.state" ]]; then
  relay_record step4_down PASS "down restored resolv.conf and removed the backup"
else
  relay_record step4_down FAIL "managed=${MANAGED}"
fi

# Step 5: a killed agent leaves its file behind; the next start repairs it before
# it looks for the controller.
check_budget step5_crash
lab_ns_exec "$MEMBER_A_NS" "$BIN_DIR/zedhub" up --socket "$SOCK_A" --json > /dev/null
wait_state "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" active
kill -KILL "$DAEMON_A_PID"
wait "$DAEMON_A_PID" 2>/dev/null || true
REASON=
grep -Fq 'managed by zedhubd' "$ETC_A/resolv.conf" || REASON="the crash left no managed file, so this step proves nothing"
relay_stop_pid "$CTRL_PID" 10 || true
CTRL_PID=
rm -f -- "$SOCK_A"
start_agent_a
cmp -s "$ORIGINAL_A" "$ETC_A/resolv.conf" || REASON=${REASON:-"the start did not restore resolv.conf"}
start_controller
wait_state "$MEMBER_A_NS" "$SOCK_A" "$DAEMON_A_PID" active
if [[ -z "$REASON" ]]; then
  relay_record step5_crash PASS "restored without a controller after SIGKILL, then active again"
else
  relay_record step5_crash FAIL "$REASON"
fi

# Step 6: B shares /etc with the host, so it must not change anything there.
wait_state "$MEMBER_B_NS" "$SOCK_B" "$DAEMON_B_PID" unavailable
if [[ "$(host_resolver)" == "$HOST_BEFORE" ]]; then
  relay_record step6_host PASS "B reports unavailable and the resolver of the host is unchanged"
else
  relay_record step6_host FAIL "the resolver of the host changed"
fi

# Step 7: AB-21 evidence scan. Agent logs must not name what was looked up.
if relay_assert_no_secrets && ! grep -Eq 'corp\.example|example\.test|lab-b|zedhub\.internal' "$OUTPUT_DIR/zedhubd-a.log"; then
  relay_record ab21_no_names_in_logs PASS "no secret and no looked-up name in the agent log"
else
  relay_record ab21_no_names_in_logs FAIL "a secret or a name is in the evidence"
fi

((STEP_FAILURES == 0)) || exit 1
