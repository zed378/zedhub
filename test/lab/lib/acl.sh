#!/usr/bin/env bash
# Helpers of test/lab/acl.sh, test/lab/subnet.sh and test/lab/exit.sh.
# Sourced after relay.sh.

PEER="$SCRIPT_DIR/lib/aclpeer.py"
if [[ ! -x "$BIN_DIR/labinject" ]]; then
  [[ -z "${ZHLAB_BIN_DIR:-}" ]] || lab_die "ZHLAB_BIN_DIR has no labinject"
  (cd -- "$REPO_ROOT" && go build -trimpath -o "$BIN_DIR/labinject" ./test/lab/overlay/inject)
fi

# count NS CHAIN VERDICT prints the packets that this chain accepted or dropped.
count() {
  lab_ns_exec "$1" nft -j list chain inet zedhub_filter "$2" | python3 -c '
import json, sys
total = 0
for entry in json.load(sys.stdin)["nftables"]:
    expr = entry.get("rule", {}).get("expr", [])
    if any(sys.argv[1] in e for e in expr):
        total += sum(e["counter"]["packets"] for e in expr if "counter" in e)
print(total)' "$3"
}

peer() {
  local ns=$1
  shift
  lab_ns_exec "$ns" python3 "$PEER" "$@" >/dev/null 2>&1
}

arrived() { awk -v want="arrived $1 $2" 'index($0, want) { n++ } END { print n + 0 }' "$OUTPUT_DIR/serve-$3.log"; }

# inject NS IF SRC DST KIND SPORT DPORT writes 10 packets into the tunnel
# interface, past the filter of the sending agent. The port from 40000 up changes
# with each packet: WireGuard joins UDP packets of one flow, and the filter would
# count them as one.
inject() {
  local sport=$6 dport=$7 i
  for ((i = 0; i < 10; i++)); do
    lab_ns_exec "$1" "$BIN_DIR/labinject" -mode=send-tun -ifname="$2" -src="$3" -dst="$4" \
      -kind="$5" -sport="$sport" -dport="$dport"
    ((sport < 40000)) || sport=$((sport + 1))
    ((dport < 40000)) || dport=$((dport + 1))
  done
}

# expect_drop LABEL RX_NS CHAIN inject-arguments: the receiver drops all 10
# packets in CHAIN and accepts none there.
expect_drop() {
  local label=$1 rx=$2 chain=$3 drops accepts got=0 i
  shift 3
  drops=$(count "$rx" "$chain" drop)
  accepts=$(count "$rx" "$chain" accept)
  inject "$@"
  for ((i = 0; i < 30; i++)); do
    got=$(($(count "$rx" "$chain" drop) - drops))
    ((got < 10)) || break
    sleep 0.1
  done
  accepts=$(($(count "$rx" "$chain" accept) - accepts))
  if ((got != 10 || accepts != 0)); then
    PROBLEMS+=" $label(dropped=$got,accepted=$accepts)"
  fi
}

# wait_tcp ADDRESS PORT SECONDS
wait_tcp() {
  local deadline=$((SECONDS + $3))
  while ((SECONDS < deadline)); do
    peer "$MEMBER_A_NS" tcp "$1" "$2" 16 && return 0
    sleep 0.2
  done
  return 1
}

# set_config FILE [KEY JSON]... changes keys of an agent configuration.
set_config() {
  python3 - "$@" <<'PY'
import json, sys
with open(sys.argv[1], "r+") as f:
    config = json.load(f)
    for key, value in zip(sys.argv[2::2], sys.argv[3::2]):
        config[key] = json.loads(value)
    f.seek(0)
    f.truncate()
    json.dump(config, f)
PY
}

# start_agent NAME [KEY JSON]... starts agent A, B or C again, with these keys
# changed in its configuration.
start_agent() {
  local name=$1 ns=MEMBER_$1_NS sock=SOCK_$1 cfg=CFG_$1 pid=DAEMON_$1_PID low=${1,,}
  shift
  set_config "${!cfg}" "$@"
  lab_ns_spawn "${!ns}" "$BIN_DIR/zedhubd" --config "${!cfg}" --socket "${!sock}" >> "$OUTPUT_DIR/zedhubd-$low.log" 2>&1 &
  printf -v "$pid" '%s' "$!"
  relay_wait_for_socket "${!sock}" "${!pid}" 10 "member-$low"
}

# verdict NAME PASS-TEXT records the step from PROBLEMS.
verdict() {
  if [[ -z "$PROBLEMS" ]]; then
    relay_record "$1" PASS "$2"
  else
    relay_record "$1" FAIL "problems:${PROBLEMS}"
  fi
  check_budget "$1"
}
