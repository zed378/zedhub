#!/usr/bin/env bash
# P2-01 privileged Linux NAT-lab STUN check. Reuses test/lab/run.sh's topology
# by sourcing it with ZHLAB_TOPOLOGY_ONLY=1 (all resources stay zhlab-scoped,
# no root-namespace changes, cleanup runs via run.sh's cleanup function).
set -Eeuo pipefail
IFS=$'\n\t'
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

usage() {
  cat <<'EOF'
Usage: test/lab/stun.sh [--output DIR]
Reuses the five NAT profiles from test/lab/run.sh, starts the real zedhub-relay
binary with strict root-owned 0600 JSON configs on two distinct service tuples
per profile (ports 7001 and 7002), runs test/lab/cmd/stunprobe over MuxBind,
verifies reported mappings against both the P2-01 table and router conntrack
translations, verifies a router-dropped STUN case times out with no mapping,
and checks relay logs for AB-21 compliance.
EOF
}

OUTPUT_DIR=
while (($#)); do
  case "$1" in
    --output) (($# >= 2)) || lab_die "--output requires a directory"; OUTPUT_DIR=$2; shift ;;
    -h|--help) usage; exit 0 ;;
    *) lab_die "unknown argument: $1" ;;
  esac
  shift
done

if [[ -n "$OUTPUT_DIR" ]]; then
  for existing in "$OUTPUT_DIR"/stun-*.json "$OUTPUT_DIR"/stun-*.txt "$OUTPUT_DIR"/stun-*.tsv \
                  "$OUTPUT_DIR"/relay-*.log "$OUTPUT_DIR"/manifest.txt; do
    if [[ -e "$existing" || -L "$existing" ]]; then
      lab_die "existing STUN lab evidence: use a fresh output directory"
    fi
  done
fi

ACTIVE_RELAY_PIDS=()
RUN_TMP=
LAST_RELAY_PID=

stop_relay() {
  local pid=$1 attempt rc=0
  if ! kill -0 "$pid" 2>/dev/null; then
    wait "$pid" 2>/dev/null || true
    return 0
  fi
  kill -TERM "$pid" 2>/dev/null || true
  # Bounded wait (120 * 50ms = 6s) exceeds stunserver.ShutdownTimeout (5s).
  for ((attempt=0; attempt<120; attempt++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" || rc=$?
      return "$rc"
    fi
    sleep 0.05
  done
  kill -KILL "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  return 1
}

stop_active_relays() {
  local pid rc=0
  for pid in "${ACTIVE_RELAY_PIDS[@]}"; do
    if ! stop_relay "$pid"; then
      rc=1
    fi
  done
  ACTIVE_RELAY_PIDS=()
  return "$rc"
}

stun_cleanup() {
  local status=$?
  trap '' INT TERM
  set +e
  if ! stop_active_relays; then
    if ((status == 0)); then status=1; fi
  fi
  if [[ -n "${RUN_TMP:-}" && -d "$RUN_TMP" ]]; then
    if ! rm -rf -- "$RUN_TMP"; then
      if ((status == 0)); then status=1; fi
    fi
  fi
  if declare -F cleanup >/dev/null 2>&1; then
    (exit "$status")
    cleanup
  fi
  exit "$status"
}

trap stun_cleanup EXIT

# Pass only run.sh-supported flags; empty `set --` prevents bash's `source`
# from forwarding stun.sh's original "$@" into run.sh.
if [[ -n "$OUTPUT_DIR" ]]; then
  set -- --output "$OUTPUT_DIR"
else
  set --
fi
ZHLAB_TOPOLOGY_ONLY=1
# shellcheck source=run.sh
source "$SCRIPT_DIR/run.sh"

[[ -n "${RUN_ID:-}" && -n "${SVC_NS:-}" && -n "${OUTPUT_DIR:-}" ]] || lab_die "topology setup did not initialize run state"
trap stun_cleanup EXIT

TMPDIR_BASE=${TMPDIR:-/tmp}
[[ "$TMPDIR_BASE" == /* ]] || lab_die "TMPDIR must be an absolute path"
RUN_TMP=$(mktemp -d "$TMPDIR_BASE/zhlab-stun-$RUN_ID.XXXXXX")
chmod 700 -- "$RUN_TMP"

[[ -f "$REPO_ROOT/cmd/zedhub-relay/main.go" ]] || lab_die "missing zedhub-relay source"
[[ -f "$SCRIPT_DIR/cmd/stunprobe/main.go" ]] || lab_die "missing stunprobe source"
RELAY_BIN="$RUN_TMP/zedhub-relay"
STUNPROBE_BIN="$RUN_TMP/stunprobe"
(
  cd -- "$REPO_ROOT"
  go build -trimpath -o "$RELAY_BIN" ./cmd/zedhub-relay
  go build -trimpath -o "$STUNPROBE_BIN" ./test/lab/cmd/stunprobe
)

write_relay_config() {
  local path=$1 listen_addr=$2
  [[ "$path" == /* && ! -L "$path" ]] || lab_die "unsafe relay config path"
  # internal/relay/config/load_linux.go requires root-owned regular file mode 0600.
  (
    umask 077
    printf '{"stunListen":["%s"]}\n' "$listen_addr" > "$path"
  )
  chmod 600 -- "$path"
}

wait_relay() {
  local log=$1 pid=$2 attempt
  # Bounded readiness wait (100 * 50ms = 5s, initial value).
  for ((attempt=0; attempt<100; attempt++)); do
    if grep -F 'event=start outcome=success reason=none' "$log" >/dev/null 2>&1; then
      return 0
    fi
    kill -0 "$pid" 2>/dev/null || lab_die "zedhub-relay exited before readiness (see $log)"
    sleep 0.05
  done
  lab_die "zedhub-relay readiness timed out (see $log)"
}

# Sets LAST_RELAY_PID in the caller shell; do not invoke inside $(...).
start_relay() {
  local label=$1 listen_addr=$2
  local cfg="$RUN_TMP/relay-$label.json"
  local log="$OUTPUT_DIR/relay-$label.log"
  local pid
  write_relay_config "$cfg" "$listen_addr"
  lab_ns_spawn "$SVC_NS" "$RELAY_BIN" --config "$cfg" >"$log" 2>&1 &
  pid=$!
  ACTIVE_RELAY_PIDS+=("$pid")
  LAST_RELAY_PID=$pid
  wait_relay "$log" "$pid"
}

verify_relay_log() {
  local log=$1
  shift
  local marker forbidden
  for marker in 'event=listen outcome=success reason=none' \
                'event=start outcome=success reason=none' \
                'event=shutdown outcome=success reason=none'; do
    grep -F -- "$marker" "$log" >/dev/null || lab_die "relay log missing lifecycle event '$marker' ($log)"
  done
  # AB-21: relay stderr must never contain client, mapped, or service addresses.
  for forbidden in "$@"; do
    lab_grep_absent -F -- "$forbidden" "$log" || lab_die "relay log leaked address ($log)"
  done
}

assert_single_line() {
  local file=$1
  awk 'END { exit (NR == 1 ? 0 : 1) }' "$file" || lab_die "expected exactly one JSON line in $file"
}

json_int() {
  local file=$1 key=$2 val
  val=$(sed -n "s/.*\"${key}\":\([0-9][0-9]*\).*/\1/p" "$file")
  [[ "$val" =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "$val"
}

json_str() {
  local file=$1 key=$2 val
  val=$(sed -n "s/.*\"${key}\":\"\([^\"]*\)\".*/\1/p" "$file")
  [[ -n "$val" ]] || return 1
  printf '%s\n' "$val"
}

json_mapped_for() {
  local file=$1 srv=$2 val
  val=$(awk -v s="\"server\":\"$srv\",\"mapped\":\"" '
    {
      idx = index($0, s)
      if (idx > 0) {
        rest = substr($0, idx + length(s))
        q = index(rest, "\"")
        if (q > 1) { print substr(rest, 1, q - 1) }
      }
    }
  ' "$file")
  [[ "$val" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+$ ]] || return 1
  printf '%s\n' "$val"
}

read_conntrack_udp() {
  local ns=$1 out=$2
  if lab_ns_exec "$ns" test -r /proc/net/nf_conntrack; then
    lab_ns_exec "$ns" cat /proc/net/nf_conntrack > "$out"
  elif command -v conntrack >/dev/null 2>&1; then
    lab_ns_exec "$ns" conntrack -L -p udp > "$out" 2>/dev/null
  else
    lab_die "neither /proc/net/nf_conntrack nor conntrack is available in $ns"
  fi
}

conntrack_reply_tuple() {
  local file=$1 orig_src=$2 orig_dst=$3 orig_sport=$4 orig_dport=$5 val
  val=$(awk -v os="$orig_src" -v od="$orig_dst" -v osp="$orig_sport" -v odp="$orig_dport" '
    /udp/ {
      osrc=""; odst=""; osport=""; odport=""
      rsrc=""; rdst=""; rsport=""; rdport=""
      seen=0
      for (i=1; i<=NF; i++) {
        if ($i ~ /^src=/) {
          v=substr($i, 5)
          if (seen == 0) { osrc=v; seen=1 } else { rsrc=v; seen=2 }
        } else if ($i ~ /^dst=/) {
          v=substr($i, 5)
          if (seen == 1) odst=v; else if (seen == 2) rdst=v
        } else if ($i ~ /^sport=/) {
          v=substr($i, 7)
          if (seen == 1) osport=v; else if (seen == 2) rsport=v
        } else if ($i ~ /^dport=/) {
          v=substr($i, 7)
          if (seen == 1) odport=v; else if (seen == 2) rdport=v
        }
      }
      if (osrc == os && odst == od && osport == osp && odport == odp &&
          rsrc == od && rsport == odp && rdst != "" && rdport != "") {
        print rdst ":" rdport
        exit 0
      }
    }
  ' "$file")
  [[ "$val" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+$ ]] || return 1
  printf '%s\n' "$val"
}

nft_drop_packets() {
  local file=$1 saddr=$2 daddr=$3 dport=$4 val
  val=$(awk -v sa="$saddr" -v da="$daddr" -v dp="$dport" '
    index($0, "ip saddr " sa " ") > 0 &&
    index($0, "ip daddr " da " ") > 0 &&
    index($0, "udp dport " dp " ") > 0 &&
    index($0, "drop") > 0 {
      for (i=1; i<NF; i++) {
        if ($i == "packets") {
          print $(i+1)
          exit 0
        }
      }
    }
  ' "$file")
  [[ "$val" =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "$val"
}

profile_table_index() {
  case "$1" in
    full-cone) echo 1 ;;
    restricted-cone) echo 2 ;;
    port-restricted) echo 3 ;;
    symmetric) echo 4 ;;
    *) lab_die "unknown single-router profile: $1" ;;
  esac
}

expected_mapping_for() {
  case "$1" in
    full-cone|restricted-cone|port-restricted|cgnat) echo endpoint-independent ;;
    symmetric) echo port-dependent ;;
    *) lab_die "unknown profile: $1" ;;
  esac
}

{
  echo "run_id=$RUN_ID"
  echo "kernel=$(uname -sr)"
  echo "nft=$(nft --version 2>&1)"
  echo "profiles=full-cone,restricted-cone,port-restricted,symmetric,cgnat"
  echo "cgnat_local_model=port-restricted"
  echo "cgnat_provider_model=restricted-cone"
  echo "service_ports=7001,7002"
  echo "member_local_port=40000"
  echo "probe_timeout=10s"
  echo "relay_readiness_attempts=100 relay_readiness_interval=50ms (initial values)"
  echo "synthetic_only=true"
} > "$OUTPUT_DIR/manifest.txt"

mapfile -t PROFILE_ROWS < "$OUTPUT_DIR/profiles.tsv"
[[ ${#PROFILE_ROWS[@]} -eq 5 ]] || lab_die "expected 5 profiles in profiles.tsv, found ${#PROFILE_ROWS[@]}"

PR_MEMBER= PR_NAT= PR_IP= PR_SERVICE= PR_PUBLIC=

for row in "${PROFILE_ROWS[@]}"; do
  [[ -n "$row" ]] || continue
  IFS=$'\t' read -r profile member nat member_ip public_ip service_ip uncontacted_ip <<<"$row"
  if [[ "$profile" == port-restricted ]]; then
    PR_MEMBER=$member
    PR_NAT=$nat
    PR_IP=$member_ip
    PR_SERVICE=$service_ip
    PR_PUBLIC=$public_ip
  fi

  s1="$service_ip:7001"
  s2="$service_ip:7002"
  expect_mapping=$(expected_mapping_for "$profile")
  out_json="$OUTPUT_DIR/stun-$profile.json"
  err_log="$OUTPUT_DIR/stun-$profile.stderr.log"

  start_relay "$profile-7001" "$s1"
  start_relay "$profile-7002" "$s2"

  lab_ns_exec "$member" "$STUNPROBE_BIN" -local-port=40000 -servers="$s1,$s2" -timeout=10s >"$out_json" 2>"$err_log"
  [[ ! -s "$err_log" ]] || lab_die "stunprobe emitted unexpected stderr for $profile ($err_log)"
  assert_single_line "$out_json"

  local_port=$(json_int "$out_json" localPort) || lab_die "missing localPort in $out_json"
  answered=$(json_int "$out_json" answered) || lab_die "missing answered in $out_json"
  timed_out=$(json_int "$out_json" timedOut) || lab_die "missing timedOut in $out_json"
  mapping=$(json_str "$out_json" mapping) || lab_die "missing mapping in $out_json"
  m1=$(json_mapped_for "$out_json" "$s1") || lab_die "missing mapped address for $s1 in $out_json"
  m2=$(json_mapped_for "$out_json" "$s2") || lab_die "missing mapped address for $s2 in $out_json"

  [[ "$local_port" -eq 40000 ]] || lab_die "$profile used localPort $local_port, expected 40000"
  [[ "$answered" -eq 2 && "$timed_out" -eq 0 ]] || lab_die "$profile unexpected counts: answered=$answered timedOut=$timed_out"
  [[ "$mapping" == "$expect_mapping" ]] || lab_die "$profile mapping=$mapping, expected $expect_mapping"

  m1_ip=${m1%:*} m1_port=${m1#*:}
  m2_ip=${m2%:*} m2_port=${m2#*:}
  [[ "$m1_ip" == "$public_ip" && "$m2_ip" == "$public_ip" ]] || lab_die "$profile mapped IPs ($m1_ip, $m2_ip) != $public_ip"
  if [[ "$expect_mapping" == endpoint-independent ]]; then
    [[ "$m1" == "$m2" ]] || lab_die "$profile expected M1 == M2 ($m1 vs $m2)"
  else
    [[ "$m1_port" != "$m2_port" ]] || lab_die "$profile expected distinct mapped ports ($m1 vs $m2)"
  fi

  # Verify the reported mapping against live router conntrack state and save nft state.
  if [[ "$profile" == cgnat ]]; then
    provider="zhlab-$RUN_ID-cgnat-provider"
    lab_ns_exec "$nat" nft list table ip "zhlab-$RUN_ID-cgnat-local" > "$OUTPUT_DIR/stun-nft-cgnat-local.txt"
    lab_ns_exec "$provider" nft list table ip "zhlab-$RUN_ID-cgnat-provider" > "$OUTPUT_DIR/stun-nft-cgnat-provider.txt"
    read_conntrack_udp "$nat" "$OUTPUT_DIR/stun-conntrack-cgnat-local.txt"
    read_conntrack_udp "$provider" "$OUTPUT_DIR/stun-conntrack-cgnat-provider.txt"

    inner1=$(conntrack_reply_tuple "$OUTPUT_DIR/stun-conntrack-cgnat-local.txt" "$member_ip" "$service_ip" 40000 7001) \
      || lab_die "cgnat-local conntrack missing entry for 7001"
    inner2=$(conntrack_reply_tuple "$OUTPUT_DIR/stun-conntrack-cgnat-local.txt" "$member_ip" "$service_ip" 40000 7002) \
      || lab_die "cgnat-local conntrack missing entry for 7002"
    inner1_ip=${inner1%:*} inner1_port=${inner1#*:}
    inner2_ip=${inner2%:*} inner2_port=${inner2#*:}

    outer1=$(conntrack_reply_tuple "$OUTPUT_DIR/stun-conntrack-cgnat-provider.txt" "$inner1_ip" "$service_ip" "$inner1_port" 7001) \
      || lab_die "cgnat-provider conntrack missing entry for 7001"
    outer2=$(conntrack_reply_tuple "$OUTPUT_DIR/stun-conntrack-cgnat-provider.txt" "$inner2_ip" "$service_ip" "$inner2_port" 7002) \
      || lab_die "cgnat-provider conntrack missing entry for 7002"

    [[ "$outer1" == "$m1" && "$outer2" == "$m2" ]] \
      || lab_die "cgnat conntrack ($outer1, $outer2) != stunprobe ($m1, $m2)"
    {
      printf 'layer\tmodel\tserver\tinternal\ttranslated\n'
      printf 'cgnat-local\tport-restricted\t%s\t%s:40000\t%s\n' "$s1" "$member_ip" "$inner1"
      printf 'cgnat-local\tport-restricted\t%s\t%s:40000\t%s\n' "$s2" "$member_ip" "$inner2"
      printf 'cgnat-provider\trestricted-cone\t%s\t%s\t%s\n' "$s1" "$inner1" "$outer1"
      printf 'cgnat-provider\trestricted-cone\t%s\t%s\t%s\n' "$s2" "$inner2" "$outer2"
    } > "$OUTPUT_DIR/stun-cgnat-layers.tsv"
  else
    table_idx=$(profile_table_index "$profile")
    lab_ns_exec "$nat" nft list table ip "zhlab-$RUN_ID-$table_idx" > "$OUTPUT_DIR/stun-nft-$profile.txt"
    read_conntrack_udp "$nat" "$OUTPUT_DIR/stun-conntrack-$profile.txt"
    ct1=$(conntrack_reply_tuple "$OUTPUT_DIR/stun-conntrack-$profile.txt" "$member_ip" "$service_ip" 40000 7001) \
      || lab_die "$profile conntrack missing entry for 7001"
    ct2=$(conntrack_reply_tuple "$OUTPUT_DIR/stun-conntrack-$profile.txt" "$member_ip" "$service_ip" 40000 7002) \
      || lab_die "$profile conntrack missing entry for 7002"
    [[ "$ct1" == "$m1" && "$ct2" == "$m2" ]] \
      || lab_die "$profile conntrack ($ct1, $ct2) != stunprobe ($m1, $m2)"
  fi

  stop_active_relays || lab_die "$profile relay shutdown failed"
  verify_relay_log "$OUTPUT_DIR/relay-$profile-7001.log" "$member_ip" "$public_ip" "$service_ip"
  verify_relay_log "$OUTPUT_DIR/relay-$profile-7002.log" "$member_ip" "$public_ip" "$service_ip"
  echo "stun_profile=${profile}=passed mapping=${mapping} s1=${m1} s2=${m2}" | tee -a "$OUTPUT_DIR/result.txt"
done

# Blocked case: drop UDP to STUN ports in the port-restricted router while both
# real relays remain alive. Probe must complete cleanly with timeout and no mapping.
[[ -n "$PR_MEMBER" && -n "$PR_NAT" && -n "$PR_IP" && -n "$PR_SERVICE" ]] || lab_die "port-restricted profile missing"
blocked_s1="$PR_SERVICE:7001"
blocked_s2="$PR_SERVICE:7002"
start_relay "blocked-7001" "$blocked_s1"
blocked_pid1=$LAST_RELAY_PID
start_relay "blocked-7002" "$blocked_s2"
blocked_pid2=$LAST_RELAY_PID

lab_ns_exec "$PR_NAT" nft -f - <<EOF
insert rule ip zhlab-${RUN_ID}-3 forward ip saddr $PR_IP ip daddr $PR_SERVICE udp dport 7001 counter drop
insert rule ip zhlab-${RUN_ID}-3 forward ip saddr $PR_IP ip daddr $PR_SERVICE udp dport 7002 counter drop
EOF

blocked_json="$OUTPUT_DIR/stun-blocked.json"
blocked_err="$OUTPUT_DIR/stun-blocked.stderr.log"
lab_ns_exec "$PR_MEMBER" "$STUNPROBE_BIN" -local-port=40000 -servers="$blocked_s1,$blocked_s2" -timeout=10s >"$blocked_json" 2>"$blocked_err"
kill -0 "$blocked_pid1" 2>/dev/null || lab_die "blocked case relay 7001 exited before probe finished"
kill -0 "$blocked_pid2" 2>/dev/null || lab_die "blocked case relay 7002 exited before probe finished"
[[ ! -s "$blocked_err" ]] || lab_die "stunprobe emitted unexpected stderr for blocked case ($blocked_err)"
assert_single_line "$blocked_json"

b_answered=$(json_int "$blocked_json" answered) || lab_die "missing answered in $blocked_json"
b_timed_out=$(json_int "$blocked_json" timedOut) || lab_die "missing timedOut in $blocked_json"
b_mapping=$(json_str "$blocked_json" mapping) || lab_die "missing mapping in $blocked_json"
grep -F '"observations":[]' "$blocked_json" >/dev/null || lab_die "blocked case returned a mapping ($blocked_json)"
[[ "$b_answered" -eq 0 && "$b_timed_out" -eq 2 && "$b_mapping" == indeterminate ]] \
  || lab_die "blocked case unexpected result: answered=$b_answered timedOut=$b_timed_out mapping=$b_mapping"

lab_ns_exec "$PR_NAT" nft list table ip "zhlab-$RUN_ID-3" > "$OUTPUT_DIR/stun-nft-blocked.txt"
drop_7001=$(nft_drop_packets "$OUTPUT_DIR/stun-nft-blocked.txt" "$PR_IP" "$PR_SERVICE" 7001) \
  || lab_die "could not read blocked nft drop counter for port 7001"
drop_7002=$(nft_drop_packets "$OUTPUT_DIR/stun-nft-blocked.txt" "$PR_IP" "$PR_SERVICE" 7002) \
  || lab_die "could not read blocked nft drop counter for port 7002"
((drop_7001 > 0 && drop_7002 > 0)) \
  || lab_die "blocked nft drop counters not incremented (7001=$drop_7001, 7002=$drop_7002)"

stop_active_relays || lab_die "blocked case relay shutdown failed"
verify_relay_log "$OUTPUT_DIR/relay-blocked-7001.log" "$PR_IP" "$PR_PUBLIC" "$PR_SERVICE"
verify_relay_log "$OUTPUT_DIR/relay-blocked-7002.log" "$PR_IP" "$PR_PUBLIC" "$PR_SERVICE"
echo "stun_blocked=passed answered=0 timed_out=2 mapping=indeterminate drop_7001=${drop_7001} drop_7002=${drop_7002}" | tee -a "$OUTPUT_DIR/result.txt"
echo "stun_lab=passed" | tee -a "$OUTPUT_DIR/result.txt"
