#!/usr/bin/env bash
# P0-06/P0-07 privileged Linux NAT harness. Every object is run-scoped and
# prefixed zhlab-. Veths are created directly inside run-owned namespaces.
set -Eeuo pipefail
IFS=$'\n\t'
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

usage() {
  cat <<'EOF'
Usage: test/lab/run.sh [--calibrate] [--cleanup RUN_ID] [--output DIR]
Without --calibrate, configure all five profiles, run calibration, then run a
synthetic bidirectional raw-UDP proof through full-cone and symmetric fixtures.
--cleanup accepts only an alphanumeric run id printed by this script.
ZHLAB_INTERRUPT_AT optionally self-sends TERM at after-namespaces,
after-nftables, or during-probes (P0-06 cleanup test only).
EOF
}
CALIBRATE_ONLY=0 CLEANUP_ID= OUTPUT_DIR= PREFLIGHT_ONLY=${ZHLAB_PREFLIGHT_ONLY:-0}
INTERRUPT_AT=${ZHLAB_INTERRUPT_AT:-}
case "$INTERRUPT_AT" in
  ''|after-namespaces|after-nftables|during-probes) ;;
  *) lab_die "invalid ZHLAB_INTERRUPT_AT: $INTERRUPT_AT" ;;
esac
while (($#)); do
  case "$1" in
    --calibrate) CALIBRATE_ONLY=1 ;;
    --cleanup) (($# >= 2)) || lab_die "--cleanup requires a run id"; CLEANUP_ID=$2; shift ;;
    --output) (($# >= 2)) || lab_die "--output requires a directory"; OUTPUT_DIR=$2; shift ;;
    -h|--help) usage; exit 0 ;;
    *) lab_die "unknown argument: $1" ;;
  esac
  shift
done
[[ $(uname -s) == Linux ]] || lab_die "requires Linux on the dedicated lab VM"
[[ $(id -u) -eq 0 ]] || lab_die "requires root on the dedicated lab VM"
lab_require_commands ip nft go
[[ -r /proc/self/ns/net ]] || lab_die "kernel network namespace support is unavailable"
if [[ "$PREFLIGHT_ONLY" == 1 ]]; then
  # A disposable zhlab namespace proves that this kernel/container permits netns creation.
  preflight_ns="zhlab-preflight-$$"
  ip netns add "$preflight_ns" || lab_die "kernel network namespace creation is unavailable"
  ip netns del "$preflight_ns" || lab_die "could not remove preflight namespace $preflight_ns"
  echo "test-lab: prerequisites passed (Linux, root, ip, nft, go, network namespaces)"
  exit 0
fi
valid_run_id() { [[ "$1" =~ ^[A-Za-z0-9]+$ ]]; }

cleanup_known_run() {
  local tag=$1 profile
  for profile in full-cone restricted-cone port-restricted symmetric cgnat; do
    lab_delete_namespace "$tag-$profile-member"
    lab_delete_namespace "$tag-$profile-nat"
    lab_delete_namespace "$tag-$profile-provider"
  done
  lab_delete_namespace "$tag-svc"
}
if [[ -n "$CLEANUP_ID" ]]; then
  valid_run_id "$CLEANUP_ID" || lab_die "cleanup run id must contain only letters and digits"
  cleanup_known_run "zhlab-$CLEANUP_ID"
  echo "test-lab: removed only namespaces for run $CLEANUP_ID"
  exit 0
fi

RUN_ID=${ZHLAB_RUN_ID:-$(date -u +%Y%m%d%H%M%S)$$}
valid_run_id "$RUN_ID" || lab_die "ZHLAB_RUN_ID must contain only letters and digits"
RUN_TAG="zhlab-$RUN_ID" SVC_NS="zhlab-$RUN_ID-svc"
if [[ -z "$OUTPUT_DIR" ]]; then OUTPUT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/zhlab-$RUN_ID.XXXXXX"); else mkdir -p -- "$OUTPUT_DIR"; fi
chmod 700 "$OUTPUT_DIR"
ip route show > "$OUTPUT_DIR/root-ip-route.before.txt"
ip -6 route show > "$OUTPUT_DIR/root-ip6-route.before.txt"
NAMESPACES=() ECHO_PIDS=() CLEANED=0
cleanup() {
  local status=$?
  [[ $CLEANED -eq 1 ]] && return "$status"
  CLEANED=1
  local pid idx created
  for pid in "${ECHO_PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${ECHO_PIDS[@]}"; do wait "$pid" 2>/dev/null || true; done
  for ((idx=${#NAMESPACES[@]}-1; idx>=0; idx--)); do lab_delete_namespace "${NAMESPACES[$idx]}"; done
  ip route show > "$OUTPUT_DIR/root-ip-route.after.txt"
  ip -6 route show > "$OUTPUT_DIR/root-ip6-route.after.txt"
  if ! cmp -s "$OUTPUT_DIR/root-ip-route.before.txt" "$OUTPUT_DIR/root-ip-route.after.txt" || \
     ! cmp -s "$OUTPUT_DIR/root-ip6-route.before.txt" "$OUTPUT_DIR/root-ip6-route.after.txt"; then
    echo "test-lab: root namespace routes changed during run" >&2
    status=1
  fi
  ip netns list | awk -v prefix="$RUN_TAG-" 'index($1, prefix) == 1 {print}' > "$OUTPUT_DIR/namespaces.remaining.txt"
  if [[ -s "$OUTPUT_DIR/namespaces.remaining.txt" ]]; then
    echo "test-lab: zhlab namespaces remain after cleanup" >&2
    status=1
  fi
  {
    echo "run_id=$RUN_ID"
    created=$(IFS=,; echo "${NAMESPACES[*]}")
    echo "namespaces_created=$created"
    echo "namespaces_remaining=$(tr '\n' ',' < "$OUTPUT_DIR/namespaces.remaining.txt")"
    echo "root_ipv4_routes_unchanged=$(cmp -s "$OUTPUT_DIR/root-ip-route.before.txt" "$OUTPUT_DIR/root-ip-route.after.txt" && echo true || echo false)"
    echo "root_ipv6_routes_unchanged=$(cmp -s "$OUTPUT_DIR/root-ip6-route.before.txt" "$OUTPUT_DIR/root-ip6-route.after.txt" && echo true || echo false)"
  } > "$OUTPUT_DIR/run-summary.txt"
  if [[ $status -ne 0 ]]; then
    echo "test-lab: run $RUN_ID failed; scoped cleanup attempted (evidence: $OUTPUT_DIR)" >&2
  else
    echo "test-lab: run $RUN_ID cleaned up (evidence: $OUTPUT_DIR)"
  fi
  return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

interrupt_at() {
  local stage=$1
  if [[ "$INTERRUPT_AT" == "$stage" ]]; then
    # P0-06: prove the checkpoint was reached, not merely an earlier setup failure.
    echo "interrupt_at=$stage"
    kill -TERM "$$"
    # P0-06: fail visibly if a caller has prevented signal delivery.
    lab_die "TERM did not stop the runner at $stage"
  fi
}

new_namespace() {
  local namespace=$1
  [[ "$namespace" == zhlab-* ]] || lab_die "namespace is not zhlab-scoped: $namespace"
  if lab_ns_exists "$namespace"; then lab_die "namespace already exists: $namespace"; fi
  ip netns add "$namespace"
  NAMESPACES+=("$namespace")
}
new_veth_pair() {
  local left=$1 right=$2 left_ns=$3 right_ns=$4
  [[ "$left" == zhlab-* && "$right" == zhlab-* ]] || lab_die "veth names must be zhlab-scoped"
  lab_ns_exec "$left_ns" ip link add "$left" type veth peer name "$right" netns "$right_ns"
  lab_ns_exec "$left_ns" ip link set "$left" up
  lab_ns_exec "$right_ns" ip link set "$right" up
}
setup_profile() {
  local profile=$1 idx=$2 mode=$3
  local member="zhlab-$RUN_ID-$profile-member" nat="zhlab-$RUN_ID-$profile-nat"
  local m_if="zhlab-m${idx}-${RUN_ID:0:5}" n_if="zhlab-n${idx}-${RUN_ID:0:5}"
  local e_if="zhlab-e${idx}-${RUN_ID:0:5}" s_if="zhlab-s${idx}-${RUN_ID:0:5}"
  local member_ip="10.77.${idx}.2" member_net="10.77.${idx}.0/24"
  local public_ip="198.18.${idx}.2" service_ip="198.18.${idx}.1"
  local uncontacted_ip="198.18.${idx}.3"
  local table="zhlab-${RUN_ID}-${idx}" p1=41000 p2=41000 p3=41000
  new_veth_pair "$m_if" "$n_if" "$member" "$nat"
  if [[ "$profile" == cgnat ]]; then
    local provider="zhlab-$RUN_ID-$profile-provider"
    local p_if="zhlab-p${idx}-${RUN_ID:0:5}" q_if="zhlab-q${idx}-${RUN_ID:0:5}"
    new_veth_pair "$e_if" "$p_if" "$nat" "$provider"
    new_veth_pair "$q_if" "$s_if" "$provider" "$SVC_NS"
    lab_ns_exec "$member" ip addr add "$member_ip/24" dev "$m_if"
    lab_ns_exec "$member" ip route add default via "10.77.${idx}.1" dev "$m_if"
    lab_ns_exec "$nat" ip addr add "10.77.${idx}.1/24" dev "$n_if"
    lab_ns_exec "$nat" ip addr add "172.31.${idx}.2/24" dev "$e_if"
    lab_ns_exec "$nat" ip route add default via "172.31.${idx}.1" dev "$e_if"
    lab_ns_exec "$provider" ip addr add "172.31.${idx}.1/24" dev "$p_if"
    lab_ns_exec "$provider" ip addr add "$public_ip/24" dev "$q_if"
    lab_ns_exec "$provider" ip route add "$member_net" via "172.31.${idx}.2" dev "$p_if"
    lab_ns_exec "$provider" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null
    lab_ns_exec "$nat" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null
    lab_ns_exec "$SVC_NS" ip addr add "$service_ip/24" dev "$s_if"
    lab_ns_exec "$SVC_NS" ip addr add "$uncontacted_ip/24" dev "$s_if"
    lab_ns_exec "$nat" nft -f - <<EOF
table ip zhlab-${RUN_ID}-cgnat-local {
  chain prerouting {
    type nat hook prerouting priority -100; policy accept;
    ip daddr 172.31.${idx}.2 udp dport 40000 dnat to $member_ip:40000
  }
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    ip saddr $member_net ip daddr $service_ip udp dport { 7001, 7002, 7003 } snat to 172.31.${idx}.2:40000
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    iifname "$n_if" oifname "$e_if" ip protocol udp accept
    iifname "$e_if" oifname "$n_if" ct state established,related accept
  }
}
EOF
    lab_ns_exec "$provider" nft -f - <<EOF
table ip zhlab-${RUN_ID}-cgnat-provider {
  chain prerouting {
    type nat hook prerouting priority -100; policy accept;
    ip daddr $public_ip udp dport 41000 dnat to 172.31.${idx}.2:40000
    ip daddr $public_ip udp dport 41001 dnat to 172.31.${idx}.2:40000
    ip daddr $public_ip udp dport 41002 dnat to 172.31.${idx}.2:40000
  }
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    ip saddr 172.31.${idx}.0/24 ip daddr $service_ip udp dport { 7001, 7002, 7003 } snat to $public_ip:41000
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    iifname "$p_if" oifname "$q_if" ip protocol udp accept
    ct state established,related accept
    iifname "$q_if" oifname "$p_if" ip saddr $service_ip udp dport 40000 accept
  }
}
EOF
  else
    new_veth_pair "$e_if" "$s_if" "$nat" "$SVC_NS"
    [[ "$mode" == symmetric ]] && p1=41001 && p2=41002 && p3=41003
    lab_ns_exec "$member" ip addr add "$member_ip/24" dev "$m_if"
    lab_ns_exec "$member" ip route add default via "10.77.${idx}.1" dev "$m_if"
    lab_ns_exec "$nat" ip addr add "10.77.${idx}.1/24" dev "$n_if"
    lab_ns_exec "$nat" ip addr add "$public_ip/24" dev "$e_if"
    lab_ns_exec "$nat" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null
    lab_ns_exec "$SVC_NS" ip addr add "$service_ip/24" dev "$s_if"
    lab_ns_exec "$SVC_NS" ip addr add "$uncontacted_ip/24" dev "$s_if"
    lab_ns_exec "$nat" nft -f - <<EOF
table ip ${table} {
  chain prerouting {
    type nat hook prerouting priority -100; policy accept;
    ip daddr $public_ip udp dport 41000 dnat to $member_ip:40000
    ip daddr $public_ip udp dport 41001 dnat to $member_ip:40000
    ip daddr $public_ip udp dport 41002 dnat to $member_ip:40000
  }
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    ip saddr $member_net ip daddr $service_ip udp dport 7001 snat to $public_ip:$p1
    ip saddr $member_net ip daddr $service_ip udp dport 7002 snat to $public_ip:$p2
    ip saddr $member_net ip daddr $service_ip udp dport 7003 snat to $public_ip:$p3
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    iifname "$n_if" oifname "$e_if" ip saddr $member_net ip protocol udp accept
    ct state established,related accept
$(case "$mode" in
  full-cone) printf '    iifname "%s" oifname "%s" udp dport 40000 accept\n' "$e_if" "$n_if" ;;
  restricted-cone) printf '    iifname "%s" oifname "%s" ip saddr %s udp dport 40000 accept\n' "$e_if" "$n_if" "$service_ip" ;;
  port-restricted|symmetric) printf '    iifname "%s" oifname "%s" ip saddr %s udp sport { 7001, 7002 } udp dport 40000 accept\n' "$e_if" "$n_if" "$service_ip" ;;
esac)
    counter drop
  }
}
EOF
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$profile" "$member" "$nat" "$member_ip" "$public_ip" "$service_ip" "$uncontacted_ip" >> "$OUTPUT_DIR/profiles.tsv"
}

new_namespace "$SVC_NS"
for profile in full-cone restricted-cone port-restricted symmetric cgnat; do
  new_namespace "zhlab-$RUN_ID-$profile-member"
  new_namespace "zhlab-$RUN_ID-$profile-nat"
done
new_namespace "zhlab-$RUN_ID-cgnat-provider"
interrupt_at after-namespaces
setup_profile full-cone 1 full-cone
setup_profile restricted-cone 2 restricted-cone
setup_profile port-restricted 3 port-restricted
setup_profile symmetric 4 symmetric
setup_profile cgnat 5 symmetric
interrupt_at after-nftables
while IFS=$'\t' read -r profile member nat member_ip public_ip service_ip uncontacted_ip; do
  [[ -n "$profile" ]] || continue
  if [[ "$profile" == cgnat ]]; then
    for table_suffix in cgnat-local cgnat-provider; do
      lab_ns_exec "zhlab-$RUN_ID-cgnat-$([[ "$table_suffix" == cgnat-local ]] && echo nat || echo provider)" \
        nft list table ip "zhlab-$RUN_ID-$table_suffix" > "$OUTPUT_DIR/nft-$profile-$table_suffix.txt"
    done
  else
    table_idx=$(case "$profile" in full-cone) echo 1;; restricted-cone) echo 2;; port-restricted) echo 3;; symmetric) echo 4;; esac)
    lab_ns_exec "$nat" nft list table ip "zhlab-$RUN_ID-$table_idx" > "$OUTPUT_DIR/nft-$profile.txt"
  fi
done < "$OUTPUT_DIR/profiles.tsv"
ip netns list | awk -v prefix="$RUN_TAG-" 'index($1, prefix) == 1 {print}' > "$OUTPUT_DIR/namespaces.txt"
{
  echo "run_id=$RUN_ID"
  echo "kernel=$(uname -sr)"
  echo "nft=$(nft --version 2>&1)"
  echo "profiles=full-cone,restricted-cone,port-restricted,symmetric,cgnat"
  echo "synthetic_only=true"
  echo "probe_count=1 probe_timeout=500ms blocked_timeout=300ms echo_duration=60s"
  echo "readiness_attempts=100 readiness_interval=50ms (initial values; PG-24 pending)"
} > "$OUTPUT_DIR/manifest.txt"
cat > "$OUTPUT_DIR/artifacts.txt" <<'EOF'
All artifacts are synthetic lab output generated from reserved documentation addresses and synthetic probes.
No packet captures are taken or retained.
Members have no inbound accept rule: the member-facing path admits conntrack replies to member-originated traffic and the profile-specific documented filter only. Restricted-cone and port-restricted profiles assert an inbound drop before the member sends any packet.
EOF

PROBE_SRC="$SCRIPT_DIR/cmd/udpprobe"
[[ -f "$PROBE_SRC/main.go" ]] || lab_die "missing raw UDP probe source: $PROBE_SRC/main.go"
PROBE_BIN="$OUTPUT_DIR/udpprobe"
go build -trimpath -o "$PROBE_BIN" ./test/lab/cmd/udpprobe
start_echo() {
  local port=$1 pid
  lab_ns_spawn "$SVC_NS" "$PROBE_BIN" -mode=echo -listen="0.0.0.0:$port" -duration=60s >"$OUTPUT_DIR/echo-$port.log" 2>&1 &
  pid=$!
  ECHO_PIDS+=( "$pid" )
  wait_echo "$OUTPUT_DIR/echo-$port.log" "$pid"
}
wait_echo() {
  local log=$1 pid=$2 attempt
  # P0-07: readiness precedes assertions; bounds are initial PG-24 values.
  for ((attempt=0; attempt<100; attempt++)); do
    if grep -q '"event":"listening"' "$log"; then return 0; fi
    kill -0 "$pid" 2>/dev/null || lab_die "echo exited before readiness: $log"
    sleep 0.05
  done
  lab_die "echo readiness timed out: $log"
}
start_echo 7001; start_echo 7002
# P0-06: interrupt with live echo servers and an owned, socket-bound probe.
# The unused service port holds the probe in its bounded receive wait; normal
# calibration traffic and timeouts remain unchanged when injection is disabled.
if [[ "$INTERRUPT_AT" == during-probes ]]; then
  lab_ns_spawn "zhlab-$RUN_ID-full-cone-member" "$PROBE_BIN" -mode=probe \
    -local=10.77.1.2:40000 -targets=198.18.1.1:7099 -count=1 -timeout=5s -expect=drop \
    > "$OUTPUT_DIR/interrupt-probe.log" 2>&1 &
  probe_pid=$!
  ECHO_PIDS+=("$probe_pid")
  probe_ready=0
  # P0-06: 100 attempts at 10ms are initial test-tooling bounds. /proc reports
  # sockets in the child's netns; 9C40 is UDP port 40000, not a root mutation.
  for ((attempt=0; attempt<100; attempt++)); do
    kill -0 "$probe_pid" 2>/dev/null || lab_die "interruption probe exited before readiness"
    if [[ $(readlink "/proc/$probe_pid/exe" 2>/dev/null) == "$PROBE_BIN" ]] && \
       grep -q ':9C40 ' "/proc/$probe_pid/net/udp"; then
      probe_ready=1
      break
    fi
    sleep 0.01
  done
  [[ "$probe_ready" -eq 1 ]] || lab_die "interruption probe readiness timed out"
  echo "interrupt_probe_pid=$probe_pid"
  interrupt_at during-probes
fi
run_probe() {
  local profile=$1 member=$2 member_ip=$3 service_ip=$4 expect=$5
  lab_ns_exec "$member" "$PROBE_BIN" -mode=probe -local="$member_ip:40000" \
    -targets="$service_ip:7001,$service_ip:7002" -count=1 -timeout=500ms -expect="$expect" \
    >>"$OUTPUT_DIR/probe-$profile.log" 2>&1
}
# Probe a bound member socket before the member sends anything. A reply would
# prove unsolicited inbound reachability and fail this assertion.
assert_unprimed_drop() {
  local profile=$1 row member member_ip public_ip service_ip uncontacted_ip pid
  row=$(awk -F '\t' -v p="$profile" '$1 == p {print; exit}' "$OUTPUT_DIR/profiles.tsv")
  IFS=$'\t' read -r _ member _ member_ip public_ip service_ip uncontacted_ip <<<"$row"
  lab_ns_spawn "$member" "$PROBE_BIN" -mode=echo -local="$member_ip:40000" -duration=60s \
    >"$OUTPUT_DIR/echo-unprimed-$profile.log" 2>&1 &
  pid=$!; ECHO_PIDS+=("$pid")
  wait_echo "$OUTPUT_DIR/echo-unprimed-$profile.log" "$pid"
  if lab_ns_exec "$SVC_NS" "$PROBE_BIN" -mode=probe -local="$uncontacted_ip:7005" \
    -targets="$public_ip:41000" -count=1 -timeout=300ms -expect=drop \
    >"$OUTPUT_DIR/probe-unprimed-$profile.jsonl" 2>&1; then
    echo "calibration_assertion=${profile}_unprimed_inbound_drop=passed" | tee -a "$OUTPUT_DIR/result.txt"
  else
    lab_die "$profile unprimed inbound packet was not dropped (see $OUTPUT_DIR/probe-unprimed-$profile.jsonl)"
  fi
  kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
}
assert_unprimed_drop restricted-cone
assert_unprimed_drop port-restricted
while IFS=$'\t' read -r profile member nat member_ip public_ip service_ip uncontacted_ip; do
  [[ -n "$profile" ]] || continue
  run_probe "$profile" "$member" "$member_ip" "$service_ip" reply
done < "$OUTPUT_DIR/profiles.tsv"

assert_mapping() {
  local profile=$1 expectation=$2 log="$OUTPUT_DIR/probe-$1.log"
  local -a mappings=()
  mapfile -t mappings < <(sed -n 's/.*"observed":"\([^"]*\)".*/\1/p' "$log")
  [[ ${#mappings[@]} -eq 2 ]] || lab_die "$profile calibration assertion failed: expected two observed mappings, found ${#mappings[@]}"
  if [[ "$expectation" == same ]]; then
    [[ "${mappings[0]}" == "${mappings[1]}" ]] || lab_die "$profile calibration assertion failed: public mapping changed across destinations (${mappings[0]} vs ${mappings[1]})"
  else
    [[ "${mappings[0]}" != "${mappings[1]}" ]] || lab_die "$profile calibration assertion failed: public mapping did not change across destinations (${mappings[0]})"
  fi
  echo "calibration_assertion=${profile}_mapping_${expectation}=passed" | tee -a "$OUTPUT_DIR/result.txt"
}
for profile in full-cone restricted-cone port-restricted cgnat; do
  assert_mapping "$profile" same
done
assert_mapping symmetric different

if ((CALIBRATE_ONLY == 0)); then
  # P0-07: repeat outbound delivery on the two extreme profiles as the raw UDP proof.
  full_row=$(awk -F '\t' '$1 == "full-cone" {print; exit}' "$OUTPUT_DIR/profiles.tsv")
  IFS=$'\t' read -r _ full_member _ full_ip _ full_service _ <<<"$full_row"
  sym_row=$(awk -F '\t' '$1 == "symmetric" {print; exit}' "$OUTPUT_DIR/profiles.tsv")
  IFS=$'\t' read -r _ sym_member _ sym_ip _ sym_service _ <<<"$sym_row"
  run_probe full-cone "$full_member" "$full_ip" "$full_service" reply
  run_probe symmetric "$sym_member" "$sym_ip" "$sym_service" reply
fi

# ADR-027 filtering calibration. The service echo servers hold 0.0.0.0:7001 and
# 0.0.0.0:7002 for the whole run, so filtering probes use ports no echo holds
# (7003 contacted, 7004 other port, 7005 from the uncontacted address); "drop"
# then means the NAT filtered the packet, never that a bind failed.
# inbound_probe sends from a service-namespace source tuple to the member's
# public mapping and asserts reply (delivered) or drop (filtered by the NAT).
inbound_probe() {
  local profile=$1 source=$2 public=$3 expect=$4 name=$5
  if lab_ns_exec "$SVC_NS" "$PROBE_BIN" -mode=probe -local="$source" -targets="$public:41000" \
    -count=1 -timeout=300ms -expect="$expect" >>"$OUTPUT_DIR/filter-$profile.log" 2>&1; then
    echo "calibration_assertion=${profile}_${name}_${expect}=passed" | tee -a "$OUTPUT_DIR/result.txt"
  else
    lab_die "$profile calibration assertion failed: $name from $source expected $expect (see $OUTPUT_DIR/filter-$profile.log)"
  fi
}
assert_filtering() {
  local profile=$1 other_port=$2 uncontacted=$3 row member member_ip public_ip service_ip uncontacted_ip pid
  row=$(awk -F '\t' -v p="$profile" '$1 == p {print; exit}' "$OUTPUT_DIR/profiles.tsv")
  IFS=$'\t' read -r _ member _ member_ip public_ip service_ip uncontacted_ip <<<"$row"
  # The member echo primes the mapping by contacting service:7003 from the
  # same socket, then answers inbound probes for the rest of the profile.
  lab_ns_spawn "$member" "$PROBE_BIN" -mode=echo -local="$member_ip:40000" \
    -targets="$service_ip:7003" -timeout=500ms -duration=60s \
    >"$OUTPUT_DIR/echo-member-$profile.log" 2>&1 &
  pid=$!
  ECHO_PIDS+=( "$pid" )
  wait_echo "$OUTPUT_DIR/echo-member-$profile.log" "$pid"
  inbound_probe "$profile" "$service_ip:7003" "$public_ip" reply contacted_tuple
  inbound_probe "$profile" "$service_ip:7004" "$public_ip" "$other_port" contacted_address_other_port
  inbound_probe "$profile" "$uncontacted_ip:7005" "$public_ip" "$uncontacted" uncontacted_address
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}
#                profile          other port  uncontacted address
assert_filtering full-cone        reply       reply
assert_filtering restricted-cone  reply       drop
assert_filtering port-restricted  drop        drop

echo "raw_udp=passed (synthetic proof; see $OUTPUT_DIR)" | tee -a "$OUTPUT_DIR/result.txt"
