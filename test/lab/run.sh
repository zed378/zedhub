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
Without --calibrate, configure all five profiles, run calibration (including
symmetric filtering and separate CGNAT layers), then run a scoped rendezvous
and bidirectional member-to-member raw-UDP proof through different NAT fixtures.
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
lab_require_commands ip nft go
[[ $(id -u) -eq 0 ]] || lab_die "requires root on the dedicated lab VM"
[[ -r /proc/self/ns/net ]] || lab_die "kernel network namespace support is unavailable"
NAMESPACES=()
new_namespace() {
  local namespace=$1 pending=0
  [[ "$namespace" == zhlab-* ]] || lab_die "namespace is not zhlab-scoped: $namespace"
  if lab_ns_exists "$namespace"; then lab_die "namespace already exists: $namespace"; fi
  trap 'pending=130' INT
  trap 'pending=143' TERM
  ip netns add "$namespace" || lab_die "could not create namespace $namespace"
  NAMESPACES+=("$namespace")
  trap 'exit 130' INT
  trap 'exit 143' TERM
  if ((pending)); then exit "$pending"; fi
}
if [[ "$PREFLIGHT_ONLY" == 1 ]]; then
  # A disposable zhlab namespace proves that this kernel/container permits netns creation.
  preflight_ns="zhlab-preflight-$$"
  cleanup_preflight() {
    local status=$?
    trap '' INT TERM
    if ((${#NAMESPACES[@]})) && ! ip netns del "$preflight_ns"; then
      echo "test-lab: could not remove preflight namespace $preflight_ns" >&2
      if ((status == 0)); then status=1; fi
    fi
    if ((status == 0)); then
      echo "test-lab: prerequisites passed (Linux, root, ip, nft, go, network namespaces)"
    fi
    exit "$status"
  }
  trap cleanup_preflight EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  new_namespace "$preflight_ns"
  exit 0
fi
valid_run_id() { [[ "$1" =~ ^[A-Za-z0-9]+$ ]]; }

cleanup_known_run() {
  local tag=$1 profile namespace inventory failed=0
  local -a expected=()
  inventory=$(ip netns list | awk '{print $1}') || return 1
  for profile in full-cone restricted-cone port-restricted symmetric cgnat; do
    expected+=("$tag-$profile-member" "$tag-$profile-nat")
  done
  expected+=("$tag-cgnat-provider" "$tag-svc")
  for namespace in "${expected[@]}"; do
    if [[ $'\n'$inventory$'\n' == *$'\n'"$namespace"$'\n'* ]]; then
      ip netns del "$namespace" || failed=1
    fi
  done
  return "$failed"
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
for artifact in "$OUTPUT_DIR/profiles.tsv" "$OUTPUT_DIR/result.txt" "$OUTPUT_DIR"/probe-*.log; do
  if [[ -e "$artifact" || -L "$artifact" ]]; then
    lab_die "existing lab evidence: use a fresh output directory"
  fi
done
chmod 700 -- "$OUTPUT_DIR"
ip route show > "$OUTPUT_DIR/root-ip-route.before.txt"
ip -6 route show > "$OUTPUT_DIR/root-ip6-route.before.txt"
ECHO_PIDS=() CLEANED=0
cleanup() {
  local status=$?
  [[ $CLEANED -eq 1 ]] && return "$status"
  CLEANED=1
  trap '' INT TERM
  local pid idx created
  for pid in "${ECHO_PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${ECHO_PIDS[@]}"; do wait "$pid" 2>/dev/null || true; done
  for ((idx=${#NAMESPACES[@]}-1; idx>=0; idx--)); do
    if ! ip netns del "${NAMESPACES[$idx]}" && ((status == 0)); then status=1; fi
  done
  local ipv4=false ipv6=false remaining=unknown
  if ip route show > "$OUTPUT_DIR/root-ip-route.after.txt" &&
     cmp -s "$OUTPUT_DIR/root-ip-route.before.txt" "$OUTPUT_DIR/root-ip-route.after.txt"; then ipv4=true; fi
  if ip -6 route show > "$OUTPUT_DIR/root-ip6-route.after.txt" &&
     cmp -s "$OUTPUT_DIR/root-ip6-route.before.txt" "$OUTPUT_DIR/root-ip6-route.after.txt"; then ipv6=true; fi
  if [[ $ipv4 != true || $ipv6 != true ]]; then
    echo "test-lab: could not verify unchanged root namespace routes" >&2
    if ((status == 0)); then status=1; fi
  fi
  if ! ip netns list | awk -v prefix="$RUN_TAG-" 'index($1, prefix) == 1 {print}' > "$OUTPUT_DIR/namespaces.remaining.txt" ||
     ! remaining=$(tr '\n' ',' < "$OUTPUT_DIR/namespaces.remaining.txt"); then
    remaining=unknown
  fi
  if [[ -n $remaining ]]; then
    echo "test-lab: could not verify namespace cleanup" >&2
    if ((status == 0)); then status=1; fi
  fi
  {
    echo "run_id=$RUN_ID"
    created=$(IFS=,; echo "${NAMESPACES[*]}")
    echo "namespaces_created=$created"
    echo "namespaces_remaining=$remaining"
    echo "root_ipv4_routes_unchanged=$ipv4"
    echo "root_ipv6_routes_unchanged=$ipv6"
  } > "$OUTPUT_DIR/run-summary.txt" || { if ((status == 0)); then status=1; fi; }
  if [[ $status -ne 0 ]]; then
    echo "test-lab: run $RUN_ID failed; scoped cleanup attempted (evidence: $OUTPUT_DIR)" >&2
  else
    echo "test-lab: run $RUN_ID cleaned up (evidence: $OUTPUT_DIR)"
  fi
  exit "$status"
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
    lab_ns_exec "$provider" ip addr add "172.31.${idx}.3/24" dev "$p_if"
    lab_ns_exec "$provider" ip addr add "$public_ip/24" dev "$q_if"
    lab_ns_exec "$provider" ip route add "198.18.0.0/16" via "$service_ip" dev "$q_if"
    lab_ns_exec "$provider" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null
    lab_ns_exec "$nat" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null
    lab_ns_exec "$SVC_NS" ip addr add "$service_ip/24" dev "$s_if"
    lab_ns_exec "$SVC_NS" ip addr add "$uncontacted_ip/24" dev "$s_if"
    # P0-06: customer/local NAT layer (port-restricted) maps member:40000 -> 172.31.x.2:40500.
    lab_ns_exec "$nat" nft -f - <<EOF
table ip zhlab-${RUN_ID}-cgnat-local {
  chain prerouting {
    type nat hook prerouting priority -100; policy accept;
    ip daddr 172.31.${idx}.2 udp dport 40500 dnat to $member_ip:40000
  }
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    oifname "$e_if" ip saddr $member_net udp sport 40000 snat to 172.31.${idx}.2:40500
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    iifname "$n_if" oifname "$e_if" ip saddr $member_net ip protocol udp accept
    ct state established,related accept
    counter drop
  }
}
EOF
    # P0-06: provider NAT layer (restricted-cone); port 40501/41001 isolates direct provider-layer probes from cgnat-local.
    lab_ns_exec "$provider" nft -f - <<EOF
table ip zhlab-${RUN_ID}-cgnat-provider {
  set contacted_ips {
    type ipv4_addr
    flags dynamic,timeout
    timeout 60s
    size 64
  }
  chain prerouting {
    type nat hook prerouting priority -100; policy accept;
    ip daddr $public_ip udp dport 41000 dnat to 172.31.${idx}.2:40500
    ip daddr $public_ip udp dport 41001 dnat to 172.31.${idx}.2:40501
  }
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    oifname "$q_if" ip saddr 172.31.${idx}.0/24 udp sport 40500 snat to $public_ip:41000
    oifname "$q_if" ip saddr 172.31.${idx}.0/24 udp sport 40501 snat to $public_ip:41001
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    iifname "$p_if" oifname "$q_if" ip saddr 172.31.${idx}.0/24 ip protocol udp add @contacted_ips { ip daddr } accept
    ct state established,related accept
    iifname "$q_if" oifname "$p_if" ip saddr @contacted_ips udp dport { 40500, 40501 } accept
    counter drop
  }
}
EOF
  else
    new_veth_pair "$e_if" "$s_if" "$nat" "$SVC_NS"
    lab_ns_exec "$member" ip addr add "$member_ip/24" dev "$m_if"
    lab_ns_exec "$member" ip route add default via "10.77.${idx}.1" dev "$m_if"
    lab_ns_exec "$nat" ip addr add "10.77.${idx}.1/24" dev "$n_if"
    lab_ns_exec "$nat" ip addr add "$public_ip/24" dev "$e_if"
    lab_ns_exec "$nat" ip route add "198.18.0.0/16" via "$service_ip" dev "$e_if"
    lab_ns_exec "$nat" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null
    lab_ns_exec "$SVC_NS" ip addr add "$service_ip/24" dev "$s_if"
    lab_ns_exec "$SVC_NS" ip addr add "$uncontacted_ip/24" dev "$s_if"
    lab_ns_exec "$nat" nft -f - <<EOF
table ip ${table} {
$(if [[ "$mode" == restricted-cone ]]; then
cat <<'SET'
  set contacted_ips {
    type ipv4_addr
    flags dynamic,timeout
    timeout 60s
    size 64
  }
SET
fi)
  chain prerouting {
    type nat hook prerouting priority -100; policy accept;
    ip daddr $public_ip udp dport 41000 dnat to $member_ip:40000
    ip daddr $public_ip udp dport 41001 dnat to $member_ip:40000
    ip daddr $public_ip udp dport 41002 dnat to $member_ip:40000
$(if [[ "$mode" == symmetric ]]; then
cat <<DNAT
    ip daddr $public_ip udp dport 41003 dnat to $member_ip:40000
    ip daddr $public_ip udp dport 41004 dnat to $member_ip:40000
DNAT
fi)
  }
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
$(if [[ "$mode" == symmetric ]]; then
cat <<SNAT
    ip saddr $member_net ip daddr $service_ip udp dport 7001 snat to $public_ip:41001
    ip saddr $member_net ip daddr $service_ip udp dport 7002 snat to $public_ip:41002
    ip saddr $member_net ip daddr $service_ip udp dport 7003 snat to $public_ip:41003
    oifname "$e_if" ip saddr $member_net udp sport 40000 snat to $public_ip:41004
SNAT
else
cat <<SNAT
    oifname "$e_if" ip saddr $member_net udp sport 40000 snat to $public_ip:41000
SNAT
fi)
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
$(case "$mode" in
  full-cone)
    printf '    iifname "%s" oifname "%s" ip saddr %s ip protocol udp accept\n' "$n_if" "$e_if" "$member_net"
    printf '    ct state established,related accept\n'
    printf '    iifname "%s" oifname "%s" udp dport 40000 accept\n' "$e_if" "$n_if"
    ;;
  restricted-cone)
    printf '    iifname "%s" oifname "%s" ip saddr %s ip protocol udp add @contacted_ips { ip daddr } accept\n' "$n_if" "$e_if" "$member_net"
    printf '    ct state established,related accept\n'
    printf '    iifname "%s" oifname "%s" ip saddr @contacted_ips udp dport 40000 accept\n' "$e_if" "$n_if"
    ;;
  port-restricted|symmetric)
    printf '    iifname "%s" oifname "%s" ip saddr %s ip protocol udp accept\n' "$n_if" "$e_if" "$member_net"
    printf '    ct state established,related accept\n'
    ;;
esac)
    counter drop
  }
}
EOF
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$profile" "$member" "$nat" "$member_ip" "$public_ip" "$service_ip" "$uncontacted_ip" >> "$OUTPUT_DIR/profiles.tsv"
}

new_namespace "$SVC_NS"
lab_ns_exec "$SVC_NS" sysctl -q -w net.ipv4.ip_forward=1 >/dev/null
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
if [[ "${ZHLAB_TOPOLOGY_ONLY:-0}" == 1 && "${BASH_SOURCE[0]}" != "$0" ]]; then
  return 0
fi
{
  echo "run_id=$RUN_ID"
  echo "kernel=$(uname -sr)"
  echo "nft=$(nft --version 2>&1)"
  echo "profiles=full-cone,restricted-cone,port-restricted,symmetric,cgnat"
  echo "cgnat_local_model=port-restricted"
  echo "cgnat_provider_model=restricted-cone"
  echo "synthetic_only=true"
  echo "probe_count=1 probe_timeout=500ms blocked_timeout=300ms echo_duration=60s"
  echo "readiness_attempts=100 readiness_interval=50ms (initial values; PG-24 pending)"
} > "$OUTPUT_DIR/manifest.txt"
cat > "$OUTPUT_DIR/artifacts.txt" <<'EOF'
All artifacts are synthetic lab output generated from reserved documentation addresses and synthetic probes.
No packet captures are taken or retained.
Members have no inbound accept rule: the member-facing path admits conntrack replies to member-originated traffic and the profile-specific documented filter only. Restricted-cone, port-restricted, symmetric, and CGNAT profiles (plus both CGNAT layers independently) assert an inbound drop before sending any packet.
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
# Probe a bound socket before it sends anything. A reply would prove
# unsolicited inbound reachability and fail this assertion.
assert_unprimed_drop_endpoint() {
  local label=$1 receiver_ns=$2 receiver_local=$3 sender_ns=$4 sender_local=$5 target_endpoint=$6 pid
  lab_ns_spawn "$receiver_ns" "$PROBE_BIN" -mode=echo -local="$receiver_local" -duration=60s \
    >"$OUTPUT_DIR/echo-unprimed-$label.log" 2>&1 &
  pid=$!; ECHO_PIDS+=("$pid")
  wait_echo "$OUTPUT_DIR/echo-unprimed-$label.log" "$pid"
  if lab_ns_exec "$sender_ns" "$PROBE_BIN" -mode=probe -local="$sender_local" \
    -targets="$target_endpoint" -count=1 -timeout=300ms -expect=drop \
    >"$OUTPUT_DIR/probe-unprimed-$label.jsonl" 2>&1; then
    echo "calibration_assertion=${label}_unprimed_inbound_drop=passed" | tee -a "$OUTPUT_DIR/result.txt"
  else
    lab_die "$label unprimed inbound packet was not dropped (see $OUTPUT_DIR/probe-unprimed-$label.jsonl)"
  fi
  kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
}
assert_unprimed_drop() {
  local profile=$1 target_port=${2:-41000} row member member_ip public_ip service_ip uncontacted_ip
  row=$(awk -F '\t' -v p="$profile" '$1 == p {print; exit}' "$OUTPUT_DIR/profiles.tsv")
  IFS=$'\t' read -r _ member _ member_ip public_ip service_ip uncontacted_ip <<<"$row"
  assert_unprimed_drop_endpoint "$profile" "$member" "$member_ip:40000" "$SVC_NS" "$uncontacted_ip:7005" "$public_ip:$target_port"
}
assert_unprimed_drop restricted-cone 41000
assert_unprimed_drop port-restricted 41000
assert_unprimed_drop symmetric 41003
assert_unprimed_drop cgnat 41000
assert_unprimed_drop_endpoint cgnat_local "zhlab-$RUN_ID-cgnat-member" "10.77.5.2:40000" "zhlab-$RUN_ID-cgnat-provider" "172.31.5.3:7005" "172.31.5.2:40500"
assert_unprimed_drop_endpoint cgnat_provider "zhlab-$RUN_ID-cgnat-nat" "172.31.5.2:40501" "$SVC_NS" "198.18.5.3:7005" "198.18.5.2:41001"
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

# ADR-027 filtering calibration. The service echo servers hold 0.0.0.0:7001 and
# 0.0.0.0:7002 for the whole run, so filtering probes use ports no echo holds
# (7003 contacted, 7004 other port, 7005 from the uncontacted address); "drop"
# then means the NAT filtered the packet, never that a bind failed.
# inbound_probe sends from a remote-side source tuple to the mapped endpoint
# and asserts reply (delivered) or drop (filtered by the NAT).
inbound_probe() {
  local label=$1 sender_ns=$2 source=$3 target=$4 expect=$5 name=$6
  if lab_ns_exec "$sender_ns" "$PROBE_BIN" -mode=probe -local="$source" -targets="$target" \
    -count=1 -timeout=300ms -expect="$expect" >>"$OUTPUT_DIR/filter-$label.log" 2>&1; then
    echo "calibration_assertion=${label}_${name}_${expect}=passed" | tee -a "$OUTPUT_DIR/result.txt"
  else
    lab_die "$label calibration assertion failed: $name from $source expected $expect (see $OUTPUT_DIR/filter-$label.log)"
  fi
}
assert_filtering() {
  local profile=$1 target_port=$2 other_port=$3 uncontacted=$4 row member member_ip public_ip service_ip uncontacted_ip pid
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
  inbound_probe "$profile" "$SVC_NS" "$service_ip:7003" "$public_ip:$target_port" reply contacted_tuple
  inbound_probe "$profile" "$SVC_NS" "$service_ip:7004" "$public_ip:$target_port" "$other_port" contacted_address_other_port
  inbound_probe "$profile" "$SVC_NS" "$uncontacted_ip:7005" "$public_ip:$target_port" "$uncontacted" uncontacted_address
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}
#                profile          target_port other_port uncontacted_address
assert_filtering full-cone        41000       reply      reply
assert_filtering restricted-cone  41000       reply      drop
assert_filtering port-restricted  41000       drop       drop
assert_filtering symmetric        41003       drop       drop
assert_filtering cgnat            41000       drop       drop

# P0-06.2: observe both CGNAT translation and filtering layers independently.
cgnat_member="zhlab-$RUN_ID-cgnat-member"
cgnat_nat="zhlab-$RUN_ID-cgnat-nat"
cgnat_provider="zhlab-$RUN_ID-cgnat-provider"

# Layer 1 (customer/local NAT: port-restricted): member 10.77.5.2:40000 -> provider 172.31.5.1:{7001,7002}.
lab_ns_spawn "$cgnat_provider" "$PROBE_BIN" -mode=echo -listen="172.31.5.1:7001" -duration=60s >"$OUTPUT_DIR/echo-cgnat-local-7001.log" 2>&1 &
cgnat_e1=$!; ECHO_PIDS+=("$cgnat_e1"); wait_echo "$OUTPUT_DIR/echo-cgnat-local-7001.log" "$cgnat_e1"
lab_ns_spawn "$cgnat_provider" "$PROBE_BIN" -mode=echo -listen="172.31.5.1:7002" -duration=60s >"$OUTPUT_DIR/echo-cgnat-local-7002.log" 2>&1 &
cgnat_e2=$!; ECHO_PIDS+=("$cgnat_e2"); wait_echo "$OUTPUT_DIR/echo-cgnat-local-7002.log" "$cgnat_e2"
run_probe cgnat_local "$cgnat_member" "10.77.5.2" "172.31.5.1" reply
kill "$cgnat_e1" "$cgnat_e2" 2>/dev/null || true; wait "$cgnat_e1" "$cgnat_e2" 2>/dev/null || true
assert_mapping cgnat_local same
cgnat_local_obs=$(sed -n 's/.*"observed":"\([^"]*\)".*/\1/p' "$OUTPUT_DIR/probe-cgnat_local.log" | tail -n 1)
[[ "$cgnat_local_obs" == "172.31.5.2:40500" ]] || lab_die "cgnat_local expected 172.31.5.2:40500, got $cgnat_local_obs"

lab_ns_spawn "$cgnat_member" "$PROBE_BIN" -mode=echo -local="10.77.5.2:40000" \
  -targets="172.31.5.1:7003" -timeout=500ms -duration=60s >"$OUTPUT_DIR/echo-member-cgnat_local.log" 2>&1 &
pid=$!; ECHO_PIDS+=("$pid"); wait_echo "$OUTPUT_DIR/echo-member-cgnat_local.log" "$pid"
inbound_probe cgnat_local "$cgnat_provider" "172.31.5.1:7003" "172.31.5.2:40500" reply contacted_tuple
inbound_probe cgnat_local "$cgnat_provider" "172.31.5.1:7004" "172.31.5.2:40500" drop contacted_address_other_port
inbound_probe cgnat_local "$cgnat_provider" "172.31.5.3:7005" "172.31.5.2:40500" drop uncontacted_address
kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true

# Layer 2 (provider NAT: restricted-cone): nat 172.31.5.2:40501 -> SVC_NS 198.18.5.1:{7001,7002}.
lab_ns_exec "$cgnat_nat" "$PROBE_BIN" -mode=probe -local="172.31.5.2:40501" \
  -targets="198.18.5.1:7001,198.18.5.1:7002" -count=1 -timeout=500ms -expect=reply \
  >>"$OUTPUT_DIR/probe-cgnat_provider.log" 2>&1
assert_mapping cgnat_provider same
cgnat_provider_obs=$(sed -n 's/.*"observed":"\([^"]*\)".*/\1/p' "$OUTPUT_DIR/probe-cgnat_provider.log" | tail -n 1)
[[ "$cgnat_provider_obs" == "198.18.5.2:41001" ]] || lab_die "cgnat_provider expected 198.18.5.2:41001, got $cgnat_provider_obs"

lab_ns_spawn "$cgnat_nat" "$PROBE_BIN" -mode=echo -local="172.31.5.2:40501" \
  -targets="198.18.5.1:7003" -timeout=500ms -duration=60s >"$OUTPUT_DIR/echo-member-cgnat_provider.log" 2>&1 &
pid=$!; ECHO_PIDS+=("$pid"); wait_echo "$OUTPUT_DIR/echo-member-cgnat_provider.log" "$pid"
inbound_probe cgnat_provider "$SVC_NS" "198.18.5.1:7003" "198.18.5.2:41001" reply contacted_tuple
inbound_probe cgnat_provider "$SVC_NS" "198.18.5.1:7004" "198.18.5.2:41001" reply contacted_address_other_port
inbound_probe cgnat_provider "$SVC_NS" "198.18.5.3:7005" "198.18.5.2:41001" drop uncontacted_address
kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true

{
  printf 'layer\tmodel\tinternal\tmapped\tcontacted_tuple\tother_port\tuncontacted_addr\n'
  printf 'cgnat-local\tport-restricted\t10.77.5.2:40000\t%s\treply\tdrop\tdrop\n' "$cgnat_local_obs"
  printf 'cgnat-provider\trestricted-cone\t172.31.5.2:40501\t%s\treply\treply\tdrop\n' "$cgnat_provider_obs"
} > "$OUTPUT_DIR/cgnat-layers.tsv"

last_observed() {
  sed -n 's/.*"observed":"\([^"]*\)".*/\1/p' "$1" | tail -n 1
}

if ((CALIBRATE_ONLY == 0)); then
  # P0-07.1: scoped rendezvous via SVC_NS, then bidirectional member-to-member raw UDP
  # directly through both NATs across different NAT profiles.
  full_row=$(awk -F '\t' '$1 == "full-cone" {print; exit}' "$OUTPUT_DIR/profiles.tsv")
  IFS=$'\t' read -r _ full_member _ full_ip _ full_service _ <<<"$full_row"
  pr_row=$(awk -F '\t' '$1 == "port-restricted" {print; exit}' "$OUTPUT_DIR/profiles.tsv")
  IFS=$'\t' read -r _ pr_member _ pr_ip _ pr_service _ <<<"$pr_row"
  sym_row=$(awk -F '\t' '$1 == "symmetric" {print; exit}' "$OUTPUT_DIR/profiles.tsv")
  IFS=$'\t' read -r _ sym_member _ sym_ip _ sym_service _ <<<"$sym_row"

  lab_ns_exec "$full_member" "$PROBE_BIN" -mode=probe -local="$full_ip:40000" \
    -targets="$full_service:7001" -count=1 -timeout=500ms -tag=rendezvous-full -expect=reply \
    >"$OUTPUT_DIR/rendezvous-full-cone.log" 2>&1
  lab_ns_exec "$pr_member" "$PROBE_BIN" -mode=probe -local="$pr_ip:40000" \
    -targets="$pr_service:7001" -count=1 -timeout=500ms -tag=rendezvous-pr -expect=reply \
    >"$OUTPUT_DIR/rendezvous-port-restricted.log" 2>&1
  lab_ns_exec "$sym_member" "$PROBE_BIN" -mode=probe -local="$sym_ip:40000" \
    -targets="$sym_service:7001" -count=1 -timeout=500ms -tag=rendezvous-sym -expect=reply \
    >"$OUTPUT_DIR/rendezvous-symmetric.log" 2>&1

  full_mapped=$(last_observed "$OUTPUT_DIR/rendezvous-full-cone.log")
  pr_mapped=$(last_observed "$OUTPUT_DIR/rendezvous-port-restricted.log")
  sym_rendezvous=$(last_observed "$OUTPUT_DIR/rendezvous-symmetric.log")
  [[ -n "$full_mapped" && -n "$pr_mapped" && -n "$sym_rendezvous" ]] || lab_die "rendezvous failed to learn mapped endpoints"
  {
    printf 'profile\tmember_ns\tinternal\tlearned_mapped\n'
    printf 'full-cone\t%s\t%s:40000\t%s\n' "$full_member" "$full_ip" "$full_mapped"
    printf 'port-restricted\t%s\t%s:40000\t%s\n' "$pr_member" "$pr_ip" "$pr_mapped"
    printf 'symmetric\t%s\t%s:40000\t%s\n' "$sym_member" "$sym_ip" "$sym_rendezvous"
  } > "$OUTPUT_DIR/rendezvous.tsv"
  echo "raw_udp_member_to_member=rendezvous_endpoints_learned=passed" | tee -a "$OUTPUT_DIR/result.txt"

  # Unprimed negative check: full-cone cannot reach port-restricted before port-restricted primes full-cone.
  lab_ns_spawn "$pr_member" "$PROBE_BIN" -mode=echo -local="$pr_ip:40000" -duration=60s \
    >"$OUTPUT_DIR/echo-m2m-pr-unprimed.log" 2>&1 &
  pid=$!; ECHO_PIDS+=("$pid"); wait_echo "$OUTPUT_DIR/echo-m2m-pr-unprimed.log" "$pid"
  lab_ns_exec "$full_member" "$PROBE_BIN" -mode=probe -local="$full_ip:40000" \
    -targets="$pr_mapped" -count=1 -timeout=300ms -tag=m2m-unprimed -expect=drop \
    >"$OUTPUT_DIR/m2m-full-to-pr-unprimed.log" 2>&1
  kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
  echo "raw_udp_member_to_member=full-cone_to_port-restricted_unprimed_drop=passed" | tee -a "$OUTPUT_DIR/result.txt"

  # Direction 1: port-restricted-member -> full-cone-member (using SVC_NS-learned full_mapped).
  lab_ns_spawn "$full_member" "$PROBE_BIN" -mode=echo -local="$full_ip:40000" -duration=60s \
    >"$OUTPUT_DIR/echo-m2m-full-1.log" 2>&1 &
  pid=$!; ECHO_PIDS+=("$pid"); wait_echo "$OUTPUT_DIR/echo-m2m-full-1.log" "$pid"
  lab_ns_exec "$pr_member" "$PROBE_BIN" -mode=probe -local="$pr_ip:40000" \
    -targets="$full_mapped" -count=1 -timeout=500ms -tag=m2m-pr-to-full -expect=reply \
    >"$OUTPUT_DIR/m2m-pr-to-full.log" 2>&1
  pr_to_full_obs=$(last_observed "$OUTPUT_DIR/m2m-pr-to-full.log")
  [[ "$pr_to_full_obs" == "$pr_mapped" ]] || lab_die "port-restricted->full-cone observed $pr_to_full_obs, expected $pr_mapped"
  kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
  echo "raw_udp_member_to_member=port-restricted_to_full-cone=passed" | tee -a "$OUTPUT_DIR/result.txt"

  # Direction 2: full-cone-member -> port-restricted-member (port-restricted primes full_mapped, full-cone sends to pr_mapped).
  lab_ns_spawn "$pr_member" "$PROBE_BIN" -mode=echo -local="$pr_ip:40000" \
    -targets="$full_mapped" -timeout=500ms -duration=60s \
    >"$OUTPUT_DIR/echo-m2m-pr-primed.log" 2>&1 &
  pid=$!; ECHO_PIDS+=("$pid"); wait_echo "$OUTPUT_DIR/echo-m2m-pr-primed.log" "$pid"
  lab_ns_exec "$full_member" "$PROBE_BIN" -mode=probe -local="$full_ip:40000" \
    -targets="$pr_mapped" -count=1 -timeout=500ms -tag=m2m-full-to-pr -expect=reply \
    >"$OUTPUT_DIR/m2m-full-to-pr.log" 2>&1
  full_to_pr_obs=$(last_observed "$OUTPUT_DIR/m2m-full-to-pr.log")
  [[ "$full_to_pr_obs" == "$full_mapped" ]] || lab_die "full-cone->port-restricted observed $full_to_pr_obs, expected $full_mapped"
  kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
  echo "raw_udp_member_to_member=full-cone_to_port-restricted=passed" | tee -a "$OUTPUT_DIR/result.txt"

  # Mixed extreme pair: symmetric <-> full-cone.
  lab_ns_spawn "$full_member" "$PROBE_BIN" -mode=echo -local="$full_ip:40000" -duration=60s \
    >"$OUTPUT_DIR/echo-m2m-full-2.log" 2>&1 &
  pid=$!; ECHO_PIDS+=("$pid"); wait_echo "$OUTPUT_DIR/echo-m2m-full-2.log" "$pid"
  lab_ns_exec "$sym_member" "$PROBE_BIN" -mode=probe -local="$sym_ip:40000" \
    -targets="$full_mapped" -count=1 -timeout=500ms -tag=m2m-sym-to-full -expect=reply \
    >"$OUTPUT_DIR/m2m-sym-to-full.log" 2>&1
  sym_peer_obs=$(last_observed "$OUTPUT_DIR/m2m-sym-to-full.log")
  [[ -n "$sym_peer_obs" && "$sym_peer_obs" != "$sym_rendezvous" ]] || lab_die "symmetric->full-cone expected new peer mapping != $sym_rendezvous, got $sym_peer_obs"
  kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
  echo "raw_udp_member_to_member=symmetric_to_full-cone=passed" | tee -a "$OUTPUT_DIR/result.txt"

  lab_ns_spawn "$sym_member" "$PROBE_BIN" -mode=echo -local="$sym_ip:40000" \
    -targets="$full_mapped" -timeout=500ms -duration=60s \
    >"$OUTPUT_DIR/echo-m2m-sym-primed.log" 2>&1 &
  pid=$!; ECHO_PIDS+=("$pid"); wait_echo "$OUTPUT_DIR/echo-m2m-sym-primed.log" "$pid"
  lab_ns_exec "$full_member" "$PROBE_BIN" -mode=probe -local="$full_ip:40000" \
    -targets="$sym_rendezvous" -count=1 -timeout=300ms -tag=m2m-full-to-sym-drop -expect=drop \
    >"$OUTPUT_DIR/m2m-full-to-sym-rendezvous-drop.log" 2>&1
  echo "raw_udp_member_to_member=full-cone_to_symmetric_rendezvous_drop=passed" | tee -a "$OUTPUT_DIR/result.txt"
  lab_ns_exec "$full_member" "$PROBE_BIN" -mode=probe -local="$full_ip:40000" \
    -targets="$sym_peer_obs" -count=1 -timeout=500ms -tag=m2m-full-to-sym -expect=reply \
    >"$OUTPUT_DIR/m2m-full-to-sym.log" 2>&1
  full_to_sym_obs=$(last_observed "$OUTPUT_DIR/m2m-full-to-sym.log")
  [[ "$full_to_sym_obs" == "$full_mapped" ]] || lab_die "full-cone->symmetric observed $full_to_sym_obs, expected $full_mapped"
  kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
  echo "raw_udp_member_to_member=full-cone_to_symmetric_observed=passed" | tee -a "$OUTPUT_DIR/result.txt"
  echo "raw_udp=passed (synthetic proof; see $OUTPUT_DIR)" | tee -a "$OUTPUT_DIR/result.txt"
else
  echo "calibration=passed" | tee -a "$OUTPUT_DIR/result.txt"
fi
