# Phase 1 Overlay Lab Harness (Scaffold)

**Status:** Partial overlay harness — preflight, `zhlab-` topology, NAT setup,
controller TLS 1.3 startup (`zedhub-controller serve`), `/healthz` and denied
`/api/v1/*` surface probes, TLS 1.2 rejection probe, host-admin bootstrap,
network creation, pre-auth key issuance, ADR-097 agent config files, absent-daemon
`zedhub up` failure check, and cleanup/interruption checks run against the current
command interfaces. The remaining `S1`–`S8` daemon/overlay steps are scripted in
`run.sh`, while execution **stops and exits non-zero at S1** because `zedhubd`
(`P1-10`/`P1-11`) cannot start the overlay yet. Running `test/lab/overlay/run.sh`
(without `ZHLAB_PREFLIGHT_ONLY=1`) always exits non-zero after tearing down owned
processes and namespaces.

## Topology (`zhlab-` scoped)

Matches [P1-13 Section 08](../../../MEMORY/specs/P1-13-integration-and-abuse-suite.md):

- `zhlab-<run_id>-svc` — simulated reachable network (`198.18.10.1/24`,
  `198.18.11.1/24`, `198.18.12.1/24`); no `zedhub-relay` or STUN in P1.
- `zhlab-<run_id>-nat-a` — port-restricted nftables NAT router (`10.77.10.1/24`
  <-> `198.18.10.2/24`, outbound SNAT only, no inbound DNAT/port forwarding).
- `zhlab-<run_id>-member-a` — Node A behind NAT (`10.77.10.2/24`).
- `zhlab-<run_id>-reachable-b` — Node B directly reachable (`198.18.11.2/24`).
- `zhlab-<run_id>-nat-c` — port-restricted nftables NAT router (`10.77.12.1/24`
  <-> `198.18.12.2/24`).
- `zhlab-<run_id>-member-c` — Node C ungranted peer behind NAT (`10.77.12.2/24`).

## Shared-VM safety rules (`ADR-027` amendment)

1. All network namespaces, veth links (kept `<= 14` characters), nftables
   tables, and temp directories start with `zhlab-`.
2. Root network namespace is strictly read-only (no routes, links, sysctls, or
   nftables mutations).
3. All `nft` and `sysctl` calls execute inside `ip netns exec zhlab-...`.
4. `EXIT`/`INT`/`TERM` traps stop run-owned PIDs, delete only run-owned
   namespaces, and compare before/after root IPv4/IPv6 routes, links, and
   stateless `nftables` SHA-256.

## Linux VM commands

```bash
# Missing-tool negative preflight checks:
bash test/lab/overlay/negative-test.sh

# Preflight only (as root on Linux VM):
sudo ZHLAB_PREFLIGHT_ONLY=1 bash test/lab/overlay/run.sh

# Topology + controller/admin/CLI checks + explicit non-zero exit at S1 daemon gate:
sudo bash test/lab/overlay/run.sh

# Helper unit tests (unprivileged):
GOTOOLCHAIN=local GOPROXY=off go test -v ./test/lab/overlay/cmd/labtls

# Interruption cleanup checks at all three checkpoints:
sudo env PATH=/usr/local/go/bin:$PATH GOTOOLCHAIN=local GOPROXY=off bash test/lab/overlay/interrupt-test.sh
```
