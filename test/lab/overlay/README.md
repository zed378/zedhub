# Phase 1 Overlay Lab Harness (Scaffold)

**Status:** Incomplete scaffold — preflight, `zhlab-` topology, NAT setup, and
cleanup/interruption checks are implemented; **daemon scenarios (`S1`–`S8`)
are not implemented** because `zedhubd` (`P1-10`/`P1-11`) and
`zedhub-controller serve` (`P1-06`/`P1-08`) wiring are incomplete. Running
`test/lab/overlay/run.sh` (without `ZHLAB_PREFLIGHT_ONLY=1`) always exits
non-zero with `daemon scenario not implemented` after tearing down owned
resources.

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

# Topology + explicit failure at unwired daemon step:
sudo bash test/lab/overlay/run.sh

# Interruption cleanup checks at all three checkpoints:
sudo env PATH=/usr/local/go/bin:$PATH GOTOOLCHAIN=local GOPROXY=off bash test/lab/overlay/interrupt-test.sh
```
