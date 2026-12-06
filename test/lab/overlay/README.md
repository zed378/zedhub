# Phase 1 Overlay Lab Harness (Scaffold)

**Status:** Partial overlay harness — preflight, `zhlab-` topology, NAT setup,
controller TLS 1.3 startup (`zedhub-controller serve`), `/healthz` and denied
`/api/v1/*` surface probes, TLS 1.2 rejection probe, host-admin bootstrap,
network creation, pre-auth key issuance, P1 boundary checks (repeat bootstrap,
`--require-approval`, `--tags`, raw `--preauth-key`, `netcheck`), ADR-097 agent
config files extended with ADR-104 `interfaceName`, ADR-107 `up --network`
requests (and post-enrollment wrong-network refusal), ADR-109 `down` socket/state
checks, ADR-110 `up` connected-state check, absent-daemon `zedhub up` failure
check, and cleanup/interruption checks are implemented against the current
command interfaces. The current `zedhubd --help`
lists only `--version`, `--help`, and no runtime flags; the daemon exits 1 with
an explicit startup-unavailable diagnostic. The harness verifies that exact
blocker at S1 and exits non-zero after scoped cleanup. Its later S2–S8 code is
scaffold: S6 precedes S7 and S5 so S7 sees the active `A -> B` pair, and a run
that reaches teardown still exits non-zero while the full acceptance matrix
remains pending. S4 currently checks CLI denial only; packet spoofing, fragment
and non-echo injection are not implemented by this runner. S6 checks offline
and reconnected pings, not continuous traffic across restart. S7's controlled
lease/clock assertions remain pending. Run-owned generated pepper, TLS key, certificate, and
pre-auth key files are removed during cleanup. Running
`test/lab/overlay/run.sh` (without
`ZHLAB_PREFLIGHT_ONLY=1`) therefore cannot report the P1-13 suite as passing.
This describes implemented checks, not observed Linux execution in round 27.
The canonical network UUID is read from `admin network create` output; the
admin-only name alias `net1` is never sent as the enrollment network ID.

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
   The sole exception is read-only root `nft --stateless list ruleset` for
   before/after evidence. Agent configs select `zhlab-wga`, `zhlab-wgb` and
   `zhlab-wgc` tunnel interfaces in their respective namespaces.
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
GOTOOLCHAIN=local GOPROXY=off go test -count=1 -timeout=60s -v ./test/lab/overlay/cmd/labtls

# Interruption cleanup checks at all three checkpoints:
sudo env PATH=/usr/local/go/bin:$PATH GOTOOLCHAIN=local GOPROXY=off bash test/lab/overlay/interrupt-test.sh
```

The TLS downgrade helper must observe a remote protocol-version alert;
cancellation, certificate failure or inability to connect is a probe error.
The helper tests distinguish those outcomes from a server accepting TLS 1.2.
The fixture variable names need no secret-scanner exemption. Run
`.tools/bin/gitleaks dir . --redact` from the repository root to check the
whole working tree (use `gitleaks.exe` on Windows).
