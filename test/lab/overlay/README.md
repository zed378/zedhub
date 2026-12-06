# Phase 1 Overlay Lab Harness

**Status:** Partial P1-13 overlay harness — preflight, `zhlab-` topology, NAT
setup, controller TLS 1.3 startup (`zedhub-controller serve`), `/healthz` and
denied `/api/v1/*` surface probes, TLS 1.2 rejection probe, host-admin
bootstrap, network creation, pre-auth key issuance, P1 boundary checks (repeat
bootstrap, `--require-approval`, `--tags`, raw `--preauth-key`, world-readable
key file, `netcheck`), `zedhubd --config --socket` process contract checks
(exit 2 on unknown flag, exit 1 on missing config or locked `stateDir` per
ADR-111, exit 0 on `SIGTERM`), S1 enrollment + ADR-107/109 `down`/re-`up`, S2
netmap delivery & minimal visibility (`AB-12`) + narrow routes/nftables checks,
S3 IPv4/IPv6 allowed direct WireGuard ping (`AC-06`), S8 `down`/teardown checks,
and cleanup/interruption checks are implemented against the process contract.

Scenarios **S4–S7** remain explicitly marked `pending` in `result.txt` with
reasons because raw packet injection (`S4`), full revocation/non-reuse checks
(`S5`), continuous restart ping & `history_epoch` assertions (`S6`), and
controlled monotonic/wall clock lease/skew hooks (`S7`) are not yet implemented
in this runner. Pass `--strict-p1-13` to fail non-zero while any scenario is
pending. Until `cmd/zedhubd` and its bootstrap wiring land and are executed on
the Linux lab VM, `run.sh` fails at S1 and no end-to-end overlay behavior is
claimed (Hard rule 19). Run-owned generated pepper, TLS key, certificate, and
pre-auth key files are removed during cleanup. The canonical network UUID is
read from `admin network create` output; the admin-only name alias `net1` is
never sent as the enrollment network ID.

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

# Overlay S1-S3 & S8 scenarios + explicit S4-S7 pending (as root on Linux VM):
sudo bash test/lab/overlay/run.sh

# Fail if any P1-13 scenario remains pending:
sudo bash test/lab/overlay/run.sh --strict-p1-13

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
