# Linux NAT lab topology

**Status:** P0-06 harness implementation. A passing invocation is evidence for the
synthetic lab only; it does not establish that a Zedhub overlay or arbitrary
NAT combination works. Execution requires root on a Linux VM with iproute2,
nftables and the pinned Go toolchain. Windows/macOS cannot run this harness.
The current VM is shared with Docker services; test networking stays entirely
inside run-owned namespaces. Linux execution evidence is still required.

## Topology

```text
member namespace -- NAT namespace --+-- reachable service namespace
                                    |
member namespace -- NAT namespace --+
nested case: member -- subscriber NAT -- provider NAT -- service
```

Every member, router, provider, and service is a Linux network namespace. The
service namespace is run-scoped (`zhlab-*-svc`) and has no host-interface
connection. All namespace, veth, and nftables table names begin with `zhlab-`.
The CGNAT profile uses two chained routers and records both translation layers.

## Profiles and calibration

The script installs explicit endpoint-independent SNAT plus per-profile
inbound filtering for full-cone, restricted-cone, and port-restricted fixtures.
Symmetric NAT uses destination-keyed static SNAT ports. Fixture ports are
run-scoped test values; plain masquerade is never called symmetric. The exact
kernel baseline, acceptance thresholds, numeric port range, and P2 model-pair
list remain PG-24 owner decisions.

`run.sh --calibrate` builds `test/lab/cmd/udpprobe`, starts synthetic echo
endpoints, and probes each profile from a fixed local UDP socket to two remote
tuples. Probe logs record reflected endpoints and expected reply outcomes;
`nft list table` output is retained per profile. Before any member sends a
packet, restricted-cone and port-restricted profiles assert that inbound traffic
to the member's bound socket is dropped. The
default run adds mixed-profile raw UDP request/reply checks and a drop assertion
against a live member echo socket behind port-restricted NAT. The member primes
service port 7002. Allowed service port 7001 probes the same translated endpoint
before and after uncontacted port 7003 expects a drop. Saved before/after NAT
rulesets include the drop counter; inspect these on Linux, because a timeout
alone cannot establish that nftables caused the loss.

## Lifecycle and safety

```bash
sudo bash test/lab/run.sh --calibrate
sudo bash test/lab/run.sh --output /tmp/zhlab-evidence
sudo bash test/lab/run.sh --cleanup RUN_ID
```

Run from the repository root. `--calibrate` performs calibration only; the
default also runs raw UDP and blocked-delivery checks. `--output DIR` selects
the evidence directory (otherwise a private temporary directory is created).
`--cleanup RUN_ID` removes only known namespaces for that alphanumeric run id
without calibration. These are `test/lab/run.sh` flags, not probe-helper flags.

Setup and cleanup track only resources created by the current run. The exit and
signal traps stop and reap run-owned echo processes and delete only run-owned
namespaces; deleting a namespace removes its moved veth peers and nftables
tables. `--cleanup RUN_ID` is for recovery after an uncatchable interruption.
Veth pairs are created directly inside `zhlab-` namespaces. No links, routes,
firewall rules or sysctls are added or changed in the root network namespace.
All nftables operations and forwarding sysctls run inside owned namespaces.
The script never flushes the host firewall or invokes iptables.
Missing Linux/root/`ip`/`nft`/`go` prerequisites fail visibly.

Evidence contains the run id, kernel/nft versions, root IPv4/IPv6 route snapshots,
namespace inventory and cleanup summary, profile manifest, probe/readiness logs,
per-profile rules, artifact provenance and result status. `artifacts.txt` states
that outputs are synthetic and no packet captures are taken. Members accept
conntrack replies and profile-specific filtering only; there is no general
inbound accept rule. Count, timeout, readiness and echo-lifetime settings are initial tooling
values recorded in the manifest, pending PG-24 approval. All payloads are synthetic.
Acceptance requires Linux calibration, inspection of mapping/filtering evidence
and repeated cleanup checks. These request/reply checks do not establish
independent member-to-member initiation in both directions.

## Interruption cleanup test (P0-06)

From the repository root on the Linux lab VM:

```bash
sudo env PATH=/usr/local/go/bin:$PATH GOTOOLCHAIN=local GOPROXY=off bash test/lab/interrupt-test.sh
```

The test requests `TERM` via `ZHLAB_INTERRUPT_AT=after-namespaces`,
`after-nftables`, and `during-probes`. The first checkpoint follows creation of
all namespaces, the second follows installation of all profile rules, and the
third has live echo servers and a socket-bound probe. Injection is disabled
unless explicitly requested; an unknown stage fails before setup.

Each stage requires exit 143, its checkpoint marker and a cleanup summary. It
checks for remaining run-owned namespaces, veths (including the runner's
truncated interface IDs), and probe executables, then compares root IPv4/IPv6
routes across all tables, links and the SHA-256 hash of `nft --stateless list
ruleset`. Root inspection is read-only; live counters are omitted from the
hash. Concurrent unrelated networking changes fail the comparison and require
inspection; the test never restores or changes root networking.

Successful stages print `interrupt_cleanup=<stage>=passed`. A private directory
printed as `interrupt_evidence=...` retains runner logs, exit statuses and root
snapshots. Each stage has a 120-second timeout and a 10-second TERM grace period
(`initial values` for test tooling). A timeout or a missing checkpoint fails;
it cannot substitute for the requested self-interruption. No Linux execution
result is implied by the presence of this test. Shared-VM evidence acceptance
remains a P0-10 decision (ADR-027 amendment).
