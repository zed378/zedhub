# 00 — Performance Targets and Method

**Status:** Specified: small-scale targets in ADR-126, ADR-189 and ADR-193; measured in the Phase 2 lab, not on real networks

This document defines the performance measurements and evidence needed for Zedhub, with baseline date 2026-12-02. No capacity beyond the Q-02 scale is established. Q-02 sets the initial small-deployment scale (`5` networks, `50` nodes per network, `20` concurrent relayed sessions, `target`), and ADR-126 (PG-05) establishes initial `target` values for direct-path setup, netmap fan-out, and controller memory at that scale. ADR-189 adds the roaming targets, and ADR-193 the relay and path-change targets. The [round 81 record](../../MEMORY/records/2026-12-27-P2-11-round81-matrix-and-measurements.md) has the lab results.

## Target authority

The [non-functional requirements](../PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md) own target identifiers and acceptance thresholds. This document owns measurement definitions and reporting discipline. Any provisional number in either location must be labelled `target`, `estimate`, or `initial value`; it must never appear as a measured capability.

| Decision input | Required answer | Reference |
|---|---|---|
| Workload | Networks, nodes per network, policy density, concurrent relayed sessions | [Q-02](../../TASKS/BACKLOG.md) |
| Relay deployment | Hosts, regions, metered bandwidth and limits | [Q-03](../../TASKS/BACKLOG.md) |
| Platform scope | First-release agent platforms and exact build matrix | [Q-09](../../TASKS/BACKLOG.md) |
| Availability scope | Single controller for 1.0 (ADR-024) | [Q-11](../../TASKS/BACKLOG.md) |
| Storage | SQLite WAL for 1.0 (ADR-004, ADR-024) | [Q-04](../../TASKS/BACKLOG.md) |

Do not set a release performance gate using an invented workload. Record unanswered inputs as unresolved and seek the owner decision before freezing acceptance values.

## Measurement catalog

| Measure | Definition | Target status |
|---|---|---|
| Direct-path setup time | Elapsed monotonic time from starting peer-path discovery with usable peer candidates to a verified direct WireGuard traffic exchange. | `<= 10 s` at p95 (`target`, ADR-126). |
| First secure traffic time | Elapsed time from initiating peer traffic with an established control session to verified encrypted delivery over either relay or direct path. | `<= 1 s` at p95 (`target`, ADR-193). |
| Relay latency overhead | Difference between matched direct and relayed round-trip observations under the recorded topology and load. | `<= 5 ms` at p95 in the NAT lab (`target`, ADR-193). |
| Relay resource overhead | Relay CPU, memory, and transport bytes per delivered payload byte for UDP and TLS/TCP separately. | TLS/TCP: `<= 1.25` member uplink bytes per payload byte with 1200-byte packets (`target`, ADR-193). CPU and memory have no target. UDP is deferred (PG-50). |
| Netmap fan-out latency | Time from committed membership or policy change to receipt and application of the corresponding version by each eligible agent. | `<= 5 s` to all nodes of a network (`target`, ADR-126, Q-02 scale). |
| Agent memory | Process resident memory and Go heap measurements at idle and under specified peer and traffic load, with platform/backend recorded. | `<= 128 MiB` resident at 49 visible peers on Linux (`target`, ADR-236). |
| Controller resident memory | Controller process resident memory at the Q-02 small scale (`5` networks, `50` nodes per network, `20` relayed sessions). | `<= 256 MiB` (`target`, ADR-126). |
| Nodes per controller | Connected authenticated agents sustained under declared churn, policy, database, and netmap latency conditions. | Q-02 small scale (`5` networks, `50` nodes per network, `target`); larger capacity unresolved. |
| Roaming recovery | Elapsed time from the injected address or uplink change to verified secure traffic restoration. | `<= 15 s` on any path, `<= 45 s` on a direct path (`target`, ADR-189). |
| Relay-to-direct upgrade | Elapsed time from direct path becoming usable to verified traffic taking it. | `<= 10 s` at p95 (`target`, ADR-193). |
| Direct-to-relay fallback | Elapsed time from the loss of the direct path to the first answer through a relay. | `<= 12 s` (`target`, ADR-193). |

Do not combine enrollment time, control reconnect time, and path discovery into an unlabeled setup number. Report these stages separately when a scenario includes them. The [NAT traversal design](../ARCHITECTURE/05-NAT-TRAVERSAL.md) and [netmap contract](../PROTOCOL/01-NETMAP.md) define the associated events.

## Test environment record

| Category | Record for each run |
|---|---|
| Source | Commit or tag, build options, dependency versions, Go toolchain. |
| Hosts | OS/kernel, architecture, CPU allocation, memory, virtualization and competing workload. |
| Agent backend | wireguard-go or Linux kernel WireGuard; platform adapter and driver where applicable. |
| Control deployment | Controller count, database backend, database size, storage conditions. |
| Network | NAT types, injected delay/loss, MTU, link limits, direct reachability. |
| Relay | Region/topology, UDP or TLS/TCP transport, session load, bandwidth constraints. |
| Workload | Networks, active peers, visible peers, policy rules, packet sizes, directions, churn. |
| Procedure | Warm-up, run duration, repetition count, instrumentation, clock synchronization method. |
| Result | Raw observations, summaries, failures, limits, and target comparison. |

Run durations, repetition counts, and workload values must be selected and labelled in the run plan before execution. No sample count is assumed by this baseline.

## Scenarios

| Scenario | Required observations | Phase |
|---|---|---|
| Reachable peer and NATed peer | Direct exchange, path setup, CPU/memory, established traffic during controller restart | P1 |
| NAT pair matrix | Direct success or relay fallback, first traffic and upgrade timing | P2 |
| Symmetric NAT on both sides | Secure relay path; no requirement for direct success | P2 |
| Roaming and relay failure | Traffic interruption, recovery, selected path, reconnect load | P2 |
| Policy change fan-out | Commit, receipt, application, stale-agent behavior, peer visibility | P3 |
| Cross-platform traffic | Per-platform memory, packet behavior, and path timings | P4 |
| Capacity and reconnect storm | Resource saturation, rejection behavior, netmap distribution, bounded queues | P5 |
| Storage and recovery | SQLite restore drill results against the RPO and RTO targets (ADR-122, ADR-123) | P5 acceptance |

The [NAT lab](../TESTING/01-NAT-LAB.md) supplies controlled topologies. Direct paths are expected for the specified lab combinations except symmetric with symmetric, port-restricted or CGNAT (ADR-184); capture path evidence and report deviations rather than weakening the exit criterion. Internet NAT behavior outside the lab is not proven by a lab result.

## Timing and comparison

- Prefer a monotonic clock for durations observed within one process or harness.
- For cross-host fan-out, record clock uncertainty or use an acknowledged harness observation; do not subtract unsynchronized timestamps as if exact.
- Record all eligible agents, including timeouts and disconnected agents; do not report only successful recipients.
- Compare direct and relay cases with matched payloads, hosts, link conditions, and instrumentation.
- Report delay, throughput, CPU, and bandwidth separately; a single overhead percentage cannot stand for all of them.
- Report distributions and tails as well as central values; retain the underlying observations.
- Record packet loss, failed attempts, and retries alongside successful timings.

## Security invariants under load

Performance work cannot widen AllowedIPs, skip inbound ACL checks, expose hidden peers, remove parser limits, or bypass relay authentication. A failed secure path must fail closed even when doing so reduces availability.

Exercise parser overload and reconnect floods (AB-04, AB-05), candidate reflection bounds (AB-07), relay token rejection (AB-08), and no plaintext fallback (AB-10) where relevant. Use the [abuse catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) for exact assertions.

## Evidence and acceptance

Store measured evidence through the [memory record process](../../MEMORY/README.md), with synthetic data and no secrets. Separate measured results from targets in every report. An absent or failed measurement is not a pass, and a result on one platform is not a result on every supported platform.

Phase 5 compares measurements against owner-resolved targets and the [acceptance criteria](../PLAN/06-ACCEPTANCE-CRITERIA.md). All ADR-126 values above are `target` thresholds rather than measured performance results (hard rule 14); functional and security phase exits still apply in order under the [roadmap](../PLAN/05-IMPLEMENTATION-ROADMAP.md).
