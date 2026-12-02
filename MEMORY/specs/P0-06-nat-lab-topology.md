# 06 — NAT lab topology and lifecycle

**Status:** Ready for implementation review except for the PG-24 open items listed below

This specification defines the target contract for P0-06: an isolated Linux network-namespace and nftables lab with explicit resource ownership, independently calibrated NAT behaviors, and safe lifecycle management. It describes future implementation and evidence, not a working lab. ADR-027 accepts explicit nftables profiles on a dedicated Linux VM; [PG-24](../../TASKS/BACKLOG.md#plan-gaps) remains OPEN for the exact rules, numeric port range, supported kernel build, detailed calibration acceptance parameters and approved P2 model-pair list.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P0-06](../../TASKS/PHASE-0-FOUNDATION.md#p0-06--nat-lab-topology-and-lifecycle), Phase 0: Foundation; lab and infrastructure surfaces. |
| Baseline and authoring date | 2026-12-02 baseline; authored 2026-12-02. |
| Prerequisite evidence | P0-02 repeatable developer commands and P0-03 safe diagnostic harness must meet their DoD before implementation acceptance. No completion is inferred from scaffold files. |
| Primary authority | [NAT lab](../../docs/TESTING/01-NAT-LAB.md), [test strategy](../../docs/TESTING/00-TEST-STRATEGY.md), [NAT traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), and the P0-06 card. |
| Decision status | ADR-007 supplies the traversal context. ADR-027 accepts explicit nftables profiles on a dedicated Linux VM; runs currently use the shared owner VM (ADR-027 amendment, Ubuntu 26.04.1 LTS, kernel 7.0.0-38-generic, `zhlab-` scope only); acceptance of that evidence is decided at P0-10. PG-24 remains open for the listed implementation and model-matrix details. ADR-004, ADR-018 and ADR-019 remain Proposed and are not dependencies of this lab. |
| Traceability | [AC-02](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md); future support for AC-06 and AC-09..AC-12. [FR-15..FR-20](../../docs/PLAN/02-REQUIREMENTS.md) are future consumers, not P0 delivery claims. [NFR-12 and NFR-23](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md) inform safe evidence and gates. AB-07 isolation-harness preparation only. |
| Review roles | Lab implementer, Linux networking/operator reviewer, and security reviewer; owner approval of PG-24. No named assignees are selected here. |

## 02 — Problem and intended outcome

Traversal tests cannot rely on fixture names or generic masquerading as proof of NAT behavior. An incorrectly calibrated fixture can produce convincing but invalid direct-path results; unsafe privileged teardown can damage host networking.

P0-06 supplies repeatable topology setup, independent mapping/filtering observations, and teardown evidence before overlay tests depend on the lab. Its outcome is an isolated, calibrated harness. P0-07 separately demonstrates a feasible mixed-NAT raw UDP exchange. Neither task proves universal direct connectivity, a working agent, or measured product capacity. Existing repository scaffolding is not accepted runtime evidence for this specification.

## 03 — Scope, exclusions and dependencies

Included: isolated member, NAT-router, and reachable-service namespaces; run-scoped veth pairs, routes and nftables resources; full-cone, restricted-cone, port-restricted and symmetric behavior fixtures; nested CGNAT with named component behaviors; a reachable-peer variant; setup, teardown, interrupted-run recovery, and independent calibration.

P0-02 and P0-03 are prerequisites. ADR-027 selects the profile construction: endpoint-independent SNAT with per-profile inbound filtering for the three cone fixtures, a destination-address-and-port-keyed SNAT map for symmetric, and two chained router namespaces for CGNAT. PG-24 remains open for exact rules, port bounds, acceptance parameters, kernel build and P2 model combinations. Lifecycle scaffolding may be prepared without treating an unapproved detail as calibrated.

Excluded: controller, relay/STUN implementation, enrollment, WireGuard, disco, roaming recovery, router port-mapping clients, production deployment, L2 bridging, mobile clients, compatibility with other VPN protocols, SaaS dependencies and Kubernetes operators. The simulated reachable network needs no real public allocation or external service. The [product scope](../../docs/PLAN/01-PRODUCT-SCOPE.md) is unchanged.

## 04 — Actors, ownership and permissions

The operator invokes the privileged lab on a dedicated Linux host/VM; the harness owns only resources allocated to its run. Member and probe processes act inside the simulated topology. Probe senders are untrusted inputs to observations, never authorities for cleanup or host resource selection.

Root or explicitly provisioned namespace/nftables privileges are required for setup. Missing permissions must be reported explicitly and cannot produce a successful gate. Product owner, network-admin, network-auditor and member roles grant no host privilege: no product administration request is introduced. The [RBAC contract](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) remains unchanged. Separate runs must have distinct ownership and must not mutate one another's resources.

## 05 — User flows and state transitions

These are harness execution states, not product node lifecycle states.

| Actor | Prior state | Authorization | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| Operator | Absent | Linux privileges available | Allocate and set up isolated topology | Created | Run identifier and owned-resource inventory. |
| Operator | Absent | Privileges or nftables unavailable | Attempt setup | Not executed | Explicit reason/skip; required lab gate remains unsatisfied. |
| Harness | Created | Operates only owned resources | Validate isolation and service reachability | Validated or failed | Routes, scoped rules and reachability assertions. |
| Harness | Validated | Approved PG-24 design required | Probe mapping and filtering independently | Calibrated or failed | Expected versus observed endpoints and admission decisions. |
| Operator/harness | Created, validated or calibrated | Ownership verified | Teardown or catchable interruption | Cleaned or cleanup failed | Removed-resource inventory and host-preservation assertions. |
| Operator | Interrupted run | Ownership established from inventory | Recover after uncatchable termination | Cleaned or recovery blocked | Remaining resources and any ownership ambiguity reported. |
| Operator | Cleaned | Prerequisites rechecked | Retry with isolated run resources | Created | Original failure retained; new run identified separately. |

An ownership mismatch blocks destructive cleanup of that resource. Repeated teardown must be safe, and successful cleanup must be checked rather than assumed from command execution.

## 06 — Functional requirements

The [functional catalog](../../docs/PLAN/02-REQUIREMENTS.md) assigns product traversal to later phases. P0-06 implements the P0 card and AC-02 foundation without allocating new FR IDs.

| Requirement reference | Feature obligation | Observable result | Planned test reference |
|---|---|---|---|
| P0-06; AC-02 | Create isolated members behind distinct NAT fixtures and reachable-service infrastructure. | Run inventory and packet paths stay inside the lab. | Topology/isolation checks. |
| P0-06; AC-02 | Demonstrate each fixture's mapping and filtering, including both CGNAT layers. | Samples support the claimed model; contradictory observations fail calibration. | Independent model calibration. |
| FR-15..FR-17, future support | Provide controlled observation/probe locations without implementing candidate exchange, STUN or disco. | Lab endpoints exercise NAT behavior independently of Zedhub. | Calibration probes; product tests deferred to P2. |
| FR-19, future support | Provide reachable service locations for later relay testing and outbound-only members. | Member-initiated traffic can reach the simulated service side. | Reachability checks; no relay acceptance claim. |
| P0-06; AC-02 | Remove only owned resources after success, failure and interruption. | Host routes/firewall preserved and no stale run resources remain. | Cleanup and interruption checks. |

## 07 — Quality targets and measurement

[NFR-12](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md) requires secret-free diagnostics; NFR-23 places this harness in the required foundation gates. Repeatability and host preservation are correctness obligations, not latency claims.

Record source revision, OS image (currently Ubuntu 26.04.1 LTS), exact Linux kernel build, nftables/conntrack versions, architecture, VM/hardware allocation, run seed, topology, probe directions and destinations, observed mappings, filtering outcomes and failures. Follow the [performance method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md) if recording durations: label setup/cleanup time in its units and separate it from product direct-path or roaming time. The numeric run-scoped port range, exact probe counts/timeouts and acceptance thresholds remain `initial value` proposals pending PG-24 approval; the exact kernel build is recorded before acceptance. Product performance targets remain Q-02/Q-03 and PG-05. Missing thresholds cannot be reported as passed.

## 08 — Architecture and trust boundaries

```text
dedicated isolated Linux host/VM
  member A -- NAT A --+-- simulated reachable network -- service/probe namespaces
  member B -- NAT B --+
  nested case: member -- local NAT -- provider NAT -- reachable network
  reachable-peer case: member B attaches directly to reachable network
```

Namespace, veth, route and nftables boundaries implement the topology. Test forwarding must never connect to an unintended host interface. The host operator controls privileged setup; simulated members cannot select arbitrary host mutations. Calibration services are synthetic test endpoints, not deployed product authorities.

Raw UDP probe payloads are synthetic plaintext restricted to this lab. They are not user traffic or a product fallback. P0 has no private-key holder, controller membership authority, or relay forwarding implementation. Later product tests retain the [architecture](../../docs/ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md) and [trust-boundary](../../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md) rules: node-local private keys, ciphertext-only transit, and baseline controller membership trust.

## 09 — Control protocol contract

Not affected: P0-06 defines no gRPC service, RPC, TLS session, machine-key challenge, netmap, sequence, resync, wire format or parser. Its observation probes are lab tooling, not a replacement control channel. The [control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) and [netmap](../../docs/PROTOCOL/01-NETMAP.md) remain authoritative for future tests. No protobuf change or new `buf breaking` comparison is required for this specification-only change. Future network parsers require bounded reads, deadlines and fuzzing when introduced; PG-08 is not resolved here.

## 10 — Data plane and WireGuard

Not implemented by P0-06: no tunnel interface, peer key map, AllowedIPs or receiving-agent filter is configured. Raw UDP calibration proves underlay behavior only. It supplies no encrypted-connectivity or backend-parity evidence.

The later [WireGuard data plane](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md) must keep AllowedIPs exactly equal to assigned peer addresses plus approved routes, preserve inbound enforcement, and never use lab raw UDP as a plaintext product fallback. P1 introduces the WireGuard test using the approved harness.

## 11 — Agent and local host integration

The lab harness, not `zedhubd`, owns this task's namespaces, veths, test routes and rules. It must inventory ownership, stop run-owned processes, handle cancellation, recover interrupted setup, and remove only its resources. Host routes and firewall rules must remain intact; never flush the host ruleset. Host DNS and production interfaces are outside the mutation boundary.

This is a Linux privileged-test contract, not Windows/macOS runtime support. No local agent socket or CLI authorization is added. The [agent architecture](../../docs/ARCHITECTURE/03-AGENT.md) retains root/Administrators and explicitly configured operator-group socket restrictions for future agent work.

## 12 — NAT traversal, roaming and path selection

Calibration precedes and is independent of Zedhub. ADR-027 requires explicit profile construction and a fixed internal UDP socket sending to several controlled remote IP/port tuples. Record the translated public IP/port at each receiver: cone fixtures keep one mapping across destinations, while symmetric changes mapping when the remote tuple changes. Then probe filtering from the contacted source, an uncontacted source address and an uncontacted source port. The initial-value assertion matrix is: full-cone allows all three probes; restricted-cone allows the contacted source and the uncontacted port but denies the uncontacted address; port-restricted allows only the contacted address/port and denies the uncontacted address and port; symmetric allows the contacted tuple and denies unrelated address and port probes. For CGNAT, record both chained router layers independently.

| Fixture | Required mapping observation | Required filtering observation |
|---|---|---|
| Full-cone | Endpoint-independent external mapping across destinations. | Contacted source, uncontacted address and uncontacted port are admitted. |
| Restricted-cone | Endpoint-independent mapping. | Source address admitted only after outbound traffic to that address. |
| Port-restricted | Endpoint-independent mapping. | Source address/port tuple admitted only after outbound traffic to that tuple. |
| Symmetric | Destination-address-and-port-keyed SNAT mapping changes with the remote endpoint. | Contacted return is allowed; unrelated outside probe is denied. |
| CGNAT | Both translations observed; component mappings named. | Each component's filtering behavior recorded independently. |

CGNAT is nesting, not a unique mapping algorithm. Plain Linux masquerade must not be called symmetric without endpoint-dependent mapping evidence. **PG-24 remains open for exact nftables/conntrack rules, the numeric run-scoped UDP range, exact probe counts/timeouts and acceptance thresholds, the supported kernel build, and the model list governing P2's direct-path criterion.** The `initial value` proposal is a deterministic non-overlapping range from an operator-configured pool and every ordered pair of the five catalog profiles, with direct paths except symmetric-to-symmetric (relay); the owner must approve the numeric range and exact CGNAT treatment.

P0-07 chooses a feasible mixed-NAT raw UDP proof after approval. P2 must cover every ordered pair of approved catalog models with secure connectivity; the stated direct-path target except symmetric-to-symmetric remains subject to PG-24's exact model list, not silently weakened. Local/reflexive/relay candidate exchange, authenticated encrypted disco, concurrent probing, relay upgrade, roaming and UPnP-IGD/NAT-PMP/PCP remain later [traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md) work. Birthday-paradox spraying is excluded.

## 13 — Relay behavior and resource limits

Reachable service namespaces reserve the topology boundary needed for later controller and relay/STUN endpoints. P0-06 implements no relay token, forwarding, home-relay selection, listener contract or public relay. Synthetic reachability probes cannot count as authenticated relay evidence.

The [relay protocol](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md) governs later ciphertext forwarding and token admission. PG-07/PG-08 listener, framing and token gaps are unchanged. No relay quota or timeout is invented by this specification.

## 14 — Keys, enrollment and lifecycle

Not applicable to the P0 harness: no machine Ed25519, WireGuard Curve25519 or disco Curve25519 identity, enrollment key, approval, rotation or expiry is needed to measure NAT behavior. The lab document's enrollment step applies when product tests arrive, not before P0 exit.

Later tests must follow [key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md) and [enrollment](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), generate synthetic identities locally and keep private keys on their generating node. SG-01 is not resolved by cleanup or network isolation. No real credentials, user data or chat-pasted credentials enter fixtures or evidence.

## 15 — Identity, admin authorization and network ACL

The authorization boundary is host permission to run the isolated lab, not product identity. No session, API authorization, policy compiler, peer-visibility decision or receiving-agent ACL changes. Fixture filtering emulates underlay NAT; it must not be represented as the product ACL implementation.

[Identity/sessions](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) and [network ACL policy](../../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md) remain unchanged. Later lab successes cannot bypass default deny, network scoping, minimal peer visibility or receiving-agent enforcement. PG-04 remains a later early-policy contract gap.

## 16 — Data model, transactions and migration

No controller table, field, SQL query, index, database migration, or persistent administrative mutation is introduced. A run-owned resource inventory is harness recovery evidence, not controller membership or audit state. It must not grant authority to delete resources whose ownership cannot be verified.

The [data model](../../docs/DATABASE/00-DATA-MODEL.md) atomic state/audit contract remains unchanged for future product operations. No database choice is required; Q-04 and ADR-004 Proposed stay unresolved. Teardown concerns only lab resources and does not roll back product data.

## 17 — REST API, CLI and console

The operator entry point is the planned `make test-lab` contract from [local development](../../docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md), implemented through P0-02 and lab scripts under `test/lab/`. Exact subcommands remain implementation documentation after the approved design; this document does not claim they exist or run.

No `/api/v1` route, JSON response, session/token flow, `zedhub` command or console action is added. [API standards](../../docs/API/00-API-STANDARDS.md), [management API](../../docs/API/01-MANAGEMENT-API.md), and [console](../../docs/FRONTEND/00-CONSOLE.md) are unaffected; Q-07 is not decided. Operator output must distinguish success, failed setup/calibration, missing prerequisites, interruption and incomplete cleanup.

## 18 — Addressing, routing and DNS

Namespace-local underlay addressing and routes must isolate member, router and service networks and permit member-initiated access to the simulated reachable side. No real public address allocation is needed. Nested CGNAT records subscriber and provider translations separately. A reachable member variant attaches directly to the simulated reachable network.

No address prefix is approved as a product IPAM default, no subnet/default route is advertised to Zedhub, and host routes/resolvers must remain intact. Exact fixture configuration is part of the reviewed PG-24 design. [Product addressing/routing](../../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) and [DNS](../../docs/ARCHITECTURE/08-DNS.md), including route approval and resolver restoration, are unchanged; PG-16 is not resolved here.

## 19 — Failures, recovery and compatibility

| Failure class | Required harness outcome |
|---|---|
| Missing privileges, nftables or approved kernel support | Report unavailable/skipped with cause; the required lab gate is unsatisfied, never passed. Run on the lab VM (currently the shared owner VM, Ubuntu 26.04.1 LTS) and record the exact kernel build. |
| Partial setup or calibration failure | Retain sanitized failure observations, clean owned resources, and report cleanup outcome separately. A model mismatch blocks fixture acceptance. |
| Catchable interruption | Stop owned activity and attempt scoped teardown; verify remaining resources. |
| Uncatchable termination or host interruption | Recover using verifiable ownership; do not delete ambiguous or unrelated resources. Retry only after reconciliation. |
| Concurrent runs or repeated teardown | Preserve other runs and host resources; safe handling of already-absent owned resources. |
| Controller/relay/direct-path loss | No product path exists in P0-06. Later tests follow [failure modes](../../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md); no plaintext downgrade. |
| Clock skew | No authentication/expiry contract here. Record clock uncertainty where relevant; do not infer product skew tolerance. |
| Tool/kernel or mixed product versions | Record exact lab versions and recalibrate behavior against the approved baseline; no product major-version compatibility claim is made. |

## 20 — Threats, abuse cases, controls and detection

Use the canonical [attack catalog](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [controls](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), and [detection rules](../../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md). No new AB, SC or DET identifier is allocated.

| AB reference | Asset/actor/scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| AB-07, harness preparation | Simulated outside probe target; misdirected probes escape intended topology. | Dedicated Linux isolation, controlled endpoints, no unintended host forwarding; prepares later bounded candidate-probing evidence. | Isolation assertions now; DET-04 is future candidate/disco telemetry. | P0: prove blocked/unintended traffic does not escape and host rules remain intact. P2-03: real candidate-reflection tests remain due. |
| AB-21, inherited P0-03 hygiene | Evidence reader obtains protected synthetic material from failure output. | Reuse secret-safe diagnostics; only synthetic traffic, no real keys or user data. | DET-08 synthetic sentinel checks. | Verify captured failure/cleanup output excludes protected sentinels without printing them. This does not complete runtime AB-21. |
| AB-06..AB-10, future consumers | Spoofed disco, reflection, relay misuse/observation and insecure fallback. | No product control is claimed by namespace isolation; preserve later authentication, ciphertext and limit obligations. | DET-04/DET-05 when relevant services exist. | Product abuse tests remain P2; topology/calibration success cannot mark these passed. |

Local privilege misuse, destructive cleanup, unbounded test activity and cross-run escape are harness risks tested through ownership, interruption and isolation assertions; they are not relabelled AB-20 local-agent-socket tests. Product cross-network authorization remains outside this task. If new network parsers are introduced in implementation, bounds, deadlines and fuzz evidence are required from introduction; no numerical parser/resource contract is invented here.

## 21 — Test plan, acceptance and evidence

All tests below are planned. This specification-only delivery has no executed Linux lab or product acceptance result.

| Layer | Planned checks | Acceptance mapping |
|---|---|---|
| Unit/property, where helpers exist | Ownership validation, resource-name collision handling and absent-resource cleanup; reject invalid inventory inputs. | P0-06 support for AC-02; cannot substitute for real namespace tests. |
| Privileged topology integration | Create members/NATs/services; validate routes and outbound-only member reachability; prove no unintended host forwarding. | P0-06; AC-02 foundation. |
| NAT calibration | From one fixed internal UDP socket, vary remote IP/port tuples and record translated public IP/ports; prove cone mappings remain stable and symmetric mapping changes. Probe contacted source, uncontacted address and uncontacted port; assert each documented allow/deny result and prove both CGNAT layers. Reject mislabelled masquerade/symmetric fixture. | AC-02; exact rules, port range, kernel build, probe parameters and P2 matrix remain PG-24 items. |
| Lifecycle integration | Setup failure at partial allocation, catchable interruption, uncatchable-run recovery, concurrent isolated runs, repeated teardown and repeated setup/teardown. Assert no stale resources and unchanged host routes/firewall. | P0-06; AC-02 cleanup evidence. |
| Negative/abuse harness | Blocked probes do not arrive; no unintended egress; missing privileges/support leave gate unsatisfied; sanitized error/cleanup output. | AB-07 preparation and inherited AB-21 hygiene only. |
| Raw UDP follow-on | P0-07 exchanges bidirectional synthetic UDP across a selected feasible mixed-NAT pair and proves deliberately denied delivery absent. | Completes shared AC-02 evidence after P0-06; not performed by this document. |
| Repository/protocol/storage | No product repository, SQL, protobuf or protocol change in this task. Run applicable foundation checks when harness code is implemented. | No new product criterion claimed. |
| Cross-platform/performance | Linux real-boundary execution required; compilation or Windows/macOS execution cannot prove Linux NAT behavior. No product performance target accepted here. | AC-06 and AC-09..AC-12 are later consumers; AC-22 is not satisfied. |

Implementation verification uses the planned `make check`, `make test`, `make test-abuse` and `make test-lab` commands as applicable under the repository's full-suite/privileged-lab requirements. Missing runner, skipped privileged test, calibration mismatch or required unanswered contract blocks acceptance. Retries retain the original failure; flaky success cannot erase it.

Retain revision, invocation, toolchain/kernel/tool versions, run seed, topology, owned-resource inventory, scoped nftables/conntrack and routing evidence, mapping samples, filtering probes, synthetic captures, expected/observed outcomes, failures/skips and teardown verification. Link evidence to P0-06 and AC-02; identify P0-07's separate UDP result. No real secrets or production traffic belong in artifacts. Documentation validation for this delivery checks all 22 sections and local links; it is not lab validation.

## 22 — Delivery, operations, documentation and open decisions

| Area | Contract |
|---|---|
| Phase work | P0-06 depends on P0-02/P0-03 and supplies P0-07. P0-08/P0-10 require later evidence; P1 cannot start before P0 exit acceptance. This specification marks no task complete. |
| Deployment/release | Dedicated isolated Linux host/VM only. No production certificate, listener port, package, signing custody or updater contract changes. Privileged CI integration belongs to P0-08 and Q-12. |
| Operation | Report sanitized run/calibration/cleanup outcomes; preserve failures and host-network comparisons. No controller backup/restore change, production alert threshold or evidence-retention period is selected. |
| Documentation | This delivery creates only this specification. Implementation later documents actual prerequisites, scripts and reproduction steps. No incidental PLAN/SECURITY edits are authorized; any design deviation follows the ADR process. |
| Open blocker: PG-24 | [Backlog PG-24](../../TASKS/BACKLOG.md): approve the exact nftables/conntrack rules, numeric run-scoped UDP range, detailed mapping/filtering calibration assertions (including probe counts/timeouts and acceptance thresholds), exact kernel build and model list to which P2's direct-path criterion applies. ADR-027 settles the profile construction and calibration shape, but these details remain OPEN and are needed for P0 lab readiness/calibration acceptance and again before P2 exit. |
| Other decisions | Q-02/Q-03 and PG-05 remain for later scale/relay/performance targets; traversal operational choices remain PG-13. They are not silently resolved by the harness. |
| Completion record | After implementation and verification, record evidence and rationale through [MEMORY](../README.md), then update P0 progress and phase records in that implementation change per [task conventions](../../TASKS/00-TASK-CONVENTIONS.md). Those files are outside this specification-only delivery. |

Readiness is ready for implementation review, but acceptance remains blocked where PG-24 leaves the listed calibration and model contracts unanswered. Review of this specification is not evidence that the lab, any NAT model, or any product traversal capability works.
