# 06 — Acceptance Criteria

**Status:** Specified — needs owner decision

This document defines observable acceptance conditions for the Zedhub baseline dated 2026-12-02. It is an evidence checklist for future implementation and release review; every criterion is specified and none is claimed to have passed. Phase sequencing follows the [roadmap](05-IMPLEMENTATION-ROADMAP.md).

## Evaluation rules

| Rule | Required interpretation |
|---|---|
| Traceability | Link each result to a task, feature specification, source revision and reproducible test command or procedure. |
| Evidence | Record expected and observed behavior, fixture configuration and relevant sanitized output. A task checkbox alone is insufficient. |
| Numeric targets | Only compare measurements with approved, labelled targets from [NFRs](03-NON-FUNCTIONAL-REQUIREMENTS.md) and [performance method](../PERFORMANCE/00-TARGETS-AND-METHOD.md). Missing targets remain PG-05. |
| Security | Run the cited AB cases and the applicable regression cases from the [security catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md). |
| Conditional scope | Record the owner decision and rationale for an optional criterion. Do not silently mark an omitted feature as passed. |
| Failures | A failed or unexecuted required criterion blocks the associated phase exit. |
| Retention | Keep completion records in [MEMORY](../../MEMORY/README.md), not as implementation claims in this target specification. |

The deployment prerequisite is explicit: member nodes need no public IP, but the controller and at least one relay must be reachable from every node. Q-01 identifies the hosting, domain and certificate decision. Tests that remove that prerequisite must expect secure failure rather than guaranteed connectivity.

## Foundation and core overlay

| ID | Phase | Observable acceptance condition | Evidence and specification | Abuse cases |
|---|---|---|---|---|
| AC-01 | P0 | The repository has one Go module with a pinned toolchain, planned component entry points, and CI that runs lint/vet/staticcheck/gosec/govulncheck plus the defined automated checks. | Clean CI execution and target platform scaffold build results; [Go standards](../ENGINEERING/00-GO-STANDARDS.md), [CI/release](../DEVOPS/01-CI-CD-AND-RELEASE.md). | Supports AB-23; final release proof is AC-27. |
| AC-02 | P0 | The lab creates a target topology of two isolated Linux nodes behind different NAT types and passes a raw UDP test. Its full-cone, restricted-cone, port-restricted, symmetric and CGNAT configurations are reproducible. | Lab topology/configuration, packet path evidence and teardown result; [NAT lab](../TESTING/01-NAT-LAB.md). | Test foundation for AB-06..AB-10. |
| AC-03 | P0 | Protobuf lint and `buf breaking` checks run in CI; a deliberate incompatible fixture change is rejected. The signing skeleton does not claim a production release key exists. | Positive and negative CI runs; [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md), [CI/release](../DEVOPS/01-CI-CD-AND-RELEASE.md). | Supports AB-04, AB-23. |
| AC-04 | P1 | Networks, nodes, pre-auth keys and stable per-node addresses persist across controller restart. Invalid, expired and consumed single-use enrollment keys are rejected; reusable-key behavior matches its explicit scope and expiry. | Repository and concurrent enrollment tests; [controller](../ARCHITECTURE/02-CONTROLLER.md), [lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [data model](../DATABASE/00-DATA-MODEL.md). | AB-01. |
| AC-05 | P1 | `zedhubd` opens an outbound TLS 1.3 gRPC control session on controller port 443, proves its machine-key identity using a server nonce, receives a netmap, and reconnects with bounded backoff. Replay and invalid authentication fail closed. | Captured sanitized session outcomes, replay tests and reconnect-load results; [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md). PG-08 fixes replay and limit details. | AB-02, AB-04, AB-05. |
| AC-06 | P1 | A target Linux lab pair, one behind NAT and one reachable, exchanges IPv4 and IPv6 traffic over WireGuard through the CLI `up` workflow; `status`, `ping` and `down` report or enact the corresponding state. | Packet capture proving encrypted underlay traffic and CLI assertions; [agent](../ARCHITECTURE/03-AGENT.md), [data plane](../ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md). | AB-03, AB-10. |
| AC-07 | P1 | Restarting the controller preserves established authorized tunnels on the last netmap. Reconnection reconciles state without widening permissions. Expiry and revocation boundaries are tested against the SG-01 contract. | Continuous traffic trace and reconnect/state assertions; [reliability](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md), [netmap](../PROTOCOL/01-NETMAP.md). | AB-03, AB-05; AB-13 regression from P3. |
| AC-08 | P1 | The local socket permits only root/Administrators and an explicitly configured operator group; unauthorized local callers cannot change privileged state. Diagnostics do not expose credentials or private keys. | Local permission tests and secret-redaction tests; [agent](../ARCHITECTURE/03-AGENT.md), [logging](../ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md). | AB-20, AB-21. |

AC-06 does not authorize temporary allow-all networking. PG-04 must define the early policy mechanism before P1 implementation while retaining default deny, minimized peer visibility and receiving-agent packet enforcement.

## Traversal and relay

| ID | Phase | Observable acceptance condition | Evidence and specification | Abuse cases |
|---|---|---|---|---|
| AC-09 | P2 | Each defined lab NAT pairing connects through a secure path. Direct connectivity is the lab target except symmetric with symmetric, port-restricted or CGNAT, which use relay (ADR-184). Failed traversal leaves relay available from the first packet and later permits upgrade to a measured direct path. | Pairing matrix with observed path, captures and approved setup-time target; [traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md), [NAT lab](../TESTING/01-NAT-LAB.md). | AB-06, AB-07, AB-10. |
| AC-10 | P2 | Relay TCP/TLS on port 443 transports ciphertext by destination node key (UDP is deferred, ADR-168); only a valid controller-authorized relay token permits use. Unknown, invalid and expired tokens fail closed. | Transport and token-negative tests; [relay architecture](../ARCHITECTURE/06-RELAY.md), [relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md). PG-08/PG-07 resolve framing and proxy assumptions. | AB-08, AB-09, AB-10. |
| AC-11 | P2 | A node survives a lab network/IP change within an approved recovery-time target; discovery retries, authenticated candidate probing and path selection converge. UPnP-IGD, NAT-PMP and PCP are attempted when offered without being required for enrollment. | Roaming traces, port-mapping fixture outcomes and `zedhub netcheck` assertions; [traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md). PG-05 supplies the recovery target. | AB-06, AB-07, AB-10. |
| AC-12 | P2 | Loss of a relay does not expose plaintext or bypass authentication. A working alternative is selected when available; otherwise traffic fails securely. Relay diagnostics disclose metadata limitations without logging packet contents or secrets. | Relay fault injection and diagnostic review; [failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md), [observability](../OBSERVABILITY/00-LOGS-METRICS-ALERTS.md). | AB-08, AB-09, AB-10, AB-21. |

The P2 matrix is a controlled test target. It does not promise direct reachability across arbitrary ISP behavior, blocked UDP, or an intercepting enterprise proxy. No baseline test depends on birthday-paradox port spraying.

## Policy, identity and DNS

| ID | Phase | Observable acceptance condition | Evidence and specification | Abuse cases |
|---|---|---|---|---|
| AC-13 | P3 | Local account passwords use Argon2id, global admins require TOTP, and password/TOTP brute-force attempts meet the approved defense contract. Optional OIDC, when selected under Q-05, is tested with the chosen provider contract. | Authentication, negative and recovery tests; [identity/sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md). | AB-25, AB-21. |
| AC-14 | P3 | Browser sessions and state-changing requests enforce the session and CSRF contract. Every management request enforces global/network role and network ownership without trusting UI visibility or caller-supplied network IDs. | API/session tests for owner, network-admin, network-auditor and member; [RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md), [API standards](../API/00-API-STANDARDS.md). | AB-14, AB-15. |
| AC-15 | P3 | Versioned JSON ACL policy is parsed, validated and checked against its assertions before activation. Every receiving agent enforces the compiled inbound filter on every packet; denied peers are absent from that node's netmap. | Positive/negative policy cases, compile tests and packet injection; [ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md), [netmap](../PROTOCOL/01-NETMAP.md). | AB-11, AB-12, AB-03. |
| AC-16 | P3 | Pending, active, expired, disabled and removed states follow the lifecycle contract. Approval and key expiry cannot be bypassed. Private machine, node and disco keys remain on their generating node; only public key material is distributed. | Lifecycle, expiry, offline-boundary and key inspection tests; [lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [key management](../SECURITY/03-KEY-MANAGEMENT.md). SG-01 resolves disconnected-node behavior. | AB-01, AB-02, AB-13, AB-21. |
| AC-17 | P3 | The local resolver answers authorized internal names under `<node>.<network>.<base-domain>`, supports configured split DNS, and forwards other queries to the previous host resolver without unauthorized DNS policy changes. | DNS positive/negative cases and host-configuration recovery tests; [DNS](../ARCHITECTURE/08-DNS.md). `zh.internal` is the default initial value; PG-16 covers rollback semantics. | AB-17, AB-12. |
| AC-18 | P1, P3 | Every state-changing admin action records an audit event in the same transaction as its persistent mutation. P3 audit API access respects roles and network scope; failures roll back consistently. | Transaction fault injection and audit API assertions; [data model](../DATABASE/00-DATA-MODEL.md), [management API](../API/01-MANAGEMENT-API.md). | AB-15, AB-21. |

AB-14 has P3 API/session evidence even though the console is delivered in P4. P4 must add browser-level regression evidence rather than treating the earlier API test as complete UI coverage.

## Console, routing and platforms

| ID | Phase | Observable acceptance condition | Evidence and specification | Abuse cases |
|---|---|---|---|---|
| AC-19 | P4 | API tokens respect explicit scopes, role/network limits and lifecycle controls; plaintext token values are excluded from persisted hashes, diagnostics and test output. | Scope escalation, revocation and redaction tests; [management API](../API/01-MANAGEMENT-API.md), [identity/sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md). | AB-16, AB-15, AB-21. |
| AC-20 | P4 | The embedded console covers every admin capability of the REST API, and every console action has an API equivalent. Loading, empty, denied and failure states and the specified accessibility baseline are verified. | Route-to-screen coverage matrix and browser tests; [console](../FRONTEND/00-CONSOLE.md), [management API](../API/01-MANAGEMENT-API.md). Stack remains Q-07. | AB-14, AB-15, AB-16. |
| AC-21 | P4 | A node cannot install an advertised LAN prefix or default exit route without admin approval and applicable ACL authorization. AllowedIPs contain exactly peer addresses plus approved routes. | Route approval, spoofing, transit-policy and rejection tests; [addressing/routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md). PG-16 resolves selection and overlap semantics. | AB-03, AB-18, AB-19. |
| AC-22 | P4 | Linux, Windows and macOS agents pass the cross-platform E2E suite; Windows uses Wintun and macOS uses utun. Builds cover ADR-016 architectures, with controller and relay limited to Linux amd64/arm64. | Build/package matrix and real execution evidence for the supported test environments; [test strategy](../TESTING/00-TEST-STRATEGY.md), [local development](../ENGINEERING/04-LOCAL-DEVELOPMENT.md). Q-09/PG-15 remain explicit. | AB-20, AB-21 plus platform security regressions. |
| AC-23 | P4 | Planned packages, container images and Compose/systemd deployment paths are exercised. Metrics, logs and alerts expose operational failure without disclosing secrets or creating unbounded cardinality. | Installation/upgrade checks and alert exercises; [deployment](../DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md), [observability](../OBSERVABILITY/00-LOGS-METRICS-ALERTS.md). | AB-09, AB-21. |

## Hardening and release

| ID | Phase | Observable acceptance condition | Evidence and specification | Abuse cases |
|---|---|---|---|---|
| AC-24 | P5 | A protected controller backup restores membership, public keys, policy, accounts and audit state into an isolated deployment. Restore validation prevents accidental reintroduction of revoked access. Retention and recovery objectives are owner-approved. | Restore drill, integrity and authorization checks; [backup/restore](../DEVOPS/02-BACKUP-AND-RESTORE.md), [runbooks](../DEVOPS/03-RUNBOOKS.md). Q-10 and SG-01 apply. | AB-22, AB-13. |
| AC-25 | P5, conditional | If Q-04/Q-11 approve PostgreSQL and HA, both backends pass the same repository suite and HA failover preserves authorization/audit invariants. Otherwise record the owner-approved single-controller scope. | Backend parity and failover evidence, or explicit scope disposition; [data model](../DATABASE/00-DATA-MODEL.md), [reliability](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md). | AB-05, AB-15, AB-22. |
| AC-26 | P5, optional | If ADR-019 network lock is approved and enabled, agents reject peers without the required trusted admin signature, including peers introduced by a compromised controller. Without it, documentation explicitly states that the controller is fully trusted for membership. | AB-24 demonstration and lock-mode tests when selected; [trust boundaries](../SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md), [key management](../SECURITY/03-KEY-MANAGEMENT.md). | AB-24. |
| AC-27 | P5 | Release artifacts are reproducible from tagged source, signed under the Q-13 custody decision, and accompanied by an SBOM and license disposition. Updater verification rejects unsigned/tampered artifacts before installation. | Rebuild/signature tests and negative updater cases; [CI/release](../DEVOPS/01-CI-CD-AND-RELEASE.md). Q-08/PG-15 apply. | AB-23. |
| AC-28 | P5 | Every network parser has a size limit and fuzz evidence from its introducing phase; the P5 campaign exercises malformed and oversized inputs without unbounded reads or unsafe fallback. External security review leaves no open critical/high finding. | Fuzz artifacts, resource bounds, external report and finding dispositions; [test strategy](../TESTING/00-TEST-STRATEGY.md), [security controls](../SECURITY/05-SECURITY-CONTROLS-BASELINE.md). PG-19 applies. | AB-04 and regression coverage across AB-01..AB-25. |
| AC-29 | P5 | Direct setup, relay overhead, netmap fan-out, agent memory, controller capacity and recovery measurements meet the approved target profile. Report the full environment and failures without presenting lab results as universal capacity. | Reproducible benchmark report; [NFRs](03-NON-FUNCTIONAL-REQUIREMENTS.md), [performance method](../PERFORMANCE/00-TARGETS-AND-METHOD.md). Q-02/Q-03 and PG-05 block an unqualified pass. | AB-05, AB-08 resource-abuse regression. |
| AC-30 | P5 | Operator/user procedures match tested behavior, disclose reachable-infrastructure and controller-trust limits, and cover enrollment, policy, diagnostics, backup and incidents. All earlier required phase gates are satisfied. | Documentation walkthrough, phase evidence and incident drills; [runbooks](../DEVOPS/03-RUNBOOKS.md), [incident response](../SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md). | AB-01..AB-25 as applicable to each procedure. |

## Security evidence coverage index

| Cases | Primary acceptance references |
|---|---|
| AB-01, AB-02, AB-03 | AC-04/AC-16, AC-05/AC-16, AC-06/AC-15/AC-21 |
| AB-04, AB-05 | AC-03/AC-05/AC-28, AC-05/AC-07/AC-29 |
| AB-06, AB-07 | AC-09/AC-11 |
| AB-08, AB-09, AB-10 | AC-10/AC-12, AC-10/AC-12/AC-23, AC-09/AC-10/AC-12 |
| AB-11, AB-12, AB-13 | AC-15, AC-15/AC-17, AC-07/AC-16/AC-24 |
| AB-14, AB-15, AB-16 | AC-14/AC-20, AC-14/AC-18/AC-19, AC-19/AC-20 |
| AB-17, AB-18, AB-19 | AC-17, AC-21, AC-21 |
| AB-20, AB-21 | AC-08/AC-22, AC-08/AC-18/AC-19/AC-23 |
| AB-22, AB-23, AB-24, AB-25 | AC-24/AC-25, AC-27, AC-26, AC-13 |

## Result record

Each future result record states the AC ID, phase task, revision, platform/lab topology, command/procedure, target profile where applicable, observed outcome, evidence location and unresolved gap references. Results contain no real credentials or user data. An owner disposition may defer conditional scope; it cannot turn an unexecuted required test into a pass.
