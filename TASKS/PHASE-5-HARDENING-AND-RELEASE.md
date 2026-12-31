# 05 — Phase 5: Hardening and Release

**Status:** Specified — baseline 2026-12-02; implementation has not started.

This phase specifies release hardening, optional PostgreSQL/HA and network lock work, recovery verification, security review, performance evidence, and the release acceptance gate. The cards plan future work and do not claim a working system. They follow the [task conventions](00-TASK-CONVENTIONS.md), [roadmap](../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md), and [acceptance criteria](../docs/PLAN/06-ACCEPTANCE-CRITERIA.md).

## Entry gate and decisions

Do not start this phase until [Phase 4](PHASE-4-CONSOLE-ROUTING-PLATFORMS.md) passes its exit gate. Earlier phases already require bounded protocol parsers, parser fuzzing, abuse-case tests, and release integrity checks; this phase broadens and validates that work rather than postponing those requirements until release.

| Decision or input | Treatment |
|---|---|
| Q-04 / ADR-004 | Accepted: SQLite default, PostgreSQL only for HA. |
| Q-11 / ADR-024 | No HA for 1.0: P5-01 and P5-02 are DROPPED; single-controller backup and restore (P5-03) still requires evidence. |
| ADR-019 | Network lock is Proposed and optional. Obtain an accepted decision and a feature specification before implementation. |
| Q-02 / Q-03 | Answered: small scale, one unmetered relay. Numeric targets remain PG-05. |
| Q-08 / Q-12 / Q-13 | Apache-2.0 (ADR-022), no CI for now (ADR-025, revisit before P5-08), cosign keyless (ADR-023). Issue tracker still open. |
| Q-10 | Answered: audit 1 year, logs 30 days. |

All answers and explicit deferrals belong in the [backlog](BACKLOG.md) and [decision register](../MEMORY/DECISIONS.md). Optional does not mean implemented: record acceptance, deferral, or exclusion and its consequences. Until network lock is implemented and enabled, the controller is fully trusted for membership and a compromised controller can add a rogue node.

## Task catalog

Every card starts at TODO. Dependencies supplement the phase entry gate. Security-sensitive changes require a task specification through the [feature-specification workflow](../MEMORY/specs/README.md).

### P5-01 — PostgreSQL backend and repository parity

| Field | Plan |
|---|---|
| Status / surface | DROPPED — no HA for 1.0 (ADR-024) / db, controller |
| Depends on | Phase 4 exit gate; recorded storage/HA decisions |
| Specification required | Yes — data model, migrations, and transaction semantics |
| References | [Data model](../docs/DATABASE/00-DATA-MODEL.md), [controller](../docs/ARCHITECTURE/02-CONTROLLER.md), [test strategy](../docs/TESTING/00-TEST-STRATEGY.md), [decisions](../MEMORY/DECISIONS.md) |
| Goal | Add the PostgreSQL backend when selected, behind the same repository interface as the SQLite default proposal. |
| Definition of done | Both retained backends run the same repository contract suite. Verify allocation uniqueness, network isolation, migration behavior, concurrent writes, and action/audit atomicity. A backend cannot acknowledge an admin mutation when its audit insert fails. Record migration/rollback limitations and the chosen storage disposition. |
| Abuse cases / evidence | AB-15, AB-21, AB-22; backend parity tests include unauthorized reads, audit rollback, and sensitive-data exposure checks. |

### P5-02 — Conditional HA controller

| Field | Plan |
|---|---|
| Status / surface | DROPPED — no HA for 1.0 (ADR-024) / controller, protocol, db, infra |
| Depends on | P5-01 if PostgreSQL/HA is selected; Q-11 owner answer |
| Specification required | Yes — shared authority, concurrency, and netmap consistency |
| References | [Controller](../docs/ARCHITECTURE/02-CONTROLLER.md), [reliability](../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md), [netmap](../docs/PROTOCOL/01-NETMAP.md), [deployment topologies](../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md) |
| Goal | Provide HA within one controller authority when required, without creating independent membership authorities. |
| Definition of done | An approved HA design precedes implementation. Failure/partition tests show consistent membership, IPAM, policy, key expiry, and atomic auditing; reconnecting agents obtain an authorized current netmap. Failover cannot revive revoked membership or broaden routes. If HA is declined, record that single-controller recovery is the selected scope and test it in P5-03. |
| Abuse cases / evidence | AB-05, AB-11, AB-12, AB-13, AB-15; concurrency and failure tests include stale subscriptions and reconnect load. |

### P5-03 — Backup, restore, and database theft response

| Field | Plan |
|---|---|
| Status / surface | IN PROGRESS (ADR-232; rounds 117 and 118: backup, restore, drill, and the exercise for a stolen database in process; open: a real host) / db, controller, infra, docs |
| Depends on | Phase 4 exit gate; selected backend work if applicable |
| Specification required | Yes — backup contents, protection, and restored authority |
| References | [Specification](../MEMORY/specs/P1-01b-backup-restore.md), ADR-122, ADR-123, ADR-159, ADR-160, ADR-161, [backup and restore](../docs/DEVOPS/02-BACKUP-AND-RESTORE.md), [key management](../docs/SECURITY/03-KEY-MANAGEMENT.md), [incident response](../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md), [data model](../docs/DATABASE/00-DATA-MODEL.md) |
| Goal | Recover the installation using protected, verified backups and document the consequences of database theft. |
| Definition of done | Restore onto a clean host and verify membership, policy, IPAM, accounts, and audit integrity with synthetic data. Exercise the specified backup access controls and secret/key recovery procedure. No backup contains node private keys. Test stale-state consequences for revoked credentials and nodes; recovery must follow the approved contract rather than silently re-authorizing them. Record measured recovery results separately from targets and retention decisions from Q-10. |
| Abuse cases / evidence | AB-22, AB-13, AB-15, AB-21; clean-host restore evidence and a database-theft response exercise document residual exposure. |

### P5-04 — Optional network lock

| Field | Plan |
|---|---|
| Status / surface | DROPPED, not in 1.0 (ADR-233) / controller, agent, cli, protocol |
| Depends on | Accepted disposition of ADR-019; Phase 4 exit gate |
| Specification required | Yes — offline signing authority, verification, lifecycle, and recovery |
| References | [Decisions](../MEMORY/DECISIONS.md), [key management](../docs/SECURITY/03-KEY-MANAGEMENT.md), [node lifecycle](../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [abuse catalog](../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) |
| Goal | When approved, require node keys additionally signed by offline admin signing keys held on trusted nodes. |
| Definition of done | The approved specification covers enabling lock, trusted signer handling, rotation, revocation, and recovery before implementation. Agents in a locked network reject unsigned or invalidly signed peers even when a compromised controller supplies them. A controller cannot disable verification through an ordinary membership update. Deferred lock is documented as absent; it is never described as baseline protection. |
| Abuse cases / evidence | AB-24, AB-13, AB-21; a compromised-controller fixture attempts rogue enrollment and peer substitution. If deferred, record AB-24 as an explicit trust limitation with owner disposition, never as prevented. |

### P5-05 — Parser fuzzing and protocol hardening campaign

| Field | Plan |
|---|---|
| Status / surface | IN PROGRESS (parser list and fuzz targets in rounds 117 and 118; all targets ran for 60 s in round 119; waits for the Phase 4 exit gate) / protocol, controller, agent, relay, lab |
| Depends on | Phase 4 exit gate; include P5 protocol changes when selected |
| Specification required | Yes for changed wire contracts or limits; campaign uses existing specifications |
| References | [Control protocol](../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [netmap](../docs/PROTOCOL/01-NETMAP.md), [disco](../docs/PROTOCOL/02-DISCO-MESSAGES.md), [relay protocol](../docs/PROTOCOL/03-RELAY-PROTOCOL.md), [test strategy](../docs/TESTING/00-TEST-STRATEGY.md) |
| Goal | Demonstrate bounded parsing and maintained fuzz coverage for every protocol message parser, including DNS and local control messages. |
| Definition of done | A parser inventory maps each entry point to its size limit, fuzz target, synthetic corpus, and results. Exercise truncated/oversized frames, invalid sequences, malformed keys, replay, and resource exhaustion. Fix reproducible crashes and authorization failures; retain minimized regression fixtures. Version changes remain backward compatible within a major version and `buf breaking` passes. Campaign duration/resource settings are labelled test parameters, not proof of exhaustive safety. |
| Abuse cases / evidence | AB-02, AB-04, AB-05, AB-06, AB-07, AB-08, AB-10, AB-17, AB-20; record commands, corpus provenance, and resource-use observations. |

### P5-06 — Performance and capacity evidence

| Field | Plan |
|---|---|
| Status / surface | IN PROGRESS (first lab run in round 118; open: scales above Q-02) / controller, agent, relay, lab, infra |
| Depends on | Q-02/Q-03 answers; Phase 4 exit gate; selected HA/backend work for those configurations |
| Specification required | No for measurement; contract or security behavior changes require one |
| References | [Performance targets and method](../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md), [non-functional requirements](../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md), [NAT lab](../docs/TESTING/01-NAT-LAB.md), [observability](../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) |
| Goal | Measure direct-path setup time, relay overhead, netmap fan-out latency, agent memory, and nodes per controller against agreed targets. |
| Definition of done | Publish reproducible workload, host/network details, versions, sampling method, and results for direct/relay operation, NAT combinations, roaming, and reconnect storms. Distinguish measured values from targets, estimates, and initial values. Capacity claims are bounded by the tested configuration. Failed targets remain visible; optimization cannot weaken encryption, authorization, parser limits, or visibility minimization. |
| Abuse cases / evidence | AB-05, AB-08, AB-10, AB-11, AB-12, AB-21; include overload/denial behavior and redacted measurement artifacts. |

### P5-07 — External review and security findings closure

| Field | Plan |
|---|---|
| Status / surface | IN PROGRESS (evidence map in round 117; external review open) / controller, agent, relay, cli, console, protocol, db, infra |
| Depends on | Phase 4 exit gate; selected P5 changes and P5-05 ready for review |
| Specification required | Yes for fixes touching security contracts |
| References | [Assets and trust boundaries](../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md), [abuse catalog](../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [controls baseline](../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), [review conventions](../docs/ENGINEERING/03-GIT-AND-REVIEW-CONVENTIONS.md) |
| Goal | Obtain external security review and verify remediation against the complete security baseline. |
| Definition of done | Review scope covers all trust boundaries, membership authority, endpoints, relay metadata, local privilege, and supply chain. Findings have severity, owner, evidence, and retest outcome. Each AB-01..AB-25 has traceable evidence or an explicit design limitation; AB-24 follows the actual network-lock disposition. No critical/high finding remains open. A limitation is not silently relabelled a passing prevention test. |
| Abuse cases / evidence | AB-01..AB-26; independent report, fix regression tests, and remediation verification. Preserve reports without secrets or real user data. |

### P5-08 — Reproducible signed releases and update verification

| Field | Plan |
|---|---|
| Status / surface | IN PROGRESS (ADR-234; verification and installation in rounds 117 and 118, run with real systemd in containers in round 119; open: signer SG-09, a run on a real host, publication) / infra, agent, cli |
| Depends on | Q-08, Q-12, Q-13 resolved; Phase 4 package evidence |
| Specification required | Yes — update trust, signing, key rotation, and failure behavior |
| References | [CI/CD and release](../docs/DEVOPS/01-CI-CD-AND-RELEASE.md), [key management](../docs/SECURITY/03-KEY-MANAGEMENT.md), [incident response](../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md), [controls baseline](../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md) |
| Goal | Produce reproducible binaries from tagged source and require signature verification before the agent updater installs artifacts. |
| Definition of done | Independent rebuild comparison covers release targets; signatures, provenance, dependency/license SBOM, and verification instructions accompany artifacts. Negative update tests reject unsigned, tampered, and untrusted-signature artifacts before installation. Signing custody and compromise/rotation procedure follow Q-13's accepted answer. Missing updater semantics are resolved in a feature specification, not invented during packaging. |
| Abuse cases / evidence | AB-23, AB-20, AB-21; retain rebuild commands, verification results, tampering tests, offline bundle verification, trust-root rotation, bounded signer migration, and a compromised-identity recovery exercise. |

### P5-09 — Operator/user documentation and response exercises

| Field | Plan |
|---|---|
| Status / surface | IN PROGRESS (runbooks and drills in process in round 119; open: drills with people on real hosts) / docs, infra, cli |
| Depends on | P5-03, P5-08; conditional work has recorded disposition |
| Specification required | No for documentation; behavioral changes require the relevant specification |
| References | [Runbooks](../docs/DEVOPS/03-RUNBOOKS.md), [deployment topologies](../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md), [incident response](../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md), [local development](../docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md) |
| Goal | Validate operating, enrollment, troubleshooting, recovery, and incident instructions against the release candidate. |
| Definition of done | Exercise leaked pre-auth key, compromised node/controller/relay, and leaked release-key playbooks. Instructions cover outbound-node reachability, required reachable controller/relay, direct versus relay diagnosis, DNS/routes, expiry, signed updates, backup/restore, and actual optional-feature status. Controller membership trust and relay metadata exposure are explicit. Additional guide locations, if needed, require a documented plan gap before creating files outside the baseline map. |
| Abuse cases / evidence | AB-01, AB-08, AB-09, AB-13, AB-21, AB-22, AB-23, AB-24; record drills with synthetic credentials and measured recovery observations. |

### P5-10 — Acceptance and 1.0 release gate

| Field | Plan |
|---|---|
| Status / surface | IN PROGRESS (evidence map in round 119; open: every criterion that is not met there) / docs, lab, infra |
| Depends on | P5-01..P5-09, with owner-recorded disposition for conditional cards |
| Specification required | No — acceptance aggregation; scope changes need an approved decision |
| References | [Acceptance criteria](../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), [risk register](../docs/PLAN/07-RISK-REGISTER.md), [backlog](BACKLOG.md), [memory workflow](../MEMORY/README.md), [release process](../docs/DEVOPS/01-CI-CD-AND-RELEASE.md) |
| Goal | Assemble reviewable evidence for every defined AC identifier and the release process. |
| Definition of done | The acceptance matrix maps every AC-01 through the final AC in the canonical criteria document to result/artifact, tested version, and limitations. All phase exits are evidenced; security review has no open critical/high finding. Conditional scope, owner decisions, remaining lower-severity risks, supported platforms, recovery results, and signature verification are explicit. Record completed work through the existing memory templates; release only through the specified approval/publication process. |
| Abuse cases / evidence | AB-01..AB-26; link the full security matrix, including network-lock residual risk, to the actual release candidate. |

## Exit gate

Every acceptance criterion in the [canonical acceptance catalog](../docs/PLAN/06-ACCEPTANCE-CRITERIA.md) is met, and no critical/high security finding is open. Release binaries are reproducible from tagged source and signed; the updater verifies signatures before installing. Required platform, recovery, parser, performance, and abuse-case evidence identifies the tested release candidate.

An unresolved owner decision, unavailable test, or proposed optional feature is never reported as a successful implementation. If network lock is deferred, documentation states plainly that compromised-controller rogue enrollment is not prevented; its residual risk and acceptance implications must be reviewed. Failure of an applicable criterion blocks release rather than changing the criterion as a side effect of implementation.
