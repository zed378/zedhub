# P1-01b — Controller backup and restore

**Status:** Specified — needs owner decision on the detailed security and recovery contracts listed in section 22. No implementation or completed restore drill is claimed.

This specification defines the intended 1.0 `zedhub-controller admin backup` and `zedhub-controller admin restore` behavior. It applies accepted ADR-004, ADR-024, ADR-037, ADR-076, ADR-114, ADR-122 and ADR-123 from the [decision register](../DECISIONS.md) to the [backup procedure](../../docs/DEVOPS/02-BACKUP-AND-RESTORE.md) and [data model](../../docs/DATABASE/00-DATA-MODEL.md). An unanswered mechanism is a blocking gap, not permission for an implementer to choose a security contract.

## 01 — Metadata and traceability

| Field | Contract |
|---|---|
| Task and phase | P1-01b, backup/restore extension to [P1-01](../../TASKS/PHASE-1-CORE-OVERLAY.md); Phase 1 persistence work under ADR-122/123, with the restore drill required before P5 and release acceptance at P5. A separate P1-01b card is not present in the reviewed phase file; coordinator registration is needed. |
| Date and baseline | Authored 2026-12-07, round R37, decisions through ADR-138; applicable backup decisions are ADR-122/123. Phase 0 exit was accepted under ADR-063. |
| Dependencies | P1-01 repository/audit; P1-03 host-admin surface; P1-08 epoch/netmap publication; P1-09/P1-10 replay and fail-closed installation. PG-12, PG-22, SG-05 and SG-16 constrain readiness. |
| Requirements | [FR-44](../../docs/PLAN/02-REQUIREMENTS.md); [NFR-12, NFR-18, NFR-19](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md); [AC-24, AC-30](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md). ADR-024 excludes the conditional FR-46 HA/PostgreSQL work from 1.0. |
| Security evidence | [AB-10, AB-13, AB-21, AB-22](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), SC-11/SC-15, DET-08/DET-10. No new central catalog IDs are allocated. |
| Review roles | Repository/controller implementer, security reviewer and recovery operator. This document authorizes no later-phase implementation. |

## 02 — Problem and intended outcome

A single controller cannot recover safely merely by copying its database back into place. A backup can omit committed WAL data, resurrect revoked credentials or membership, and reduce the epoch below values agents have already accepted. ADR-024 requires tested backup and restore rather than HA for 1.0.

The intended outcome is a consistent, separately encrypted recoverable snapshot and an isolated restore that cannot publish authority until integrity, epoch, revocation and credential checks succeed. Writing this specification establishes no working command, encryption implementation or recovery measurement. Earlier restart/component evidence in the [round-27 record](../records/2026-12-06-P1-round27-bootstrap-wiring-parts.md) is not restore evidence.

## 03 — Scope, exclusions and dependencies

Included: SQLite online backup while serving; protected snapshot metadata; restore while `serve` is stopped; integrity/schema checks; epoch advancement; invalidation of all admin sessions and API tokens; reconciliation using the external admin audit record; an isolated restore drill and its evidence. Daily database backup supports the RPO target (ADR-122).

Excluded: HA, PostgreSQL, SaaS storage, node private-key collection, traffic capture, automatic downgrade, automatic repair of dirty migrations, new public administration endpoints and new cryptographic formats chosen by this document. Existing [P1-01 specification](P1-01-repository-and-audit.md) remains the source for repository constraints.

Backup encryption tooling, independent recovery evidence, restore exclusion and cutover mechanisms remain blocked as listed in section 22. The older DevOps/P1-01 wording placing all backup automation in P5 needs deliberate reconciliation with ADR-123; it does not authorize building P3/P4 accounts or tokens now.

## 04 — Actors, ownership and permissions

The host OS administrator invokes these direct-database commands. On the supported Linux controller this means effective UID 0 before state access, as required by ADR-035/070/075. Network owners, network-admins, auditors, members and remote callers gain no host backup or restore permission through their application roles; see [RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md).

The operator owns encrypted-volume provisioning, separate offline backup-key custody, protected recovery configuration and production cutover approval. Database and sidecars remain root-owned mode `0600` in a root-owned mode `0700` directory (ADR-070); backup material requires the same root-only access boundary and separate encryption (ADR-037). Temporary plaintext snapshots must stay within the protected boundary and must not be published as successful backups. Exact temporary-file, encryption and interruption handling remains SG-05.

The external audit record is sensitive authorization metadata, not an ordinary diagnostic log. Its custodian and independent protection/completeness contract are PG-22. OS administrator compromise is not prevented by file permissions or volume encryption.

## 05 — User flows and state transitions

These are recovery workflow stages, not new persisted node lifecycle states.

| Actor / prior stage | Authorization and event | Result / observable outcome |
|---|---|---|
| Host admin / healthy controller | Request online backup through repository | Consistent snapshot captured despite concurrent WAL writes; source state remains authoritative. |
| Host admin / snapshot captured | Protect snapshot and verify recovery metadata | Only a complete encrypted artifact may be reported as a successful backup. |
| Unprivileged caller / any stage | Invoke backup or restore | Refuse before state access; fixed safe failure. |
| Host admin / `serve` running | Invoke restore | Refuse without replacement, invalidation or other database mutation. |
| Host admin / stopped, isolated controller | Select protected backup and independent evidence | Validate provenance, integrity, compatibility and completeness before cutover. |
| Host admin / validated candidate | Reconcile post-snapshot revocations, invalidate admin credentials and raise epoch | Candidate remains isolated until all security checks and their audit transaction succeed. |
| Host admin / validated restored authority | Approve cutover, then start serving | Fresh authenticated subscriptions receive new snapshots; pre-restore authority is not reinstated. |
| Any interrupted/failed operation | Cancel, lose power, exhaust disk or fail validation | No success report or production exposure; preserve evidence and follow reviewed recovery procedure. Retry/cutover semantics are blocked on PG-22. |

No command may bypass a failed safety check to satisfy the recovery-time target.

## 06 — Functional requirements

| Reference | Obligation | Observation / planned test |
|---|---|---|
| FR-44, ADR-004 | Use a supported SQLite online backup mechanism for a coherent WAL snapshot, never a copy of only the live main file | Concurrent transaction and uncheckpointed-WAL test in section 21. |
| FR-44, ADR-037 | Protect every backup with separate offline operator-held encryption; preserve configuration/key references needed for recovery | Custody, permissions, missing-key and corrupted-artifact tests. |
| ADR-123, NFR-18 | Restore excludes running `serve`; security changes and their audit event commit atomically | Cross-process exclusion and injected rollback tests. |
| ADR-114/123, AB-10 | Restored history strictly exceeds any epoch the lost database could have issued; reject pre-restore netmaps | Lost-history upper-bound and stale-snapshot/delta tests. |
| ADR-123 | Revoke all admin sessions and API tokens; reconcile post-snapshot revocations from independent admin audit | Old credentials and revoked-node/credential/grant test matrix. |
| NFR-12, AB-21 | No secret values in output, errors or audit metadata | Synthetic canary tests on every operation outcome. |
| ADR-122, NFR-19 | Record daily-backup and restore-drill evidence against RPO/RTO targets | Timestamped drill report, explicitly separating measured results from targets. |

## 07 — Quality targets and measurement

RPO **24 h (`target`)** and RTO **4 h (`target`)** are accepted by ADR-122. A daily database backup is the accepted schedule direction, not proof of the RPO: failed, unusable or unavailable copies do not count as recovery points. Destination, retained generations and scheduler/tooling details remain open.

The drill records the failure time, latest recoverable consistent snapshot cut, recovery start, completion of reconciliation and production-readiness checks, and elapsed recovery duration. Record the actual recoverable data gap and recovery duration as measured drill results, with the measurement boundaries stated. No throughput, maximum archive size or completion latency is invented here. Record hardware, disk/encryption mechanism, database size, object counts, concurrent write load, software versions and failure injection. Missing prerequisites or evidence mean incomplete validation, never a target pass.

## 08 — Architecture and trust boundaries

```text
root admin -> repository -> SQLite WAL on encrypted host volume
                       -> consistent snapshot -> separately encrypted backup
external admin audit --------------------------> isolated restore checks
independent epoch evidence --------------------> epoch safety check
operator-held recovery keys -------------------> protected recovery environment
                                                   |
                                       validated candidate + operator cutover
                                                   |
                                       authenticated controller publication
```

All SQL remains in the repository package; the admin command orchestrates it. The controller retains membership/public-key/authorization metadata, never node private keys or plaintext user packets. Decrypted backups expose sensitive metadata inside the recovery host, so encrypted disks alone do not protect an unlocked compromised host. The external audit and epoch-evidence arrows are required inputs whose concrete mechanisms are unresolved; they are not claims that those services exist. No network lock guarantee is assumed. See [trust boundaries](../../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md).

## 09 — Control protocol contract

No RPC or message shape change is selected here. Existing [control](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) authentication and [netmap](../../docs/PROTOCOL/01-NETMAP.md) validation remain mandatory. A restored controller must issue fresh authenticated snapshots only after safe cutover; streams from the old process must not survive restore.

ADR-114 requires monotonic history independent of wall clock. Its round-31 coordinator refinement encodes the durable startup base in the high 32 bits and a subscription counter in the low 32 bits; retain that distinction when proving ADR-123. Raising the restored database's old counter once is insufficient if the lost database issued many later bases/subscriptions. The restored publication range must exceed every possible old issued envelope, with overflow rejected rather than wrapped. A clock timestamp is not proof of that bound.

Keep epoch, sequence, revision-floor, digest and lease checks; never reset an agent's durable floor to make recovery succeed. Replays of pre-restore snapshots and deltas must fail after restore authority is established. How disconnected agents learn that authority, and whether rejection is intended before they reconnect, needs PG-22 clarification: ADR-123 cannot retroactively notify an offline receiver. Any required wire change needs a separately approved versioned contract and `buf breaking` evidence.

## 10 — Data plane and WireGuard

Restore adds no data-plane path or backend. Existing userspace WireGuard and receiving-agent filter requirements remain unchanged; `AllowedIPs` are exactly the peer's assigned addresses plus approved routes. The restored controller cannot decrypt or recover traffic and cannot rebuild lost node keys.

During controller loss, existing tunnels rely only on the already accepted netmap within its lease and expiry limits. Recovery must not extend that authority, widen peer visibility or open a gate before a coherent validated netmap is installed. See [data plane](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md).

## 11 — Agent and local host integration

These commands run on the controller host, not through the agent socket. They do not modify agent files, local revision floors, interfaces or routes. The [agent](../../docs/ARCHITECTURE/03-AGENT.md) retains ownership of its data plane and protected state.

Restore must refuse a running `serve`, including a concurrent start racing the check; a listener probe or PID observation alone does not prove exclusion. The shared exclusion protocol and its crash handling are not specified by the cited ADRs and block implementation. Context cancellation must propagate through snapshot, validation and recovery work; owned workers must terminate and be joined. No detached background operation may later publish success or mutate authority after the caller has been told it failed. Specific budgets remain undecided rather than copied from the unrelated serve shutdown timeout.

## 12 — NAT traversal, roaming and path selection

No candidate format, probe schedule, roaming rule or NAT mapping changes. Controller recovery does not prove traversal recovery. Later-phase tests may verify the existing authenticated reconnect/path behavior after cutover, without restoring stale candidates as authority or opening an unauthenticated path. [Traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md) remains authoritative.

## 13 — Relay behavior and resource limits

No relay token format, listener, queue or resource budget changes. Relays continue forwarding ciphertext under [relay protocol](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md). Relay configuration and required signing-key recovery/rotation belong in the protected recovery inventory; they must not become public snapshot output. Whether existing relay tokens and signing keys require invalidation on restore is an unresolved PG-22 contract, not implicitly settled by the decision to revoke admin API tokens.

## 14 — Keys, enrollment and lifecycle

Node machine, WireGuard and disco private keys remain on their generating nodes. Backups preserve public-key mappings and lifecycle state; restore must not resurrect expired, disabled or removed authority. Enrollment retries and consumed/revoked pre-auth credentials require reconciliation where post-snapshot history affects authorization. No re-enrollment of every node is selected by ADR-123.

The pre-auth pepper is a root-owned `0600` file of exactly 32 bytes outside the database directory (ADR-076, a fixed format contract). Database backup does not include it. Recovery needs the approved protected pepper recovery procedure or must treat outstanding pre-auth keys as unusable; do not generate a replacement silently and claim old keys remain valid. Separate recovery inventory covers controller TLS and relay signing keys or their approved reissuance/rotation paths. Secret backup/custody details remain SG-05; [key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md) governs them.

## 15 — Identity, admin authorization and network ACL

ADR-123 invalidates **all** admin sessions and API tokens across networks and roles, including credentials that were valid at snapshot time. Re-authentication/reissuance follows the owning identity/token phase, never a restore exception. P1 has no session/token tables to invent; later P3/P4 schema and tests must satisfy this obligation before 1.0 acceptance. Account passwords are not declared reset by ADR-123.

Reconcile revocations after the snapshot from the admin audit record kept outside the database before production cutover. Cover revoked pre-auth keys, node disable/removal, grant removal and later-phase role/token/policy revocations where present. The event replay/ordering/completeness and missing-history rules remain PG-22. The required safety outcome is no restored revoked access; incomplete evidence cannot support successful security reconciliation. Preserve network scoping, minimized peer views and receiving-agent enforcement under [ACL policy](../../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md) and [identity](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md).

## 16 — Data model, transactions and migration

The snapshot covers one coherent committed SQLite state: installation identity, networks, nodes/tombstones, public-key history, address allocations, pre-auth verifiers, retry bindings, grants, policy revisions, outbox/audit and durable epoch state, plus later-phase tables actually present. A mutation and its audit/outbox/revision changes cannot appear on opposite sides of a transaction boundary in the snapshot. Record application/schema version, source installation identity and snapshot time in protected recovery metadata; no invented archive schema or extension is prescribed.

Use the pinned driver's supported online backup mechanism; verify behavior with live WAL and concurrent commits. A raw main-file copy is invalid. Retain the [data model](../../docs/DATABASE/00-DATA-MODEL.md) integrity, foreign-key, schema/version, ownership and migration checks. Dirty or incompatible state is refused; do not auto-clear Goose state, downgrade, or guess a forward repair. The supported restore/upgrade matrix is PG-12.

Before exposing the restored database, persist the raised epoch authority, session/token invalidation and reconciled security changes with their audit evidence. Each state-changing admin mutation and its audit row must share the repository transaction (hard rule 8). Audit-write failure must roll back its associated mutation. Exact restoration transaction boundaries, archive publication, external-audit coordination and database/WAL/SHM cutover need a reviewed PG-22 contract; a filesystem rename alone does not make these multiple resources transactional. Never replay a post-snapshot outbox as if it were current authorization without reconciliation.

## 17 — REST API, CLI and console

The intended command names are `zedhub-controller admin backup` and `zedhub-controller admin restore`. Both are host-admin operations under the existing direct-DB model; restore is the exception that requires serving to be stopped. No REST or console backup shortcut is added. The [API standards](../../docs/API/00-API-STANDARDS.md) and [management API](../../docs/API/01-MANAGEMENT-API.md) remain unchanged.

Successful backup means a verified, protected, complete recoverable artifact, not merely a finished copy. Successful restore means completion of the safety checks and durable restored state, not a claim that production agents have all converged. Denied, invalid-input, corrupt-backup, incompatible-schema, busy/running-serve, missing-evidence, canceled and failed states must return safe failure without secret output. Flags/positional paths, confirmation, overwrite rules, numeric exit codes, JSON schema and error vocabulary for these new commands are not specified by ADR-122/123: resolve PG-22/PG-01 before command implementation. Do not copy another command's interface silently.

## 18 — Addressing, routing and DNS

Recover assigned addresses, uniqueness constraints, network scope and P1 retained tombstones. Restoring an old snapshot can lose allocations/tombstones created after it; an epoch increase alone does not preserve ADR-031's installation-lifetime no-reuse rule. PG-22 must define recovery of those facts from independent evidence where the external admin audit may not include enrollment mutations. Until answered, do not claim collision-free production cutover.

Later-phase approved routes, ACLs and DNS state must retain authorization boundaries; restoring a historical approval is not permission to undo a later revocation. No new prefixes, DNS names, routes or resolver behavior are introduced. See [addressing](../../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) and [DNS](../../docs/ARCHITECTURE/08-DNS.md).

## 19 — Failures, recovery and compatibility

| Failure | Required outcome |
|---|---|
| Controller loss/partition | Existing leases/expiry remain enforced; no new authority inferred from the outage. Restore remains isolated until validation and reconciliation. |
| Snapshot corruption, truncation or wrong encryption key | Refuse candidate without exposing it or changing the live database; preserve safe incident evidence. |
| Missing external epoch bound or incomplete audit history | Cannot prove ADR-123 safety; stop the affected recovery step and escalate PG-22, without reporting readiness. |
| Running `serve` or concurrent startup | Restore refused without mutation; exact cross-process mechanism remains blocked. |
| Disk full, permission failure, interrupted encryption or cutover | Report failure; never publish a partial backup as usable or a partially reconciled database as authoritative. Crash-retry semantics need PG-22 decisions. |
| Clock moves backward | Epoch ordering remains independent of time; no clock-based replacement for the durable bound. Existing lease/skew rules remain unchanged. |
| Dirty, older or newer schema | Apply only an explicitly supported recovery/upgrade procedure; otherwise refuse before serving. No automatic downgrade. |
| Epoch exhaustion | Refuse before issuing a repeated/wrapped epoch; no manual agent-floor reset. |
| Relay or direct path unavailable | Existing authenticated alternative or secure failure; no traffic downgrade to satisfy RTO. |

See [failure modes](../../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md). A failed restore must not trigger automatic reversion to an older, revoked authorization state.

## 20 — Threats, abuse cases, controls and detection

| Case | Exposure and preventive control | Detection / planned evidence |
|---|---|---|
| AB-10 | Old snapshot/delta replay or database rollback; preserve floors and prove restored epoch exceeds lost history | Protocol rejection assertions and sanitized outcomes; epoch evidence completeness is PG-22. |
| AB-13 | Restore revives an expired key or stale lease; re-evaluate validity under existing rules without extending leases | Controlled-clock in-process expiry and reconnect cases; no shared-host clock change. |
| AB-21 | Backup/error/audit output leaks keys, cookies, tokens, pepper or TOTP | SC-11, DET-08; synthetic canaries across success, denied, malformed, cancellation, disk-full and failure paths. |
| AB-22 | Theft of database, WAL, temporary snapshot or backup; restrict OS access and apply ADR-037 independent encryption | SC-15, DET-10; ordinary-user read denial, protected artifact drill and residual unlocked-host exposure record. |

Cross-network reconciliation failures and unprivileged invocation are additional test dimensions, without redefining the canonical abuse IDs. External audit forgery, truncation, duplication, reordering or rollback can invalidate recovery; its required protection is an open contract. Every newly introduced archive/manifest/audit parser needs explicit size and work limits, bounded reads and fuzzing from its first implementation. Values cannot be chosen until the format contract is approved.

## 21 — Test plan, acceptance and evidence

All tests below are **planned, not added or run by U216**. Names describe proposed cases, not existing functions. Use only synthetic installations and credentials. Preserve redacted output, exact commands/exit codes, revisions and environment metadata. AC-24 is the restore acceptance gate; AC-30 requires the operator walkthrough to match observed behavior.

| Layer / proposed case | Assertions and evidence |
|---|---|
| Repository: `OnlineBackupWALConsistency` | Commit membership/grant/audit/outbox data that remains in WAL, take an online backup during concurrent writes, restore in isolation and prove snapshot consistency, no partial transaction and integrity/FK validity. A raw-main-file-copy control must not qualify as evidence. |
| Repository: `BackupFailureAndCancellation` | Inject write/close/encryption failure, disk exhaustion and cancellation. No success or published partial artifact; live repository remains usable; all owned workers terminate. Exact fault boundaries depend on SG-05 format/tooling decisions. |
| Process: `RestoreExcludesServe` | Restore while serving refuses without mutation. Race startup against restore in separate processes; only the allowed operation obtains ownership. Test crashes while ownership is held. Mechanism awaits PG-22. |
| Recovery: `RestoreLostEpochUpperBound` | Snapshot at an old base, issue many later startup/subscription epochs, lose the database, then restore. First new envelope strictly exceeds the greatest old possible value, independent of clock; missing/rolled-back bound and overflow fail closed. Covers the high/low-bit refinement. |
| Protocol/AB-10: `RejectPreRestoreNetmaps` | After establishing restored authority, replay old full snapshots/deltas, including an old snapshot with a higher policy revision. Assert no installation/gate opening or rollback of durable floors. Exercise receiver restart. Offline-agent behavior awaits explicit contract. |
| Recovery: `ReconcileExternalRevocations` | Revoke keys, disable/remove nodes and remove grants after the snapshot; restore from it and reconcile from external audit. None regains authority. Test wrong installation/network, missing intervals, tampering, duplicate/out-of-order entries and interruption according to the approved audit contract. |
| Later P3/P4: `RestoreInvalidatesAllAdminCredentials` | Previously valid and already revoked admin sessions/API tokens, across every role/network and signing configuration present, all fail after restore; fresh authorized login/token issuance follows normal policy. P1 must not substitute an empty-table test for this evidence. |
| Repository: `RestoreAuditAtomicity` | Inject audit or reconciliation write failure and verify associated mutations/epoch/credential changes do not commit alone. Test retry after each reviewed crash boundary; never serve an uncertain candidate. |
| Recovery: `RestoreAllocationsAndTombstones` | Allocate/remove nodes after snapshot, restore and prove no address/tombstone reuse or duplicate identity. Block until independent recovery of those facts is specified. |
| AB-21: `BackupRestoreCanaries` | Capture stdout/stderr/log/audit/metrics on all success and failure paths. No synthetic private key, raw pre-auth/API token, cookie, password, pepper or TOTP sentinel appears. Assertions must not print canaries on failure. |
| AB-22: `BackupRestorePermissions` | Root and ordinary-user executions without skips; an unprivileged child must fail before state access, and cannot read DB/WAL/SHM/backups/plaintext staging. Verify separate-key backup encryption and missing/wrong key refusal. |
| Parser/fuzz | Once formats are approved, seed valid/malformed/truncated metadata, archives and external audit; exact-boundary and over-limit cases refuse before unsafe allocation or mutation. Run each parser fuzz target and record duration/results. No numeric ceiling is invented here. |
| Compatibility | Current supported schema succeeds; dirty/incompatible versions refuse; integrity/FK/repository smoke checks precede listeners; migration/cutover interruptions never produce usable partial authority. |
| Isolated drill | Restore after synthetic host loss with independent audit and recovery keys, replay attacks, revoked identities and leases. Measure recovery gap/time against ADR-122 targets and retain operator sign-off plus all failures. |

The drill must complete **before P5** (ADR-123); P5 AC-24 evaluates the retained evidence, rather than postponing the first drill until after that gate. Include the database, required configuration/key references, external revocation record, independent epoch evidence, schema/application versions, custody checks and a representative recovery dataset. Establish baseline authorization, snapshot, perform post-snapshot revocations and additional epoch issuance, simulate loss, restore isolated, validate negative cases and only then approve a simulated cutover. Record measured RPO/RTO and unmet targets explicitly.

Implementation validation requires local `make check`, `make test`, `make test-abuse`, `make build-all` and `make test-lab` on the coordinator's Linux environment; data-model/auth/netmap changes require the full suite and lab, including race detection. No CI exists (ADR-025). Lab tests must use only `zhlab-` namespace/link/table objects and must never alter root-namespace rules/routes/sysctls on the shared host. Missing Linux/network prerequisites are reported as not run. Documentation-only U216 checks section completeness, relative links and specification/decision consistency; it does not establish any runtime gate.

## 22 — Delivery, operations, documentation and open decisions

| Area | Delivery contract |
|---|---|
| Scheduling | Coordinator registers/links P1-01b, reconciles older P5-only text with ADR-122/123, and retains existing phase gates. Do not implement later-phase authentication schemas early. |
| Operations | Daily recoverable backup direction; RPO 24 h (`target`), RTO 4 h (`target`). Operator provisions encrypted storage and independently held backup keys, checks failures and runs the isolated pre-P5 drill. Retention/destination/scheduling tooling remain unchosen. |
| Telemetry | Sanitized backup/restore outcome and failure evidence, no secret-bearing metadata. Do not log raw database/manifest/audit bytes, credentials, addresses or caller-controlled error text. Exact event/metric/error schema awaits the owning observability/CLI contract. |
| Packaging/release | No new listener, certificate bypass, updater behavior or signing identity. Recovery key inventory is separate from cosign keyless release signing custody. |
| Completion | Implementation, tests, measured drill, operator review and shared records are separate follow-on work. This document is a target contract only. |

The coordinator must register/refine these questions under existing [backlog](../../TASKS/BACKLOG.md) gap families before implementing the affected parts:

| Gap family | Exact unanswered question / blocked work |
|---|---|
| PG-22 / SG-16 | What independently durable evidence bounds every epoch the lost database could have issued, including the startup-base/subscription encoding, and how is that evidence authenticated, preserved against rollback and checked for exhaustion? A backup counter plus one is insufficient. Blocks safe epoch restoration. |
| PG-22 | What is the external admin audit format, storage/custody boundary, completeness/ordering proof, retention and crash/durable-export relationship to transactional database audit? How are missing/forged entries handled and revocations reconciled without reviving access? Blocks reconciliation and production cutover. |
| PG-22 / PG-12 | What process-wide exclusion is shared by `serve`, restore and other direct-DB writers? What are the staged-file, WAL/SHM replacement, fsync, audit transaction and crash/retry rules? Blocks executable restore and atomic cutover. |
| SG-05 / PG-22 | Which encrypted backup format/tool, supported volume mechanisms, bounded parsing limits, key/pepper custody/recovery, destination and retained generations are supported? How are interrupted plaintext staging and bad or missing keys handled? ADR-076 settles pepper placement, not a complete pepper recovery procedure. Blocks backup/restore tooling. |
| PG-22 | How do agents without a restored-epoch floor reject pre-restore netmaps while offline, and what exact scope of rejection does ADR-123 require before reconnect? Blocks any claim of immediate fleet-wide invalidation. |
| PG-22 / SG-05 | What signing-key recovery/rotation or relay-token invalidation is required beyond all admin sessions/API tokens? Which P3/P4 schema invalidation transaction and compatibility tests enforce the accepted all-credential revocation rule? Blocks full 1.0 recovery acceptance, not construction of unrelated later-phase features. |
| PG-22 | How are post-snapshot enrollment allocations, retry bindings and lifetime tombstones recovered when they are absent from the snapshot and may not occur in the external admin audit? Blocks proof of ADR-031 no-reuse and complete authority reconciliation. |
| PG-22 / PG-01 | What are backup/restore flags, path/overwrite and confirmation rules, numeric exits, JSON/errors and operation budgets? Blocks public CLI contract implementation; command names alone are accepted by this assignment. |
| PG-12 | Which schema/application restore-and-upgrade combinations and pinned-driver online backup/migration behaviors are supported and tested? Blocks compatibility claims. |

Required document reconciliation outside this unit: DevOps backup sections must use accepted targets and ADR-123 obligations; the data-model restore note must not suggest that one restart necessarily exceeds all lost history; P1-01 exclusions and phase/task records need the new scheduling distinction. NFR-19's old unresolved-target wording and AC-24 timing need deliberate owner/coordinator review, not incidental edits to `docs/PLAN/`. No shared card, decision, backlog, PLAN or SECURITY file is edited by U216.
