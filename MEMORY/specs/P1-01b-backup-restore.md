# P1-01b — Controller backup and restore (specification for P5-03)

**Status:** Implemented in round 117 (P5-03). ADR-232 answers the open questions of section 22 and wins where this text differs. A restore drill passed in containers on 2026-12-31 ([record](../records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md)).

This specification defines the planned 1.0 `zedhub-controller admin backup` and `zedhub-controller admin restore` behavior. It applies accepted ADR-004, ADR-024, ADR-031, ADR-037, ADR-045, ADR-057, ADR-076, ADR-114, ADR-122, ADR-123, ADR-159, ADR-160 and ADR-161 from the [decision register](../DECISIONS.md) to the [backup procedure](../../docs/DEVOPS/02-BACKUP-AND-RESTORE.md) and [data model](../../docs/DATABASE/00-DATA-MODEL.md). An open point in section 22 is not permission for an implementer to choose a security contract silently.

## 01 — Metadata and traceability

| Field | Contract |
|---|---|
| Task and phase | **P5-03** (backup, restore, and database theft response) in [PHASE-5-HARDENING-AND-RELEASE.md](../../TASKS/PHASE-5-HARDENING-AND-RELEASE.md) (Phase 5). Per ADR-159, `P1-01b` is not a separate Phase 1 card; this file is the specification for `P5-03`. |
| Date and baseline | Authored 2026-12-07; revised 2026-12-22 for ADR-159, ADR-160 and ADR-161. Phase 0 exit was accepted under ADR-063. |
| Dependencies | P1-01 repository/audit; P1-03 host-admin surface; P1-08 epoch/netmap publication; P1-09/P1-10 revision floor, replay and fail-closed installation; P3/P4 accounts, sessions, API tokens and grants; P4-10 before P5-03 starts. Open points remain in section 22 (PG-12, PG-22, SG-05, PG-01). |
| Requirements | [FR-44](../../docs/PLAN/02-REQUIREMENTS.md); [NFR-12, NFR-18, NFR-19](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md); [AC-24, AC-30](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md). ADR-024 excludes the conditional FR-46 HA/PostgreSQL work from 1.0. |
| Security evidence | [AB-10, AB-13, AB-21, AB-22](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), SC-11/SC-15, DET-08/DET-10. No new central catalog IDs are allocated. |
| Review roles | Repository/controller implementer, security reviewer and recovery operator. Implementation belongs to Phase 5 (`P5-03`). |

## 02 — Problem and intended outcome

A single controller cannot recover safely by copying its database back into place. A copy can miss committed WAL data, resurrect revoked credentials or nodes, lower `history_epoch` below values agents accepted, or lower `policy_revision` below agents' stored floors. ADR-024 requires tested backup and restore rather than HA for 1.0.

The intended outcome is a consistent, `age`-encrypted snapshot and an isolated restore that validates the database, raises epoch and revisions, disables all active nodes, revokes credentials, commits audit events and replaces the database before serving. Admin review and explicit node enable follow. Until P5-03 ships, there is no supported recovery from loss of the controller database, so an installation must not hold data its operator cannot afford to lose (ADR-159). Earlier restart/component evidence in the [round-27 record](../records/2026-12-06-P1-round27-bootstrap-wiring-parts.md) is not restore evidence.

## 03 — Scope, exclusions and dependencies

Included (for P5-03): SQLite online backup while serving; `age` encryption to configured X25519 recipients; local root-only storage keeping the newest 14 daily backups (`initial value`, ADR-160); restore while `serve` is stopped; integrity, foreign-key and schema checks; raising `history_epoch` base and every network's `policy_revision`; setting active nodes to `disabled`; revoking all pre-auth keys, admin sessions and API tokens; writing audit events in one transaction; database replacement; admin review and enable; and a restore drill required before release 1.0 acceptance (ADR-159).

Excluded: HA, PostgreSQL, SaaS storage, node private-key collection, traffic capture, automatic downgrade, automatic repair of dirty migrations, unencrypted backup mode, an external admin audit record as a restore input (ADR-161), and new public administration endpoints. The existing [P1-01 specification](P1-01-repository-and-audit.md) remains the source for repository constraints.

Phase 1 exit does not depend on backup or restore (ADR-159). Still-open details (lock mechanism, database replacement crash/retry rules, CLI contract, schema matrix, relay signing keys, parser limits and offline identity input) are listed in section 22.

## 04 — Actors, ownership and permissions

The host OS administrator runs `admin backup` and `admin restore`. On the supported Linux controller this requires effective UID 0 before state access (ADR-035/070/075). Network owners, network-admins, auditors, members and remote callers gain no backup or restore permission through application roles; see [RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md).

The operator owns encrypted-volume provisioning, X25519 recipient configuration, offline `age` identity custody, off-host copies of encrypted backups, protected recovery configuration and production start approval. Database and sidecars stay root-owned mode `0600` in a root-owned mode `0700` directory (ADR-070). Backups live in a local root-only directory (ADR-160). The controller host stores public `age` recipients only; the offline identity stays off the host. The backup command refuses to run without a recipient and has no unencrypted mode. Temporary plaintext snapshots must stay inside the protected directory and must never be published as backups. Exact temporary-file cleanup on interruption remains open in section 22. OS administrator compromise is not prevented by file permissions or volume encryption.

## 05 — User flows and state transitions

These are recovery workflow stages, not new persisted node lifecycle states.

| Actor / prior stage | Authorization and event | Result / observable outcome |
|---|---|---|
| Host admin / healthy controller | Request online backup with configured `age` recipients | Consistent SQLite snapshot captured despite concurrent WAL writes; source state remains authoritative. |
| Host admin / snapshot captured | Validate snapshot, encrypt with `filippo.io/age`, prune old copies | One complete encrypted file stored in local root-only dir; newest 14 kept (`initial value`). Refuse if no recipient is configured. |
| Unprivileged caller / any stage | Invoke backup or restore | Refuse before state access; fixed safe failure. |
| Host admin / `serve` running | Invoke restore | Refuse before decryption or any mutation. |
| Host admin / stopped controller | Decrypt selected backup into the protected directory | Fails closed on wrong identity, corruption or truncation; live database stays untouched. |
| Host admin / decrypted candidate | Run integrity, foreign-key and schema checks | Dirty or incompatible database is refused; no auto-repair or downgrade. |
| Host admin / checked candidate | Execute one transaction: raise `history_epoch` base, raise each network's `policy_revision`, disable active nodes, revoke pre-auth keys/sessions/API tokens, write audit events | All changes commit together or roll back together. Refuse if 32-bit epoch base would overflow. |
| Host admin / committed candidate | Replace the database | Candidate becomes the controller database. Crash and retry rules are open in section 22. |
| Host admin / restored database | Review nodes and grants, then enable intended nodes with the existing command | Only reviewed nodes return to `active`. Nodes removed after the backup stay `disabled`. Grants revoked after the backup return and take effect once their nodes are enabled. |
| Any interrupted/failed operation | Cancel, lose power, exhaust disk or fail validation | No success report or exposed partial backup. Preserve evidence. Crash/retry rules for database replacement remain open in section 22. |

No command may bypass a failed safety check to meet the recovery-time target.

## 06 — Functional requirements

| Reference | Obligation | Observation / planned test |
|---|---|---|
| FR-44, ADR-004 | Use a supported SQLite online backup mechanism for a coherent WAL snapshot, never a copy of only the live main file | `OnlineBackupWALConsistency` in section 21. |
| FR-44, ADR-037, ADR-160 | Encrypt every backup as one `age` file (`filippo.io/age`) to one or more configured X25519 recipients; refuse without a recipient; keep newest 14 daily files (`initial value`) | `BackupMissingRecipient`, `BackupRetention`, `BackupRestorePermissions`. |
| ADR-123, ADR-161, NFR-18 | Restore refuses running `serve`; checks integrity/FK/schema; commits epoch, revisions, disabled nodes, revoked credentials and audit events in one transaction; then replaces database | `RestoreExcludesServe`, `RestoreAuditAtomicity`, `Compatibility`. |
| ADR-114, ADR-161, AB-10 | Raise `history_epoch` base by `1,048,576` (`2^20`, `initial value`); refuse 32-bit base overflow; reject pre-restore netmaps | `RestoreEpochBaseAdvanceAndOverflow`, `RejectPreRestoreNetmaps`. |
| ADR-051, ADR-161 | Raise every network's `policy_revision` by `4,294,967,296` (`2^32`, `initial value`) so agents do not reject restored snapshots against stored floors | `RestoreRaisesPolicyRevision`. |
| ADR-123, ADR-161 | Set every active node to `disabled`; revoke every pre-auth key, admin session and API token; admin reviews nodes and grants before enabling | `RestoreDisablesActiveNodesAndRevokesPreAuthKeys`, `RestoreInvalidatesAllAdminCredentials`. |
| NFR-12, AB-21 | No secret values in output, errors or audit metadata | `BackupRestoreCanaries`. |
| ADR-122, ADR-159, NFR-19 | Daily backup schedule and restore drill before release 1.0 acceptance; separate measured results from targets | Isolated drill in section 21. |

## 07 — Quality targets and measurement

RPO **24 h (`target`)** and RTO **4 h (`target`)** are accepted by ADR-122. Daily encrypted backups kept for 14 days (`initial value`, ADR-160) support the RPO direction, not proof of the RPO: failed, unusable or missing copies do not count as recovery points. Because the host holds public recipients only, it cannot decrypt its own backups; only a restore drill shows that a backup restores (ADR-160). Off-host copying is an operator duty.

The drill records the failure time, latest recoverable consistent snapshot cut, recovery start, completion of restore checks and admin review, and elapsed recovery duration. Report actual data gap and elapsed duration as measured drill results, with measurement boundaries stated. No throughput, maximum archive size or completion latency is invented here. Record hardware, disk/encryption mechanism, database size, object counts, concurrent write load, software versions and failure injection. Missing prerequisites or evidence mean incomplete validation, never a target pass.

## 08 — Architecture and trust boundaries

```text
root admin -> repository -> SQLite WAL on encrypted host volume
                       -> consistent snapshot
                       -> age encryption (filippo.io/age, public X25519 recipients)
                       -> local root-only dir (newest 14) -> operator off-host copy

offline age identity + encrypted backup
           -> refuse if serve runs
           -> decrypt into protected dir
           -> integrity, foreign-key and schema checks
           -> one tx (epoch +2^20, revisions +2^32, disable active nodes,
                      revoke pre-auth keys/sessions/API tokens, audit events)
           -> replace database
           -> admin review (nodes and grants) + enable intended nodes
           -> authenticated controller publication
```

All SQL stays in the repository package; the admin command orchestrates it. The controller stores membership, public-key and authorization metadata, never node private keys or plaintext user packets. The host cannot decrypt backups it creates (ADR-160). An unlocked recovery host holding the decrypted candidate exposes sensitive metadata, so volume encryption alone does not protect a compromised host. No external audit record and no independent epoch record are required inputs (ADR-161). No network lock guarantee is assumed. See [trust boundaries](../../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md).

## 09 — Control protocol contract

No RPC or message shape change is selected here. Existing [control](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) authentication and [netmap](../../docs/PROTOCOL/01-NETMAP.md) validation remain mandatory. A restored controller issues fresh authenticated snapshots only after restore completes and intended nodes are enabled; streams from before restore do not survive.

ADR-114 encodes the durable startup base in the high 32 bits of `history_epoch` (`base << 32`) and a per-subscription counter in the low 32 bits. Under ADR-161, restore adds `1,048,576` (`2^20`, `initial value`) to the stored 32-bit `history_epoch` base and refuses when the 32-bit base would overflow. This is a bound, not a proof: it fails only if the controller started more than `2^20` times after the backup, and it allows about 4,000 restores. A wall-clock timestamp is never used as that bound.

Restore also raises `policy_revision` of every network by `4,294,967,296` (`2^32`, `initial value`, ADR-161). This is required because agents persist a durable `policy_revision` floor and reject any envelope below that floor, even in a higher `history_epoch`:
- `internal/agent/netmap/receiver.go` rejects snapshots with `policy_revision < r.revisionFloor` and deltas with `policy_revision < r.installedRevision` or `< r.revisionFloor` (`ErrPolicyRevisionConflict`).
- `internal/agent/install/barrier.go` loads `rec.RevisionFloor` at start and rejects snapshots with `policy_revision < i.revisionFloor` and deltas below `i.activeRevision` or `i.revisionFloor` (`ErrRevisionRegression`).
- Both files also reject an equal `policy_revision` carrying a different effective policy digest (`ErrPolicyRevisionConflict` / `ErrPolicyConflict`).

Raising the epoch alone would cause agents to reject the restored controller's snapshots against their stored floor. Never reset an agent's durable floor to make recovery succeed. Replays of pre-restore snapshots and deltas fail once restored authority is established. Every agent, online or offline, keeps its last netmap until its lease or key cutoff ends (at most `24 h`, `initial value`, ADR-045): a disabled node is refused at authentication, which does not close its gate. On restart, agents always wait for a fresh authenticated snapshot (ADR-057).

## 10 — Data plane and WireGuard

Restore adds no data-plane path or backend. Existing userspace WireGuard and receiving-agent filter requirements remain unchanged; `AllowedIPs` are exactly the peer's assigned addresses plus approved routes. The restored controller cannot decrypt or recover traffic and cannot rebuild lost node keys.

During controller loss, existing tunnels rely only on the already accepted netmap within its lease and expiry limits (`24 h`, `initial value`, ADR-045; key expiry minus `5 min`, `initial value`). Recovery does not extend that authority, widen peer visibility or open a gate before a coherent validated netmap is installed. See [data plane](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md).

## 11 — Agent and local host integration

Backup and restore run on the controller host, not through the agent socket. They do not modify agent files, local revision floors, interfaces or routes. The [agent](../../docs/ARCHITECTURE/03-AGENT.md) retains ownership of its data plane and protected state.

Restore must refuse while `serve` runs, including a concurrent start racing the check. A listener probe or PID check alone does not prove exclusion. The shared lock protocol between `serve`, restore and other direct database writers is open in section 22 and blocks implementation. Context cancellation must propagate through snapshot, encryption, validation and recovery work; owned workers must terminate and be joined. No detached background operation may later publish success or mutate authority after the caller sees failure. Operation time budgets remain open in section 22.

## 12 — NAT traversal, roaming and path selection

No candidate format, probe schedule, roaming rule or NAT mapping changes. Controller recovery does not prove traversal recovery. Later tests may verify existing authenticated reconnect and path behavior after restore, without restoring stale candidates as authority or opening an unauthenticated path. [Traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md) remains authoritative.

## 13 — Relay behavior and resource limits

No relay token format, listener, queue or resource budget changes. Relays continue forwarding ciphertext under [relay protocol](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md). Relay configuration and signing keys are separate from the controller database backup and must not become public snapshot output. Whether existing relay signing keys and relay tokens require invalidation or rotation on restore remains open in section 22.

## 14 — Keys, enrollment and lifecycle

Node machine, WireGuard and disco private keys stay on their generating nodes. Backups store public-key mappings and lifecycle state only.

Under ADR-161, restore sets every active node to `disabled` and revokes every pre-auth key inside the single restore transaction. The administrator reviews nodes and grants, then enables each intended node with the existing command:
- A node removed after the backup returns as `disabled` and must not be enabled.
- A node enrolled after the backup is unknown to the restored database and must enroll again. Stop `zedhubd`, run `zedhubd --reset-identity` (`ADR-162`, `PG-48`), start `zedhubd`, and enroll again with a new pre-auth key. A node whose key expired needs the same reset after removal.
- A node whose key has expired cannot be enabled (`isAllowedP1Transition`). It must be removed and enrolled again. A key with 5 minutes or less left can be enabled but gets no netmap.
- A grant revoked after the backup returns in the restored snapshot and takes effect once its nodes are enabled, so review must cover grants before enabling.

The pre-auth pepper is a root-owned `0600` file of exactly 32 bytes outside the database directory (ADR-076). Database backups do not contain the pepper (ADR-160). Losing it invalidates outstanding pre-auth keys (which restore also revokes). Do not generate a replacement silently and claim old keys stay valid. Separate recovery inventory covers controller TLS keys and relay signing keys; exact recovery procedures remain open in section 22. See [key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md).

## 15 — Identity, admin authorization and network ACL

ADR-123 and ADR-161 revoke **all** pre-auth keys, admin sessions and API tokens across networks and roles, including credentials valid at snapshot time. Re-authentication and reissuance follow normal P3/P4 policy, with no restore exception. Account passwords are not declared reset by ADR-123 or ADR-161.

No external admin audit record is required (ADR-161). Instead, disabling every active node and revoking every pre-auth key, session and API token prevents silent revival of revoked access; manual review of nodes and grants before re-enabling covers post-backup removals and grant revocations. Preserve network scoping, minimized peer views and receiving-agent enforcement under [ACL policy](../../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md) and [identity](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md).

## 16 — Data model, transactions and migration

The snapshot captures one coherent committed SQLite state: installation identity, networks, nodes/tombstones, public-key history, address allocations, pre-auth verifiers, retry bindings, grants, policy revisions, outbox/audit and durable epoch state, plus P3/P4 tables present when P5-03 ships. A mutation and its audit, outbox and revision changes cannot appear on opposite sides of a transaction boundary.

Use the pinned driver's supported online backup mechanism (`modernc.org/sqlite`, ADR-066); verify behavior with live WAL and concurrent commits. A raw main-file copy is invalid. Retain [data model](../../docs/DATABASE/00-DATA-MODEL.md) integrity, foreign-key and schema checks. Dirty or incompatible schemas are refused; do not auto-clear Goose state, downgrade, or guess a forward repair. The supported restore/upgrade matrix is open in section 22 (PG-12).

The planned restore sequence (ADR-161) is:
1. Refuse if `serve` is running (shared lock mechanism open in section 22).
2. Decrypt the `age` backup into the protected directory (`0700`/`0600`, root-owned).
3. Run SQLite integrity, foreign-key and schema checks on the decrypted candidate.
4. In **one** repository transaction on the candidate, commit:
   - `history_epoch` base raised by `1,048,576` (`2^20`, `initial value`), refusing if the result would reach `math.MaxUint32`, because `NextHistoryEpoch` refuses that value at the next `serve` start;
   - `policy_revision` of every network raised by `4,294,967,296` (`2^32`, `initial value`), refusing if the result would exceed `math.MaxInt64`;
   - every `active` node set to `disabled`;
   - every pre-auth key, admin session and API token revoked;
   - audit events for all of the above (hard rule 8). Audit-write failure rolls back the transaction.
5. Replace the controller database with the committed candidate (handling WAL/SHM sidecars; crash and retry rules are open in section 22, because a rename alone is not transactional across multiple files).
6. After `serve` starts, the administrator reviews nodes and grants and enables each intended node using the existing command.

Never replay a post-snapshot outbox as current authorization.

## 17 — REST API, CLI and console

The planned command names are `zedhub-controller admin backup` and `zedhub-controller admin restore`. Both are host-admin direct-DB commands; restore requires `serve` to be stopped. No REST or console backup shortcut is added. [API standards](../../docs/API/00-API-STANDARDS.md) and [management API](../../docs/API/01-MANAGEMENT-API.md) remain unchanged.

Successful backup means a complete, `age`-encrypted file in the local root-only directory (newest 14 kept, `initial value`), encrypted to configured X25519 recipients, with no unencrypted mode. Successful restore means completion of decryption, checks, the single restore transaction and database replacement — not that agents have converged or nodes have been enabled. Denied, invalid-input, missing-recipient, wrong-identity, corrupt-backup, incompatible-schema, running-serve, epoch-overflow, canceled and failed states return safe failures without secret output. Flags, recipient configuration path, offline identity input, overwrite/confirmation rules, numeric exit codes, JSON output, error vocabulary and operation budgets are open in section 22.

## 18 — Addressing, routing and DNS

Backups retain assigned addresses, uniqueness constraints, network scope and pre-backup tombstones. Nodes enrolled after a backup are unknown after restore and must enroll again. Their old addresses can be assigned to another node; ADR-161 records this as an **accepted exception** to ADR-031's no-reuse rule. Pre-backup tombstones present in the snapshot keep their reservations.

Later-phase approved routes, ACLs and DNS state retain authorization boundaries; because all active nodes start `disabled` after restore, administrators must review grants, routes and policy before enabling nodes. No new prefixes, DNS names, routes or resolver behavior are introduced. See [addressing](../../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) and [DNS](../../docs/ARCHITECTURE/08-DNS.md).

## 19 — Failures, recovery and compatibility

| Failure | Required outcome |
|---|---|
| Controller loss/partition | Existing leases/expiry remain enforced (`24 h`, `initial value`, ADR-045). No new authority inferred from the outage. |
| Missing `age` recipient on backup | Refuse to run; no unencrypted backup mode (ADR-160). |
| Wrong offline `age` identity, corruption or truncation | Refuse candidate without changing the live database; preserve safe incident evidence. |
| Lost offline `age` identity | Backups encrypted only for that identity are unusable; a second configured recipient mitigates loss (ADR-160). |
| Running `serve` or concurrent startup | Restore refused without mutation; shared lock mechanism is open in section 22. |
| Disk full, permission failure, interrupted encryption or replacement | Report failure; never publish a partial backup or leave a partially modified candidate as authoritative. Crash/retry rules for database replacement are open in section 22. |
| Clock moves backward | Epoch ordering stays independent of time. Existing lease/skew rules remain unchanged. |
| Dirty, older or newer schema | Apply only an explicitly supported procedure once defined in section 22; otherwise refuse before serving. No automatic downgrade. |
| 32-bit `history_epoch` base overflow | Refuse restore before wrapping or repeating an epoch (ADR-161). |
| Relay or direct path unavailable | Existing authenticated alternative or secure failure; no traffic downgrade to meet RTO. |

See [failure modes](../../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md). A failed restore must not revert automatically to an older, unreviewed database.

## 20 — Threats, abuse cases, controls and detection

| Case | Exposure and preventive control | Detection / planned evidence |
|---|---|---|
| AB-10 | Old snapshot/delta replay or database rollback; raise `history_epoch` base by `2^20` and `policy_revision` by `2^32`, preserve agent floors | `RestoreEpochBaseAdvanceAndOverflow`, `RestoreRaisesPolicyRevision`, `RejectPreRestoreNetmaps`. Note the ADR-161 margin is a bound, not proof against more than `2^20` restarts after backup. |
| AB-13 | Restore revives an expired key or stale lease; re-evaluate validity without extending leases; offline agents stop at lease/key cutoff | Controlled-clock expiry and reconnect cases; no shared-host clock change. |
| AB-21 | Backup/error/audit output leaks keys, cookies, tokens, pepper, `age` identity or TOTP | SC-11, DET-08; `BackupRestoreCanaries` across success and failure paths. |
| AB-22 | Theft of database, WAL, temporary snapshot or backup; root-only OS access and `age` encryption to offline X25519 recipients | SC-15, DET-10; `BackupRestorePermissions`, wrong-identity refusal and residual unlocked-host exposure record. |

Every newly introduced parser (backup/metadata if any, CLI input) requires explicit size and work limits, bounded reads and fuzzing from its first implementation (hard rule 9). Numeric limits remain open in section 22.

## 21 — Test plan, acceptance and evidence

All tests below are **planned** for P5-03; none are implemented or run. Use synthetic installations and credentials only. Preserve redacted output, exact commands/exit codes, revisions and environment metadata. AC-24 is the restore acceptance gate; AC-30 requires the operator walkthrough to match observed behavior.

| Layer / proposed case | Assertions and evidence |
|---|---|
| Repository: `OnlineBackupWALConsistency` | Commit membership/grant/audit/outbox data still in WAL, run online backup during concurrent writes, decrypt and validate snapshot consistency, no partial transaction, integrity/FK validity. Raw main-file copy does not qualify. |
| Backup: `BackupMissingRecipient` | Running `admin backup` with no configured X25519 recipient refuses before creating an artifact; no unencrypted mode exists. |
| Backup: `BackupRetention` | Daily encrypted backups in the local root-only dir keep the newest 14 (`initial value`) and prune older ones only after a new complete encrypted file succeeds. |
| Repository: `BackupFailureAndCancellation` | Inject write/close/encryption failure, disk exhaustion and cancellation. No success or published partial/plaintext artifact; live repository stays usable; owned workers terminate. |
| Restore: `RestoreWrongIdentity` | Supply a wrong offline `age` identity, plus truncated and corrupted files. Restore refuses without modifying the live database. |
| Process: `RestoreExcludesServe` | Restore while serving refuses without mutation. Race startup against restore in separate processes; only one obtains ownership. Test crash while lock is held. Lock mechanism awaits section 22. |
| Recovery: `RestoreEpochBaseAdvanceAndOverflow` | Snapshot at an old base, restore, and assert `history_epoch` base increases by `1,048,576` (`2^20`, `initial value`) with the ADR-114 high/low-bit encoding preserved. Assert refusal when base + `2^20` would reach `math.MaxUint32`, and that `serve` starts at the highest accepted value. |
| Recovery/Agent: `RestoreRaisesPolicyRevision` | Assert every network's `policy_revision` increases by `4,294,967,296` (`2^32`, `initial value`) and that restore refuses when this would exceed `math.MaxInt64`. Verify agents holding a stored durable floor (`internal/agent/netmap/receiver.go` and `internal/agent/install/barrier.go`) accept the fresh snapshot instead of rejecting a regression or equal-revision conflict. |
| Protocol/AB-10: `RejectPreRestoreNetmaps` | After establishing restored authority, replay old full snapshots/deltas, including an old snapshot with a higher policy revision than the backup baseline. Assert rejection and no rollback of durable floors. Exercise receiver restart. |
| Recovery: `RestoreDisablesActiveNodesAndRevokesPreAuthKeys` | Restore a snapshot with active nodes, removed nodes, pre-auth keys and grants. Assert every active node becomes `disabled` and every pre-auth key is revoked in the restore transaction. Verify nodes removed after the backup stay `disabled` unless re-enabled, and that grants returning from the snapshot take effect only once their nodes are enabled. |
| P3/P4: `RestoreInvalidatesAllAdminCredentials` | Previously valid and already revoked admin sessions and API tokens across every role and network fail after restore; fresh login and issuance follow normal policy. |
| Repository: `RestoreAuditAtomicity` | Inject failure during the restore transaction and verify epoch, revision, disabled-node, revocation and audit changes roll back together. Test retry after each database-replacement crash boundary once defined in section 22. |
| Recovery: `RestorePostBackupNodeAndAddressReuse` | Enroll a node after the snapshot, lose the database and restore. Verify the post-backup node is absent and must enroll again, and its old address may be reassigned (ADR-161 exception to ADR-031). Verify pre-backup tombstones present in the snapshot stay reserved. |
| AB-21: `BackupRestoreCanaries` | Capture stdout/stderr/log/audit/metrics on all success and failure paths. No synthetic private key, raw pre-auth/API token, cookie, password, pepper, `age` identity or TOTP sentinel appears. |
| AB-22: `BackupRestorePermissions` | Run as root and ordinary user without skips; unprivileged caller fails before state access and cannot read DB/WAL/SHM/backups/staging. Confirm host holds public `age` recipients only. |
| Parser/fuzz | Seed valid/malformed/truncated inputs and encrypted files; exact-boundary and over-limit cases refuse before unsafe allocation or mutation once limits are set in section 22. Run fuzz targets and record duration/results. |
| Compatibility | Supported schema succeeds; dirty/incompatible versions refuse; integrity/FK/schema checks precede transaction and replacement. Matrix awaits section 22 (PG-12). |
| Isolated drill | Restore after synthetic host loss using a daily `age` backup and offline identity. Validate replay rejection, disabled nodes, revoked credentials, lease expiry, manual review and enable. Measure actual RPO/RTO against ADR-122 targets and retain operator sign-off and failures. |

The restore drill must complete **before release 1.0 acceptance** (ADR-159). Include the encrypted backup, offline `age` identity (in the drill environment only), required configuration/key references, schema/application versions, custody checks and a representative dataset with active nodes, grants, pre-auth keys, sessions and API tokens. Record measured RPO/RTO and any unmet target explicitly.

Implementation validation requires local `make check`, `make test`, `make test-abuse`, `make build-all` and `make test-lab` on the Linux environment; data-model/auth/netmap changes require the full suite and lab with race detection. No CI exists (ADR-025). Lab tests must use only `zhlab-` objects and never alter root-namespace rules/routes/sysctls. Missing Linux/network prerequisites are reported as not run.

## 22 — Delivery, operations, documentation and open decisions

| Area | Delivery contract |
|---|---|
| Scheduling | Implemented in **P5-03 (Phase 5)**; `P1-01b` is not a separate Phase 1 card (ADR-159). Restore drill completes before release 1.0 acceptance. |
| Operations | Daily `age`-encrypted backup (`filippo.io/age`) to a local root-only dir keeping newest 14 (`initial value`, ADR-160); RPO 24 h (`target`), RTO 4 h (`target`, ADR-122). Public recipients only on host; offline identity kept off-host; operator copies backups off-host. |
| Telemetry | Sanitized backup/restore outcome and failure evidence, no secret-bearing metadata. Do not log raw database/backup bytes, credentials, addresses, `age` identity or caller-controlled error text. Exact event/metric schema awaits the observability contract (PG-27). |
| Packaging/release | Adds dependency `filippo.io/age` (ADR-160; license/SBOM/vuln check required at implementation). No new listener, certificate bypass, updater behavior or signing identity. Separate from cosign keyless release signing. |
| Completion | Implementation, tests, measured drill, operator review and shared records are P5-03 work. This document is a specification only. |

ADR-232 answers the questions below. They stay as a record of what was open:

| Gap family | Open question | Needed before |
|---|---|---|
| PG-48 | **Decided by ADR-162 (2026-12-22):** `zedhubd --reset-identity [--config path]` drops the local identity, protected record, keys, and matching temporaries on a stopped agent. Implemented; the overlay lab scenario passed on `df3d315`. | P5-03 restore procedure and drill |
| PG-22 / PG-12 | What shared lock excludes `serve`, `admin restore` and other direct database writers (including concurrent start races and crash while held)? | P5-03 implementation |
| PG-22 / PG-12 | What are the exact staged-file, fsync, WAL/SHM replacement, cleanup, crash and retry rules when replacing the database after the restore transaction commits? | P5-03 implementation |
| PG-22 / PG-01 | What are `admin backup` and `admin restore` flags, recipient configuration format, default backup directory path, overwrite/confirmation rules, numeric exit codes, JSON output schema, error vocabulary and operation time budgets? | P5-03 implementation |
| PG-12 | Which schema/application version restore and upgrade combinations, and pinned `modernc.org/sqlite` online backup and migration behaviors, are supported and tested? | P5-03 implementation |
| SG-05 / PG-22 | How does the operator supply the offline `age` identity to `admin restore` safely (file path/permissions, stdin, interactive prompt), and how is temporary plaintext staging cleaned up on interruption? | P5-03 implementation |
| SG-05 / PG-22 | What are the exact backup/stream/metadata size and work limits (hard rule 9), and is any metadata sidecar or wrapper used alongside the `age` file? | P5-03 implementation |
| PG-22 | Which P3/P4 schema transaction and compatibility tests enforce revoking all admin sessions and API tokens in the single restore transaction? | P5-03 implementation |
| PG-22 / SG-05 | Must relay signing keys and existing relay tokens be rotated or invalidated on restore, and how are they backed up and recovered? | Release 1.0 acceptance |
| SG-05 | Beyond ADR-076 pepper placement and ADR-160 backup encryption, what are the supported host volume encryption mechanisms and the recovery/rotation procedures for controller TLS keys and the pre-auth pepper? | Release 1.0 acceptance |

Any change to `docs/PLAN/` (such as NFR-19 or AC-24 wording) requires deliberate owner action (hard rule 15).
