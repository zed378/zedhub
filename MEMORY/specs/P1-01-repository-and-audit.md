# 01 — Repository Interface, SQLite Schema, and Atomic Audit

**Status:** Specified — physical P1 schema, verifier, SQLite settings, retention and backup recovery accepted by `ADR-061`, extended with `echo_grants` and network-scoped lookup-tag uniqueness by `ADR-062`, applying R10/U54 option A with the ADR's stricter dirty-migration rule. No P1 implementation or test result is claimed. `PG-12` remains open for pinned-driver/Goose verification, migration compatibility (pool/retry policy is accepted by `ADR-069`; driver selection by `ADR-066`); `SG-05` remains open for encryption/restore details and pepper provisioning, backup, rotation and loss response.

This feature specification defines the Phase 1 target contract for [P1-01 — Repository interface, SQLite schema, and atomic audit](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-01--repository-interface-sqlite-schema-and-atomic-audit). It connects [Data model](../../docs/DATABASE/00-DATA-MODEL.md), [Controller](../../docs/ARCHITECTURE/02-CONTROLLER.md), [Go standards](../../docs/ENGINEERING/00-GO-STANDARDS.md), [Errors, logging, and context](../../docs/ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md), [Backup and restore](../../docs/DEVOPS/02-BACKUP-AND-RESTORE.md), and [Attack surface and scenarios](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) with accepted ADRs ([ADR-004](../DECISIONS.md#adr-004--storage-sqlite-by-default-postgresql-for-ha), [ADR-024](../DECISIONS.md#adr-024--single-controller-with-backup-and-restore-no-ha-for-10), [ADR-030](../DECISIONS.md#adr-030--netmap-delivery-snapshots-plus-deltas), [ADR-031](../DECISIONS.md#adr-031--p1-address-allocation-without-reuse), [ADR-032](../DECISIONS.md#adr-032--enrollment-identity-bound-retry-and-opaque-scoped-pre-auth-keys), [ADR-035](../DECISIONS.md#adr-035--p1-bootstrap-and-interim-administration-restricted-to-the-host-os-administrator), [ADR-036](../DECISIONS.md#adr-036--embedded-goose-migrations-for-the-sqlite-schema), [ADR-037](../DECISIONS.md#adr-037--controller-data-at-rest-encrypted-host-volume-and-separately-encrypted-backups), [ADR-041](../DECISIONS.md#adr-041--project-renamed-from-zerohub-to-zedhub), [ADR-043](../DECISIONS.md#adr-043--p1-ping-grants-echo-request-only-with-matched-replies), [ADR-051](../DECISIONS.md#adr-051--p1-netmap-wire-contract-typed-messages-network-policy-revision-per-view-sequencer-explicit-lease), and [ADR-062](../DECISIONS.md#adr-062--p1-echo-grants-table-and-canonical-identifier-text)). It is target specification material only and does not establish implementation or test completion. ADR-066, ADR-069 and ADR-070 additionally govern the driver, pool/retry policy and direct-database administration.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P1-01 — Repository interface, SQLite schema, and atomic audit](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-01--repository-interface-sqlite-schema-and-atomic-audit); Phase 1, Core Overlay; surfaces: `db`, `controller`. Depends on [P0-10](../../TASKS/PHASE-0-FOUNDATION.md) (accepted Phase 0 Foundation exit gate). |
| Baseline and authoring date | Zedhub baseline `2026-12-02`; authored `2026-12-02`. |
| Decision status | **Accepted:** `ADR-001` (Go single module), `ADR-003` (single coordination authority), `ADR-004` (SQLite WAL default; Q-04 answered), `ADR-006` (public keys only at controller), `ADR-009` / `ADR-031` (per-network addressing without P1 reuse), `ADR-010` (network tenancy; Q-06 deferred), `ADR-024` (single controller with backup/restore; no PostgreSQL/HA for 1.0; Q-11 answered), `ADR-025` (no CI for now; local recorded evidence), `ADR-026` (RBAC grants and REST conventions), `ADR-029` (P1 ping-only grants, minimal view, deny barrier), `ADR-030` (netmap snapshots/deltas and transactional outbox), `ADR-032` (identity-bound retry, opaque scoped pre-auth keys), `ADR-035` (host OS administrator bootstrap/interim CLI), `ADR-036` (embedded Goose SQL migrations, conditional on verifying locking with the pinned SQLite driver), `ADR-037` (operator full-volume encryption + separately encrypted backups), `ADR-041` (Zedhub naming), `ADR-043` (echo-only P1 grants with matched replies and no ICMP errors), `ADR-046` (initial control-protocol numeric budgets), `ADR-051` (durable per-network `policy_revision` counter, monotonic outbox commit positions, per-view sequencer cutover, explicit lease metadata; `PG-09` wire contract settled), `ADR-062` (ninth P1 table `echo_grants`; network-scoped lookup-tag uniqueness). `ADR-066` (pure-Go SQLite driver), `ADR-069` (four-connection pool, immediate writes, distinct busy error without automatic retry), `ADR-070` (root-only direct-DB administration and daemon outbox polling). **Proposed (unresolved):** `ADR-019` (network lock, P5). **Open blocking gaps:** `PG-12` (pinned-driver/Goose verification and upgrade compatibility checks (`ADR-066`/`ADR-069` settle driver and pool/retry choices)), `SG-05`. **Downstream / related gaps:** `PG-01`, `PG-04` (remaining details), `PG-08` (remaining details), `PG-09` / `SG-01` (persisted-cache format and integrity), `PG-16`, `PG-18`, `PG-21`, `PG-22`, `SG-15`, `Q-10` (1-year audit / 30-day log initial values accepted). |
| Traceability | **FR:** `FR-01`, `FR-02`, `FR-05`, `FR-06`, `FR-08`, `FR-10`, `FR-12`, `FR-22`, `FR-36`, `FR-37`, `FR-44`, `FR-46` (conditional post-1.0). **NFR:** `NFR-05`, `NFR-08`, `NFR-10`, `NFR-12`, `NFR-18`, `NFR-19`, `NFR-22`, `NFR-24`, `NFR-29`, `NFR-30`. **Constraints:** `C-01`, `C-04`, `C-08`, `C-14`, `C-15`, `C-16`, `C-27`, `C-30`, `C-31`, `C-32`, `C-33`, `C-37`, `C-38` (SQLite accepted). **Risks:** `R-05`, `R-08`, `R-17`, `R-19`. **Acceptance:** `AC-04`, `AC-07`, `AC-18`, `AC-24`, `AC-25`. **Controls & detection:** `SC-03`, `SC-04`, `SC-10`, `SC-11`, `SC-12`, `SC-15`, `SC-17`, `SC-18`; `DET-01`, `DET-06`, `DET-07`, `DET-08`, `DET-10`. **Abuse cases:** `AB-01`, `AB-21` (primary P1 gates); `AB-15` (tenancy/isolation boundary), `AB-22` (P5 at-rest/theft), `AB-24` (controller trust boundary). |
| Review roles | Controller/database implementation reviewer, security reviewer (transactional audit atomicity, concurrency/uniqueness, secret-free storage/errors, at-rest custody), and operator reviewer (migration lifecycle, encrypted volume and backup requirements). No named assignees. |

No new `FR`, `NFR`, `C`, `R`, `AC`, `AB`, `SC`, or `DET` identifiers are allocated by this specification.

## 02 — Problem and intended outcome

`zedhub-controller` is Zedhub's sole coordination, tenancy, IPAM, and audit authority ([ADR-003](../DECISIONS.md#adr-003--self-hosted-controller-as-the-only-coordination-authority)). Every Phase 1 controller capability—network lifecycle (`P1-03`), stable IP allocation (`P1-04`), pre-auth key enrollment (`P1-05`), machine-key verification against committed membership (`P1-07`), netmap outbox publication (`P1-08`), and P1 directed peer grants (`P1-09`)—depends on durable, relationally consistent persistence that enforces tenancy, uniqueness, and atomic audit logging without storing node private keys or raw secrets and without coupling domain rules to SQLite driver details.

**Current repository state versus specified target:** Go `1.27.4` is pinned by `ADR-053`. This is a target contract; ADR-066 selects the driver and ADR-069/070 settle pool and administration choices, but this document does not establish implementation or test completion. When implemented after P0 exit and the remaining `PG-12`/`SG-05` readiness checks, `P1-01` will establish:

1. **Single repository boundary:** All SQL statements live exclusively in the private SQLite repository adapter package using parameterized queries only (`00-GO-STANDARDS.md`), behind a narrow Go repository interface consumed by controller domain services.
2. **Embedded versioned migrations:** Reviewed SQL migrations are embedded in `zedhub-controller` and applied via Goose before serving under a migration lock and recorded schema version (`ADR-036`), failing closed on incompatible, dirty, or failed migrations.
3. **Durable P1 state and relational integrity:** Networks (including each network's durable monotonic `policy_revision` counter per `ADR-051`), nodes, public-key history, pre-auth verifiers, address allocations, enrollment retry bindings, P1 peer echo grants, transactional outbox records with monotonic commit positions (`ADR-051`), and audit events survive controller restarts while foreign keys and uniqueness constraints reject invalid or cross-network state.
4. **Atomic mutation + audit (+ policy_revision + outbox) transactions:** Every state-changing administrative or enrollment mutation commits its audit event—and, for any committed change that can affect a compiled netmap view, increments the network's durable `policy_revision` counter and inserts a transactional outbox record with a monotonic commit position (`ADR-030`, `ADR-051`)—in the exact same serialized SQLite WAL transaction (`NFR-18`, Hard rule 8). Failure of any write rolls back the entire transaction without advancing `policy_revision` or emitting an outbox record.
5. **Reusable conformance suite and secret hygiene:** A backend-agnostic repository conformance test suite validates constraints, concurrency, rollback, and secret-free errors (`AB-01`, `AB-21`) against SQLite WAL now while remaining directly reusable by a future PostgreSQL backend if HA is ever revisited post-1.0 (`ADR-004`, `ADR-024`).

`P1-01` belongs at the start of Phase 1 because `P1-03`, `P1-04`, `P1-05`, `P1-07`, `P1-08`, and `P1-09` cannot persist or transact state safely without it.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included in `P1-01`** | Controller repository interface boundary (SQL isolated to repository package, parameterized SQL only); SQLite WAL adapter configuration and foreign-key enforcement; embedded Goose SQL migration runner executed before serving (`ADR-036`, conditional on verifying Goose locking/transaction behavior with the pinned SQLite driver); logical persistence support for P1 entities (networks with durable monotonic `policy_revision` counter per `ADR-051`, nodes, public-key history, IPv4/IPv6 allocations, pre-auth verifiers, enrollment retry bindings, P1 directed echo grants, audit events, netmap outbox with monotonic commit positions per `ADR-051`, and P1 API idempotency records if exposed); consistent committed snapshot + outbox high-water commit-position reads for per-view sequencer cutover (`ADR-051`); short serialized SQLite write transactions; atomic rollback guarantees on mutation, `policy_revision`, outbox, or audit failure; operator at-rest requirements (`ADR-037`: full-volume encryption for live DB + separately encrypted offline backups); repository conformance test suite (reusable by a future PostgreSQL adapter); `AB-01` concurrency/consumption primitive tests and `AB-21` secret-free error/diagnostic tests. |
| **Excluded (later phases or out of scope)** | PostgreSQL implementation and HA controller (`P5-01` and `P5-02` **DROPPED** for 1.0 per `ADR-024` / `Q-04` / `Q-11`; `PG-20` closed); application-level database/column envelope encryption (`ADR-037` rejects field encryption unless separately decided); storing node machine, WireGuard, or disco private keys or plaintext user traffic (`Hard rules 1–2`); P2 relay-configuration tables (`P2`); P3 tables and workflows for local accounts, Argon2id/TOTP storage, sessions, RBAC role assignments, groups/tags, JSON ACL policy revisions, and DNS config (`P3`); P4 API token records and subnet/exit route approvals (`P4`); P5 backup/restore CLI automation and restore drills (`P5`, `FR-44`, `PG-21`, `PG-22`); multi-network node membership (`Q-06` post-1.0, though schema must not preclude future expansion); L2 bridging, mobile clients, SaaS dependencies, Kubernetes operators (`01-PRODUCT-SCOPE.md`). |
| **Prerequisites** | `P0-10` Phase 0 Foundation exit gate accepted; pinned Go `1.27.4` (`ADR-053`); license/SBOM compatibility verified under `ADR-022` (Apache-2.0) and `ADR-020` for chosen SQLite driver and Goose dependency. |
| **Open gaps blocking or constraining `P1-01`** | `ADR-061` settles the original eight-table DDL, verifier, settings, retention and backup recovery; `ADR-062` adds `echo_grants` and settles network-scoped lookup-tag uniqueness; `ADR-071` adds the tenth application table, `installation`, in migration 2. **`PG-12`:** verification of the ADR-066 pinned driver, immediate-write support, Goose locking/transaction and dirty-state behavior, including ADR-074 WAL initialization retry, and detailed upgrade compatibility matrix (`ADR-069` settles pool sizing and no business-transaction retry). **`SG-05`:** supported encrypted volumes, offline backup key-loss/recovery and `AB-22` restore evidence (`ADR-037`), plus pepper provisioning, backup, rotation and loss response before deployment (`ADR-061`). Future P3 credential formats are not decided by this P1 contract. |

## 04 — Actors, ownership and permissions

Persistence itself has no direct untrusted network or end-user interface; all callers reach the repository through `zedhub-controller` domain services after request authentication and authorization (`00-DATA-MODEL.md`, `01-ADMIN-RBAC.md`).

| Actor / component | Boundary and role | Permitted interactions | Restrictions |
|---|---|---|---|
| **Controller domain services** (`internal/controller/...`) | Sole application consumers of the repository interface | Execute typed domain queries and unit-of-work transactions (`CreateNetwork`, `EnrollNodeAtomic`, `CreatePreAuthKey`, `CreateEchoGrant`, etc.) with `context.Context` | Never construct or execute raw SQL outside the repository package; never bypass transaction boundaries for state-changing mutations (`Hard rule 8`). |
| **SQLite repository package** (under `internal/...`) | Owns database handle, SQLite WAL pragmas, parameterized SQL, transaction serialization, and Goose migration execution | Execute parameterized SQL, enforce FK/uniqueness constraints, return mapped domain/repository errors (no raw secrets) | Cannot bypass caller-supplied context cancellation; cannot expose SQL strings, driver internals, or credentials in outward-facing diagnostics (`02-ERRORS-LOGGING-AND-CONTEXT.md`, `AB-21`). |
| **Controller host OS administrator** (`root` / `Administrator`) | Bootstrap/interim CLI operator (`ADR-035`, `PG-01`) and host storage custodian (`ADR-037`, `SG-05`) | Runs `zedhub-controller` (which executes Goose migrations on startup before serving), manages encrypted host volume and OS file permissions on DB/WAL/SHM files, performs encrypted offline backups | Does not gain access to node private keys (never stored); `zedhub-controller admin ...` actions still write atomic audit events in the repository (`ADR-035`). |
| **Future management principals** (`owner`, `network-admin`, `network-auditor`, `member` — `ADR-026`) | Authorized callers via REST/console (P1 scoped / P3+ RBAC) | Domain layer authorizes caller scope against the resource's **real** `network_id` fetched from the repository before mutating or returning records | A valid foreign key or record ID in the database never substitutes for controller-side authorization (`00-DATA-MODEL.md`, `AB-15`). |
| **Agent (`zedhubd`)** | Remote gRPC client (untrusted until TLS 1.3 + Ed25519 challenge verified) | Never accesses the repository directly; controller reads/mutates node and enrollment state on its behalf after verifying pre-auth key / Ed25519 proof | Cannot supply SQL, arbitrary IDs to override scope, or private keys (`NFR-08`). |
| **Unprivileged local host user** | Untrusted local user on controller host | Denied filesystem read/write access to controller database, WAL, SHM, and backup files (`SC-15`, `AB-22`) | Protected by OS permissions + operator full-volume encryption (`ADR-037`). |

## 05 — User flows and state transitions

`P1-01` governs **startup/migration lifecycle** and **transactional mutation/audit flows** inside `zedhub-controller`. Node lifecycle states referenced in repository queries use strictly the canonical states from [Enrollment and node lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md): `pending`, `active`, `expired`, `disabled`, `removed`.

### Startup, migration, and runtime flows

| Initiating actor | Prior state | Authorization / precondition | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| `zedhub-controller` startup | Empty / uninitialized DB file on encrypted volume | Host process has RW access to DB path; DB permissions verified non-world-readable; migration lock acquired (`ADR-036`) | Run embedded Goose migrations before opening gRPC/HTTP listeners | Schema at target embedded version; WAL mode + `foreign_keys = ON` active | Controller proceeds to serve; startup log records schema version without secrets |
| `zedhub-controller` startup | Existing DB at older supported schema version | Migration lock acquired; schema version < binary embedded version | Run forward embedded Goose migrations inside Goose transaction/lock (`ADR-036`) | Schema upgraded cleanly to binary version | Controller proceeds to serve; version recorded |
| `zedhub-controller` startup | Existing DB at **newer** (unsupported) schema version or dirty/failed migration state | Version check detects unknown future version or failed/incomplete migration | Startup validation (`00-DATA-MODEL.md`, `ADR-061`) | Listeners **not** started (fail closed); no automatic state clearing or downgrade | Safe error; process exits nonzero; dirty migration requires backup recovery and checks in section 16.4 |
| `zedhub-controller` startup | Concurrent second `zedhub-controller` process accidentally started against same DB | Migration lock / SQLite lock contention | Second instance attempts Goose migration lock | Second instance fails or waits bounded by lock timeout without corrupting schema (`ADR-036` conditional check) | Explicit lock-failure error; no split migration |
| Domain service (admin or enrollment mutation) | Committed state `S` | Caller authorized at domain layer; DB open and healthy | Execute write TX: domain write (+ `policy_revision` increment if view-affected) + audit insert (+ outbox insert with monotonic commit position) | Committed state `S'`, updated `policy_revision`, audit row `A`, and outbox row `O` all visible together | Domain service receives committed result; outbox notified after `Commit()` returns `nil` (`ADR-030`, `ADR-051`) |
| Domain service (audit or constraint failure) | Committed state `S` | Domain write succeeds in TX, then audit insert, `policy_revision` update, outbox insert, or FK/unique check fails | Fault, constraint violation, or cancelled context before `Commit()` | State remains `S`; `policy_revision` unchanged; zero partial domain rows, zero audit row, zero outbox row | Transaction rolled back; safe non-secret error returned (`NFR-18`, `AB-21`, `ADR-051`) |
| Netmap subscriber cutover (`P1-08` sequencer) | Committed state `S` at outbox high-water position `P` | Authenticated `active` node subscribes under its per-view sequencer (`ADR-051`) | Execute consistent committed read of network state (including `policy_revision`) and outbox high-water commit position `P` | Consistent snapshot view + exact cutover cursor `P` returned without blocking other networks | Sequencer queues all commits with `commit_pos > P` as consecutive deltas; dispatcher re-reads committed state only (`ADR-051`) |
| Concurrent writers (e.g., two joins redeeming same single-use pre-auth key) | Key `K` unused (`S`) | Two goroutines race into repository write transaction | Serialized SQLite write TX (`ADR-036`) + atomic update/constraint check | First TX commits `K` consumed + node + IP + audit + outbox; second TX observes `K` already consumed and aborts | At most one enrollment succeeds (`AB-01`); second fails closed without partial state or duplicate IP |
| `zedhub-controller` shutdown | Active connections / idle pool | Shutdown `context.Context` cancelled | Stop accepting new requests -> wait for in-flight short TXs to complete or roll back -> checkpoint/close DB | Cleanly closed SQLite WAL handles | Zero leaked goroutines or uncommitted partial transactions |

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| [FR-01](../../docs/PLAN/02-REQUIREMENTS.md) | Persist network tenancy boundaries and enforce single-network membership per baseline node (`ADR-010`, `Q-06`) via foreign keys and uniqueness constraints without precluding future multi-network schema evolution. | Cross-network links and second-network enrollment for the same `machine_pubkey` fail at the repository constraint layer. | `P1-01` conformance tenancy & uniqueness tests (`AC-04`). |
| [FR-02](../../docs/PLAN/02-REQUIREMENTS.md) | Persist pre-auth key verifiers, network scope, expiry, reuse policy, and revocation state; provide race-safe atomic single-use redemption (`ADR-032`). | Concurrent single-use redemption succeeds at most once; revoked/expired/consumed keys fail without mutation. | `P1-01` concurrent single-use redemption test (`AB-01`, `AC-04`). |
| [FR-05](../../docs/PLAN/02-REQUIREMENTS.md) | Persist canonical node lifecycle states (`pending`, `active`, `expired`, `disabled`, `removed`) and enforce P1 transition preconditions (`ADR-032`). | Node states survive restart; `removed` tombstones block silent reactivation or re-binding. | `P1-01` restart persistence & lifecycle constraint tests (`AC-04`). |
| [FR-06](../../docs/PLAN/02-REQUIREMENTS.md) | Persist per-network IPv4/IPv6 prefixes and per-node address allocations with unique in-network constraints and no P1 address reuse on removal (`ADR-031`). | Concurrent allocations cannot assign duplicate IPs; removed node addresses remain reserved in P1. | `P1-01` concurrency & uniqueness conformance tests (`AC-04`). |
| [FR-08](../../docs/PLAN/02-REQUIREMENTS.md) | Persist a durable per-network `policy_revision` counter (`uint64`, never decreases or repeats, increments on any committed change affecting a compiled view) and transactional outbox entries with monotonic commit positions (`ADR-030`, `ADR-051`); provide consistent committed snapshot + high-water commit-position reads for outbox cutover so netmaps publish only from committed state. | Rolled-back transactions neither advance `policy_revision` nor produce outbox records; committed view-affecting mutations increment `policy_revision` and produce strictly ordered outbox commit positions; cutover reads align snapshot state and outbox cursor cleanly. | `P1-01` `policy_revision`, outbox atomicity, cutover-read, and rollback tests (`AC-07`, `AC-18`). |
| [FR-10](../../docs/PLAN/02-REQUIREMENTS.md), [FR-12](../../docs/PLAN/02-REQUIREMENTS.md) | Persist networks, nodes, public keys, address allocations, pre-auth verifiers, P1 grants, and audit events across restarts; **never** store node machine, WireGuard, or disco private keys or raw enrollment secrets. | Schema and query contracts accept/store public keys and cryptographic verifiers only; restart preserves all committed records. | `P1-01` restart durability & schema-audit negative tests (`AC-04`, `AB-21`). |
| [FR-22](../../docs/PLAN/02-REQUIREMENTS.md) | Fail closed on migration mismatch, lock failure, foreign-key violation, audit-write failure, or permission checks; never skip migrations or commit partial state. | Controller refuses to serve if migrations fail; failed TX leaves DB unchanged. | `P1-01` migration-failure & fault-injection tests. |
| [FR-36](../../docs/PLAN/02-REQUIREMENTS.md) | Commit an audit event (`actor`, `action`, `target`, `network_id`, `outcome`, `time`) in the exact same database transaction as every state-changing administrative or enrollment mutation (`Hard rule 8`). | Injected audit-write failure rolls back the domain mutation; injected domain-mutation failure leaves no audit row. | `P1-01` atomic audit fault-injection tests (`AC-18`). |
| [FR-37](../../docs/PLAN/02-REQUIREMENTS.md) | Support cursor-paginated queries (`00-API-STANDARDS.md`) and resource lookups scoped strictly to real `network_id` boundaries, plus REST `Idempotency-Key` storage when REST routes are active. | Scoped queries return deterministic order without leaking cross-network rows. | `P1-01` pagination & network-scope repository tests (`AB-15` prep). |
| [FR-44](../../docs/PLAN/02-REQUIREMENTS.md), [FR-46](../../docs/PLAN/02-REQUIREMENTS.md) | Keep SQLite WAL compatible with transactionally consistent backup snapshots (`02-BACKUP-AND-RESTORE.md`) and isolate all SQL behind one repository interface so future post-1.0 PostgreSQL parity remains structurally testable (`ADR-004`, `ADR-024`). | Repository conformance tests contain zero SQLite-specific leakage in domain contracts; WAL backup compatibility documented. | `P1-01` interface conformance suite (`AC-25` scope note). |

No functional requirement in [02-REQUIREMENTS.md](../../docs/PLAN/02-REQUIREMENTS.md) is weakened or bypassed.

## 07 — Quality targets and measurement

Applicable NFRs: `NFR-05` (controller node population), `NFR-08` (private keys local), `NFR-10` (no unauthenticated/unsafe fallback), `NFR-12` (secret-free telemetry/errors), `NFR-18` (atomic state + audit), `NFR-19` (backup/restore readiness), `NFR-22` (pinned Go toolchain), `NFR-24` (repository conformance suite), `NFR-29` (owner retention policy), `NFR-30` (self-hosted, no SaaS).

- **Scale context (`Q-02`):** Small initial deployment scale: up to `5` networks, `50` nodes per network, `20` concurrent relayed sessions (`initial targets`).
- **Retention context (`Q-10`, `ADR-061`, `ADR-142`):** Audit events `1 year` and operational logs `30 days` (`accepted initial values`). Section 16.6 defines separate outbox/retry retention, 90-day removed-node detail (`initial value`), and indefinite address reservations.
- **Pending numeric targets (`PG-05` & `PG-12`):**
  - No database write latency, transaction throughput, or lock-wait threshold is approved in the baseline (`NFR-05`, `PG-05` OPEN).
  - `ADR-061` sets `busy_timeout=5000` (`initial value`). `ADR-069` sets maximum `4` open and `4` idle connections (`initial values`), immediate writes and no automatic retry. A database that remains busy returns a distinct safe busy error; the caller decides whether to attempt again. P1-13 measures contention before these values change.
- **Measurement discipline (`00-TARGETS-AND-METHOD.md`):** Any benchmark or contention test recorded during `P1-01` verification must label unmeasured thresholds `target`, `estimate`, or `initial value`, and record hardware, disk/filesystem (including full-volume encryption layer), Go version, pinned SQLite driver version, WAL checkpoint settings, and concurrent writer count.

## 08 — Architecture and trust boundaries

```text
+-------------------------------------------------------------------------+
| zedhub-controller process (internal/controller)                         |
|                                                                         |
|   Admin CLI (P1-03) / gRPC (P1-05..09) / REST API (P3+)                 |
|         |                                                               |
|         v  (domain calls with context.Context; NO SQL here)             |
|   Domain Services (Authz check against real network_id -> domain rules) |
|         |                                                               |
|         v  (Repository Interface boundary)                              |
|   +-----------------------------------------------------------------+   |
|   | SQLite Repository Package (ONLY package executing SQL)          |   |
|   |  - Startup: embedded Goose SQL migrations under migration lock  |   |
|   |  - Parameterized SQL only; PRAGMA foreign_keys = ON             |   |
|   |  - Short serialized WAL write TX:                               |   |
|   |      [Domain mutation] + [policy_revision++] + [Audit] + [Outbox] |   |
|   |  - Never stores node private keys or raw enrollment/API secrets |   |
|   +-----------------------------------------------------------------+   |
+------------------------------------+------------------------------------+
                                     | Filesystem I/O (owner-only perms)
                                     v
+-------------------------------------------------------------------------+
| Controller Host OS Storage (ADR-037 / SG-05)                            |
|  - Live DB + WAL + SHM on operator-managed FULL-VOLUME ENCRYPTED FS     |
|  - Backups encrypted with SEPARATE, offline, operator-held key          |
+-------------------------------------------------------------------------+
```

**Trust boundaries ([00-ASSETS-AND-TRUST-BOUNDARIES.md](../../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md)):**
- **Domain-to-Repository boundary:** Domain callers perform authorization (`ADR-026` / `PG-01`), input validation, and key/credential verification, and supply the actor identity for audit events. The repository enforces schema invariants (foreign keys, uniqueness, atomic commit) and never accepts raw SQL from callers.
- **No node private keys / no traffic plaintext:** Node Ed25519 machine, Curve25519 WireGuard, and Curve25519 disco private keys never cross onto the controller (`C-08`, `NFR-08`). User traffic plaintext never enters controller memory or storage (`C-25`).
- **Controller database metadata risk (`AB-22`):** Even without node private keys, the database contains sensitive network topology, public keys, pre-auth verifiers, audit logs, and (from P3 onward) password hashes and TOTP secrets. Host OS permissions + `ADR-037` full-volume encryption + separately encrypted offline backups mitigate disk/media theft (`SG-05`).
- **Controller trust limit (`AB-24` / `ADR-019`):** Until Proposed `ADR-019` network lock (P5) is approved and enabled, database/controller compromise can insert unauthorized nodes or tamper with local audit records (`04-DETECTION-AND-INCIDENT-RESPONSE.md`).

## 09 — Control protocol contract

`P1-01` defines no network RPCs or protobuf messages directly (`proto/zedhub/control/v1/control.proto` currently holds only `ControlEnvelope`), and exposes no network listeners. Its indirect obligations to the [Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) and [Netmap](../../docs/PROTOCOL/01-NETMAP.md) are:

1. **Committed publication, `policy_revision`, and outbox cutover (`ADR-030`, `ADR-051`):**
   - Every committed database mutation that can affect a compiled netmap view MUST atomically increment the target network's durable `uint64 policy_revision` counter (which never decreases or repeats) and insert a transactional outbox record carrying a strictly monotonic commit position in the same transaction as the domain mutation and audit event (`00-DATA-MODEL.md`, `ADR-051`).
   - Netmap snapshots and deltas (`P1-08`) MUST read only committed repository state (`ADR-030`, `ADR-051`); the outbox dispatcher re-reads committed state rather than publishing unverified transaction-local payloads.
   - To support `ADR-051` per-view sequencer outbox cutover without losing or duplicating commits, the repository exposes a consistent committed read returning the recipient's compiled/committed view inputs (including `policy_revision`) together with the outbox's high-water commit position at that read snapshot.
   - A rolled-back enrollment, grant, or disable MUST never advance `policy_revision` or emit an outbox record.
2. **Enrolled identity lookup (`P1-07`):** Machine-key challenge verification (`ADR-040` volatile attempt ledger) queries the repository's committed `Nodes` and `Node public-key history` to verify that `machine_pubkey` exists, is `active`, and belongs to a single network. Challenge attempt records themselves are **not** persisted in SQLite (`ADR-040`).
3. **Retry binding (`P1-05` / `ADR-032`):** Enrollment persistence retains the identity-bound retry tuple so retries after ambiguous transport failures return consistent committed state without re-consuming single-use keys (`PG-08`, `PG-12`).

## 10 — Data plane and WireGuard

Not directly executed by `P1-01`. Persistence runs exclusively inside `zedhub-controller`, whereas WireGuard data-plane configuration (`wireguard-go` / Linux kernel WireGuard, `AllowedIPs`, and receiving-agent packet filtering) executes on `zedhubd` ([04-DATA-PLANE-WIREGUARD.md](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md)).

- **Boundary proving no effect:** `P1-01` stores no WireGuard private keys, installs no TUN interfaces or routes, and forwards no overlay packets (`Hard rule 2`). Its sole data-plane contribution is durably persisting the authoritative public keys, exact assigned IPv4/IPv6 addresses (`P1-04`), lifecycle states (`P1-05`), and P1 directed echo grants (`P1-09`) from which `P1-08` compiles narrow peer views.

## 11 — Agent and local host integration

Not applicable to `zedhubd` or the agent CLI (`zedhub`). `P1-01` runs solely inside `zedhub-controller` on Linux (`amd64`/`arm64`, `ADR-016`).

- **Controller-host integration (`P1-03` / `ADR-035` / `ADR-037`):**
  - The SQLite database, `-wal` and `-shm` files reside in a root-owned, root-only controller state directory (`0700` directory / `0600` files; `ADR-070`) on an operator-managed full-volume-encrypted filesystem (`ADR-037`). Exact path/unit flags remain packaging work.
  - `zedhub-controller admin ...` opens the authoritative database directly through the repository whether the daemon runs or is stopped (`ADR-070`). Refuse non-root callers and dirty or newer schemas; each mutation and its audit event share an immediate transaction (`ADR-069`/`ADR-070`). There is no controller admin socket or new network surface. A running daemon polls committed outbox positions every `1 second` (`initial value`, `ADR-070`), following `ADR-051` ordering and cutover.

## 12 — NAT traversal, roaming and path selection

Not applicable to `P1-01`. NAT traversal, STUN reflexive candidates, disco probing, and path selection are Phase 2 features ([05-NAT-TRAVERSAL.md](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), `PG-10`, `PG-13`, `SG-11`).

- **Boundary proving no effect:** `00-DATA-MODEL.md` explicitly states that persistence of ephemeral NAT candidates and liveness is not decided and must not be added to the database merely because they appear on a control stream. `P1-01` persists no candidate or disco state (the `Node public-key history` logical entity reserves space for a `disco_pubkey` slot for P2 use per `00-DATA-MODEL.md`).

## 13 — Relay behavior and resource limits

Not applicable to `P1-01`. `zedhub-relay` (`FR-23`..`FR-26`, `PG-11`, `SG-04`) is a Phase 2 service on its own VPS (`ADR-021`, `ADR-039`) and has no database connection.

- **Boundary proving no effect:** `Relay configuration` in `00-DATA-MODEL.md` is explicitly a `P2` logical table, and relay tokens (`PG-11` / `SG-04`) are not persisted by `P1-01`.

## 14 — Keys, enrollment and lifecycle

`P1-01` enforces strict storage boundaries for all keys, credentials, and lifecycle facts defined in [Key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md) and [Enrollment and node lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md):

| Material / state | Stored in `P1-01` repository? | Protection & lifecycle rule |
|---|---|---|
| **Machine private key (Ed25519)** | **NEVER** | Generated and held on `zedhubd` (`P1-02`); repository rejects any API/domain field carrying private key material (`NFR-08`). |
| **Node private key (Curve25519) & Disco private key** | **NEVER** | Generated and held on `zedhubd` (`P1-02`). |
| **Machine, Node, and Disco public keys** | **Yes** | Stored in `Nodes` and `Node public-key history` with validity metadata (`180 days` `initial value` for node keys, `ADR-006`). Public-key ownership constraints prevent silently reassigning a key to a different node/network (`00-DATA-MODEL.md`). |
| **Pre-auth key raw secret** | **NEVER** | Returned once at creation (`P1-05`, `ADR-032`). Under `ADR-061`, store `lookup_tag = HMAC-SHA-256(pepper, token)` and `verifier = SHA-256(salt || token)` with a random 32-byte salt and version `1`, plus immutable network scope and expiry/use/revocation state. The 32-byte pepper stays in a root-owned controller secret file outside SQLite; lookup is network-scoped and salted-verifier comparison is constant time. Pepper operations remain `SG-05`. |
| **Controller TLS key & relay-token signing key** | **Out of SQLite DB** | Server-side deployment secrets (`00-DATA-MODEL.md`, `03-KEY-MANAGEMENT.md`); not stored in SQLite tables. |
| **Node lifecycle state** | **Yes** | Canonical states only (`pending`, `active`, `expired`, `disabled`, `removed`). P1 accepts `Absent -> active`, `active <-> disabled` (unexpired node key required), `active/disabled/expired -> removed` (terminal tombstone), `active -> expired` (`ADR-032`). |
| **Future P3/P4 credentials** | **Excluded in P1** | Password Argon2id hashes, TOTP secrets, cookie sessions, and API token hashes belong to `P3`/`P4` migrations; raw passwords, cookies, and API tokens are never stored (`00-DATA-MODEL.md`). |

## 15 — Identity, admin authorization and network ACL

- **Point-of-use authorization separation:** A valid repository foreign key or record lookup **never** authorizes an administrative action (`00-DATA-MODEL.md`). Every controller handler/CLI command must verify caller authority (`PG-01` in P1; `ADR-026` RBAC in P3+) against the target resource's **actual** `network_id` returned by the repository, rejecting cross-network access (`AB-15`).
- **Repository-enforced tenancy invariants:**
  - Every network-scoped table (`Nodes`, `Address allocations`, `Pre-auth credentials`, `P1 echo grants`, network-scoped `Audit events`, `Netmap outbox`) carries `network_id` with foreign-key integrity to `Networks`.
  - Cross-table integrity guarantees that a node's addresses, public keys, and P1 echo grants (`source_node_id`, `target_node_id`) MUST belong to the same `network_id` (`C-15`).
- **Default-deny ACL alignment (`ADR-029` / `ADR-043` / `PG-04`):** Persisting a node in `active` state creates zero peer reachability. P1 packet reachability exists only when an explicit, audited `P1-09` directed ICMP/ICMPv6 Echo Request grant `(network_id, source_node_id, target_node_id)` is committed in the repository (`ADR-029`, `ADR-043`; replies are matched locally at the initiating agent, and no ICMP error classes are granted).

## 16 — Data model, transactions and migration

This section defines the core `P1-01` persistence contract derived from [Data model](../../docs/DATABASE/00-DATA-MODEL.md) and accepted ADRs (`ADR-004`, `ADR-024`, `ADR-030`, `ADR-031`, `ADR-032`, `ADR-036`, `ADR-037`).

### 16.1 Repository interface boundary (`00-GO-STANDARDS.md`)

- **Isolation:** One Go repository interface (placed at the controller consumer boundary under `internal/controller` or a sibling `internal/` package per `01-REPOSITORY-STRUCTURE.md`) defines all persistence operations and transactional unit-of-work methods (`RunInTx` or explicit domain-level atomic methods).
- **SQL containment:** Only the SQLite adapter package (e.g., `internal/storage/sqlite` or `internal/db/sqlite`—exact internal package name chosen at implementation) imports the SQLite driver and Goose, and runs SQL.
- **Parameterized SQL only:** Every query and statement MUST use bound parameters (`?` / `$n`). String concatenation or formatting (`fmt.Sprintf`) of user/domain inputs into SQL queries, table names, or `ORDER BY` clauses is forbidden.
- **Backend parity contract (`NFR-24` / `ADR-004` / `ADR-024`):** Although PostgreSQL (`P5-01`) and HA (`P5-02`) are dropped for 1.0 (`ADR-024`), domain types and repository errors MUST NOT expose SQLite-specific types, rowids, or error strings; repository conformance tests run against the interface contract so a future PostgreSQL backend could run the identical suite.

### 16.2 Logical entities for Phase 1 (`00-DATA-MODEL.md`)

`ADR-061` accepts the eight-table physical DDL, `ADR-062` adds `echo_grants`, and `ADR-071` adds the one-time bootstrap `installation` table in migration 2. The exact ten-table physical schema is in section 16.2.1. Logically, P1 requires:

| Logical entity | Required P1 facts | Required constraints & invariants |
|---|---|---|
| **Schema version** (Goose) | Embedded migration version, applied timestamp, dirty/applied state | Managed by Goose under migration lock (`ADR-036`) |
| **Installation** (`ADR-071`, migration 2) | At most one row with installation ID and bootstrap time; migration 1 remains unchanged | A database constraint limits the table to one row; `admin bootstrap` inserts the row and its audit event in one immediate transaction |
| **Networks** | Stable network ID, unique name, explicit IPv4 CIDR (`P1-04`), generated IPv6 ULA `/48` (`P1-04`, `ADR-031`), durable monotonic `uint64` `policy_revision` counter (`ADR-051`), network settings (`require_approval`, node-key lifetime, timestamps) | Unique network identity and name; unique ULA `/48` across installation (`P1-04`); `policy_revision` never decreases or repeats and increments on any committed change affecting a compiled view (`ADR-051`); parent tenancy boundary (`ADR-010`) |
| **Nodes** | Stable node ID, `network_id`, Ed25519 `machine_pubkey`, `state` (`pending`/`active`/`expired`/`disabled`/`removed`), metadata (name, timestamps) | FK to `Networks`; unique `machine_pubkey` across retained detail (`Q-06`: one network per node; retained `removed` tombstones block silent reuse until ADR-142 pruning) |
| **Node public-key history** | Key ID, `node_id`, `network_id`, Curve25519 `node_pubkey`, optional `disco_pubkey` (P2 slot), active/superseded status, `created_at`, `expires_at` (`180 days` `initial value`) | FK to `Nodes`/`Networks`; public keys only (`NFR-08`); unambiguous active key ownership; prevents silent key switching across nodes (`00-DATA-MODEL.md`) |
| **Address allocations** | Allocation ID, `network_id`, `node_id`, IPv4 address, IPv6 address, allocation status (`active` vs P1 `removed`-retained) | FK to `Networks` and `Nodes`; **unique `(network_id, ipv4)`** and **unique `(network_id, ipv6)`** across active and P1 retained-removed allocations (`ADR-031`); one active/retained allocation per node |
| **Pre-auth credentials** | Credential ID, network, version 1, 32-byte lookup tag/salt/verifier (`ADR-061`; never plaintext), reuse/count, consumption/creation/expiry/revocation times, creator | Network FK; unique network-scoped tag lookup; atomic single-use consumption (`AB-01`) |
| **Enrollment retry bindings** (`ADR-032`, `ADR-061`) | `client_op_id`, `credential_id`, `network_id`, `machine_pubkey`, `node_pubkey`, resulting `node_id`, committed timestamp | Primary key `(client_op_id,machine_pubkey)`; 30-day initial retention; identical retry returns committed non-secret result |
| **P1 directed echo grants** (`ADR-029` / `ADR-043` / `ADR-062`) | `grant_id`, `network_id`, `source_node_id`, `dest_node_id`, `created_at`, `created_by`; deleting the row revokes the grant | Composite FKs require both nodes to belong to `network_id`; unique `(network_id, source_node_id, dest_node_id)`; self-grants rejected; only Echo Request initiation is granted (`ADR-043`) |
| **Audit events** | Event ID, `network_id` (nullable for global events like network creation), `actor` (e.g., host admin CLI command per `ADR-035`, or P3+ principal), `action`, `target_type`, `target_id`, `outcome`, sanitized metadata (no secrets), `occurred_at` | Committed in same TX as mutation (`Hard rule 8`); append-only semantics in normal operation; retention `1 year` initial value (`Q-10`) |
| **Netmap outbox** (`ADR-030`, `ADR-051`, `ADR-061`) | Monotonic `commit_pos`, network, resulting `policy_revision`, affected node/scope metadata, change kind, commit timestamp | Same transaction as mutation/revision/audit; consistent high-water cutover; AUTOINCREMENT prevents committed position reuse; 30-day initial retention plus live-sequencer pruning barrier |
| **REST idempotency records** (`ADR-026`, if P1 REST enabled) | `idempotency_key`, caller identity, route, SHA-256 request body hash, status, sanitized response (never one-time secret), `expires_at` (`24h` `initial value`) | Unique on `(caller, route, idempotency_key)`; `422` on body hash mismatch |

### 16.2.1 Exact physical DDL (`ADR-061`, `ADR-062`, `ADR-071`)

This is the accepted R10/U54 option A contract, extended by ADR-062 and ADR-071, expressed as SQL for the future embedded migrations; it is not an implemented migration. These are ten application tables, excluding Goose metadata. Migration 2 adds `installation` without changing migration 1. IDs are random 16-byte UUID BLOBs; retry bindings use the specified composite primary key and the outbox uses its integer commit position. Timestamps are signed 64-bit Unix seconds in UTC; booleans use constrained integers. Tables are `STRICT`. Composite foreign keys enforce scoped relationships. Do not infer ordering from rowids. The SQL below preserves the pack's columns, checks, keys and indexes; index names are descriptive SQL identifiers.

```sql
CREATE TABLE installation (
    installation_id BLOB PRIMARY KEY CHECK (length(installation_id)=16),
    bootstrap_at INTEGER NOT NULL,
    singleton INTEGER NOT NULL DEFAULT 1 UNIQUE CHECK (singleton=1)
) STRICT;

CREATE TABLE networks (
    network_id BLOB PRIMARY KEY CHECK (length(network_id)=16),
    name TEXT NOT NULL UNIQUE,
    ipv4_prefix TEXT NOT NULL,
    ipv6_ula_prefix TEXT NOT NULL UNIQUE,
    require_approval INTEGER NOT NULL CHECK (require_approval IN (0,1)),
    node_key_lifetime_s INTEGER NOT NULL CHECK (node_key_lifetime_s > 0),
    policy_revision INTEGER NOT NULL DEFAULT 0 CHECK (policy_revision >= 0),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE nodes (
    node_id BLOB PRIMARY KEY CHECK (length(node_id)=16),
    network_id BLOB NOT NULL CHECK (length(network_id)=16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    machine_pubkey BLOB NOT NULL CHECK (length(machine_pubkey)=32) UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('active','disabled','expired','removed')),
    name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    removed_at INTEGER NULL,
    UNIQUE (network_id,node_id)
) STRICT;
CREATE INDEX nodes_network_state ON nodes(network_id,state,node_id);
CREATE INDEX nodes_network_created ON nodes(network_id,created_at,node_id);

CREATE TABLE node_public_keys (
    key_id BLOB PRIMARY KEY CHECK (length(key_id)=16),
    network_id BLOB NOT NULL,
    node_id BLOB NOT NULL,
    node_pubkey BLOB NOT NULL CHECK (length(node_pubkey)=32) UNIQUE,
    disco_pubkey BLOB NULL CHECK (disco_pubkey IS NULL OR length(disco_pubkey)=32),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    superseded_at INTEGER NULL,
    FOREIGN KEY (network_id,node_id)
        REFERENCES nodes(network_id,node_id) ON DELETE RESTRICT,
    UNIQUE (network_id,node_id,key_id)
) STRICT;
CREATE UNIQUE INDEX node_public_keys_current
    ON node_public_keys(node_id) WHERE superseded_at IS NULL;
CREATE INDEX node_public_keys_history ON node_public_keys(network_id,node_id,created_at);

CREATE TABLE address_allocations (
    allocation_id BLOB PRIMARY KEY CHECK (length(allocation_id)=16),
    network_id BLOB NOT NULL,
    node_id BLOB NOT NULL,
    ipv4 BLOB NOT NULL CHECK (length(ipv4)=4),
    ipv6 BLOB NOT NULL CHECK (length(ipv6)=16),
    allocated_at INTEGER NOT NULL,
    FOREIGN KEY (network_id,node_id)
        REFERENCES nodes(network_id,node_id) ON DELETE RESTRICT,
    UNIQUE (network_id,ipv4),
    UNIQUE (network_id,ipv6),
    UNIQUE (network_id,node_id)
) STRICT;

CREATE TABLE preauth_credentials (
    credential_id BLOB PRIMARY KEY CHECK (length(credential_id)=16),
    network_id BLOB NOT NULL CHECK (length(network_id)=16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    verifier_version INTEGER NOT NULL CHECK (verifier_version = 1),
    salt BLOB NOT NULL CHECK (length(salt)=32),
    lookup_tag BLOB NOT NULL CHECK (length(lookup_tag)=32),
    verifier BLOB NOT NULL CHECK (length(verifier)=32),
    reusable INTEGER NOT NULL CHECK (reusable IN (0,1)),
    use_count INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER NULL,
    revoked_at INTEGER NULL,
    created_by TEXT NOT NULL,
    UNIQUE (network_id,credential_id)
) STRICT;
CREATE UNIQUE INDEX preauth_credentials_lookup
    ON preauth_credentials(network_id,lookup_tag);
CREATE INDEX preauth_credentials_expiry
    ON preauth_credentials(network_id,expires_at,revoked_at);

CREATE TABLE enrollment_retry_bindings (
    client_op_id BLOB NOT NULL CHECK (length(client_op_id) BETWEEN 1 AND 128),
    machine_pubkey BLOB NOT NULL CHECK (length(machine_pubkey)=32),
    credential_id BLOB NOT NULL CHECK (length(credential_id)=16)
        REFERENCES preauth_credentials(credential_id) ON DELETE RESTRICT,
    network_id BLOB NOT NULL CHECK (length(network_id)=16),
    node_pubkey BLOB NOT NULL CHECK (length(node_pubkey)=32),
    node_id BLOB NOT NULL CHECK (length(node_id)=16),
    committed_at INTEGER NOT NULL,
    PRIMARY KEY (client_op_id,machine_pubkey),
    FOREIGN KEY (network_id,node_id) REFERENCES nodes(network_id,node_id),
    FOREIGN KEY (network_id,credential_id)
        REFERENCES preauth_credentials(network_id,credential_id)
) STRICT;
CREATE INDEX enrollment_retry_bindings_expiry
    ON enrollment_retry_bindings(network_id,committed_at);

CREATE TABLE audit_events (
    event_id BLOB PRIMARY KEY CHECK (length(event_id)=16),
    network_id BLOB NULL CHECK (network_id IS NULL OR length(network_id)=16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id BLOB NULL,
    outcome TEXT NOT NULL,
    metadata_json TEXT NOT NULL CHECK (json_valid(metadata_json)),
    occurred_at INTEGER NOT NULL
) STRICT;
CREATE INDEX audit_events_network_time ON audit_events(network_id,occurred_at,event_id);
CREATE INDEX audit_events_time ON audit_events(occurred_at,event_id);

CREATE TABLE netmap_outbox (
    commit_pos INTEGER PRIMARY KEY AUTOINCREMENT CHECK (commit_pos > 0),
    network_id BLOB NOT NULL CHECK (length(network_id)=16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    policy_revision INTEGER NOT NULL CHECK (policy_revision >= 0),
    scope_node_id BLOB NULL CHECK (scope_node_id IS NULL OR length(scope_node_id)=16),
    change_kind TEXT NOT NULL,
    committed_at INTEGER NOT NULL
) STRICT;
CREATE INDEX netmap_outbox_network_position ON netmap_outbox(network_id,commit_pos);

CREATE TABLE echo_grants (
    grant_id BLOB PRIMARY KEY CHECK (length(grant_id)=16),
    network_id BLOB NOT NULL CHECK (length(network_id)=16),
    source_node_id BLOB NOT NULL CHECK (length(source_node_id)=16),
    dest_node_id BLOB NOT NULL CHECK (length(dest_node_id)=16),
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    CONSTRAINT echo_grants_source_node_fk
        FOREIGN KEY (network_id,source_node_id)
        REFERENCES nodes(network_id,node_id) ON DELETE RESTRICT,
    CONSTRAINT echo_grants_dest_node_fk
        FOREIGN KEY (network_id,dest_node_id)
        REFERENCES nodes(network_id,node_id) ON DELETE RESTRICT,
    CONSTRAINT echo_grants_unique_directed_pair
        UNIQUE (network_id,source_node_id,dest_node_id),
    CONSTRAINT echo_grants_no_self_grant
        CHECK (source_node_id <> dest_node_id)
) STRICT;
```

Creating or deleting an `echo_grants` row changes netmap-visible state, so the row mutation, network `policy_revision` increment, audit event and outbox row with its monotonic `commit_pos` MUST commit in the same transaction (`ADR-030`, `ADR-051`, `ADR-062`). Any failed write rolls back all four effects; rollback advances neither revision nor outbox position.

`ADR-061` credential checks: compute the lookup tag using the externally held 32-byte pepper and locate one row by `(network_id,lookup_tag)`; confirm version `1` and compare `SHA-256(salt || presented_token)` with the stored verifier in constant time. Then enforce network scope, mandatory expiry, revocation and use policy; single-use consumption is an atomic conditional update within the serialized enrollment transaction. Raw tokens and pepper never enter SQLite, audit or diagnostics. An identical committed identity-bound retry returns its non-secret committed result without consuming again (`ADR-032`); a second distinct enrollment with a consumed credential fails.

The application uses unsigned `policy_revision` semantics but refuses an increment at `2^63-1` before any mutation, because SQLite INTEGER is signed. `AUTOINCREMENT` prevents reusing committed outbox positions after pruning; gaps are allowed, wraparound and exhaustion are not. Fail closed before outbox exhaustion. P1 inserts nodes as `active` and rejects approval-required enrollment; `pending` is a later logical lifecycle state, not an accepted P1 SQL value (`ADR-061`). Nodes are removed by terminal transition; maintenance prunes their detail strictly after 90 days (`initial value`, `ADR-142`). Address reservations survive indefinitely (`ADR-031`, `ADR-050`).

**Migration 3 (ADR-087):** the `audit_events.network_id` foreign key shown above for migration 1 is removed by migration 3, which copies rows and recreates both indexes, so an audit event keeps the id of a deleted network. **Older schemas (ADR-080):** the daemon migrates every earlier version forward; the admin CLI refuses an older, dirty or newer schema.

**Still open (`PG-12`):** Verify immediate-write support, Goose locking/transaction and dirty-state behavior with the ADR-066 pinned `modernc.org/sqlite` driver, including the ADR-074 WAL-initialization busy retry, and define the supported upgrade compatibility matrix. ADR-069/074 settle pool and retry policy; implementation evidence remains required. REST idempotency rows need a separately approved contract and are outside the ten P1 tables. P2+ tables remain excluded; lookup tags are unique per network (`ADR-061`, `ADR-062`).

### 16.3 SQLite WAL configuration and transaction isolation (`ADR-004`, `ADR-036`, `ADR-061`)

- **Required SQLite configuration:**
  - Journal mode: `WAL` (`PRAGMA journal_mode = WAL`, `ADR-004`, `ADR-061`), set and verified on every connection.
  - Foreign-key enforcement: `PRAGMA foreign_keys = ON` MUST be enabled and verified on **every** database connection/pool initialization (`00-DATA-MODEL.md` explicitly requires verifying effective enforcement, because SQLite disables FKs per-connection by default).
  - Synchronous durability: set and verify `PRAGMA synchronous = FULL` on every connection (`ADR-061`); `NORMAL` is not an alternative.
  - Set and verify `PRAGMA busy_timeout = 5000` on every connection (`initial value`, `ADR-061`). Verify `foreign_keys` returns `1`; fail connection initialization if any of these four effective settings cannot be confirmed.
- **Short serialized write transactions (`ADR-036`):**
  - Begin every write with `BEGIN IMMEDIATE` or the pinned driver's verified equivalent before read-modify-write decisions (`ADR-061`, `ADR-066`, `ADR-069`). Maximum `4` open and `4` idle connections (`initial values`, `ADR-069`); verify ADR-061 settings on every physical connection. If still busy after `busy_timeout=5000` (`initial value`), roll back any active transaction and return a distinct safe busy error (`store.ErrBusy`). No business transaction or other initialization operation retries. The sole exception is switching a new database to WAL during connection setup: retry `SQLITE_BUSY` in 15 ms steps, bounded by `busy_timeout` (ADR-074). The caller decides whether to retry other failed operations. SQLite's configured busy wait and ADR-032 identity-bound enrollment retry are separate contracts. P1-13 measures contention before changing pool values; driver conformance remains PG-12.
  - **No network or disk/user-wait I/O inside write transactions:** Challenge signing/verification, gRPC streaming, and external operations MUST occur outside the SQLite write transaction so writers never hold locks across network waits (`00-GO-STANDARDS.md`).
- **Atomic transaction invariant (`Hard rule 8`, `NFR-18`, `ADR-030`, `ADR-051`):**
  1. Every state-changing administrative or enrollment mutation executes inside one transaction: `[Domain write(s)]` + `[Network policy_revision increment, when netmap-visible state changes]` + `[Audit event insert]` + `[Netmap outbox insert with monotonic commit position, when netmap-visible state changes]`.
  2. If any step returns an error (including a constraint violation, simulated audit/outbox fault, or cancelled context), the repository calls `Rollback()` and returns an error; neither `policy_revision` nor outbox state changes.
  3. Consistent snapshot reads for `P1-08` per-view sequencer cutover return committed network/node/grant state (including `policy_revision`) together with the outbox high-water commit position at the same committed snapshot (`ADR-051`).
  4. Publish only after successful commit; dispatchers re-read committed state (`ADR-051`). The daemon polls durable outbox rows with `commit_pos` above its cursor every `1 second` (`initial value`, `ADR-070`). This discovers a separate admin CLI process's commits without in-memory notification or an admin socket. Preserve ADR-051 snapshot/high-water cutover, ordering and retention barriers; rolled-back writes never reach the poller. Propagation includes the poll interval plus delivery, not a measured latency guarantee.

### 16.4 Embedded Goose migration flow (`ADR-036`, `ADR-061`)

- **Embedding:** Versioned `.sql` migration files are embedded into `zedhub-controller` using `go:embed` (`ADR-036`).
- **Pre-serving execution:** On controller startup, **before** binding/serving gRPC, REST, or admin IPC listeners, `zedhub-controller` opens the SQLite database, verifies `foreign_keys` and WAL mode, acquires the migration lock, checks the recorded schema version, and applies pending embedded up-migrations via Goose.
- **Conditional driver verification (`ADR-036` / `PG-12`):** Adoption of Goose is explicitly conditional on verifying Goose's locking and SQLite transaction behavior with the pinned Go SQLite driver (`PG-12`). Until that verification is recorded, schema migration implementation cannot be marked complete.
- **Failure and incompatibility handling (`00-DATA-MODEL.md`):**
  - If the database schema version is **newer** than the binary's embedded migrations, startup MUST fail closed with a safe diagnostic error rather than serving against an incompatible schema.
  - A migration SQL failure, schema validation failure, or dirty/incomplete Goose state stops startup before serving. `ADR-061` requires recovery from backup for a dirty migration and overrides R10/U54's forward-repair alternative. Never automatically clear migration state, replay an uncertain non-idempotent migration, or downgrade.
  - Stop every controller process; preserve DB/WAL/SHM and safe diagnostics; take and verify an encrypted consistent backup of the incident state if it is readable. Inspect the exact failed version and transaction outcome using the documented recovery procedure, then restore the last verified compatible backup. The procedure/tooling and pinned-driver dirty-state detection remain implementation checks (`PG-12`); ambiguous outcomes require restore rather than guessing.
  - Restart only after integrity checks, `PRAGMA foreign_key_check`, schema-version validation and repository smoke checks pass. Verify transactional DDL rollback and Goose state behavior with the pinned driver (`PG-12`). Supported forward upgrades run ordered embedded migrations; already-current startup is a no-op; a newer schema rejects an older binary. No automatic downgrade is promised; the detailed supported upgrade matrix remains `PG-12`.
  - Operators must take a consistent backup before destructive upgrades (`00-DATA-MODEL.md`, `02-BACKUP-AND-RESTORE.md`).

### 16.5 Data at rest and backup encryption (`ADR-037`, `SG-05`)

- **Live database (`ADR-037`):** The controller database, WAL, and SHM files MUST reside on an operator-managed full-volume-encrypted filesystem. Application-level field encryption is **not** adopted unless separately decided (`ADR-037`).
- **Backups (`ADR-037`):** Every database backup MUST be encrypted with a **separate, offline, operator-held key** distinct from host volume unlock keys. Consistent SQLite WAL snapshots must use SQLite's online backup API / controlled snapshot mechanism—never raw `cp` of the main DB file while WAL writes are active (`02-BACKUP-AND-RESTORE.md`).
- **Open (`SG-05`, `ADR-061`):** Supported full-volume encryption mechanisms, offline key-loss and recovery behavior, `AB-22` tested restore evidence (`PG-21`/`PG-22`), and pepper provisioning, backup, rotation and loss response remain open before deployment. The pepper is held in a root-owned secret file outside SQLite.

### 16.6 Retention and outbox pruning (`ADR-061`)

Retain outbox rows for 30 days (`initial value`), but never prune by age alone while any live in-process sequencer may refer to the position. A bounded maintenance transaction may prune only after confirming no active subscriber needs those rows. If that condition cannot be established, defer pruning and alert on disk growth. Deleting history never changes `policy_revision` or reuses `commit_pos`. P1 reconnect/restart sends a fresh snapshot; resumable replay is not promised (`ADR-030`, `ADR-051`, `ADR-061`).

Maintenance prunes removed-node detail (machine-key reference, name, endpoint, timestamps and dependent public-key, grant, retry and allocation detail) strictly older than 90 days (`initial value`, `ADR-142`); detail at the cutoff or younger remains. Migration 7 backfills `node_address_reservations` from existing allocations. Its columns are node ID (primary key), network (foreign key with delete restriction), IPv4 and IPv6, with unique `(network_id,ipv4)` and `(network_id,ipv6)` constraints. An allocation-insert trigger reserves the addresses in the enrollment transaction. The reservation survives indefinitely, and both automatic allocation and static enrollment continue to reject reuse (`ADR-031`, `ADR-050`). Delete dependent detail before the node, under the serialized write transaction, counting all deleted rows against the 1000-row cap (`initial value`, `ADR-141`). The controller lifecycle owns maintenance, uses its injected clock, and continues remaining batches on the existing poll cadence. Failure rolls back the batch with a fixed safe error; cancellation stops maintenance and joins its publisher. Pruning does not change audit history, policy revisions or outbox positions. Name and machine-key uniqueness apply to retained detail; pruned detail no longer reserves either identifier.

Keep identity-bound retry bindings for 30 days (`initial value`); after expiry, the tuple is a new request and a consumed credential still cannot create another node. Retain revoked/expired credential records for audit and never purge them while retry bindings reference them. Audit rows are append-only in normal repository operations; retain for one year (`initial value`, Q-10), then prune in bounded maintenance transactions recording the retention action without rewriting retained history. ADR-142 does not invoke or change audit retention. Operational logs retain their separate 30-day initial value. These periods do not authorize deletion that violates referential integrity (`ADR-061`).

## 17 — REST API, CLI and console

`P1-01` adds no REST routes, CLI subcommands, or console screens directly; it provides the durable transactional layer consumed by:
- **`P1-03` Controller bootstrap admin CLI (`zedhub-controller admin ...`):** Executes network, node, pre-auth key and echo-grant mutations by direct database access with root-only files; refuses non-root callers and dirty/newer schemas (`ADR-070`). The host command is the audit actor in the same immediate transaction (`ADR-035`, `ADR-069`). A daemon polls new outbox commit positions every `1 second` (`initial value`, `ADR-070`). Residual attribution/exit-code/bootstrap-handoff details remain PG-01.
- **Future `/api/v1` REST routes (`ADR-026`, `00-API-STANDARDS.md`):**
  - `GET` collections use repository cursor pagination (`limit` default `50`, max `200`, `initial values`, deterministic oldest-first creation ordering unless specified otherwise) bound to the caller's real network scope.
  - `POST` idempotency (`Idempotency-Key`, 1–128 printable ASCII, `24h` `initial value`) and `ETag`/`If-Match` optimistic concurrency (`412` on version mismatch) rely on persistent version/ETag fields and idempotency records in the repository (`00-API-STANDARDS.md`).
  - Repository errors are mapped at the controller API boundary to RFC 9457 Problem Details (`application/problem+json`) without exposing SQL syntax, constraint internals, table/column names, file paths, or secrets (`02-ERRORS-LOGGING-AND-CONTEXT.md`, `AB-21`).
- **`P4` Console (`ADR-018`):** Deferred to Phase 4; no console-only persistence shortcuts (`C-23`).

## 18 — Addressing, routing and DNS

`P1-01` contains no IPAM allocation algorithm (`P1-04`), routing policy (`P4`), or DNS resolver (`P3`). Its persistence obligations supporting [07-ADDRESSING-AND-ROUTING.md](../../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) and `ADR-031` are:

- **Prefix storage (`P1-04`):** Persist each network's admin-chosen IPv4 prefix and unique generated IPv6 ULA `/48` prefix.
- **No-reuse address uniqueness (`ADR-031`):** Enforce unique `(network_id, ipv4)` and `(network_id, ipv6)` constraints across both active nodes and P1 `removed` tombstones inside the serialized enrollment/allocation transaction.
- **Routing and DNS exclusion:** Subnet/exit route approval tables (`P4`, `ADR-015`) and DNS configuration tables (`P3`, `ADR-014`) are excluded from `P1-01` schema scope.

## 19 — Failures, recovery and compatibility

| Failure class | Required behavior and open gaps |
|---|---|
| **Controller loss / crash / restart** | Committed SQLite WAL state survives crash and restart; uncommitted in-flight transactions (e.g., partial enrollment or failed audit write) roll back completely. Pending volatile challenges (`ADR-040`) are discarded on restart; agents reconnect and re-authenticate (`P1-08` issues fresh `history_epoch` + snapshot). Established agent tunnels survive on last netmap subject to `SG-01`. |
| **Relay / direct-path loss** | Not applicable to `P1-01` (`P2` relay / agent data plane). Repository availability has no fallback to unauthenticated or un-audited in-memory-only mutations (`FR-22`). |
| **Host interruption / disk full / migration failure** | Disk-full, I/O error, or write-lock timeout aborts the transaction without partial domain/audit writes and returns a safe error (`AB-21`). Failed or incompatible migration halts startup before listeners; dirty state requires verified backup recovery and integrity/FK/schema/repository checks (`ADR-061`, section 16.4). Pinned-driver recovery evidence remains `PG-12`. |
| **Clock skew** | Store signed 64-bit Unix seconds in UTC (`ADR-061`). Uniqueness, FK integrity and outbox ordering use committed sequence positions rather than wall-clock timestamps for total ordering (`00-LOGS-METRICS-ALERTS.md`, `PG-29`). |
| **Mixed versions** | Embedded Goose schema versioning rejects controller binaries older than the on-disk schema (`00-DATA-MODEL.md`). Forward schema evolution preserves existing repository interface semantics; post-1.0 PostgreSQL parity remains structurally separated behind the interface (`NFR-24`, `ADR-024`). |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| **`AB-01`** | Pre-auth credentials & network membership; concurrent single-use redemption race or post-revocation/expiry use | Serialized SQLite write transaction + atomic conditional update/uniqueness check (`SC-03`, `ADR-032`); identity-bound retry tuple verified in same TX. | `DET-01`: failed/repeated enrollment rejections grouped by network and credential identifier hash (never raw key). | **P1 (`P1-01` required gate):** Launch N concurrent goroutines redeeming the same single-use key verifier; assert exactly 1 succeeds, N-1 fail, 0 duplicate nodes/IPs, and 1 enrollment audit row; assert expired/revoked/wrong-network verifiers fail with zero state change. |
| **`AB-21`** | Secrets (pre-auth verifiers, future tokens/hashes, file paths, SQL internals) exposed via repository errors, logs, or diagnostics | Repository never stores node private keys or raw secrets (`SC-11`); constraint/driver errors are wrapped/mapped into safe domain errors without echoing SQL/inputs; `internal/diag.ScanForSecretPatterns` used in test assertions. | `DET-08`: synthetic sentinel checks across logs, errors, and test output. | **P1 (`P1-01` required gate):** Inject synthetic sentinel values into failing constraint, duplicate-key, migration-error, and TX-rollback paths; capture logs/errors/test output and assert zero sentinels or SQL/path leaks appear (`internal/diag`). |
| **`AB-15`** | Tenant isolation & audit integrity; cross-network ID lookup/mutation or unaudited admin change | Network-scoped foreign keys and composite ownership checks (`SC-10`, `SC-12`); domain + `policy_revision` + audit + outbox committed in one TX (`Hard rule 8`, `ADR-051`). | `DET-07`: denied cross-scope requests and audit-write failure alerts (`00-LOGS-METRICS-ALERTS.md`). | **P1 (`P1-01` atomicity + `P1-03` early boundary; full P3 matrix):** Fault-inject audit or outbox write failure during network/node/key/grant mutation -> assert domain mutation, `policy_revision`, and outbox roll back (`policy_revision` does not advance or repeat); fault-inject domain constraint failure -> assert zero audit/outbox rows committed and `policy_revision` unchanged; assert cross-network grant/allocation FK fails and never increments or leaks another network's `policy_revision` or outbox (`ADR-051`). |
| **`AB-22`** | Live controller DB, WAL, SHM, and backups; local OS reader or stolen disk/backup media | Restrictive OS file permissions (`SC-15`), no node private keys/raw API tokens stored, operator full-volume encryption + separately encrypted offline backups (`ADR-037`). | `DET-10`: database/backup access and integrity signals. | **P1 boundary check + P5 gate (`SG-05`):** Verify DB/dump contains zero node private keys or raw pre-auth keys (`P1`); verify volume/backup encryption, separate offline key custody, and isolated restore drill (`P5`, `AC-24`, pending `SG-05`). |
| **`AB-24`** | Controller membership & audit authority; compromised controller host | Explicit documentation that baseline controller is fully trusted for membership until Proposed `ADR-019` network lock (`SC-17`); external audit forwarding remains `PG-29`. | `DET-06`, `DET-10`: membership/audit anomalies (noting local DB logs on a compromised host are suspect). | **P5 (`ADR-019` conditional):** Document baseline trust boundary explicitly; do not claim SQLite constraints prevent a compromised controller from writing rogue rows (`00-DATA-MODEL.md`). |

## 21 — Test plan, acceptance and evidence

All `P1-01` tests follow [Test strategy](../../docs/TESTING/00-TEST-STRATEGY.md) (`Storage integration` and `Unit/property` layers, using real SQLite WAL files—never mocks—to prove transaction atomicity, foreign-key enforcement, and concurrency), using synthetic test fixtures only (`C-30`).

| Test suite / layer | Scope & assertions | Linked IDs |
|---|---|---|
| **Repository conformance suite** (backend-agnostic interface tests) | CRUD, cursor pagination, network isolation, unique `(network_id, ipv4/ipv6)`, no P1 IP reuse after `removed` transition, unique `machine_pubkey` across baseline, public-key-only storage, P1 directed echo grant same-network enforcement, durable per-network `policy_revision` monotonicity across view-affecting mutations and restarts (`ADR-051`), monotonic outbox commit positions, and consistent snapshot + high-water commit-position cutover reads (`ADR-051`). Designed to be runnable against a future PostgreSQL implementation (`ADR-004`, `NFR-24`). | `FR-01`, `FR-05`, `FR-06`, `FR-08`, `FR-10`, `AC-04`, `AC-07`, `NFR-24` |
| **SQLite WAL & constraint tests** | Verify `PRAGMA journal_mode = WAL` and `PRAGMA foreign_keys = ON` on **every** pooled connection; verify invalid FK references and duplicate unique keys fail cleanly; for `echo_grants` (`ADR-062`), reject duplicate directed pairs, self-grants, and cross-network source/destination nodes via composite FKs; verify DB close/reopen restart durability across all P1 entities (including durable `policy_revision` and outbox commit positions). | `ADR-004`, `ADR-051`, `ADR-062`, `FR-10`, `AC-04`, `AB-15` |
| **Atomic audit & outbox fault-injection tests** | For both creating and deleting an `echo_grants` row (`ADR-062`), verify the mutation, exactly one `policy_revision` increment, audit event and outbox row commit together. Inject failure on audit, outbox or `policy_revision` update -> verify grant mutation, revision, audit and outbox all roll back with zero writes and unchanged revision. Inject domain constraint failure -> verify audit + outbox + `policy_revision` roll back. Verify cancelled `context.Context` rolls back cleanly. Verify concurrent view-affecting commits + snapshot cutover reads never skip, repeat, or split `policy_revision` and outbox commit positions (`ADR-051`). | `FR-08`, `FR-36`, `NFR-18`, `AC-18`, `AB-15`, `Hard rule 8` |
| **Concurrency & `AB-01` race tests** | Run parallel goroutines under `go test -race` against real SQLite WAL: (a) racing single-use pre-auth redemption (`N` callers -> max `1` success), (b) racing `ADR-032` identity-bound retry vs mismatched tuple, (c) racing concurrent joins allocating IPAM addresses (`0` duplicate IPs). | `FR-02`, `FR-06`, `AB-01`, `AC-04` |
| **Goose migration tests** | Fresh DB migration from zero; sequential upgrade across embedded versions; idempotent restart when already at current version; fail-closed rejection of unknown newer schema version; locking verification with pinned SQLite driver (`ADR-036`); failure/dirty-state rollback behavior (`PG-12`). | `ADR-036`, `FR-22`, `PG-12` |
| **Secret-redaction & `AB-21` tests** | Exercise constraint failures, lock errors, migration mismatches, and rollbacks with synthetic sentinel strings (`internal/diag`); assert zero sentinels, SQL statements, or file paths leak into returned errors or logs; assert schema rejects/excludes private-key fields. | `NFR-12`, `C-30`, `AB-21` |

### ADR-069/070 required regression cases (planned, not executed)

- **Pool bounds (`ADR-069`):** Open production configuration and assert `MaxOpenConnections=4`. Hold all four physical connections, verify all ADR-061 pragmas, and prove a fifth acquisition cannot open a fifth connection. Release them and assert at most four remain idle. Exercise the CLI pool too; these are initial values, not measured performance.
- **Busy without automatic transaction retry (`ADR-069`, `ADR-074`, `AB-21`):** Hold an immediate write lock from an independent database handle/process beyond the ADR-061 busy timeout. Invoke one mutation; assert distinct `store.ErrBusy`, zero domain/audit/revision/outbox changes and one attempted transaction. Count attempts with a fault hook as well as real WAL contention; timing alone cannot prove no retry. Release the lock and prove no background replay occurs; a fresh explicit caller attempt may succeed. For a new database, verify only the WAL-mode switch retries `SQLITE_BUSY` every 15 ms and stops by `busy_timeout`; all other initialization errors fail without retry. Diagnostics contain no SQL or synthetic sentinel secrets.
- **Cross-process publication (`ADR-070`, `ADR-051`):** Run the daemon poller against real WAL, then commit a netmap-visible mutation through a separate authorized CLI process. Advance a controlled clock through the `1 second` initial interval. Without an in-memory notification, verify the new `commit_pos` is read, its audit/revision are already committed and the sequencer receives the change in order. A rolled-back CLI transaction causes no delivery. Coordinate with P1-03/P1-08; executable tests are not added by this documentation change.

### ADR-061 required regression cases (planned, not executed)

- **Second use (`AB-01`):** Redeem a single-use key, then issue a distinct enrollment using that credential; the second operation fails with no new node, address, audit-success or outbox row. Separately, an identical committed identity-bound retry returns the prior result without a second consumption. Repeat after close/reopen and after retry-binding expiry; consumed state still blocks new enrollment.
- **Tag scope and credential ownership (`AB-01`, `AB-15`, `ADR-062`):** Duplicate `(network_id,lookup_tag)` insertion fails. Seed equal synthetic tag bytes in two different networks (the accepted network-scoped index permits this), ensure lookup includes the target network and never resolves a foreign credential, and prove the composite retry credential FK rejects cross-network binding. Test altered token/salt, wrong pepper and unsupported version rejection without mutation or leaked values. Global lookup-tag uniqueness is not required by ADR-062.
- **Concurrent committed order:** With parallel writers using real SQLite WAL and the verified immediate-write mode, record each successful commit; committed `commit_pos` values are strictly increasing in serialization order and never reused after pruning/restart. Rollbacks produce no outbox event; gaps are permitted. Snapshot/high-water reads remain coherent. Test `policy_revision` exhaustion at `2^63-1` and outbox exhaustion: fail closed before any domain/audit mutation, never wrap.
- **Foreign keys on every connection:** Force acquisition of every configured pool connection and assert the effective four pragmas, including `foreign_keys=1`. Reject dangling network/node references and mismatched network/node or network/credential retry pairs. Verify delete restrictions retain referenced credentials, tombstones and addresses.
- **Dirty migration startup:** Inject migration SQL failure, interrupted/dirty state and schema validation failure. Assert startup returns nonzero with zero listeners and does not clear version state, rerun uncertain SQL, downgrade, or use forward repair in place of backup. Restore a verified compatible backup; integrity, `foreign_key_check`, version validation and repository smoke checks must pass before serving (`ADR-061`). Exercise the pinned driver/Goose failure points; this remains required evidence under PG-12.
- **Retention:** At the 30-day initial outbox cutoff, a live sequencer requiring an old row prevents pruning; an unknown dependency condition also defers pruning and emits safe disk-growth signals. Once safe, bounded pruning preserves the high-water ordering and current policy revision. Verify 30-day retry expiry, retained referenced credentials, 90-day removed-node detail boundaries and indefinite address reservations (`ADR-142`), rollback/cancellation, the 1000/1001-row batch boundary (`ADR-141`), and bounded one-year audit retention with its own recorded action (`ADR-061`). Tombstone pruning leaves audit history unchanged.

**Planned verification commands (to run on supported Linux/CGO host after P1-01 implementation; not yet executed):**
- `make check` (formatting, lint, `go vet`, `staticcheck`, `gosec`, `govulncheck`, `proto-check`)
- `make test` (`go test -race -count=1 -v ./...` including `internal/...` SQLite conformance and migration suites)
- `make test-abuse` (`TestAB01...`, `TestAB21...` under `test/abuse`)
- `make test-lab` (required cross-cutting validation under repository rules; Linux host only)

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| **Phase work and dependencies** | `P1-01` starts **only** after `P0-10` (Phase 0 Foundation exit gate) is accepted (`C-32`) and blocking `PG-12` items below are approved. `P1-01` unblocks `P1-03`, `P1-04`, `P1-05`, `P1-07`, `P1-08`, and `P1-09`. Do not build P2/P3/P4 schema tables or PostgreSQL/HA (`ADR-024`) in `P1-01`. |
| **Deployment & dependencies** | `ADR-066` selects pure-Go `modernc.org/sqlite`. The driver and Goose library add external Go module dependencies: pin exact versions in `go.mod`/`go.sum`, verify Apache-2.0 compatibility (`ADR-022`, `ADR-020`), and update SBOM/license checks. Live DB must run on an operator-managed full-volume-encrypted filesystem with restrictive file permissions (`ADR-037`). |
| **Operations & backup/restore** | Emit structured DB health, migration-version, and audit-write-failure signals without secrets (`00-LOGS-METRICS-ALERTS.md`). Every backup must be a transactionally consistent WAL snapshot encrypted with a separate offline operator-held key (`ADR-037`, `02-BACKUP-AND-RESTORE.md`). Audit retention (`1 year` initial value) and log retention (`30 days` initial value) follow `Q-10`. |
| **Documentation hygiene** | Keep `docs/PLAN/` and `docs/SECURITY/` unchanged as a side effect of implementation (`C-33`). Update `docs/DATABASE/00-DATA-MODEL.md` only through deliberate gap resolution (`PG-12`). Record completion evidence (local `make check`/`make test`/`make test-abuse` runs, host, Go toolchain, commit hash per `ADR-025`) in `MEMORY/records/` and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md` when `P1-01` finishes. |
| **Open decisions blocking `P1-01` readiness** | **Accepted (`ADR-061`, `ADR-062`, `ADR-071`):** ten-table P1 DDL including `echo_grants` and migration-2 `installation`, keyed lookup plus salted verifier, network-scoped lookup-tag uniqueness, four per-connection pragmas, immediate-write direction, retention/pruning barriers and backup recovery. **`PG-12` still open:** pinned driver/Goose locking, immediate-write, dirty-state and transactional DDL evidence; detailed supported upgrade matrix. `ADR-066` selects the driver; `ADR-069` accepts maximum 4 open/4 idle connections (`initial values`), immediate writes, no automatic business-transaction retry and a distinct busy error; `ADR-070` accepts direct-DB administration and daemon polling; `ADR-074` permits bounded busy retry only when switching to WAL during initialization. These choices require implementation evidence, not another policy decision. **`SG-05` still open:** supported volume mechanisms, offline backup key-loss/recovery, `AB-22` restore evidence (`PG-21`/`PG-22`) and pepper provisioning, backup, rotation and loss response before deployment. Future P3 credential formats remain outside this P1 decision. |
| **Completion record** | After `P1-01` implementation and verification pass, author a change record in `MEMORY/records/` using `MEMORY/templates/CHANGE-RECORD-TEMPLATE.md`, update `MEMORY/MEMORY-INDEX.md`, and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md`. |
