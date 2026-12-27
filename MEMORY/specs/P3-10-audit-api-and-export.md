# P3-10 — Audit API, Export, Retention, and Phase 3 Exit Evidence

**Status:** Draft, nothing in this specification is implemented yet.

This specification defines the audit API, streaming export, one-year bounded retention pruning, complete action catalog, atomic-audit proof obligations, and Phase 3 exit evidence checklist for card [P3-10](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-10--audit-api-and-phase-acceptance). It connects the card to [API Standards](../../docs/API/00-API-STANDARDS.md), [Management API](../../docs/API/01-MANAGEMENT-API.md), [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md), [Observability](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md), [Data Model](../../docs/DATABASE/00-DATA-MODEL.md), [Acceptance Criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), [Decision Log](../DECISIONS.md), and [P3-04](P3-04-administrative-rbac.md).

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | `P3-10`, Phase 3 (policy, identity, and DNS). Surfaces: `controller`, `db`, `lab`, `docs`. Depends on `P3-01`..`P3-09` and explicit disposition of optional `P3-03` (`Q-05`). |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-27. |
| Decision status | Accepted inputs: `ADR-004`, `ADR-024`, `ADR-025`, `ADR-026`, `ADR-034`, `ADR-035`, `ADR-036`, `ADR-037`, `ADR-061`, `ADR-062`, `ADR-066`, `ADR-069`, `ADR-070`, `ADR-071`, `ADR-075`, `ADR-080`, `ADR-084`, `ADR-087`, `ADR-125`, `ADR-128`, `ADR-134`, `ADR-137`, `ADR-138`, `ADR-141`, `ADR-142`, `ADR-147`, `ADR-153`, `ADR-159`, `ADR-160`, `ADR-161`, `ADR-166`, `ADR-168`, `ADR-194`, `ADR-195`, `ADR-196`, `ADR-197`, `ADR-198`. `Q-10` answered 2026-12-02 (`1 year` audit, `30 days` logs, `initial value`). Proposed (unresolved): `ADR-019` (network lock, P5). Open decisions in this spec: `OD-P3-10-1` to `OD-P3-10-7` (section 22). |
| Traceability | [FR-10, FR-22, FR-28, FR-36, FR-37, FR-38](../../docs/PLAN/02-REQUIREMENTS.md); [NFR-11, NFR-12, NFR-13, NFR-18, NFR-27, NFR-29, NFR-30](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md); [AC-13 to AC-18](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md); controls [SC-10, SC-11, SC-12, SC-15, SC-18, SC-20](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md); detection [DET-06, DET-07, DET-08, DET-10](../../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md); abuse cases [AB-01, AB-02, AB-11..AB-15, AB-17, AB-21, AB-25](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md). |
| Review roles | Controller and SQLite maintainer, security reviewer (scope isolation, redaction, cursor binding), operator reviewer (export format and retention). No named assignees. |

Phase 2 exit was accepted by delegation on 2026-12-27 (`ADR-194`); remaining Phase 2 items live in `PG-53`. This specification makes no claim that `P3-04`..`P3-10` or any Phase 3 exit check has run. No local `FR`, `NFR`, `AC`, `AB`, `SC`, or `DET` IDs are allocated.

## 02 — Problem and intended outcome

Every state-changing repository operation already writes a row to `audit_events` inside the same `BEGIN IMMEDIATE` transaction as the mutation. However, three gaps remain:

1. No remote HTTP route serves `GET /api/v1/audit-events`. The current [`internal/controller/httpapi/api.go`](../../internal/controller/httpapi/api.go) serves only `/auth/*` and `/me*`, and `serve.Run` disables `/api/v1` with `403` when `--totp-key-file` and `--public-origin` are absent.
2. [`ListAuditEvents`](../../internal/controller/store/sqlite/repo_grants_netmap.go) filters only by a single nullable `networkID`, uses an unauthenticated `encodeTimeIDCursor` from [`helpers.go`](../../internal/controller/store/sqlite/helpers.go) that is not bound to the caller or filters, exposes raw `metadata_json`, and has no export mode.
3. [`PruneAuditEvents`](../../internal/controller/store/sqlite/repo_grants_netmap.go) exists in the repository, but [`maintainedPublisher.pass`](../../internal/controller/serve/maintenance.go) never invokes it. It also inserts an `audit.prune` event even when zero rows were deleted, without recording the deleted count or cutoff.

Intended outcome once implemented:

- Authorized callers query and export audit events through `GET /api/v1/audit-events` with filters for network, actor, action, target, and time range.
- Role and network scope are enforced in SQL before sorting, paging, and field projection.
- Cursors are authenticated and bound to the caller, route, filters, sort order, and effective network scope.
- Streaming export follows one bounded format (`OD-P3-10-1`) with hard row, byte, concurrency, and time limits.
- Maintenance prunes events strictly older than `1 year` (`initial value`, `Q-10`) in batches of at most `1000` rows (`initial value`, `ADR-141`), writing an `audit.prune` row in each batch's transaction.
- Every state-changing administrative action maps to a documented audit action, and an automated checklist binds Phase 3 exit criteria (`AC-13`..`AC-18`) to passing evidence.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| Included | `GET /api/v1/audit-events` query contract, filters, RBAC visibility rules (global, deleted network, multi-network users), field projection and metadata redaction, authenticated keyset paging without totals, index additions, streaming export format and limits (`ADR-125`), bounded 1-year retention pruning in `maintainedPublisher`, complete table of current audit actions, proof requirements that no state-changing admin action lacks an event, Phase 3 exit evidence checklist, and test plan. |
| Excluded | Console UI audit viewer screens (`P4-02`, `P4-03`); scoped API token access to audit (`P4-01`, `SG-15`); Prometheus metrics exporter and alert rules (`P4-08`, `ADR-124`, `ADR-130`); external SIEM forwarding or remote log shipping (controller has no outbound notifier, `ADR-130`); backup and restore implementation (`P5-03`, `ADR-159`..`ADR-161`); tamper-evident external audit chain / Merkle log (not required by `ADR-161`); OIDC provider audit fields (`P3-03`, optional under `Q-05`). |
| Out of baseline scope | L2 bridging, mobile apps, SaaS log backends, Kubernetes operators, copied VPN code ([01-PRODUCT-SCOPE](../../docs/PLAN/01-PRODUCT-SCOPE.md)). |
| Prerequisites | `P3-01` and `P3-02` (implemented in controller, migrations 9 and 10), `P3-04` closed route registry and authorized repository helpers, `P3-05`..`P3-09` for Phase 3 exit acceptance. `P3-03` optional under `Q-05`. |

## 04 — Actors, ownership and permissions

Authorization follows the accepted [permission table](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md#permission-table-accepted-adr-026) (`ADR-026`) and enforcement rules (`ADR-198`). UI hiding is never authorization.

| Actor | `audit:read` scope | Sees `network_id IS NULL` (global) | Sees deleted-network events (`ADR-087`) | Sees events about a user in several networks |
|---|---|---|---|---|
| `owner` | Installation-global | Yes (`system.bootstrap`, `relay.*`, `relay_key.*`, `user.*`, `totp.*`, `session.*`, owner `role.grant`/`role.revoke`, `audit.prune`) | Yes (retained until 1-year prune) | Yes |
| `network-admin` | Bound live network(s) only | No (`403` on `?scope=global`; omitted when `networkId` is absent) | No (`404` on `?networkId=<deleted>`) | Only rows whose `audit_events.network_id` is one of their `audit:read` networks (`role.grant`/`role.revoke` for that network). Never sees `user.*`, `totp.*`, `session.*`, or other networks' bindings (`OD-P3-10-4`). |
| `network-auditor` | Bound live network(s) only | No (`403` on `?scope=global`; omitted when `networkId` is absent) | No (`404` on `?networkId=<deleted>`) | Same as `network-admin` |
| `member` | None | No (`403`) | No (`403`) | No (`403`) |
| Signed-in user with no bindings | None | No (`403`) | No (`403`) | No (`403`) |
| Host root CLI (`zedhub-controller admin`) | Direct SQLite (`ADR-070`, `ADR-075`) | Not an HTTP principal; no `admin audit` query subcommand exists today | N/A | N/A |
| Node, relay, pre-auth key, incomplete login, unauthenticated caller | None | No (`401` on HTTP) | No (`401`) | No (`401`) |

**Multi-role union:** A user who is `network-admin` in A and `member` in B has `audit:read` on `{A}` only. A user who is `network-admin` in A and `network-auditor` in B has `audit:read` on `{A, B}`. A user who holds `owner` globally plus any network role has global `audit:read`.

**Deleted-network rule:** `role_bindings.network_id` references `networks(network_id) ON DELETE RESTRICT` ([`00009_accounts.sql`](../../internal/controller/store/sqlite/migrations/00009_accounts.sql)). No non-owner can hold a binding to a deleted network. Because [`00003_audit_events_retain_deleted_network.sql`](../../internal/controller/store/sqlite/migrations/00003_audit_events_retain_deleted_network.sql) removed the foreign key from `audit_events.network_id`, deleted-network rows survive with their original `network_id` (`ADR-087`). Only `owner` can query them.

**No mutation routes:** `audit_events` is append-only through ordinary API and repository operations. There is no `POST`, `PUT`, `PATCH`, or `DELETE` on `/api/v1/audit-events`.

## 05 — User flows and state transitions

| Initiating actor | Prior state | Authorization | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| `owner` | Live TOTP session | Global `audit:read` | `GET /api/v1/audit-events` | Read-only (no change) | `200`, JSON page with global, live-network, and deleted-network rows |
| `owner` | Live TOTP session | Global `audit:read` | `GET /api/v1/audit-events?networkId=<deleted>` | Read-only | `200`, JSON page with retained events for that deleted network (`ADR-087`) |
| `owner` | Live TOTP session | Global `audit:read` | `GET /api/v1/audit-events?scope=global` | Read-only | `200`, JSON page where `network_id IS NULL` |
| `network-admin` / `network-auditor` of A | Live session (TOTP if admin) | `audit:read` on `{A}` | `GET /api/v1/audit-events` (no `networkId`) | Read-only | `200`, JSON page restricted to `network_id IN (A)` |
| `network-admin` / `network-auditor` of A | Live session | `audit:read` on `{A}` | `GET /api/v1/audit-events?networkId=B` (or deleted) | Read-only | `404` `urn:zedhub:problem:not-found` (`ADR-198(1)`) |
| `network-admin` / `network-auditor` of A | Live session | `audit:read` on `{A}` | `GET /api/v1/audit-events?scope=global` | Read-only | `403` `urn:zedhub:problem:forbidden` |
| `member` or roleless user | Live session | No `audit:read` | `GET /api/v1/audit-events` (any filters) | Read-only | `403` `urn:zedhub:problem:forbidden` before inspecting filters or DB rows |
| Any `audit:read` caller | Valid session | Authorized filters | `GET /api/v1/audit-events?...&cursor=<old>` after filter or role change | Read-only | `400` `urn:zedhub:problem:bad-request` (cursor HMAC/binding mismatch) |
| Any `audit:read` caller | Valid session | Authorized filters | `GET /api/v1/audit-events?format=ndjson&...` | Read-only | `200`, `application/x-ndjson; charset=utf-8` stream within section 07 limits |
| Controller `maintainedPublisher` | Audit rows with `occurred_at < now - 365d` | Internal process | Periodic prune tick | Up to `1000` old rows deleted + 1 `audit.prune` row inserted atomically (`OD-P3-10-5`) | Sanitized `maintenance` operational log only on failure or recovery (`ADR-153`) |
| Controller `maintainedPublisher` | `audit.prune` insert fails or `store.ErrBusy` | Internal process | Prune fault | Zero rows deleted (rolled back) | `maintenance` error logged; controller keeps serving (`ADR-153`) |

No denied audit read or export writes an audit event or advances `last_seen_at` on a denied session (`P3-04` section 15.1, `ADR-196`).

## 06 — Functional requirements

| Requirement | P3-10 obligation | Observable result | Planned test |
|---|---|---|---|
| [FR-10](../../docs/PLAN/02-REQUIREMENTS.md) | Persist audit events with no private keys or plaintext secrets. | Rows survive restart; scans find zero sentinel secrets. | `TestAB21_AuditAPI_NoSecretsInQueryOrExport` |
| [FR-22](../../docs/PLAN/02-REQUIREMENTS.md) | Fail closed on missing auth, missing `audit:read`, invalid cursor, unknown filter, or storage error. | Never returns unfiltered rows on any error path. | `TestAB15_AuditAPI_FailClosedOnScopeAndFilterErrors` |
| [FR-28](../../docs/PLAN/02-REQUIREMENTS.md) | Enforce `audit:read` scope in SQL before sorting, paging, and field projection. | Zero foreign, global, or deleted-network rows leak to scoped callers. | `TestAB15_AuditAPI_ScopeMatrix` |
| [FR-36](../../docs/PLAN/02-REQUIREMENTS.md) | Every state-changing admin action commits an audit event atomically; authorized admins query audit through REST. | Action table covers every mutating repository method; fault matrix rolls back zero partial state. | `TestAuditCatalog_AllMutationsCovered`, `TestSQLite_AuditFaultMatrixAfterReopen` |
| [FR-37](../../docs/PLAN/02-REQUIREMENTS.md) | Expose `GET /api/v1/audit-events` with documented JSON, RFC 9457 errors, and `Cache-Control: no-store`. | Matches [Management API](../../docs/API/01-MANAGEMENT-API.md) and [API Standards](../../docs/API/00-API-STANDARDS.md). | `TestAuditAPI_ContractAndHeaders` |
| [FR-38](../../docs/PLAN/02-REQUIREMENTS.md) | Console will consume the same REST route with cookie sessions and no shortcut. | No console-only endpoint or bypass exists. | Verified by closed route registry (`P3-04`) |

No existing functional requirement is weakened.

## 07 — Quality targets and measurement

All numeric limits below are **`initial value`** unless explicitly cited otherwise. No audit query or export latency has been measured on this repository.

| Surface | Limit | Label | Behavior at or above limit |
|---|---|---|---|
| Request target URL | `4 KiB` (`4096` bytes) | `initial value` | Reject `400` before parsing query parameters (`P3-04` section 07) |
| Query parameter count | `16` pairs max, no duplicate keys | `initial value` | Reject `400` |
| Request deadline (JSON page) | `10 s` (reads, DB snapshot, write) | `initial value` | Cancel context and fail `503` / reset (`P3-04` section 07) |
| Page `limit` | Default `50`, max `200` | `initial value` | Match `store.DefaultPageLimit` / `store.MaxPageLimit` ([`types.go`](../../internal/controller/store/types.go)); reject `<= 0` or non-integer with `400`; cap `> 200` at `200` (per `P3-04`) |
| Encoded `cursor` length | `1024` bytes | `initial value` | Reject `400` before base64url decode (`P3-04` section 07) |
| JSON page body cap | `1 MiB` | `initial value` | Shorten page only at a complete row and issue `nextCursor` (`P3-04` section 07) |
| Stored `metadata_json` per event | `1 KiB` (`1024` bytes) | `initial value` | Reject before commit in write path (`P3-04` section 07) |
| Effective `audit:read` network IDs in `IN (...)` | `256` networks | `initial value` | Matches `P3-04` max bindings per user; fail closed `500`/`503` if exceeded |
| Export max rows (`format=ndjson`) | `50000` rows | `initial value` | Stop after `50000` rows; emit HTTP/2 trailers `X-Zedhub-Truncated: true` and `X-Zedhub-Next-Cursor` |
| Export max bytes (`format=ndjson`) | `16 MiB` | `initial value` | Stop at a complete line boundary; set truncation trailers |
| Export max wall-clock time | `30 s` | `initial value` | Cancel read loop and set truncation trailer if possible; otherwise reset stream |
| Export default / max time range | Default last `31 days`; max `366 days` | `initial value` | Reject `to - from > 366 days` or `to <= from` with `400` |
| Export batch size per SQL read | `200` rows | `initial value` | Short read snapshots; avoids pinning WAL for `30 s` |
| Concurrent exports | `2` per controller, `1` per user | `initial value` | Reject excess with `429` + `Retry-After` (no queuing, `AB-05`) |
| Audit read rate limit (proposed, `PG-25`) | `120` reads/min per user (shared with `P3-04` read bucket); `6` exports/min per user | `initial value` | Return `429` + `Retry-After` |
| Audit retention window | `1 year` (`365 * 24 * 60 * 60` s) | `initial value` | `Q-10` answered 2026-12-02 |
| Audit prune batch size | `1000` rows per short transaction | `initial value` | `ADR-141`, `store.MaxMaintenanceBatchRows` |
| Audit prune cadence (`OD-P3-10-5`) | Every `1 h` (up to `10` batches = `10000` rows/tick) | `initial value` | Keeps backlog bounded without blocking writers; retries on `1 s`..`30 s` backoff (`ADR-153`) |

**Measurement method:** Run against an isolated SQLite WAL database with `Q-02` scale (`5` networks, `50` nodes per network) seeded with synthetic `100000` audit rows across `365` days. Record `EXPLAIN QUERY PLAN` for every filter combination, p50/p95/p99 latency, rows scanned, SQLite writer wait during concurrent `audit.prune`, heap allocation, and RSS against the `ADR-126` `256 MiB` controller `target`. Record hardware, OS, Go version, and failures.

## 08 — Architecture and trust boundaries

```text
Browser / HTTP client
  |  TLS 1.3 / HTTP/2 (direct or Cloudflare Tunnel; ADR-021, ADR-034)
  v
httpapi closed route registry (P3-04)
  - Auth session + active principal + TOTP check (P3-02, ADR-195, ADR-196)
  - Strict query parameter parser & length/count bounds (AB-04)
  - Rate limit (read vs export bucket; AB-05)
  - Compute authorized scope inside single read snapshot (withReadTx)
  - Authenticate and verify bound cursor (HMAC-SHA-256, process key)
  v
store.Repository -> store/sqlite (parameterized SQL only)
  - QueryAuditEvents(ctx, QueryAuditParams)  [read-only WAL snapshot]
  - PruneAuditEvents(ctx, PruneAuditParams)  [BEGIN IMMEDIATE, <= 1000 rows + audit.prune]
  v
projectAuditEvent(row, callerScope)
  - Closed per-action typed metadata allowlist (OD-P3-10-3)
  - Drops unknown keys; omits raw metadata_json
  v
JSON page response OR NDJSON stream (Cache-Control: no-store, nosniff)
```

Trust boundaries:

- **Controller authority:** Under `ADR-003` and `AB-24`, the controller is trusted to record and serve audit events. Until optional network lock (`ADR-019`, Proposed) is approved and enabled, a compromised controller host can alter its own database.
- **Cloudflare Tunnel (`ADR-021`, `ADR-034`):** In the reference deployment, Cloudflare terminates TLS and can read audit query responses and exports in transit. `ADR-147` defers origin mTLS (`SG-17`) to Phase 5.
- **No user traffic or private keys:** `audit_events` never stores packet payloads, node private keys, passwords, pre-auth keys, session tokens, CSRF tokens, recovery codes, or TOTP secrets (`Hard rules 1–2`, `AB-21`).

## 09 — Control protocol contract

Not applicable. Agents and relays do not read or export `audit_events`. Control-protocol mutations that write audit rows (`node.enroll` in [`internal/controller/challenge/handler.go`](../../internal/controller/challenge/handler.go) and `node.disco_key.set` in [`internal/controller/netmap/disco.go`](../../internal/controller/netmap/disco.go)) remain unchanged on gRPC `ControlService.Connect`. `buf lint` and `buf breaking` are unaffected.

## 10 — Data plane and WireGuard

Not applicable. Querying, exporting, and pruning audit events do not configure WireGuard interfaces, `AllowedIPs`, or `inet zedhub_filter` rules.

## 11 — Agent and local host integration

Not applicable to `zedhubd` or the member CLI `zedhub`. On the controller host, `zedhub-controller admin` continues to run as Linux effective UID `0` (`ADR-075`), writing its audit events directly to SQLite in the same immediate transaction as each mutation (`ADR-070`). No remote route invokes a host CLI command.

## 12 — NAT traversal, roaming and path selection

Not applicable. Audit queries and exports interact with neither STUN, disco, port mappings, candidates, nor path selection.

## 13 — Relay behavior and resource limits

Not applicable to `zedhub-relay`. Relays hold no database handle and no audit store. Controller-side relay mutations (`relay.*`, `relay_key.*`, `relay_token.revoke`) are already audited in SQLite and appear in section 16.4.

## 14 — Keys, enrollment and lifecycle

- **Cursor MAC key:** A 32-byte CSPRNG key generated in memory at controller start, used solely to authenticate `GET /api/v1/audit-events` cursors (`HMAC-SHA-256`). Never persisted, never logged, and never shared with `pepper.key` (`ADR-076`), `totp.key` (`ADR-195`), or relay signing keys (`P2-04`). A controller restart invalidates in-flight cursors; clients restart paging from page 1.
- **No secret fields:** Audit records store public identifiers, state names, fixed reason words, and booleans only. `node.enroll` records `actor="agent:machine-key"` and `metadata_json="{}"` without the pre-auth key or private key.
- **Pre-auth key metadata:** `preauth_key.create` stores `reusable` and `expiresAt` only; never salt, lookup tag, verifier, pepper, or raw token.

## 15 — Identity, admin authorization and network ACL

### 15.1 Evaluation order on `GET /api/v1/audit-events`

1. Authenticate `__Host-zedhub_session`, verify active account, enforce TOTP requirement for `owner` and `network-admin` (`ADR-195`, `ADR-196`). Failure returns `401` (`urn:zedhub:problem:unauthenticated`).
2. Check read/export rate limit and concurrency slot (`429` + `Retry-After` on exhaustion).
3. Load fresh `Principal` and bindings inside `withReadTx` (same snapshot as query). Collect `allowedNetworks` = distinct live `network_id` values where caller holds `owner`, `network-admin`, or `network-auditor`. If `allowedNetworks` is empty and caller is not `owner`, return `403` before reading any filter parameter or row (`ADR-198(1)`).
4. Strictly parse query parameters (section 17.1). Reject unknown, duplicate, malformed, or over-limit parameters with `400`.
5. Resolve scope filter:
   - `scope=global`: if not `owner`, return `403`. Otherwise filter `network_id IS NULL`.
   - `networkId=<uuid>`:
     - If `owner`: filter `network_id = <uuid>` (works for live **and** deleted networks, `ADR-087`).
     - Else if `<uuid>` is in `allowedNetworks`: filter `network_id = <uuid>`.
     - Else: return `404` `urn:zedhub:problem:not-found` (same response for missing, foreign, and deleted networks — never leaks existence).
   - Both `scope=global` and `networkId` present: return `400`.
   - Neither present:
     - If `owner`: no `network_id` predicate (sees global + all live + all deleted networks).
     - Else: filter `network_id IN (<allowedNetworks>)` (never returns `NULL` or deleted-network rows).
6. If `cursor` is present, verify cursor length, base64url syntax, version byte, HMAC tag in constant time, caller `user_id`, route constant, normalized filter digest, and digest of effective `allowedNetworks` (or `"global-owner"` for owner). Any mismatch returns `400`.
7. Execute parameterized SQL with `(occurred_at, event_id)` keyset predicate, `ORDER BY`, and `LIMIT limit + 1`.
8. Apply closed per-action field projection and metadata allowlist (section 17.2).

### 15.2 Non-disclosure rules

- Never return `403` for a foreign or deleted `networkId` when the caller has `audit:read` on another network; always return the identical `404` body (`ADR-198(1)`).
- Never return a `total` count or unfiltered `nextCursor`.
- Filtering by `actor=user:<other>` or `targetId=<other>` for a scoped caller returns `200` with empty `items` if no matching rows exist in their `allowedNetworks` — it never probes global rows or other networks to distinguish "exists elsewhere" from "does not exist."
- `GET /api/v1/audit-events` produces no mutation and touches no ACL compiler or packet filter.

## 16 — Data model, transactions and migration

### 16.1 Existing `audit_events` schema (migration 3)

From [`00003_audit_events_retain_deleted_network.sql`](../../internal/controller/store/sqlite/migrations/00003_audit_events_retain_deleted_network.sql):

```sql
CREATE TABLE audit_events (
    event_id BLOB PRIMARY KEY CHECK (length(event_id)=16),
    network_id BLOB NULL CHECK (network_id IS NULL OR length(network_id)=16),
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
```

Migrations 1 through 10 are currently registered in [`internal/controller/store/sqlite/migrations.go`](../../internal/controller/store/sqlite/migrations.go) (including `users` and `role_bindings` in `00009_accounts.sql` and `sessions` in `00010_sessions.sql`).

### 16.2 Proposed indexes and query cost

Existing indexes cover only unfiltered time scans and single-`network_id` time scans. Add the next ordered embedded migration (after the last prerequisite migration; e.g., after `P3-04`'s migration):

```sql
-- +goose Up
-- P3-10: secondary indexes for audit API filter paths (no table rewrite, append-only rows untouched).
CREATE INDEX audit_events_network_action_time
    ON audit_events(network_id, action, occurred_at, event_id);
CREATE INDEX audit_events_action_time
    ON audit_events(action, occurred_at, event_id);
CREATE INDEX audit_events_actor_time
    ON audit_events(actor, occurred_at, event_id);
CREATE INDEX audit_events_target_time
    ON audit_events(target_type, target_id, occurred_at, event_id)
    WHERE target_id IS NOT NULL;
```

Query cost notes (targets to verify with `EXPLAIN QUERY PLAN`, not measured numbers):

| Filter shape | Index used | Bounded work |
|---|---|---|
| Owner, no filter or time range only | `audit_events_time` | Seek `(occurred_at, event_id)`, read `limit + 1` rows |
| Owner `scope=global` | `audit_events_network_time` (`network_id IS NULL`) | SQLite indexes NULLs together; seek directly, read `limit + 1` |
| Single `networkId` + optional time range | `audit_events_network_time` | Seek `(network_id, occurred_at, event_id)`, read `limit + 1` |
| Single `networkId` + `action` | `audit_events_network_action_time` | Seek exact composite prefix, read `limit + 1` |
| Owner + `action` | `audit_events_action_time` | Seek exact prefix, read `limit + 1` |
| Owner + `actor` | `audit_events_actor_time` | Seek exact prefix, read `limit + 1` |
| Owner + `targetType` + `targetId` | `audit_events_target_time` | Partial index seek, read `limit + 1` |
| Scoped caller with multiple `network_id IN (...)` | `audit_events_network_time` (per bound network, capped at `256`) or `audit_events_time` | Worst case bounded by `maxAuditScanRows` (`50000`, `initial value`) + `10 s` deadline |

Trade-off: four additional B-tree indexes add write amplification on every state-changing transaction and extra disk bytes across 1 year of rows. At `Q-02` scale (`5` networks, `50` nodes/network), measure insert latency and DB file size during implementation before finalizing. Do not add a `COUNT(*)` query.

### 16.3 Bounded retention pruning (`Q-10`, `ADR-141`, `OD-P3-10-5`)

- Retention window: `AuditRetentionSeconds = 365 * 24 * 60 * 60` (`1 year`, `initial value`, `Q-10`).
- Current defect in [`repo_grants_netmap.go`](../../internal/controller/store/sqlite/repo_grants_netmap.go):
  1. `maintainedPublisher.pass` in [`maintenance.go`](../../internal/controller/serve/maintenance.go) never calls `PruneAuditEvents`.
  2. `pruneAuditEventsBatch` inserts `params.Audit` even when `deleted == 0`.
  3. `pruneAuditEventsBatch` does not populate `deletedCount` or `cutoffAt` in `MetadataJSON`.
- Required change:
  - Wire `PruneAuditEvents` into `maintainedPublisher.pass` on a `1 h` interval (`initial value`, separate from the `1 s` outbox poll cadence) with at most `10` batches per tick (`1000` rows per batch, `ADR-141`, `store.MaxMaintenanceBatchRows`).
  - Use the injected UTC clock: `cutoffUnix = nowUnix - AuditRetentionSeconds`.
  - Inside `pruneAuditEventsBatch`: delete up to `limit` rows where `occurred_at < cutoffUnix` ordered by `occurred_at ASC, event_id ASC`. If `deleted == 0`, return `0, nil` without inserting an `audit.prune` row (`OD-P3-10-5`). If `deleted > 0`, insert one `audit.prune` event in the same transaction with `actor = "system:retention"`, `target_type = "audit_events"`, `target_id = NULL`, `network_id = NULL`, `outcome = "success"`, `metadata_json = {"deletedCount": <n>, "cutoffAt": "<RFC3339>"}`, `occurred_at = nowUnix`.
  - A failure rolls back both the deletes and the `audit.prune` insert. `maintainedPublisher` logs `maintenance` failure and retries on `1 s`..`30 s` backoff without stopping the controller (`ADR-153`).

### 16.4 Complete catalog of audit actions currently in code

Verified directly against [`store/types.go`](../../internal/controller/store/types.go), [`store/relays.go`](../../internal/controller/store/relays.go), [`store/accounts.go`](../../internal/controller/store/accounts.go), [`admin/admin.go`](../../internal/controller/admin/admin.go), [`admin/admin_p105.go`](../../internal/controller/admin/admin_p105.go), [`admin/admin_grants.go`](../../internal/controller/admin/admin_grants.go), [`admin/admin_relay.go`](../../internal/controller/admin/admin_relay.go), [`admin/admin_relaykey.go`](../../internal/controller/admin/admin_relaykey.go), [`admin/admin_user.go`](../../internal/controller/admin/admin_user.go), [`auth/service.go`](../../internal/controller/auth/service.go), [`challenge/handler.go`](../../internal/controller/challenge/handler.go), [`netmap/disco.go`](../../internal/controller/netmap/disco.go), and `internal/controller/store/sqlite/repo_*.go`.

| Action string | Constant in `store`? | Repository method | Current caller actor | `target_type` / `target_id` | `network_id` scope | Current `metadata_json` keys |
|---|---|---|---|---|---|---|
| `system.bootstrap` | `AuditActionSystemBootstrap` | `BootstrapInstallation` | `host command: admin bootstrap` | `installation` / `instID` | `NULL` (global) | `{}` |
| `network.create` | `AuditActionNetworkCreate` | `CreateNetwork` | `host command: admin network create` | `network` / `netID` | `netID` | `ipv4Prefix`, `ipv6UlaPrefix`, `nodeKeyLifetimeS` |
| `network.update` | `AuditActionNetworkUpdate` | `UpdateNetwork` | `host command: admin network update` | `network` / `netID` | `netID` | `ipv4Prefix`, `nodeKeyLifetimeS` |
| `network.delete` | `AuditActionNetworkDelete` | `DeleteNetwork` | `host command: admin network delete` | `network` / `netID` | `netID` (kept post-delete, `ADR-087`) | `{}` |
| `preauth_key.create` | No (literal; test uses `preauthkey.create`) | `CreatePreAuthCredential` | `host command: admin preauth-key create` | `preauth_credential` / `credID` | `netID` | `reusable`, `expiresAt` |
| `preauth_key.revoke` | No (literal; test uses `preauthkey.revoke`) | `RevokePreAuthCredential` | `host command: admin preauth-key revoke` | `preauth_credential` / `credID` | `netID` | `{}` |
| `node.enroll` | No (literal) | `EnrollNode` | `agent:machine-key` | `node` / `nodeID` (set in repo) | `netID` | `{}` |
| `node.rename` | No (literal) | `RenameNode` | `host command: admin node rename` | `node` / `nodeID` | `netID` | `name` |
| `node.endpoint.set` | No (literal) | `SetNodeEndpoint` | `host command: admin node set-endpoint` | `node` / `nodeID` | `netID` | `endpointSet` (`true`) |
| `node.endpoint.clear` | No (literal) | `SetNodeEndpoint` | `host command: admin node set-endpoint` | `node` / `nodeID` | `netID` | `endpointSet` (`false`) |
| `node.disco_key.set` | No (literal) | `SetNodeDiscoKey` | `agent:machine-key` | `node` / `nodeID` | `netID` | `{}` |
| `node.disable` | No (literal) | `TransitionNodeState` | `host command: admin node disable` | `node` / `nodeID` | `netID` | `toState` (`"disabled"`) |
| `node.enable` | No (literal) | `TransitionNodeState` | `host command: admin node enable` | `node` / `nodeID` | `netID` | `toState` (`"active"`) |
| `node.remove` | No (literal) | `TransitionNodeState` | `host command: admin node remove` | `node` / `nodeID` | `netID` | `toState` (`"removed"`) |
| `grant.create` | No (literal) | `CreateEchoGrant` | `host command: admin grant create` | `echo_grant` / `grantID` | `netID` | `sourceNodeId`, `destNodeId` |
| `grant.revoke` | No (literal; test uses `grant.delete`) | `DeleteEchoGrant` | `host command: admin grant revoke` | `echo_grant` / `NULL` (gap) | `netID` | `sourceNodeId`, `destNodeId` |
| `relay.add` | `AuditActionRelayAdd` | `AddRelay` | `host command: admin relay add` | `relay` / `relayID` | `NULL` (global) | `name`, `hostname`, `tlsServerName`, `tcpPort`, `udpStunPort` |
| `relay.update` | `AuditActionRelayUpdate` | `UpdateRelay` | `host command: admin relay update` | `relay` / `relayID` | `NULL` (global) | `name`, `hostname`, `tlsServerName`, `tcpPort`, `udpStunPort` |
| `relay.enable` | `AuditActionRelayEnable` | `EnableRelay` | `host command: admin relay enable` | `relay` / `relayID` | `NULL` (global) | `name` |
| `relay.disable` | `AuditActionRelayDisable` | `DisableRelay` | `host command: admin relay disable` | `relay` / `relayID` | `NULL` (global) | `name` |
| `relay.remove` | `AuditActionRelayRemove` | `RemoveRelay` | `host command: admin relay remove` | `relay` / `relayID` | `NULL` (global) | `name` |
| `relay_key.generate` | `AuditActionRelayKeyGenerate` | `GenerateRelaySigningKey` | `host command: admin relay-key generate` | `relay_signing_key` / `NULL` (8-byte ID) | `NULL` (global) | `keyId` (16-char hex) |
| `relay_key.rotate` | `AuditActionRelayKeyRotate` | `RotateRelaySigningKey` | `host command: admin relay-key rotate` | `relay_signing_key` / `NULL` | `NULL` (global) | `keyId`, `previousKeyId`, `activateAt`, `verifyUntil` |
| `relay_key.retire` | `AuditActionRelayKeyRetire` | `RetireAndReplaceRelaySigningKey` | `host command: admin relay-key retire` | `relay_signing_key` / `NULL` | `NULL` (global) | `keyId`, `reason`; plus `forceNoSigning` or `replacementKeyId` |
| `relay_token.revoke` | `AuditActionRelayTokenRevoke` | `RevokeRelayTokensForNode` | `host command: admin relay-revoke add` | `relay_revocation` / `rev.RevocationID` (set in repo) | `node.network_id` | `nodeId`, `reason` |
| `user.create` | `AuditActionUserCreate` | `CreateUser` | `host command: admin user create-owner` / `create` | `user` / `userID` | `NULL` (global) | `userId` |
| `user.update` | `AuditActionUserUpdate` | `UpdateUser` | None yet (`P3-04` REST) | `user` / `userID` | `NULL` (global) | Caller-supplied |
| `user.disable` | `AuditActionUserDisable` | `SetUserState` | `host command: admin user disable` | `user` / `userID` | `NULL` (global) | `userId`, `toState` (`"disabled"`) |
| `user.enable` | `AuditActionUserEnable` | `SetUserState` | `host command: admin user enable` | `user` / `userID` | `NULL` (global) | `userId`, `toState` (`"active"`) |
| `user.delete` | `AuditActionUserDelete` | `SetUserState` (`deleteUserTx`) | `host command: admin user delete` | `user` / `userID` | `NULL` (global) | `userId`, `toState` (`"deleted"`) (gap: omits per-binding `role.revoke`) |
| `user.password_change` | `AuditActionUserPasswordChange` | `SetPassword` | `user:<UUID>` (`auth.Actor`) | `user` / `userID` | `NULL` (global) | `{}` |
| `user.password_reset` | `AuditActionUserPasswordReset` | `SetPassword` | `host command: admin user reset-password` | `user` / `userID` | `NULL` (global) | `userId` |
| `user.unlock` | `AuditActionUserUnlock` | `ClearLoginThrottle` | `host command: admin user unlock` | `user` / `userID` | `NULL` (global) | `userId` |
| `role.grant` | `AuditActionRoleGrant` | `CreateUser`, `GrantRole` | Same as caller (`host command:` or `user:<UUID>`) | `user` in `CreateUser` (gap: not `role_binding`); `userID` | `g.NetworkID` (or `NULL` for `owner`) | `role` (gap: omits `bindingId`) |
| `role.revoke` | `AuditActionRoleRevoke` | `RevokeRole` | None yet (`P3-04` REST) | Caller-supplied / `b.UserID` if nil | `b.NetworkID` (or `NULL` for `owner`) | Caller-supplied |
| `totp.enroll_start` | `AuditActionTOTPEnrollStart` | `StartTOTP` | `user:<UUID>` | `user` / `userID` | `NULL` (global) | `{}` |
| `totp.enroll` | `AuditActionTOTPEnroll` | `ConfirmTOTP` | `user:<UUID>` | `user` / `userID` | `NULL` (global) | `{}` |
| `totp.reset` | `AuditActionTOTPReset` | `ResetTOTP` | `host command: admin user reset-totp` | `user` / `userID` | `NULL` (global) | `userId` |
| `totp.recovery_codes_rotate` | `AuditActionRecoveryCodesRotate` | `RotateRecoveryCodes` | `user:<UUID>` | `user` / `userID` | `NULL` (global) | `{}` |
| `session.create` | `AuditActionSessionCreate` | `CreateSession`, `ConfirmTOTP` | `user:<UUID>` | `user` / `userID` | `NULL` (global) | `method` (`password`, `totp`, or `recovery_code`) |
| `session.logout` | `AuditActionSessionLogout` | `RevokeSession` | `user:<UUID>` | `session` / `sessionID` | `NULL` (global) | `{}` |
| `session.revoke` | `AuditActionSessionRevoke` | `RevokeUserSessions` | `host command: admin user revoke-sessions` | `user` / `userID` | `NULL` (global) | `userId` (gap: omits count) |
| `audit.prune` | No (literal) | `PruneAuditEvents` | None in production yet (tests only) | `audit_events` or `audit` | `NULL` (global) | Caller-supplied (gap: omits `deletedCount`, `cutoffAt`) |

### 16.5 Proof that no state-changing administrative action lacks an audit event

**Static + runtime proof requirements (`Hard rule 8`, `AC-18`):**

1. **Repository boundary check:** Every mutating method on `store.Repository` and `store.AccountRepository` requires a `store.AuditInput` parameter and calls `insertAuditEvent` inside the same `withWriteTx` block before commit. Non-administrative internal bookkeeping methods excluded by design (documented explicitly):
   - `NextHistoryEpoch` (startup counter increment, `ADR-114`; logged as `history_epoch` operational event).
   - `RecordLoginFailure` (excluded by `ADR-196` so outside guesses cannot fill the audit table; operational log only).
   - `TouchSession` (idle-expiry update at most once per minute, `ADR-196`).
   - `PruneOutbox`, `PruneExpiredRetryBindings`, `PruneRemovedNodes`, `PruneExpiredRelayRevocations`, `PruneSessions` (non-audit retention cleanup; `PruneAuditEvents` **does** write `audit.prune`).
2. **Found gaps to close before `P3-10` exits:**
   - `deleteUserTx` in [`repo_accounts.go`](../../internal/controller/store/sqlite/repo_accounts.go) deletes all `role_bindings` rows without writing per-binding `role.revoke` events.
   - `SetUserState` returns `nil` on a same-state no-op (acceptable; no state changed).
   - `DeleteEchoGrant` does not record `grantID` in `target_id`.
   - `CreateUser` emits `role.grant` with `target_type="user"` instead of `"role_binding"` and without `bindingId`.
   - `RevokeUserSessions` does not include revoked session count in metadata.
   - `InsertPendingRelaySigningKey` and `RetireRelaySigningKey` remain on `store.Repository` alongside `GenerateRelaySigningKey`, `RotateRelaySigningKey`, and `RetireAndReplaceRelaySigningKey`; both call `insertAuditEvent`, though no CLI uses the legacy pair.
   - `P3-04`..`P3-09` future mutations (policy publish, node approve/expire/tag, DNS config, split DNS) must extend this table and the fault matrix when implemented.
3. **Automated completeness test (`TestAuditCatalog_AllMutationsCovered`):**
   - Reflect over the `store.Repository` interface and compare every method against an explicit allowlist categorizing it as `read`, `internal_non_admin`, or `audited_mutation`. Any new unclassified method fails the test.
   - Cross-check the `httpapi` closed route registry (`P3-04`): every `POST`/`PUT`/`PATCH`/`DELETE` management route (excluding `/auth/login`, `/auth/totp`, `/auth/enroll`, `/policy/validate`, and `/me` exemptions documented in `ADR-196`/`ADR-197`) must declare a canonical audit action constant.
   - Run `TestSQLite_AuditFaultMatrixAfterReopen` extended with every `P3-01`..`P3-09` mutation: inject `audit_insert` and `commit` faults, reopen the DB, and assert zero change to domain tables, `policy_revision`, `netmap_outbox`, and `audit_events`.

## 17 — REST API, CLI and console

### 17.1 `GET /api/v1/audit-events`

**Route:** `GET /api/v1/audit-events` (permission `audit:read`). Closed-registry entry from [Management API](../../docs/API/01-MANAGEMENT-API.md). No request body permitted (reject non-empty body with `400`). Headers on every response: `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`.

**Query parameters (strict allowlist; duplicate or unknown keys return `400`):**

| Parameter | Type / validation | Notes |
|---|---|---|
| `networkId` | Canonical lowercase 36-char UUID (`store.ParseID`, `ADR-062`) | Optional. Cannot combine with `scope=global`. `404` if foreign or deleted for non-owner. |
| `scope` | Literal `global` | Optional. `owner` only (`403` otherwise). Filters `network_id IS NULL`. |
| `actor` | String, `1..128` printable ASCII bytes, no whitespace control chars | Optional. Exact match only (no LIKE/regex/wildcard). Examples: `user:<UUID>`, `agent:machine-key`, `system:retention`, `host command: admin network create`. |
| `action` | Canonical action name from section 16.4 allowlist (`1..64` bytes) | Optional. Reject unknown action values with `400` so the allowlist prevents probing. |
| `targetType` | Known `target_type` enum (`installation`, `network`, `preauth_credential`, `node`, `echo_grant`, `relay`, `relay_signing_key`, `relay_revocation`, `user`, `session`, `role_binding`, `audit_events`, plus P3-05..P3-09 types when added) | Optional (`OD-P3-10-7`). |
| `targetId` | Canonical lowercase 36-char UUID (`store.ParseID`) | Optional (`OD-P3-10-7`). Exact match on `target_id` BLOB. |
| `from` | RFC 3339 UTC timestamp (`Z` suffix, whole seconds) | Optional. Inclusive lower bound (`occurred_at >= from`). |
| `to` | RFC 3339 UTC timestamp (`Z` suffix, whole seconds) | Optional. Exclusive upper bound (`occurred_at < to`). Must satisfy `to > from` if both set. |
| `order` | `desc` (default) or `asc` | Optional (`OD-P3-10-2`). Tie-breaker is `event_id` in the same direction. |
| `limit` | Integer `1..200` (default `50`, `initial value`) | JSON-only; reject with `400` when supplied with `format=ndjson`. |
| `cursor` | Opaque authenticated base64url string, `<= 1024` bytes (`initial value`) | Bound to caller, route, filters, `order`, and effective scope digest. |
| `format` | `json` (default) or `ndjson` | Optional (`OD-P3-10-1`). `ndjson` triggers streaming export. |

### 17.2 Response fields and metadata redaction

**JSON page response (`200 OK`, `application/json`):**

```json
{
  "items": [
    {
      "eventId": "11111111-1111-4111-8111-111111111111",
      "networkId": "22222222-2222-4222-8222-222222222222",
      "actor": "user:33333333-3333-4333-8333-333333333333",
      "action": "node.disable",
      "targetType": "node",
      "targetId": "44444444-4444-4444-8444-444444444444",
      "outcome": "success",
      "metadata": { "toState": "disabled" },
      "occurredAt": "2026-12-27T06:00:00Z"
    }
  ],
  "nextCursor": "<opaque>"
}
```

Field rules:

- `eventId`: canonical lowercase UUID string.
- `networkId`: canonical UUID string, or `null` for global events (`owner` only).
- `actor`: fixed actor string (`user:<UUID>`, `agent:machine-key`, `system:retention`, or `host command: admin <subcommand>` per `ADR-075`, `ADR-198(6)`). Never a username, email, IP address, or `SUDO_USER`.
- `action`, `targetType`, `outcome`: strings from closed allowlists.
- `targetId`: canonical UUID string if `target_id` is a 16-byte BLOB, else `null`.
- `occurredAt`: RFC 3339 UTC timestamp (`Z`).
- `metadata`: JSON object projected through a **closed per-action typed allowlist** (`OD-P3-10-3`). Unknown keys and malformed JSON fail safe to `{}` (never echoed raw).
- **Explicitly hidden / never returned:** raw `metadata_json` string, usernames or display names, password hashes, TOTP secrets/nonces/steps, recovery codes, pre-auth keys/salts/tags/verifiers/pepper, session tokens/digests, CSRF tokens, cursor keys, idempotency keys, IP endpoints, raw SQL/driver text. For `node.rename`, `metadata` drops any legacy free-form `name` value in scoped views unless ratified; new writes emit changed field names only per `P3-04` section 16.3.
- **No `total` / `totalCount` field** anywhere in the response.
- `nextCursor` is omitted on the last page.

### 17.3 Export format and limits (`OD-P3-10-1`, `ADR-125`)

- Request: `GET /api/v1/audit-events?format=ndjson&...` (same query parameters, auth, scope, and redaction as JSON).
- Response: `200 OK`, `Content-Type: application/x-ndjson; charset=utf-8`, `Content-Disposition: attachment; filename="zedhub-audit-events.ndjson"`, `Trailer: X-Zedhub-Truncated, X-Zedhub-Next-Cursor`.
- Body: one compact UTF-8 JSON object per line (`\n`-terminated), identical field schema to `items[]` above. Never a CSV (avoids formula injection `=`, `+`, `-`, `@` and lossy flattening of structured metadata).
- Default range if `from`/`to` omitted: last `31 days` (`initial value`). Maximum window: `366 days` (`initial value`).
- Stops cleanly at `50000` rows, `16 MiB`, or `30 s` (`initial values`). Sets trailer `X-Zedhub-Truncated: true` and `X-Zedhub-Next-Cursor: <opaque>` when more rows remain; `X-Zedhub-Truncated: false` when complete.
- Flushes per batch (`200` rows, `initial value`) with context cancellation checks between batches so a disconnected client stops DB work immediately.
- Emits fixed operational log event `api_audit_export` (`outcome=success|failure`, `reason=complete|truncated|canceled|unavailable|rate_limited`, never filter values or IDs, `AB-21`).

### 17.4 RFC 9457 error responses

| Status | `type` suffix | Trigger |
|---|---|---|
| `400` | `bad-request` | Invalid/duplicate/unknown query param, malformed UUID or timestamp, `to <= from`, window `> 366d`, bad/mismatched/tampered cursor, non-empty request body |
| `401` | `unauthenticated` | Missing, expired, revoked, or TOTP-insufficient session |
| `403` | `forbidden` | Caller lacks `audit:read` anywhere, or non-owner requests `scope=global`; or disabled controller boundary (`remote-management-disabled`) |
| `404` | `not-found` | Non-owner requests a foreign or deleted `networkId` |
| `429` | `rate-limited` | Read/export rate limit or concurrent-export cap hit (`Retry-After` set) |
| `503` | `service-unavailable` | `store.ErrBusy`, DB unavailable, or request deadline exceeded |
| `500` | `internal-error` | Unexpected storage or integrity error (never leaks SQL, paths, or stack traces) |

### 17.5 CLI and future console

- No new `zedhub` agent CLI command.
- Host CLI `zedhub-controller admin` keeps its existing exit codes (`0`..`7`); optional host-only `admin audit` is not required by this card.
- Future Phase 4 console (`P4-02`/`P4-03`) calls `GET /api/v1/audit-events` directly for both table paging and NDJSON export download, displaying loading, empty (`items: []`), denied (`403`), not-found (`404`), truncated-export, and unavailable (`503`) states.

## 18 — Addressing, routing and DNS

Not applicable to `GET /api/v1/audit-events` or retention pruning. Audit records do not allocate addresses, approve routes, or populate DNS records. (`P3-09` DNS exit evidence is tracked in section 21.3.)

## 19 — Failures, recovery and compatibility

| Failure class | Required behavior |
|---|---|
| Controller or DB unavailable | Return `503`; no cached audit results served offline. Agents continue on last netmap within `SG-01` limits. |
| `store.ErrBusy` during query/export | No automatic retry (`ADR-069`); return `503` (or stop export stream and log `maintenance`/`api_audit_export` failure). |
| Prune failure or busy | Roll back batch atomically (neither rows deleted nor `audit.prune` inserted). `maintainedPublisher` logs `maintenance` failure and retries with `1 s`..`30 s` backoff without stopping controller (`ADR-153`). |
| Client disconnects mid-export | Request `ctx` cancels; current batch finishes or rolls back, DB handle releases, goroutine exits cleanly. |
| Role revoked mid-paging or mid-export | Next page fails cursor scope-digest check (`400`) or auth check (`401`/`403`/`404`). Export checks session/scope on every `200`-row batch or re-reads auth inside the batch query and aborts immediately on scope loss. |
| Clock skew | All `occurred_at` and retention cutoffs use controller UTC wall clock (`ADR-125`). Backward clock jumps never delete rows newer than `now - 365d`. Audit timestamps are not a total order across separate hosts (`00-LOGS-METRICS-ALERTS.md`). |
| Controller restart | In-memory cursor MAC key rotates; old cursors return `400`. Persisted audit rows remain intact. |
| Database restore (`P5-03`, `ADR-161`) | Restored DB contains audit rows up to backup time plus atomic restore audit events. Pre-restore sessions are revoked, so pre-restore cursors cannot be reused. |
| Mixed versions | Additive query parameters and `format=ndjson` preserve `/api/v1` compatibility (`ADR-128`). Historical rows written by earlier binaries remain readable through safe metadata projection. |

## 20 — Threats, abuse cases, controls and detection

| AB case | Asset / scenario | Preventive control | Detection | Negative test |
|---|---|---|---|---|
| `AB-15` | Scoped admin/auditor queries foreign network, deleted network, `scope=global`, or multi-network user's global rows | `SC-10`, `SC-12`. SQL `network_id` intersection before sort/limit; uniform `404`; owner-only global & deleted networks | `DET-07` | `TestAB15_AuditAPI_ScopeMatrix`, `TestAB15_AuditAPI_DeletedNetworkAndGlobal`, `TestAB15_AuditAPI_MultiNetworkUserIsolation`, `TestAB15_AuditAPI_CursorScopeChange` |
| `AB-14` | Unauthenticated, expired, revoked, or password-only admin session reads/exports audit | `SC-10`. Session + TOTP enforcement (`ADR-195`, `ADR-196`) | `DET-07` | `TestAB14_AuditAPI_SessionAndTOTPEnforced` |
| `AB-21` | Secrets, raw `metadata_json`, usernames, or SQL errors leak through query, export, logs, or cursors | `SC-11`, `SC-12`. Per-action typed metadata allowlist; fixed problem bodies; fixed log categories | `DET-08` | `TestAB21_AuditAPI_NoSecretsInQueryOrExport`, `TestAB21_AuditAPI_MetadataRedaction` |
| `AB-04` | Oversized query string, duplicate params, invalid UUID/time, tampered/oversized cursor | `SC-08`. Hard byte/count/length caps before parsing; constant-time HMAC cursor check | `DET-02` | `TestAB04_AuditAPI_InputAndCursorBounds`, `FuzzAuditQueryAndCursor` |
| `AB-05` | Concurrent export flood or broad unindexed query exhausts SQLite pool or memory | `SC-08`. Export concurrency cap (`2` global / `1` user), rate limits, `30 s` deadline, `200`-row batch reads | `DET-02` | `TestAB05_AuditAPI_ExportConcurrencyAndLimits` |
| `AB-22` | Audit table exposure if DB/WAL/backup is stolen | `SC-15`. Full-volume encryption (`ADR-037`), `age` backups (`ADR-160`), no secrets in audit rows | `DET-10` | `TestAB21_AuditAPI_NoSecretsInQueryOrExport` (plus `P5-03` restore/theft drill) |
| `AB-01`, `AB-02`, `AB-11`..`AB-13`, `AB-17`, `AB-25` | Phase 3 exit suite regressions owned by `P3-01`..`P3-09` | Mapped in section 21.3 | `DET-01`, `DET-03`, `DET-06`, `DET-07`, `DET-09` | Section 21.3 |

## 21 — Test plan, acceptance and evidence

All new test names below are **planned** and do not exist yet. Existing baselines verified in this repository:
- [`TestSQLite_AuditFaultMatrixAfterReopen`](../../internal/controller/store/sqlite/audit_fault_matrix_test.go)
- [`TestAB15_CrossNetworkNodeMutationsPreserveAllState`](../../internal/controller/store/sqlite/node_scope_abuse_test.go)
- [`TestSQLite_RelayCRUD_AuditAndOutboxAtomic`](../../internal/controller/store/sqlite/relays_test.go)
- [`TestSQLite_RelaySigningKeysAndFeedState`](../../internal/controller/store/sqlite/relays_test.go)
- [`TestSQLite_PolicyRevisionExhaustion`](../../internal/controller/store/sqlite/sqlite_test.go)
- [`TestSQLite_FaultInjectionAtomicRollback`](../../internal/controller/store/sqlite/sqlite_test.go)
- [`TestAB15_AB21_AllManagementGroupsDeniedWithoutReadingBody`](../../internal/controller/httpapi/abuse_round43_test.go)
- [`TestConformance`](../../internal/controller/store/sqlite/sqlite_test.go) (`storetest.RunConformance`)

### 21.1 Planned unit, repository, HTTP, and fuzz tests for audit API

| Layer / AC | Planned test | Assertions |
|---|---|---|
| Scope & RBAC (`AC-14`, `AC-18`, `AB-15`) | `TestAB15_AuditAPI_ScopeMatrix` | `owner`, `network-admin`, `network-auditor`, `member`, roleless user across live A, live B, deleted C, and global rows |
| Deleted & global (`AC-18`, `AB-15`) | `TestAB15_AuditAPI_DeletedNetworkAndGlobal` | `owner` gets `200` with deleted-network and global rows; scoped callers get `404` for deleted/foreign `networkId` and `403` for `scope=global` |
| Multi-network user (`AC-18`, `AB-15`) | `TestAB15_AuditAPI_MultiNetworkUserIsolation` | User bound in A and B: admin of A sees A's `role.grant`/`role.revoke` only; never sees B's bindings, `user.*`, `totp.*`, or `session.*` |
| Auth & TOTP (`AC-13`, `AC-14`, `AB-14`) | `TestAB14_AuditAPI_SessionAndTOTPEnforced` | Missing, expired, revoked, and password-only admin cookies return `401` |
| Cursor binding (`AC-18`, `AB-15`, `AB-04`) | `TestAB15_AuditAPI_CursorScopeChange` | Reusing cursor across caller, filter, `order`, restart, or revoked/added role returns `400`; no duplicate or skipped rows across pages |
| Filters & contract (`AC-18`) | `TestAuditAPI_ContractAndHeaders` | `networkId`, `scope`, `actor`, `action`, `targetType`, `targetId`, `from`, `to`, `order`, `limit`, absent `nextCursor` on last page, no `total`, required security headers |
| Input bounds & fuzz (`AB-04`) | `TestAB04_AuditAPI_InputAndCursorBounds`, `FuzzAuditQueryAndCursor` | Over-limit target URL, >16 params, duplicate params, bad UUID/time, `to <= from`, >366d window, >1 KiB cursor; 60 s fuzz run (`ADR-082`) |
| Export & limits (`AB-05`, `AB-21`) | `TestAB05_AuditAPI_ExportConcurrencyAndLimits` | NDJSON schema, `50000` row / `16 MiB` / `30 s` truncation trailers, `2` global / `1` user concurrency cap, client disconnect cancels DB read, revoked role stops next batch |
| Redaction (`AC-18`, `AB-21`) | `TestAB21_AuditAPI_NoSecretsInQueryOrExport`, `TestAB21_AuditAPI_MetadataRedaction` | Synthetic sentinels in DB legacy metadata, error paths, logs, and responses never appear; unknown metadata keys stripped |
| Retention (`AC-18`) | `TestSQLite_AuditPruneRetentionAndMaintenance` | Strictly `< now - 365d` deleted in `<= 1000`-row batches; `deletedCount`/`cutoffAt` recorded in `audit.prune`; `deleted == 0` writes no row; retry backoff via `ADR-153` |
| Action completeness (`AC-18`) | `TestAuditCatalog_AllMutationsCovered` | Reflection check over `store.Repository` + `httpapi` route registry; every mutating method/route emits a documented action |
| Indexes & query plan | `TestSQLite_AuditQueryPlans` | `EXPLAIN QUERY PLAN` asserts indexed access (no full-table scan on single-network, global, action, actor, or target queries) |

### 21.2 Zero-partial-change matrix (must leave zero partial change)

| Failure or interruption | Planned test / subtest | Verified invariant |
|---|---|---|
| `PruneAuditEvents` fails at `audit_insert` | `TestSQLite_AuditFaultMatrixAfterReopen/PruneAuditEvents/audit_insert` | Zero rows deleted; no `audit.prune` row after reopen |
| `PruneAuditEvents` fails at `commit` | `TestSQLite_AuditFaultMatrixAfterReopen/PruneAuditEvents/commit` | Zero rows deleted; no `audit.prune` row after reopen |
| `PruneAuditEvents` hits `store.ErrBusy` | `TestSQLite_AuditPruneNoPartialChange/Busy` | Batch rolls back; controller keeps serving (`ADR-153`) |
| `PruneAuditEvents` context canceled mid-multi-batch | `TestSQLite_AuditPruneNoPartialChange/CanceledBetweenBatches` | Completed batches retain their own `audit.prune` row; in-flight batch leaves zero partial delete |
| `PruneAuditEvents` with `deleted == 0` | `TestSQLite_AuditPruneNoPartialChange/ZeroRows` | Zero `audit.prune` rows inserted (`OD-P3-10-5`) |
| Any admin mutation fails audit insert or commit | `TestSQLite_AuditFaultMatrixAfterReopen` (extended to P3-01..P3-09 mutations) | Zero domain change, zero revision bump, zero outbox row, zero audit row |
| Denied `GET /api/v1/audit-events` (`400`/`401`/`403`/`404`/`429`) | `TestAB15_AuditAPI_DeniedLeavesStateUnchanged` | Zero rows mutated, no audit row written, no session `last_seen_at` touched |
| `deleteUserTx` fails while revoking bindings (`OD-P3-10-6`) | `TestSQLite_DeleteUserBindingsAuditAtomic` | User, bindings, sessions, and `role.revoke` / `user.delete` rows all roll back |

### 21.3 Phase 3 exit evidence checklist (per criterion)

Under [Acceptance Criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), [Phase 3 exit gate](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#exit-gate), and `ADR-025` (no CI; recorded local runs only), a TODO, skipped test, or unavailable environment is **not** a pass.

| AC ID | Cards | Required abuse cases | Required passing evidence |
|---|---|---|---|
| `AC-13` | `P3-01`, optional `P3-03` | `AB-25`, `AB-21` | Argon2id (`64 MiB`, `3`, `1` `initial value`) verifier tests; `owner`/`network-admin` required TOTP with no bypass; brute-force delay/lockout & TOTP replay rejection; recovery-code single-use & host reset-totp; secret redaction scan; `P3-03` either passing provider tests or explicit owner deferral under `Q-05` |
| `AC-14` | `P3-02`, `P3-04` | `AB-14`, `AB-15` | Cookie flags (`__Host-zedhub_session`, `Secure`, `HttpOnly`, `SameSite=Strict`), exact `Origin` + `X-CSRF-Token`, idle/abs expiry & immediate revocation; full `ADR-026` permission × role cell matrix (positive & negative); nested/cross-network IDOR, filtered paging, grant ceiling, last-owner race, no early bearer tokens |
| `AC-15` | `P3-05`, `P3-06`, `P3-07` | `AB-11`, `AB-12`, `AB-03` | Versioned JSON ACL parse/validate/assertion tests (failed assertion preserves prior policy); parser bounds + 60 s fuzz (`ADR-082`); compiler fixtures (default deny, directional, tags/groups, isolation); snapshot/delta hide unauthorized peers; Linux lab receiving-agent packet filter on IPv4/IPv6, direct & relay, forged source IP drop, exact `AllowedIPs` |
| `AC-16` | `P3-08` | `AB-01`, `AB-02`, `AB-13`, `AB-21` | `pending`/`active`/`expired`/`disabled`/`removed` transitions, approval gate, tag authority, key rotation & `180 days` (`initial value`) expiry; offline/clock-skew/existing-tunnel expiry (`SG-01`); inspection proving private machine/node/disco keys stay node-local |
| `AC-17` | `P3-09` | `AB-17`, `AB-12` | Internal name resolution, split DNS, forwarding to previous resolver, shutdown restoration, cross-network isolation, hidden peers absent from DNS answers, bounded parser + 60 s fuzz (`ADR-082`) |
| `AC-18` | `P1-01`, `P3-04`, `P3-10` | `AB-15`, `AB-21` | `TestAuditCatalog_AllMutationsCovered`; extended `TestSQLite_AuditFaultMatrixAfterReopen`; all section 21.1–21.2 audit API, export, redaction, cursor, query-plan, and retention tests |
| Regressions | `P1`, `P2` | `AB-01`, `AB-02`, `AB-11`..`AB-15`, `AB-17`, `AB-21`, `AB-25` | `make check` (including `buf breaking`), `make test` (race), `make test-abuse` (root, zero skips), `make build-all`, and `make test-lab` (Linux overlay + NAT matrix) recorded on the same revision with host, OS, Go version, and sanitized results |

Phase 4 (`P4-01`..`P4-10`) may start only after this evidence is reviewed and accepted.

## 22 — Delivery, operations, documentation and open decisions

### 22.1 Delivery and operations

- **Migration:** Add the four secondary audit indexes (section 16.2) in the next ordered embedded up-migration. `zedhub-controller serve` applies it under lock (`ADR-036`, `ADR-080`); `admin` refuses older/dirty/newer schemas.
- **Deployment / release:** No new port, binary, TLS key, or updater change. Ephemeral cursor MAC key stays in process memory.
- **Operations:** Monitor `maintenance` log events for `audit.prune` failures (`ADR-153`) and `api_audit_export` for repeated cancellations or rate-limit hits (`ADR-125`). Protect DB/WAL/backups per `ADR-037`, `ADR-160`, and `SG-05`.
- **Documentation updates at implementation:** Align [`docs/API/01-MANAGEMENT-API.md`](../../docs/API/01-MANAGEMENT-API.md) (`targetType`, `targetId`, `scope`, `order`, `format=ndjson`), [`docs/API/00-API-STANDARDS.md`](../../docs/API/00-API-STANDARDS.md) (audit sort order), [`docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md`](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) (export format and `api_audit_export`), [`docs/DATABASE/00-DATA-MODEL.md`](../../docs/DATABASE/00-DATA-MODEL.md) (new indexes), and add a completion record in `MEMORY/records/` plus `TASKS/PROGRESS.md` and `TASKS/PHASE-3-POLICY-IDENTITY-DNS.md` updates.

### 22.2 Contradictions between documents and code

1. **`Q-10` retention status:** [`TASKS/BACKLOG.md`](../../TASKS/BACKLOG.md) and [`docs/DATABASE/00-DATA-MODEL.md`](../../docs/DATABASE/00-DATA-MODEL.md) record `Q-10` as answered (`1 year` audit, `30 days` logs, `initial value`), while [`TASKS/PHASE-3-POLICY-IDENTITY-DNS.md`](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md), [`docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md`](../../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md), and [`docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md`](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md) still describe `Q-10` as unresolved / not accepted.
2. **Audit filter catalog:** [`docs/API/01-MANAGEMENT-API.md`](../../docs/API/01-MANAGEMENT-API.md) lists network, actor, action, and time range for `GET /audit-events`, omitting the target filter requested by `P3-10`.
3. **Action string mismatches:** Production code emits `"preauth_key.create"` / `"preauth_key.revoke"` ([`admin_p105.go`](../../internal/controller/admin/admin_p105.go)) and `"grant.revoke"` ([`admin_grants.go`](../../internal/controller/admin/admin_grants.go)), while [`audit_fault_matrix_test.go`](../../internal/controller/store/sqlite/audit_fault_matrix_test.go) and [`conformance.go`](../../internal/controller/store/storetest/conformance.go) use `"preauthkey.create"`, `"preauthkey.revoke"`, and `"grant.delete"`.
4. **`role.grant`, `user.delete`, and metadata gaps vs `P3-04`:** [`repo_accounts.go`](../../internal/controller/store/sqlite/repo_accounts.go) writes `target_type="user"` on `CreateUser`'s `role.grant` rows (omitting `bindingId`) and omits per-binding `role.revoke` rows in `deleteUserTx`. [`admin_user.go`](../../internal/controller/admin/admin_user.go) omits revoked session count on `session.revoke` and records `{"userId":...}` on account actions. [`admin_p105.go`](../../internal/controller/admin/admin_p105.go) records `{"name": newName}` on `node.rename`, and [`admin_relay.go`](../../internal/controller/admin/admin_relay.go) records raw host/port fields on `relay.add`/`relay.update`, whereas `P3-04` section 16.3 specifies changed field names only.
5. **Default DNS base domain (`AC-17` exit checklist):** [`FR-34`](../../docs/PLAN/02-REQUIREMENTS.md), [`AC-17`](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), and [`P3-09`](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md) specify `zh.internal`, while `ADR-134` specifies `<name>.<network>.zedhub.internal`.
6. **Health endpoint & schema docs drift:** [`docs/API/01-MANAGEMENT-API.md`](../../docs/API/01-MANAGEMENT-API.md) specifies JSON `{"status":"ok"}` for `GET /healthz`, while [`httpapi.go`](../../internal/controller/httpapi/httpapi.go) returns plain text `"ok\n"`. [`P3-04`](P3-04-administrative-rbac.md) still states migrations stop at 8, whereas [`migrations.go`](../../internal/controller/store/sqlite/migrations.go) registers migrations 9 and 10 (`users`, `totp_credentials`, `totp_recovery_codes`, `role_bindings`, `login_throttle`, `sessions`). [`09-FEATURE-SPECIFICATION-TEMPLATE.md`](../../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md) calls `ADR-004` Proposed, while [`docs/DATABASE/00-DATA-MODEL.md`](../../docs/DATABASE/00-DATA-MODEL.md) and [`MEMORY/DECISIONS.md`](../DECISIONS.md) mark it Accepted.
7. **Unwired audit prune:** [`maintainedPublisher`](../../internal/controller/serve/maintenance.go) does not invoke [`PruneAuditEvents`](../../internal/controller/store/sqlite/repo_grants_netmap.go), and `pruneAuditEventsBatch` writes `audit.prune` even when zero rows are deleted, without `deletedCount` or `cutoffAt`.

### 22.3 Open decisions

**OD-P3-10-1 — What is the audit export format and route (`ADR-125`, `PG-29`)?**
- **(a)** `GET /api/v1/audit-events?format=ndjson` returning streaming `application/x-ndjson` with HTTP/2 truncation trailers. Cost: clients must parse line-delimited JSON and check trailers if hitting the `50000`-row cap.
- **(b)** Separate `GET /api/v1/audit-events/export` route returning NDJSON or JSON array. Cost: adds a second route to the closed registry and requires updating `01-MANAGEMENT-API.md`.
- **(c)** Add CSV export (`format=csv`) alongside NDJSON. Cost: requires CSV formula-injection escaping and flattens structured metadata.
- **Recommendation: (a)** — keeps query, export, RBAC, filters, and redaction on one route and avoids CSV injection risks.

**OD-P3-10-2 — What is the default sort order for `GET /api/v1/audit-events`?**
- **(a)** Default `occurred_at DESC, event_id DESC` (newest first), with optional `order=asc|desc`. Cost: departs from the `00-API-STANDARDS.md` default of oldest first unless explicitly documented for this collection.
- **(b)** Keep `occurred_at ASC, event_id ASC` (oldest first), matching current `ListAuditEvents`. Cost: operators investigating recent incidents must pass `from` or page from the start of the year.
- **Recommendation: (a)** — incident investigation reads recent events first; `order=asc` supports chronological export and replay.

**OD-P3-10-3 — How should `metadata_json` be projected in API and export responses?**
- **(a)** Closed per-action typed metadata allowlist for every caller; drop unknown keys and malformed JSON. Cost: requires maintaining one projection struct per action and hides legacy extra keys.
- **(b)** Return stored `metadata_json` verbatim after key-name redaction. Cost: risks leaking unexpected fields or free-form strings added accidentally by callers.
- **(c)** Return metadata to `owner` only and omit it for `network-admin`/`network-auditor`. Cost: removes `sourceNodeId`/`destNodeId` and `role` context that scoped auditors need.
- **Recommendation: (a)** — enforces `AB-21` by construction while keeping non-secret forensic fields usable.

**OD-P3-10-4 — May scoped admins or auditors see global `user.*` / `session.*` events for users bound to their network?**
- **(a)** Strict `audit_events.network_id` matching only: `network-admin`/`network-auditor` see only events whose stored `network_id` is in their `audit:read` networks (`role.grant`/`role.revoke` for that network). Global `user.*`, `totp.*`, and `session.*` rows (`network_id IS NULL`) stay owner-only. Cost: network staff cannot inspect a shared user's global password or account-state events.
- **(b)** Expose `user.*`/`session.*` rows where `target_id` matches a user currently bound to the reader's network. Cost: leaks installation-wide account activity across networks and breaks after the user is unbound or deleted.
- **Recommendation: (a)** — preserves cross-network isolation (`AB-15`, `ADR-198(5)`) and keeps queries indexed.

**OD-P3-10-5 — How should the 1-year audit retention prune run (`Q-10`, `ADR-141`)?**
- **(a)** Run `PruneAuditEvents` in `maintainedPublisher` every `1 h` (`initial value`, up to `10` batches of `1000` rows per tick), suppress `audit.prune` when `deleted == 0`, and populate `deletedCount` and `cutoffAt` inside the repository transaction. Cost: adds periodic write checks and changes `pruneAuditEventsBatch` semantics on zero-row deletes.
- **(b)** Run pruning only through a manual root-only host CLI subcommand. Cost: operators must schedule it externally, risking unbounded DB growth.
- **Recommendation: (a)** — automatic, bounded, self-audited, and resilient under `ADR-153` retry backoff.

**OD-P3-10-6 — How should action-name mismatches and missing `target_id` / `role.revoke` audit emissions be resolved?**
- **(a)** Promote the existing production action strings to constants in `store`, update tests to match them, populate `target_id` on `grant.revoke` and `CreateUser`'s `role.grant`, emit per-binding `role.revoke` rows in `deleteUserTx`, and leave historical rows untouched. Cost: small cleanup diff; old rows in dev databases retain legacy shapes.
- **(b)** Rename production strings to match `P3-04` or test strings and rewrite historical `audit_events` rows in a migration. Cost: violates append-only audit integrity.
- **Recommendation: (a)** — fixes forward emissions without rewriting audit history.

**OD-P3-10-7 — How should the target filter be encoded on `GET /api/v1/audit-events`?**
- **(a)** Separate optional `targetType` (enum allowlist) and `targetId` (canonical 36-char lowercase UUID) query parameters. Cost: 8-byte hex `relay_signing_keys.key_id` values cannot be matched by `targetId` (they have `target_id = NULL`).
- **(b)** Single combined `target=<type>:<id>` parameter. Cost: adds custom delimiter parsing and ambiguity for non-UUID targets.
- **Recommendation: (a)** — maps directly to `audit_events.target_type` and `audit_events.target_id` and uses the `audit_events_target_time` index cleanly.
