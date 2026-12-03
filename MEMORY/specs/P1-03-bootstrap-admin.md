# 03 — Controller Bootstrap Administration and Network Lifecycle

**Status:** Specified — ADR-075 fixes effective-UID-0 authorization and host-command-only audit attribution; ADR-070/080 fix direct-database administration, schema refusal, daemon polling, and forward migration behavior. ADR-069 fixes pool/immediate-write/no-retry policy. Remaining gaps: PG-01 numeric failure categories and P1-to-P3 bootstrap handoff; PG-12 pinned-driver/Goose evidence and upgrade compatibility; PG-16 exact overlap diagnostics and later routing; SG-05 volume/backup encryption and restore evidence. No implementation/test completion is claimed.

This feature specification defines the Phase 1 (`P1-03`) target contract for controller-host bootstrap administration (`zedhub-controller admin ...`), network lifecycle management, denial of remote management until Phase 3 authorization exists, and atomic administrative auditing. It connects [card P1-03](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-03--controller-bootstrap-administration-and-network-lifecycle), [Controller](../../docs/ARCHITECTURE/02-CONTROLLER.md), [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md), [API Standards](../../docs/API/00-API-STANDARDS.md), [Management API](../../docs/API/01-MANAGEMENT-API.md), and [Data Model](../../docs/DATABASE/00-DATA-MODEL.md) with accepted ADRs ([ADR-024](../DECISIONS.md#adr-024--single-controller-with-backup-and-restore-no-ha-for-10), [ADR-026](../DECISIONS.md#adr-026--rbac-default-grants-and-rest-conventions-accepted), [ADR-035](../DECISIONS.md#adr-035--p1-bootstrap-and-interim-administration-restricted-to-the-host-os-administrator), [ADR-036](../DECISIONS.md#adr-036--embedded-goose-migrations-for-the-sqlite-schema), [ADR-037](../DECISIONS.md#adr-037--controller-data-at-rest-encrypted-host-volume-and-separately-encrypted-backups), [ADR-039](../DECISIONS.md#adr-039--shared-controller-endpoint-and-relay-port-plan), [ADR-041](../DECISIONS.md#adr-041--project-renamed-from-zerohub-to-zedhub)). It describes target design only and does not claim that any runtime administration command, database table, or test is implemented or executed.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P1-03 — Controller bootstrap administration and network lifecycle](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-03--controller-bootstrap-administration-and-network-lifecycle); Phase 1, Core Overlay; surfaces: `controller`, `cli`, `db`. |
| Preceding gate evidence | Requires accepted Phase 0 Foundation exit (`P0-10`) and completion of `P1-01` (repository interface, SQLite WAL schema, Goose migrations, atomic audit) before entering implementation (`WIP`). |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-02. |
| Decision status | **Accepted (specification/owner):** `ADR-001`, `ADR-003`, `ADR-004` (SQLite WAL default), `ADR-009`, `ADR-010`, `ADR-016`, `ADR-018` (embedded SvelteKit SPA in P4), `ADR-021`, `ADR-024` (single controller, no HA for 1.0), `ADR-025` (no CI for now), `ADR-026` (RBAC table and REST conventions), `ADR-029`, `ADR-030`, `ADR-031`, `ADR-032`, `ADR-035` (host OS administrator bootstrap and interim CLI; remote management denied until P3), `ADR-036` (embedded Goose migrations), `ADR-037` (full-volume encryption and separately encrypted backups), `ADR-039` (shared controller HTTPS endpoint), `ADR-041` (Zedhub rename), `ADR-061`/`ADR-062`/`ADR-071` (P1 schema, retention, dirty-migration recovery and migration-2 installation table), `ADR-066` (pure-Go SQLite driver), `ADR-069` (maximum 4 open/4 idle connections, immediate writes, no business-transaction retry and distinct busy error), `ADR-070` (root-only direct-DB CLI and daemon outbox polling), `ADR-074` (bounded WAL initialization retry). **Proposed:** `ADR-019` (network lock, P5). **Open:** `PG-01` (OS-check mechanics, numeric failure codes, additional audit attribution, P1-to-P3 bootstrap handoff), `PG-12` (pinned-driver/Goose verification and upgrade compatibility), `PG-16` (remaining network lifecycle rules), `SG-05` (encrypted volumes, restore/key-loss and pepper operations). Related gaps remain `PG-25`, `PG-29`; `Q-10` initial retention values accepted; `Q-11` closed by ADR-024. |
| Traceability | **FR:** `FR-01`, `FR-05`, `FR-06`, `FR-10`, `FR-12`, `FR-22`, `FR-36`, `FR-37` ([02-REQUIREMENTS](../../docs/PLAN/02-REQUIREMENTS.md)). **NFR:** `NFR-08`, `NFR-10`, `NFR-12`, `NFR-18`, `NFR-24`, `NFR-27`, `NFR-28`, `NFR-29`, `NFR-30` ([03-NON-FUNCTIONAL-REQUIREMENTS](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md)). **Constraints:** `C-04`, `C-14`, `C-15`, `C-23`, `C-25`, `C-27`, `C-30`, `C-31`, `C-32`, `C-33`, `C-37`, `C-38`, `C-39`, `C-40` ([04-CONSTRAINTS-AND-ASSUMPTIONS](../../docs/PLAN/04-CONSTRAINTS-AND-ASSUMPTIONS.md)). **Risks:** `R-05`, `R-06`, `R-08`, `R-17`, `R-19` ([07-RISK-REGISTER](../../docs/PLAN/07-RISK-REGISTER.md)). **Acceptance:** `AC-04`, `AC-08`, `AC-18` (with P3 `AC-14` and P4 `AC-20` parity boundaries) ([06-ACCEPTANCE-CRITERIA](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md)). **Security controls & abuse cases:** `SC-10`, `SC-11`, `SC-12`, `SC-15`, `SC-17`, `SC-18`, `SC-19`, `SC-20`; `AB-01` (membership boundaries), `AB-15` (early cross-network regression boundary), `AB-21` (secret-free errors/audit/telemetry), `AB-22` (DB theft residual context), `AB-24` (controller trust limit). |
| Review roles | Controller/CLI implementation reviewer, database/migration reviewer, security reviewer (authorization, fail-closed remote denial, atomic audit, secret redaction), and operator reviewer. No named assignees. |

No new `FR`, `NFR`, `C`, `R`, `AC`, `AB`, `SC`, or `DET` identifiers are created by this specification.

## 02 — Problem and intended outcome

In Phase 1, operators need a way to initialize a fresh `zedhub-controller` installation, create and manage isolated Zedhub networks, and perform Phase 1 membership and policy administration before local user accounts, passwords, TOTP, browser sessions, and general RBAC routes (`P3-01` through `P3-04`) exist. Exposing an unauthenticated or weakly protected management REST endpoint in Phase 1 to bridge that gap would violate Hard Rule 5 (controller-side authorization on every API request) and create immediate remote takeover exposure.

Under `ADR-035` and this specification, the observable target outcomes for `P1-03` are:
1. **Host-administrator-only CLI authority:** `zedhub-controller admin ...` operates strictly on the controller host and accepts invocations only from the local host OS administrator (`root` on Linux, per `C-21`), acting with global `owner` scope (`01-ADMIN-RBAC.md`) until Phase 3 accounts and sessions exist. Unprivileged local callers fail closed without reading or mutating state.
2. **One-time bootstrap:** `zedhub-controller admin bootstrap` performs one-time installation bootstrap (only while no prior bootstrap/first-owner state exists) in an atomic transaction with an audit event, rejecting repeated invocations.
3. **Network lifecycle management:** Authorized operators can create, list, inspect, update, and delete empty networks with explicit admin-selected IPv4 prefixes (`ADR-031`), generated IPv6 ULA `/48` prefixes (`P1-04`), overlap advisories (`R-06`), and fail-closed rejection of unsupported P3 features (such as enabling manual node approval in P1 per `ADR-032`).
4. **Remote management denied until P3:** No unauthenticated or interim-bypass `/api/v1` management REST endpoint is exposed in Phase 1 (`ADR-035`). Unauthenticated `GET /healthz` remains strictly liveness-only (`200 ok`, no state or secrets), while `/api/v1/*` management requests fail closed until Phase 3 authentication and RBAC authorization ship.
5. **1:1 future REST parity without building P3 early:** Every P1 `zedhub-controller admin ...` operation has an explicit mapping to its canonical `/api/v1` route, RBAC permission (`ADR-026`), idempotency/concurrency rules (`00-API-STANDARDS.md`), and future Phase 4 console capability (Hard Rule 7), while keeping local accounts, Argon2id, TOTP, cookies, and API tokens out of Phase 1.
6. **Atomic audit guarantee (Hard Rule 8):** Every state-changing `zedhub-controller admin` action writes its audit event—identifying the host command as actor, action, target, timestamp, and non-secret outcome—in the exact same SQLite WAL transaction as the mutation; audit failure rolls back the mutation.

**Current repository state versus specified target:** At the 2026-12-02 baseline, `cmd/zedhub-controller/main.go` is a P0 command skeleton accepting only `--help` and `--version`, and `internal/controller/doc.go` is a package placeholder. No `admin` subcommands, SQLite schema, REST router, or bootstrap state exist yet. `P1-03` belongs in Phase 1 immediately after `P1-01` because `P1-04` (IPAM), `P1-05` (pre-auth keys), and `P1-09` (early ping grants) all require controller-managed networks and host-admin CLI administration.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included in `P1-03`** | Controller-host `zedhub-controller admin ...` command hierarchy and host-OS-administrator authorization boundary (`ADR-035`); one-time `zedhub-controller admin bootstrap`; network lifecycle operations (`create`, `list`, `get`, `update`, `delete` empty network); fail-closed denial of remote `/api/v1/*` management requests prior to Phase 3 (`ADR-035`); liveness-only `GET /healthz` boundary (`01-MANAGEMENT-API.md`); atomic state-plus-audit SQLite WAL transaction enforcement (`NFR-18`) recording host command as actor; explicit P1 CLI-to-REST route/permission mapping (`ADR-026`) preserving future parity without implementing P3 REST auth/handlers prematurely; `AB-01` (membership/network mutation boundaries), early `AB-15` (if any network-scoped endpoint is tested or for cross-network CLI target validation), and `AB-21` (secret-free errors, logs, and audit) automated test definitions. |
| **Excluded (later phases or out of scope)** | Local accounts, Argon2id password hashes, global-admin TOTP, browser cookie sessions, CSRF protection, and `/api/v1/auth/*` routes (`P3-01`, `P3-02`, `SG-07`); optional OIDC (`P3-03`, `Q-05`, `SG-12`); `network-admin`, `network-auditor`, and `member` REST RBAC enforcement (`P3-04`); manual node approval workflow (`pending` state, `POST .../approve`), node tags, and forced key expiry (`P3-08`, `ADR-032`); ACL policy JSON validation/compilation (`P3-05`..`P3-07`); internal/split DNS configuration (`P3-09`); API tokens (`P4-01`, `SG-15`); embedded SvelteKit web console (`P4-02`, `P4-03`, `ADR-018`); relay administration (`P2`); subnet routers and exit nodes (`P4-04`, `P4-05`, `ADR-015`); PostgreSQL and HA controller (`DROPPED` for 1.0 per `ADR-024`); L2 bridging, mobile clients, third-party VPN compatibility, SaaS dependencies, and Kubernetes operators (`01-PRODUCT-SCOPE.md`). |
| **Upstream dependencies** | Accepted Phase 0 Foundation exit (`P0-10`); `P1-01` (repository interface, SQLite WAL configuration, embedded Goose migrations per `ADR-036`, and transactional audit primitive). |
| **Downstream consumers** | `P1-04` (IPAM relies on P1-03 network prefixes and ULA `/48` creation); `P1-05` (pre-auth keys and node lifecycle plug into `zedhub-controller admin` and P1-03 networks); `P1-09` (P1 directed ping-only grants under `ADR-029` plug into `zedhub-controller admin`); `P3-01`/`P3-04` (handoff from P1 bootstrap to first local `owner` account with TOTP and remote `/api/v1` activation). |
| **Blocking open gaps** | `PG-01`: exact OS privilege-check mechanics, numeric failure codes, audit attribution beyond the host command and P1-to-P3 bootstrap handoff. ADR-070 settles direct database access, root-only files, non-root/dirty/newer refusal and polling. `PG-12`: pinned-driver/Goose locking, transaction/dirty-state verification and supported upgrade matrix; ADR-061/062 settle schema/retention/recovery, ADR-066 selects the driver, ADR-069 settles pool/retry policy. `PG-16`: remaining IPv4 prefix/populated-network/deletion rules. `SG-05`: encrypted volumes, backup/restore, key-loss and pepper operations. |

## 04 — Actors, ownership and permissions

Authorization follows [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) (grants accepted by `ADR-026`) and [ADR-035](../DECISIONS.md#adr-035--p1-bootstrap-and-interim-administration-restricted-to-the-host-os-administrator). UI hiding or client-supplied identifiers never grant authority.

| Actor | Scope | Permitted `P1-03` actions | Denied actions and boundaries |
|---|---|---|---|
| **Host OS Administrator** (`root` on Linux controller host; `Administrator` in generic OS terms per `ADR-035`, though controller ships on Linux `amd64`/`arm64` per `C-21`/`ADR-016`) | Global (`owner` equivalence on controller host) | Invoke one-time `zedhub-controller admin bootstrap` (only while unbootstrapped); create, list, inspect, update, and delete empty networks; invoke downstream P1 admin operations (`P1-05` pre-auth keys/nodes, `P1-09` ping grants). Every state change writes an atomic audit event recording the host command as actor (`ADR-035`). | Cannot run `bootstrap` a second time after initialization; cannot export or import node private keys; cannot create P3 user accounts/passwords/TOTP/sessions in P1; cannot enable unsupported P1 manual node approval (`ADR-032`). Root-only authority and schema refusal are fixed by ADR-070; exact OS-check mechanics remain PG-01. |
| **Unprivileged local user on controller host** | None | None. | Denied all `zedhub-controller admin ...` commands and denied read/write access to controller database, WAL files, TLS keys, and controller state directory (`ADR-070`, `SG-05`). There is no controller admin socket under ADR-070. |
| **Remote management caller (HTTP/HTTPS `/api/v1/*`)** | None in P1 (`ADR-035`) | None. Only unauthenticated `GET /healthz` (outside `/api/v1`) is allowed for liveness (`200 ok`, zero sensitive/state disclosure). | **All remote `/api/v1/*` management requests are denied in P1 (`ADR-035`)** until P3 local accounts, TOTP, sessions, and RBAC authorization ship (`P3-01`..`P3-04`). |
| **Future `owner` (P3+ REST / Console)** | Global | `network:create`, `network:read`, `network:update`, `network:delete`, `system:read`, plus all network/node/policy/user/role/relay permissions (`ADR-026`). | Requires authenticated local account + TOTP (or approved OIDC if enabled under `Q-05`/`SG-12`); cannot bypass last-owner protection (`01-ADMIN-RBAC.md`). |
| **Future `network-admin` (P3+ REST / Console)** | Single assigned network | `network:read`, `network:update` on assigned network only. | Denied `network:create`, `network:delete`, `system:read`, and any access to other networks (`AB-15`). |
| **Future `network-auditor` / `member` (P3+ REST / Console)** | Single assigned network | `network:read` on assigned network only. | Denied `network:create`, `network:update`, `network:delete`, `system:read`, and cross-network inspection (`AB-15`). |
| **Member node (`zedhubd`)** | Own node identity via gRPC control protocol | Connects only to gRPC control endpoints (`P1-05`..`P1-08`). | Never permitted to invoke admin CLI or `/api/v1` management operations (`01-MANAGEMENT-API.md`). |

## 05 — User flows and state transitions

### Primary, denied, and interrupted flows

1. **Startup and migration gate (`ADR-036`):**
   - Before serving gRPC or `/healthz`, the daemon verifies its database path and runs embedded Goose migrations under the P1-01 migration lock (`ADR-036`). The CLI first refuses non-root callers, verifies root-only database/directory permissions and refuses dirty or newer schemas without mutation (`ADR-070`). Dirty recovery follows ADR-061 backup restoration. Supported older-schema CLI behavior remains PG-12; do not infer repair/downgrade or a migration policy.
2. **One-time bootstrap (`zedhub-controller admin bootstrap`):**
   - Local host OS administrator runs `zedhub-controller admin bootstrap` on the controller host.
   - The CLI verifies root authority, opens the database directly through the repository, checks schema compatibility and starts an immediate write transaction (`ADR-069`, `ADR-070`). Non-root/dirty/newer invocations fail closed; exact OS-check mechanics and numeric exit codes remain PG-01.
   - If the `installation` table has no row, the transaction inserts the single-row bootstrap marker (installation ID and bootstrap timestamp) and commits its `system.bootstrap` audit event with actor = host command and outcome = `success` (`ADR-071`).
   - If bootstrap has already been performed, the transaction aborts without state mutation and returns an explicit non-zero failure (`already bootstrapped`).
   - *P1-to-P3 boundary:* In P1, `bootstrap` does **not** create a P3 local user account, password hash, or TOTP secret (`P3-01` / `SG-07`). How the P1 bootstrap record hands off to P3 first-`owner` account creation (`01-ADMIN-RBAC.md` L70: "creates the first owner... works only while no owner exists") is explicitly tracked under `PG-01` / `PG-12` so P1 bootstrap neither leaves P1 unbootstrapped nor prevents P3 first-owner account creation.
3. **Create network (`zedhub-controller admin network create` -> future `POST /api/v1/networks`):**
   - Host administrator provides a unique network name and an explicit IPv4 CIDR prefix (`ADR-031`; no silent default prefix length). Optional P1 settings (such as node-key expiry, default `180 days` `initial value` per `ADR-006`) are validated; enabling manual approval (`require_approval = true`, a P3 feature) fails closed in P1 (`ADR-032`, `09-ENROLLMENT-AND-NODE-LIFECYCLE.md`).
   - Controller validates prefix syntax and eligibility (`PG-16`), generates a random IPv6 ULA `/48` (`fd00::/8`, checked for collision against existing networks per `P1-04`), executes a single SQLite write transaction inserting the network row and audit event (`network.create`), and returns the created network ID, name, IPv4 prefix, generated ULA `/48`, and any `100.64.0.0/10` overlap advisory (`R-06`, `P1-04`).
4. **List and inspect networks (`zedhub-controller admin network list` / `get` -> future `GET /api/v1/networks`, `GET /api/v1/networks/{net}`):**
   - Host administrator lists all networks or inspects a network by ID/name. Returns non-secret metadata only (ID, name, IPv4 prefix, ULA `/48`, settings, creation/update timestamps, node counts). Read-only operations do not require mutation audit events, though access denial for unprivileged local callers fails closed (`AB-21` secret-free).
5. **Update network (`zedhub-controller admin network update` -> future `PATCH /api/v1/networks/{net}`):**
   - Host administrator updates allowed settings (e.g., network name, key-expiry setting, or unpopulated IPv4 prefix).
   - Setting `require_approval = true` fails closed in P1 (`ADR-032`).
   - Modifying the IPv4 prefix of a populated network (a network with allocated nodes) fails closed until `PG-16` defines non-renumbering/expansion rules (`P1-04` §16).
   - Valid update + audit event (`network.update`) commit in one SQLite WAL transaction.
6. **Delete empty network (`zedhub-controller admin network delete` -> future `DELETE /api/v1/networks/{net}`):**
   - Host administrator requests deletion of a network.
   - Controller checks whether the network is empty inside the serialized write transaction. If any `active`, `disabled`, or `expired` node exists (or if retained `removed` node tombstones block deletion per open `PG-12`/`PG-16`), deletion fails closed with an explicit conflict error and zero partial deletion.
   - If empty per the approved rule, controller deletes the network and inserts the audit event (`network.delete`) in the same transaction.
7. **Denied remote `/api/v1/*` management request in P1 (`ADR-035`):**
   - Remote client sends `GET`/`POST`/`PATCH`/`DELETE` to `/api/v1/networks` or any `/api/v1/*` management route on the controller HTTPS listener.
   - Controller denies the request before any repository read or state mutation, returning an RFC 9457 Problem Details response (e.g., `401 Unauthorized` or `403 Forbidden` / `501 Not Implemented` — exact status code aligned with `00-API-STANDARDS.md` and `PG-01` failure behavior) with `Cache-Control: no-store` and zero internal/secret details.
   - Meanwhile, `GET /healthz` returns `200 ok` with empty/fixed liveness body only (`01-MANAGEMENT-API.md`).
8. **Interrupted / failed audit write (`NFR-18`, Hard Rule 8):**
   - If inserting the `AuditEvent` fails (constraint error, disk full, forced fault injection) during `bootstrap`, `network create`, `network update`, or `network delete`, the SQLite transaction rolls back completely; no network or bootstrap state is created, modified, or deleted.

### State transition table

| Initiating actor | Prior state | Authorization | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| Host OS admin (`root`) | Installation unbootstrapped | Host admin privilege (`ADR-035`, `PG-01`) | `admin bootstrap` | Installation bootstrapped (one-time marker set) | Success output with safe bootstrap summary; `system.bootstrap` audit committed |
| Host OS admin (`root`) | Installation already bootstrapped | Host admin privilege (`ADR-035`) | `admin bootstrap` (repeat) | Unchanged (bootstrapped) | Non-zero failure (`already bootstrapped`); no state mutation |
| Unprivileged local user | Any | Denied (`ADR-035`, `PG-01`) | `admin ...` | Unchanged | Non-zero failure (permission denied); zero state read or mutation; no secrets |
| Remote caller (`/api/v1/*`) | Any | Denied in P1 (`ADR-035`) | HTTP request to `/api/v1/*` | Unchanged | Fail-closed RFC 9457 error response; zero state read or mutation |
| Remote caller (`/healthz`) | Controller running | Unauthenticated liveness (`01-MANAGEMENT-API.md`) | `GET /healthz` | Unchanged | `200 ok` with no sensitive or state-bearing content |
| Host OS admin (`root`) | Network `N` absent | Host admin privilege + valid explicit IPv4 prefix + `require_approval=false` | `admin network create` | Network `N` exists (`require_approval=false`, IPv4 prefix + random ULA `/48`) | Network ID, prefixes, `100.64.0.0/10` overlap advisory if applicable; `network.create` audit committed |
| Host OS admin (`root`) | Network `N` absent | Host admin privilege + invalid prefix OR `require_approval=true` OR duplicate name | `admin network create` | Network `N` absent | Validation/conflict failure; no network or audit row committed |
| Host OS admin (`root`) | Network `N` exists | Host admin privilege + valid update (unpopulated if prefix changed, `require_approval=false`) | `admin network update` | Network `N` updated | Updated metadata; `network.update` audit committed |
| Host OS admin (`root`) | Network `N` exists (non-empty) | Host admin privilege | `admin network delete` | Network `N` unchanged | Conflict rejection; network and nodes intact; no partial delete |
| Host OS admin (`root`) | Network `N` exists (empty) | Host admin privilege | `admin network delete` | Network `N` deleted (subject to `PG-12`/`PG-16` tombstone rule) | Deletion confirmation; `network.delete` audit committed |
| Host OS admin (`root`) | Any valid pre-commit state | Audit write fails inside transaction | Any mutating `admin` command | Unchanged (rolled back) | Non-zero failure; neither state change nor partial audit exists (`NFR-18`) |

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| [FR-01](../../docs/PLAN/02-REQUIREMENTS.md) | Support creating, listing, inspecting, updating, and deleting distinct networks on the controller as the baseline tenancy unit (`ADR-010`). | Distinct networks carry unique IDs/names and isolated prefix/membership boundaries. | `P1-03` network CRUD unit & SQLite repository tests (`AC-04`). |
| [FR-05](../../docs/PLAN/02-REQUIREMENTS.md) | Enforce P1 lifecycle boundaries on administrative network configuration: networks requiring P3 manual approval (`require_approval=true`) fail closed in P1 (`ADR-032`). | Attempting to create/update a network with manual approval enabled fails without persisting unsupported P3 state. | `P1-03` validation negative test (`AB-01`). |
| [FR-06](../../docs/PLAN/02-REQUIREMENTS.md) | Require an explicit admin-selected IPv4 prefix (from `100.64.0.0/10` by default) and generate a unique random IPv6 ULA `/48` when creating a network (`ADR-031`, `P1-04`). | Created networks persist valid IPv4 + ULA `/48` prefixes across controller restarts; missing/invalid prefixes fail. | `P1-03`/`P1-04` network prefix & restart persistence tests (`AC-04`). |
| [FR-10](../../docs/PLAN/02-REQUIREMENTS.md) | Persist bootstrap state, networks, and audit events in the controller database behind the single repository interface (`P1-01`), without storing node private keys. | State survives restart in SQLite WAL; database contains zero node private keys or raw secrets. | `P1-03`/`P1-01` restart & schema inspection tests (`AC-04`). |
| [FR-12](../../docs/PLAN/02-REQUIREMENTS.md) | Never accept, store, log, or display node private keys (or raw pre-auth/API/TOTP/password secrets) through `zedhub-controller admin`. | Admin CLI inputs/outputs/errors contain metadata and public identifiers only. | `P1-03` `AB-21` sentinel redaction tests (`AC-08`). |
| [FR-22](../../docs/PLAN/02-REQUIREMENTS.md) | Fail closed on unauthorized local CLI invocations, repeated bootstrap, failed migrations, and any remote `/api/v1/*` management requests in P1 (`ADR-035`). | Zero unauthenticated management fallback; zero state mutation on authorization failure. | `P1-03` privilege-boundary & remote-denial negative tests (`AB-01`, `AB-15`). |
| [FR-36](../../docs/PLAN/02-REQUIREMENTS.md) | Commit an audit event (actor = host command, action, target, time, outcome) in the same SQLite WAL transaction as every state-changing admin action (`ADR-035`, Hard Rule 8). | Audit write failure rolls back bootstrap or network mutation; mutation failure rolls back audit event. | `P1-03` transaction fault-injection tests (`AC-18`, `NFR-18`). |
| [FR-37](../../docs/PLAN/02-REQUIREMENTS.md) | Preserve `/api/v1` contract compatibility and 1:1 operation mapping for `/api/v1/networks` and `/api/v1/health` (`01-MANAGEMENT-API.md`, `ADR-026`) while denying remote `/api/v1` execution until P3 authorization ships (`ADR-035`). | CLI commands map cleanly to documented REST routes/permissions without CLI-only backdoors; remote P1 requests fail closed; `GET /healthz` returns liveness only. | `P1-03` HTTP route denial & `/healthz` tests; P3 parity mapping review. |

No existing functional requirement is weakened or bypassed.

## 07 — Quality targets and measurement

Applicable NFRs: `NFR-08` (private keys local), `NFR-10` (no unauthenticated fallback), `NFR-12` (no secrets in telemetry/fixtures), `NFR-18` (atomic audit), `NFR-24` (repository interface isolation, SQLite WAL for 1.0 per `ADR-024`), `NFR-27` (secret-free operational logs), `NFR-28` (API parity contract preserved), `NFR-29` (audit retention governed by `Q-10`), and `NFR-30` (self-hosted, no SaaS dependency).

- **Scale context (`Q-02`):** Small initial deployment target: up to `5` networks, `50` nodes per network, `20` concurrent relayed sessions (`initial targets`).
- **Numeric parameters:**
  - `1 year` audit event retention and `30 days` operational log retention (`Q-10`, accepted `initial values`).
  - `180 days` default node-key lifetime (`ADR-006`, `initial value`).
  - `limit` default `50`, max `200` for cursor pagination; `24 hours` `Idempotency-Key` retention, `1..128` printable ASCII chars (`00-API-STANDARDS.md`, `ADR-026`, `initial values` for future REST mapping).
  - Controller HTTPS origin port TCP `8443` behind Cloudflare Tunnel TCP `443` (`ADR-039`, `initial value`).
- **Pending targets (`PG-05`):** No numeric CLI command latency or API throughput threshold is claimed (`PG-05` OPEN). Any future timing measurements must record hardware, Go version, SQLite WAL configuration, and dataset size per [Performance targets and method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md) and carry explicit `target`/`estimate`/`initial value` labels until measured.

## 08 — Architecture and trust boundaries

```text
+------------------------------------------------------------------------------+
| Controller Host OS Boundary (Linux amd64/arm64, C-21)                        |
|                                                                              |
|  [Host OS Admin: root]                  [Unprivileged local user]            |
|          |                                         |                         |
|          v (allowed: PG-01 authz check)            v (DENIED fail closed)    |
|  +-------------------------------------------+                               |
|  | zedhub-controller admin ...               |                               |
|  |  - bootstrap (one-time)                   |                               |
|  |  - network create / list / get / update / |                               |
|  |    delete                                 |                               |
|  |  - P1-05 preauth/node & P1-09 ping grants |                               |
|  +---------------------+---------------------+                               |
|                        | direct database access (ADR-070)                   |
|                        | immediate TX + atomic audit (ADR-069/070)           |
|                        v                                                     |
|  +-------------------------------------------+                               |
|  | Repository + Atomic Audit (P1-01, ADR-036)|                               |
|  |  - Embedded Goose migrations pre-serve    |                               |
|  |  - Single tx: state change + audit event  |                               |
|  +---------------------+---------------------+                               |
|                        |                                                     |
|                        v                                                     |
|  +-------------------------------------------+                               |
|  | SQLite WAL DB on Operator FDE Volume      |                               |
|  |  (ADR-037, SG-05; NO node private keys)   |                               |
|  +-------------------------------------------+                               |
+------------------------------------------------------------------------------+
                         ^
                         | HTTPS TCP 443 (Cloudflare edge, ADR-021/034/039)
                         | -> private HTTPS origin TCP 8443 (SG-17 open)
  +----------------------+----------------------+
  | zedhub-controller HTTPS listener            |
  |  - gRPC control services -> P1-05..P1-08    |
  |  - GET /healthz          -> 200 ok (liveness|
  |                             only)           |
  |  - /api/v1/*             -> DENIED in P1    |
  |                             until P3 authz  |
  +---------------------------------------------+
```

**Trust boundaries:**
1. **Controller host privilege boundary (`ADR-035`, `PG-01`):** `zedhub-controller admin ...` trusts only the controller host OS administrator (`root`). It explicitly does **not** protect against a compromised controller host administrator (`ADR-035`, `AB-24`). Unprivileged local users on the controller host must be blocked from invoking admin commands or reading the controller database/WAL/keys (`SG-05`).
2. **Remote network boundary (`ADR-035`, `ADR-039`):** Because P3 user authentication, TOTP, cookies, and API tokens do not exist in P1, the controller's HTTPS endpoint denies all `/api/v1/*` remote management requests in P1. Only agent gRPC control (`P1-06`/`P1-07`) and liveness-only `GET /healthz` are active over HTTPS in P1.
3. **Database at rest (`ADR-037`, `SG-05`):** The live SQLite database runs on an operator-managed full-volume-encrypted filesystem; backups use a separate offline operator-held key. Node private keys never enter the database (`NFR-08`).
4. **Plaintext user traffic:** The controller and its admin CLI never process or forward user overlay packet payloads (`C-25`).

## 09 — Control protocol contract

Not directly modified by `P1-03`. Agent control communication (`zedhub.control.v1`, gRPC over TLS 1.3 via the shared controller HTTPS endpoint per `ADR-039`) is specified in `P1-06`, `P1-07`, `P1-08`, and [Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md).

**Boundary proving no unintended effect:**
- `zedhub-controller admin ...` never exposes a gRPC management surface for remote administration and never weakens TLS 1.3 or Ed25519 machine-key challenge authentication (`P1-07`, `ADR-040`).
- Network creation, updates, and deletions committed by `P1-03` modify persistent `Networks` state that `P1-04`, `P1-05`, and `P1-08` read only after transaction commit; uncommitted or rolled-back admin transactions are never visible to control streams (`ADR-030`).
- No protobuf schema changes are required for `P1-03`, preserving `buf lint` and `buf breaking` compatibility (`NFR-21`).

## 10 — Data plane and WireGuard

`P1-03` does not configure WireGuard interfaces, peer keys, or packet filters directly (`P1-09` and `P1-10` own `zedhubd` data-plane execution).

**Boundary proving safety:**
- Network prefixes created or updated by `P1-03` constrain `P1-04` IPAM pools and therefore constrain the `/32` and `/128` host addresses emitted in peer `AllowedIPs` (`P1-09`, Hard Rule 6).
- `P1-03` provides no flag or option to disable WireGuard encryption, enable plaintext fallback, widen peer `AllowedIPs`, or bypass default-deny packet filtering (`ADR-029`, Hard Rules 3 and 4).

## 11 — Agent and local host integration

`P1-03` executes on the **controller host** (`zedhub-controller`), not on member agent hosts (`zedhubd` / `zedhub`).

**Boundary and controller-host integration obligations:**
- **Distinct from agent local socket (`01-ADMIN-RBAC.md` L120):** `zedhub` (agent CLI) communicates with `zedhubd` over the agent's restricted local socket (`P1-11`, `SG-06`) for `up`, `down`, `status`, and `ping`. `zedhub-controller admin ...` is a separate controller-host administrative interface (`01-COMPONENTS-AND-BOUNDARIES.md` L15) and must never be conflated with the agent socket.
- **Controller-host privilege and exposure (`ADR-035`, `ADR-070`):** Only root on the Linux controller host may invoke `zedhub-controller admin ...`. Refuse a non-root caller before reading or mutating controller state. Open the database directly through the repository even while the daemon runs; no admin socket or new network management surface is added. The database, WAL/SHM files and containing directory are root-owned and root-only (`0600` files, `0700` directory; ADR-070; P1-01 section 11).
- **Schema refusal (ADR-075, ADR-080):** Refuse older, dirty, or newer schemas with safe nonzero failure and leave schema, domain state, audit, revision and outbox unchanged; the CLI does not migrate. The daemon migrates earlier schemas forward in order. Dirty recovery requires backup restoration (ADR-061). Numeric exit categories and P1-to-P3 bootstrap handoff remain PG-01; pinned-driver and supported-upgrade evidence remains PG-12. The audit actor is the host command plus subcommand; do not read or trust SUDO_USER or another caller-controlled attribution value (ADR-075).
- **Daemon visibility (`ADR-070`, `ADR-051`):** The daemon polls committed outbox rows with new `commit_pos` values every `1 second` (`initial value`), preserving ADR-051 sequencer/cutover rules. A separate CLI process cannot rely on an in-memory notification. Propagation may lag by the poll interval plus delivery; no measured latency guarantee is claimed.

## 12 — NAT traversal, roaming and path selection

Not applicable to `P1-03`. STUN discovery, disco probing, candidate exchange, UPnP-IGD/NAT-PMP/PCP, and roaming belong to Phase 2 (`PG-10`, `PG-13`, `SG-11`) under [NAT traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md). `P1-03` administrative operations operate solely on controller configuration and database state and introduce no candidate, probe, or path-selection state.

## 13 — Relay behavior and resource limits

Not applicable to `P1-03`. `zedhub-relay` forwarding and relay map management (`relay:read`, `relay:manage`, `/api/v1/relays`) belong to Phase 2 (`PG-07`, `PG-11`, `SG-04`, `ADR-039`) under [Relay architecture](../../docs/ARCHITECTURE/06-RELAY.md) and [Management API](../../docs/API/01-MANAGEMENT-API.md). `P1-03` neither manages relays nor routes user traffic through the controller.

## 14 — Keys, enrollment and lifecycle

- **No private keys in `P1-03`:** `zedhub-controller admin ...` never generates, accepts, stores, exports, or logs node machine, WireGuard node, or disco private keys (`NFR-08`, Hard Rule 1).
- **Pre-auth key & node administration hosting (`P1-05` boundary):** `P1-03` establishes the host-admin CLI boundary and network lifecycle; `P1-05` extends `zedhub-controller admin` with pre-auth key (`create`, `list`, `revoke`) and node lifecycle (`list`, `get`, `rename`, `disable`, `enable`, `remove`) subcommands, and `P1-09` extends it with directed ICMP/ICMPv6 echo grant subcommands (`ADR-029`). Any pre-auth key creation hosted on the CLI (`P1-05`) must output the raw key once to stdout only (never logging it) and verify only its cryptographic verifier is persisted.
- **Manual approval fail-closed (`ADR-032`):** Because manual approval (`pending` state and `POST .../approve`) is a Phase 3 feature, `P1-03` network creation and update MUST fail closed if an operator attempts to set `require_approval = true` in Phase 1 (`09-ENROLLMENT-AND-NODE-LIFECYCLE.md` L93).
- **Network deletion vs node lifecycle (`ADR-031`):** `zedhub-controller admin network delete` deletes only an **empty** network. If any `active`, `disabled`, or `expired` nodes exist in the network, deletion fails closed. Whether `removed` node tombstones (whose IP allocations are retained without reuse in P1 per `ADR-031`) block network deletion or are purged/archived with the network remains **OPEN under `PG-12` / `PG-16`** (`P1-04` §17).

## 15 — Identity, admin authorization and network ACL

1. **Interim P1 authorization (`ADR-035`, `PG-01`):**
   - Local `zedhub-controller admin ...` invocations require host OS administrator identity (`root` on Linux), acting with `owner` authority (`01-ADMIN-RBAC.md` L71).
   - Remote `/api/v1/*` management access is **denied** in Phase 1 until Phase 3 authentication (Argon2id local accounts, global-admin TOTP, CSRF-protected sessions) and RBAC authorization (`P3-04`) are implemented. No temporary unauthenticated `/api/v1` management bypass is permitted (`P1-03` DoD).
   - If any network-scoped REST route were ever enabled, every request would have to authenticate, authorize against the resource's real network, and reject cross-network access (`AB-15`, Hard Rule 5). Under `ADR-035`, P1 keeps `/api/v1/*` denied for all remote callers.
2. **One-time bootstrap boundary (`01-ADMIN-RBAC.md`, `ADR-035`):**
   - `zedhub-controller admin bootstrap` succeeds at most once while unbootstrapped. Repeated invocations fail closed without overwriting bootstrap state or granting credentials.
   - No default password, recovery bypass, or implicit remote admin account exists in Phase 1 (`00-IDENTITY-AND-SESSIONS.md` L37).
3. **Separation from packet ACL (`01-ADMIN-RBAC.md` L100-112):**
   - Creating a network or holding host-admin `owner` authority grants **zero** overlay packet reachability (`ADR-029`, `PG-04`). Overlay traffic requires explicit P1 directed echo grants (`P1-09`) or P3 compiled ACL policy (`P3-05`..`P3-07`).

## 16 — Data model, transactions and migration

Governing contracts: [Data Model](../../docs/DATABASE/00-DATA-MODEL.md), `ADR-004` (SQLite WAL default), `ADR-024` (single controller, no HA for 1.0), `ADR-036` (embedded Goose migrations), and `ADR-037` (at-rest FDE + separately encrypted backups).

### Logical entities owned or mutated by `P1-03`

The ten-table P1 physical schema, keys, indexes and retention are accepted by ADR-061/062/071 in P1-01 section 16 and the data-model document. Migration 2 adds the single-row `installation` table (installation ID and bootstrap time) without changing migration 1; bootstrap writes that row and its audit event in one immediate transaction. The P1-to-P3 first-owner handoff remains PG-01; populated-network deletion semantics remain PG-16.

| Logical entity | Required facts for `P1-03` | Invariants & constraints |
|---|---|---|
| **Bootstrap / installation state** (`ADR-071`) | One-time installation ID and bootstrap timestamp in the single-row `installation` table added by migration 2. | A constraint permits at most one row; repeated `admin bootstrap` is rejected atomically. P1-to-P3 first-owner handoff remains `PG-01`. |
| **Networks** | Stable network ID, unique network name, explicit IPv4 CIDR prefix, generated unique IPv6 ULA `/48` prefix, `require_approval` flag (`false` in P1), node-key expiry setting (`180 days` `initial value`), `created_at`, `updated_at`, version/ETag token for future optimistic concurrency. | Unique network name; unique ULA `/48` across installation; non-null valid IPv4 prefix; `require_approval = false` enforced in P1; parent foreign-key anchor for nodes, pre-auth keys, allocations, grants, and network-scoped audit events. |
| **Audit events** | Event ID, actor (host command identifier per `ADR-035` / `01-ADMIN-RBAC.md`, e.g. `cli:zedhub-controller-admin` plus subcommand; `SUDO_USER` handling open in `PG-01`), action (`system.bootstrap`, `network.create`, `network.update`, `network.delete`), `network_id` (nullable for global `system.bootstrap`), target resource ID, outcome, timestamp, safe non-secret summary. | **Committed in the exact same SQLite WAL transaction as the mutation** (Hard Rule 8, `NFR-18`). Never contains secrets, private keys, or credentials (`SC-12`, `AB-21`). Retention policy governed by `Q-10` (`1 year` `initial value`). |

### Transactions, migrations, and at-rest protection

- **Repository boundary (`P1-01`):** Only the internal repository package executes parameterized SQL; `cmd/zedhub-controller` and domain services invoke repository methods and never assemble raw SQL strings (`AGENTS.md`, `00-GO-STANDARDS.md`).
- **Atomic audit transaction rule (`ADR-069`, `ADR-070`, `ADR-071`, `ADR-074`):** The CLI invokes repository methods directly; only the repository executes parameterized SQL. Every mutator uses a short immediate WAL transaction, validates preconditions, writes state and its audit event in that same transaction, and commits. A netmap-visible change also increments policy revision and inserts an outbox row atomically (`ADR-051`). Failure rolls back all effects. Maximum 4 open/4 idle connections (`initial values`); `busy_timeout=5000` (`initial value`, ADR-061). Still-busy business transactions return distinct `store.ErrBusy` without automatic retry (`ADR-069`). During setup, only switching a new database to WAL may retry `SQLITE_BUSY` every 15 ms, bounded by `busy_timeout`; no other initialization operation retries (ADR-074).
- **Migrations (`ADR-036`, `ADR-061`, `ADR-066`, `ADR-070`, `ADR-071`, `ADR-074`):** The daemon applies embedded Goose migrations under lock before serving; migration 2 adds `installation` without changing migration 1. The CLI refuses dirty/newer schemas without mutation; dirty recovery requires backup restoration. Driver selection is modernc.org/sqlite (ADR-066). Pinned-driver/Goose locking, transaction/dirty-state verification and supported older-schema/upgrade compatibility remain PG-12. ADR-069/074 fix immediate writes, pool and retry policy: no business-transaction retry, with only bounded busy retry for the initial WAL switch.
- **Encryption at rest (`ADR-037`, `SG-05`):** The live SQLite database and WAL files must reside on an operator-managed full-volume-encrypted filesystem, and every backup must be encrypted with a separate offline operator-held key (`02-BACKUP-AND-RESTORE.md`). Supported volume mechanisms and key-loss recovery remain **OPEN under `SG-05`**.

## 17 — REST API, CLI and console

### P1 Remote REST behavior (`ADR-035`)

- Under `ADR-035`, remote management is **denied** until Phase 3 authorization (`P3-01`..`P3-04`) exists. In Phase 1:
  - `GET /healthz` (outside `/api/v1`) returns `200 ok` with no body/metadata beyond liveness (`01-MANAGEMENT-API.md` L103).
  - All `/api/v1/*` management routes (including `/api/v1/networks...` and `/api/v1/health`) **fail closed** (no unauthenticated handler execution; safe RFC 9457 Problem Details error with `Cache-Control: no-store`).
  - Note on baseline doc alignment: [Management API](../../docs/API/01-MANAGEMENT-API.md) currently labels network/node/preauth-key/health routes as `Phase: P1` (predating `ADR-035`), while `ADR-035` explicitly defers remote management until P3 authorization exists. `P1-03` implements the CLI operations below and preserves the exact `/api/v1` contract mapping for P3 activation without exposing unauthenticated P1 REST routes.

### P1 Admin CLI to future REST & Console parity mapping (Hard Rule 7)

| P1 Controller CLI (`zedhub-controller admin ...`) | Actor / P1 authz | Future REST route (`P3+`, `/api/v1`) | RBAC permission (`ADR-026`) | API Standards & Console parity (`00-API-STANDARDS.md`, `00-CONSOLE.md`) |
|---|---|---|---|---|
| `admin bootstrap` | Host OS admin (`root`) only; one-time (`ADR-035`) | *No remote REST route* (local host-only bootstrap per `01-ADMIN-RBAC.md` L70) | Host-only (`owner` creation once while no owner exists) | Host-only by design; P3 creates initial `owner` account/TOTP; atomic `system.bootstrap` audit event. |
| `admin network create --name <name> --ipv4-prefix <cidr> [--key-expiry <dur>]` | Host OS admin (`root`) | `POST /api/v1/networks` | `network:create` (`owner` only) | `camelCase` JSON; `Idempotency-Key` (1–128 ASCII, `24h` `initial value`; `422` on body mismatch); returns `ETag`; atomic `network.create` audit; P4 Console `Networks` create screen. |
| `admin network list` | Host OS admin (`root`) | `GET /api/v1/networks` | `network:read` (scoped to caller's networks in P3+) | Cursor pagination (`limit` default `50`, max `200`, `initial values`; `nextCursor`); `Cache-Control: no-store`; P4 Console `Networks` list view. |
| `admin network get <id-or-name>` | Host OS admin (`root`) | `GET /api/v1/networks/{net}` | `network:read` (checked against real network) | Returns `ETag`, IPv4/IPv6 prefixes, overlap advisory (`P1-04`); cross-network lookup fails closed (`AB-15`); P4 Console `Networks` detail view. |
| `admin network update <id-or-name> [--name ...] [--ipv4-prefix ...] [--key-expiry ...]` | Host OS admin (`root`) | `PATCH /api/v1/networks/{net}` | `network:update` (`owner`, `network-admin`) | Requires `If-Match` matching `ETag` (`412` on stale value); rejects unsupported P1 manual approval or unsafe populated-network prefix change (`PG-16`); atomic `network.update` audit; P4 Console `Networks` settings form. |
| `admin network delete <id-or-name>` | Host OS admin (`root`) | `DELETE /api/v1/networks/{net}` | `network:delete` (`owner` only) | Deletes empty network only (conflict error if non-empty); idempotent HTTP `DELETE`; atomic `network.delete` audit; P4 Console `Networks` delete confirmation modal. |
| *(Downstream `P1-05`)* `admin preauth-key create / list / revoke` | Host OS admin (`root`) | `POST/GET/DELETE /api/v1/networks/{net}/preauth-keys` | `preauthkey:create`, `preauthkey:read`, `preauthkey:revoke` | One-time secret returned once on `create`, omitted on `Idempotency-Key` replay; P4 Console `Enrollment keys`. |
| *(Downstream `P1-05`)* `admin node list / get / rename / disable / enable / remove` | Host OS admin (`root`) | `GET/PATCH/POST/DELETE /api/v1/networks/{net}/nodes...` | `node:read/update/delete` | P3 adds `approve`, `expire`, `tags`; P4 Console `Nodes`. |
| *(Downstream `P1-09`)* `admin grant create / list / revoke` (P1 ping grants) | Host OS admin (`root`) | Superseded by `GET/PUT /api/v1/networks/{net}/policy` in P3 | `policy:read/write` | P1/P2 `ADR-029` echo grants only; P3 replaces with versioned JSON ACL policy (`PG-03`); P4 Console `ACL policy`. |

- **Future P3+ REST requirements preserved:** RFC 9457 Problem Details (`application/problem+json`), `camelCase` JSON fields, opaque string IDs, UTC RFC 3339 timestamps, `Cache-Control: no-store` on authenticated responses, `ETag`/`If-Match` on concurrently edited networks, and `Idempotency-Key` on `POST /api/v1/networks`.
- **CLI diagnostics & safety:** `zedhub-controller admin` errors must provide safe, actionable summaries without SQL internals, stack traces, or secrets (`02-ERRORS-LOGGING-AND-CONTEXT.md`, `AB-21`). Non-root/dirty/newer invocations return nonzero (`ADR-070`); busy is distinct without automatic retry (`ADR-069`). Exact numeric exit-code assignments remain PG-01. Direct database access is accepted by ADR-070, not an open transport choice.

## 18 — Addressing, routing and DNS

- **Addressing (`P1-04`, `ADR-031`):**
  - `admin network create` requires an explicit admin-supplied IPv4 CIDR prefix (e.g., carved from `100.64.0.0/10` by default, or an alternative non-conflicting range). It must never silently invent a default IPv4 mask.
  - Controller generates a unique random IPv6 ULA `/48` prefix (`fd00::/8`) checked against existing networks in the controller DB (`P1-04`).
  - Creating or inspecting a network whose IPv4 prefix overlaps `100.64.0.0/10` (or flagged conflict range) surfaces the `R-06` overlap advisory clearly to the operator without modifying host routes.
  - **Open (`PG-16`):** Exact eligible IPv4 prefix lengths, reserved host addresses, populated-network `admin network update --ipv4-prefix` behavior (fail closed on non-empty networks in P1 until resolved), and `removed` tombstone behavior on `admin network delete`.
- **Routing and DNS:** Subnet/exit routing (`P4`, `PG-16`) and internal/split DNS (`P3`, `PG-17`) are out of scope for `P1-03`.

## 19 — Failures, recovery and compatibility

| Failure class | Required behavior and open contracts |
|---|---|
| **Controller loss or partition** | With only the daemon stopped, root can still run direct-DB administration against accessible compatible storage (`ADR-070`). Changes remain durable for later committed-state/outbox reads (`ADR-051`). Host/storage loss makes administration unavailable; new enrollments require the daemon. Already-enrolled nodes retain established WireGuard tunnels using their last authorized netmap (`FR-09`, `NFR-16`), bounded by `SG-01` offline validity rules. |
| **Relay / direct-path loss** | Not applicable to `P1-03` local controller administration; relay/direct data-plane failures do not alter controller database state or bypass remote `/api/v1` denial. |
| **Host interruption** | **Crash mid-command:** SQLite WAL rolls back uncommitted transactions so neither partial network state nor an orphaned audit event is persisted. **Encrypted volume locked/missing after reboot (`ADR-037`, `SG-05`):** Controller fails closed at startup if the encrypted volume is not unlocked or the DB cannot be opened/migrated. **Running daemon + CLI contention:** Both open the DB directly; immediate transactions and the ADR-061 busy timeout serialize writes. Still busy returns a distinct error without automatic retry (`ADR-069`/`ADR-070`). Daemon outbox polling runs every `1 second` (`initial value`). **Migration failure:** Embedded Goose migration failure aborts startup before serving (`ADR-036`; dirty recovery requires backup restoration under ADR-061; implementation evidence remains PG-12). |
| **Clock skew** | Audit event timestamps record controller host UTC time (RFC 3339). Timestamp source and clock-sync expectations across logs/audit remain **OPEN under `PG-29`**. Network uniqueness and one-time bootstrap enforcement do not rely on wall-clock comparisons. |
| **Mixed versions** | Embedded schema version is tracked by Goose (`ADR-036`); incompatible older binaries or corrupted schema versions fail closed at startup (`00-DATA-MODEL.md` L123). REST `/api/v1` compatibility rules (`PG-25`) and `zedhub.control.v1` major-version compatibility (`NFR-21`, `PG-08`) are preserved without breaking changes. |

## 20 — Threats, abuse cases, controls and detection

Canonical identifiers follow [Attack Surface and Scenarios](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [Security Controls Baseline](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), and [Detection and Incident Response](../../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md).

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| **AB-01** (membership/admin boundary) | Bootstrap state and network membership boundary; attacker/caller attempts repeated `admin bootstrap`, creates network with unsupported P1 `require_approval=true`, or invokes admin mutation without audit commit. | `SC-03`, `SC-12`: One-time bootstrap check in serialized transaction; fail-closed P1 rejection of manual approval (`ADR-032`); atomic state+audit commit (`NFR-18`). | `DET-06`, `DET-07`: Unexpected admin/membership mutation or failed bootstrap/admin attempt signals. | **P1 (`P1-03`):** `TestAB01_Bootstrap_OneTimeEnforced`, `TestAB01_Network_UnsupportedApprovalFailsClosed`, `TestAB01_AdminMutation_AuditFailureRollsBack`. |
| **AB-15** (early P1 regression & remote denial) | Tenant/network state and remote management boundary; remote unauthenticated caller sends `/api/v1/networks...` requests in P1, or caller substitutes another network ID / attempts non-empty network deletion or cross-network mutation. | `SC-10`, `SC-12`: Remote `/api/v1/*` denied fail closed in P1 (`ADR-035`); network-scoped lookup validates real resource identity; empty-check on delete; atomic audit. | `DET-07`: Denied `/api/v1` requests and denied/invalid administrative attempts without secret disclosure. | **P1 early regression (`P1-03` DoD):** `TestAB15_RemoteManagementAPI_DeniedInP1`, `TestAB15_Network_CrossScopeAndNonEmptyDeleteRejected` (complete multi-role RBAC `AB-15` matrix remains **P3-04**). |
| **AB-20** (host privilege parallel) | Controller host administrative authority; unprivileged local OS user on controller host executes `zedhub-controller admin ...` or accesses root-only controller DB files directly (`ADR-070`). | `SC-14`, `ADR-035`: Host OS administrator (`root`) enforcement (`PG-01`); root-only permissions on controller directory/database/WAL/SHM files (`ADR-070`); no admin socket. | `DET-09` / `DET-10`: Denied local admin invocation and unexpected DB/file access signals. | **P1 (`P1-03`):** `TestAB20_ControllerAdminCLI_UnprivilegedUserDenied` (exact OS check aligned with `PG-01` resolution). |
| **AB-21** | Diagnostics, errors, logs, and audit events; attacker or operator triggers invalid CIDR, duplicate network, already-bootstrapped, or denied `/api/v1` errors with synthetic sentinel secrets in environment/flags/headers. | `SC-11`, `SC-12`, `NFR-12`: Never log/echo credentials, private keys, tokens, or raw SQL internals in CLI output, HTTP Problem Details, logs, metrics, or audit payloads. | `DET-08`: Synthetic sentinel scans across CLI stdout/stderr, HTTP responses, logs, and audit rows. | **P1 (`P1-03`):** `TestAB21_AdminAndAPIDenial_NoSecretsOrInternalsInOutput`. |
| **AB-22** (residual context) | Controller SQLite DB, WAL, and backups; host/storage attacker copies live DB or backup media. | `SC-15`, `ADR-037`: Live DB on operator full-volume-encrypted filesystem; backups encrypted with separate offline key; no node private keys stored. | `DET-10`: DB/backup access and integrity signals. | **P5 (`AB-22`):** Backup/restore encryption and DB-dump non-secret inspection (`SG-05`). |
| **AB-24** (trust limit) | Compromised controller host administrator abuses `zedhub-controller admin` or modifies DB/logs directly. | `SC-17`, `ADR-035`: Explicitly documented trust boundary—host OS admin is trusted in baseline; `ADR-019` network lock is Proposed for P5 only. | `DET-06`, `DET-10`: External audit preservation boundary noted (`PG-29`). | **P5 (`AB-24`):** Document baseline controller/host-admin trust limit explicitly. |

### Mandatory abuse-case test list (`P1-03`)

All tests below use synthetic data and synthetic sentinels only (never real credentials or production data) and are required before `P1-03` can transition to `DONE`:

1. **`TestAB01_Bootstrap_OneTimeEnforced`** — First authorized invocation of `zedhub-controller admin bootstrap` succeeds and commits its `system.bootstrap` audit event; a second invocation (sequential or concurrent under `-race`) fails closed without modifying bootstrap state or writing a duplicate bootstrap record.
2. **`TestAB01_Network_UnsupportedApprovalFailsClosed`** — Attempting `admin network create` or `admin network update` with manual approval enabled (`require_approval = true`) fails closed in P1 with zero persisted network change.
3. **`TestAB01_AdminMutation_AuditFailureRollsBack`** — Inject a storage/constraint failure on the audit insert path during `bootstrap`, `network create`, `network update`, and `network delete`; verify against real SQLite WAL that the entire transaction rolls back and zero network or bootstrap mutations persist.
4. **`TestAB15_RemoteManagementAPI_DeniedInP1`** — Send `GET`, `POST`, `PATCH`, and `DELETE` requests to `/api/v1/networks`, `/api/v1/networks/{net}`, `/api/v1/networks/{net}/nodes`, `/api/v1/networks/{net}/preauth-keys`, and `/api/v1/health` on the controller HTTP/HTTPS listener; assert every request fails closed (denied RFC 9457 Problem Details response, `Cache-Control: no-store`, zero state read/mutation), while `GET /healthz` returns `200 ok` with no body/state disclosure.
5. **`TestAB15_Network_CrossScopeAndNonEmptyDeleteRejected`** — Verify network update/delete targets exact network ID/name boundaries (rejecting mismatched/nonexistent IDs safely), non-empty network deletion fails closed while nodes exist, and populated-network IPv4 prefix updates fail closed per `PG-16`.
6. **`TestAB20_ControllerAdminCLI_UnprivilegedUserDenied`** (`ADR-070`) - Run bootstrap, network create/list/get/update/delete and downstream P1 mutators as a non-root Linux user. Assert nonzero denial before DB open/read/mutation, zero domain/audit/revision/outbox changes and no secret/SQL disclosure. Exercise actual OS credentials in Linux integration tests; a unit-test credential seam alone does not prove filesystem protection. Root-only database/directory/WAL/SHM permissions must independently deny non-root access.
7. **`TestAB21_AdminAndAPIDenial_NoSecretsOrInternalsInOutput`** — Supply synthetic sentinel strings in CLI arguments/environment and denied HTTP headers/bodies during success, invalid-input, conflict, and panic/error paths; assert zero sentinels, SQL statements, or stack traces appear in CLI stdout/stderr, HTTP Problem Details, structured logs, or `AuditEvent` records.

### ADR-069/070 regression cases (planned, not executed)

- **`TestAdminCLI_DirtyOrNewerSchemaRefused` (`ADR-070`):** Invoke each admin command as root against dirty and separately newer-schema fixtures. Assert nonzero refusal, no migration/repair/downgrade, no schema/domain/audit/revision/outbox mutation and safe diagnostics. Repeat with daemon stopped.
- **`TestAdminCLI_CommittedChangeObservedByDaemonPoller` (`ADR-070`, `ADR-051`):** Run a daemon poller and a separate authorized CLI process against real WAL. The CLI commits a netmap-visible mutation, audit, policy revision and outbox row in one immediate transaction. Advance a controlled clock through the `1 second` poll (`initial value`); assert the daemon reads the new `commit_pos` without in-memory notification and delivers it in sequencer order. Assert rollback invisibility. Also commit while the daemon is stopped, restart it and verify durable visibility via snapshot/outbox cutover. Coordinate with P1-08; this is required evidence, not an implemented poller/test claim.
- **`TestAdminCLI_BusyReturnsDistinctErrorWithoutRetry` (`ADR-069`):** Hold an immediate lock from another process beyond `busy_timeout=5000` (`initial value`). Assert one CLI repository attempt returns distinct busy failure and nonzero exit, with no partial state/audit/revision/outbox effects or replay after lock release. Count attempts; timing alone is insufficient. Only a fresh explicit caller invocation may retry. P1-01 section 21 covers pool bounds and initialization-busy conformance.

## 21 — Test plan, acceptance and evidence

No test below has been executed by authoring this specification. Per [Test Strategy](../../docs/TESTING/00-TEST-STRATEGY.md) and [Acceptance Criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), `P1-03` requires passing local evidence (`ADR-025`, no CI for now) across:

| Test layer | Planned cases and assertions | Acceptance / AB mapping |
|---|---|---|
| **Unit / property** | Network name validation, explicit IPv4 CIDR parsing and rejection of missing/invalid prefixes (`PG-16`), `100.64.0.0/10` overlap advisory generation (`R-06`), random IPv6 ULA `/48` validation (`fd00::/8`), P1 `require_approval=true` rejection, CLI flag parsing and bounded inputs, RFC 9457 error serialization without stack traces. | `FR-01`, `FR-05`, `FR-06`, `AC-04` |
| **Storage integration (real SQLite WAL)** | Embedded Goose migration startup (`ADR-036`), one-time bootstrap persistence across DB close/reopen, network CRUD persistence across restart, ULA `/48` uniqueness constraint, non-empty network deletion rejection, concurrent admin writes (`go test -race` on Linux VM), forced audit-write failure rollback (`NFR-18`). | `AC-04`, `AC-18`, `FR-10`, `FR-36`, `AB-01` |
| **Component / CLI & HTTP boundary** | `zedhub-controller admin` authorization check for `root` vs unprivileged caller (`PG-01`); HTTP listener denies all `/api/v1/*` management routes in P1 (`ADR-035`) while serving liveness-only `GET /healthz`. | `FR-22`, `FR-37`, `AC-08`, early `AB-15`, `AB-20` |
| **Abuse suite (`make test-abuse`)** | Automated `TestAB01*`, `TestAB15*`, `TestAB20*`, `TestAB21*` tests listed in Section 20. | `AB-01`, `AB-15`, `AB-20`, `AB-21` |
| **Build & static checks** | `make check` (`gofmt`, `golangci-lint`, `go vet`, `staticcheck`, `gosec`, `govulncheck`, `scripts/proto-check.sh`), `make test` (`-race`), and `make build-all` (Linux `amd64`/`arm64` for `zedhub-controller`). | `NFR-22`, `NFR-23` |
| **NAT lab (`make test-lab`)** | `P1-03` itself touches controller admin/DB/HTTP boundaries rather than WireGuard packets; integrated `P1-13` NAT-lab runs will exercise `P1-03`-created networks with `P1-04`..`P1-12`. | `AC-04`, `AC-06` (via `P1-13`) |
| **Performance** | No `P1-03` numeric latency/capacity target claimed (`PG-05` open). | N/A (`PG-05`) |

**Evidence to retain in `MEMORY/records/` (when implemented):** Git commit SHA, Linux host OS/kernel, Go toolchain version, full sanitized outputs of `make check`, `make test`, `make test-abuse`, and `make build-all` (`ADR-025`), plus sentinel-redaction verification logs.

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| **Phase work** | `P1-03` may enter `WIP` only after `P0-10` is `DONE`, `P1-01` is `DONE`, and all blocking open decisions (`PG-01`, `PG-12`, `PG-16` P1 subset, `SG-05` P1 scope) are resolved. Do not implement P3 local accounts, TOTP, sessions, RBAC grants, or remote `/api/v1` management handlers in Phase 1 (`ADR-035`). |
| **Deployment / release** | `zedhub-controller` targets Linux `amd64`/`arm64` (`C-21`, `ADR-016`). Reference deployment (`ADR-021`, `ADR-039`) exposes one controller HTTPS endpoint via Cloudflare TCP `443` -> `cloudflared` -> private HTTPS origin TCP `8443` (`initial value`, origin auth open in `SG-17`); operators may also run on a public IP (`ADR-034`). Live database must reside on an operator-managed full-volume-encrypted filesystem (`ADR-037`). |
| **Operation** | Audit events retain actor = host command (`ADR-035`), action, target, UTC timestamp, and outcome; retention follows `Q-10` (`1 year` audit, `30 days` operational logs, `initial values`). Every backup must be encrypted with a separate offline operator-held key (`ADR-037`, `02-BACKUP-AND-RESTORE.md`). Follow `00-LOGS-METRICS-ALERTS.md` for `Audit write failure` alerts (treat admin operation as failed). |
| **Documentation** | When `P1-03` is implemented, record completion in `MEMORY/records/` and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md` in the same commit. Note that [Management API](../../docs/API/01-MANAGEMENT-API.md) currently marks `/api/v1/networks*` and `/api/v1/health` as `Phase: P1` (pre-`ADR-035`); reconcile that phase column with `ADR-035` (remote management denied until P3) via a deliberate doc update rather than exposing unauthenticated P1 routes. Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect of implementation. |
| **Completion record** | Record implementation, review, and local `make` evidence (`ADR-025`) in `MEMORY/records/` and update `MEMORY/MEMORY-INDEX.md` and `MEMORY/CHANGELOG.md` after completion. |

### Open decisions blocking or constraining `P1-03`

| Backlog / ADR ID | Exact unanswered question | Affected contract | Needed before |
|---|---|---|---|
| **[PG-01](../../TASKS/BACKLOG.md#plan-gaps)** (`ADR-035`, `ADR-070`, `ADR-075`, `ADR-080`) | Numeric CLI exit categories and P1-to-P3 first-owner bootstrap handoff remain open. Effective UID 0, host-command/subcommand attribution, ignoring caller-provided identity, direct DB access, schema refusal, no admin socket and polling are settled. | Sections 03, 04, 05, 08, 11, 15, 16, 17, 20 | Before the affected P1-03 behavior is implemented |
| **[PG-12](../../TASKS/BACKLOG.md#plan-gaps)** (`ADR-036`, `ADR-061`, `ADR-062`, `ADR-066`, `ADR-069`, `ADR-071`, `ADR-074`) | Pinned-driver/Goose locking, transaction and dirty-state verification; supported multi-version upgrade matrix and older-schema CLI compatibility. Physical schema/retention/recovery, installation-table representation, driver and pool/retry policy are accepted. P1-to-P3 bootstrap handoff remains PG-01. | Sections 05, 14, 16, 19 | P1-01/P1-03 implementation readiness |
| **[PG-16](../../TASKS/BACKLOG.md#plan-gaps)** (`ADR-031`, `ADR-077`, `ADR-078`, `ADR-079`) | P1 prefix limits/reservations, IPv6 host layout, and immutable populated-network/deletion rules are decided. Exact local host-route inspection/reporting and Phase 4 routing behavior remain open. | Sections 05, 14, 17, 18, 20 | P1-04 overlap reporting / Phase 4 routing |
| **[SG-05](../../TASKS/BACKLOG.md#security-gaps)** (`ADR-037`) | Supported full-volume encryption mechanisms, key loss and recovery behavior, and tested restore evidence requirements (`AB-22`). | Sections 08, 16, 19, 20, 22 | `P1-01` storage / `P5` hardening |
| **[PG-29](../../TASKS/BACKLOG.md#plan-gaps)** & **[Q-10](../../TASKS/BACKLOG.md#owner-questions)** | Log/audit export format, rotation, disk-pressure handling, timestamp source and clock-sync expectations (`PG-29`); owner confirmation of `1 year` audit / `30 days` log retention (`Q-10` accepted `initial values`). | Sections 07, 16, 19, 22 | `P1` logging / `P3` audit API |
| **[PG-25](../../TASKS/BACKLOG.md#plan-gaps)** | Management API rate limits per route group and API version retirement policy (constrains future P3+ `/api/v1/networks` exposure, not P1 host CLI). | Section 17 | `P3` REST exposure |
