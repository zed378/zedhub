# P3-02 — Sessions and CSRF Protection

**Status:** Implemented in round 82 (ADR-196). Where a section still shows an option or a value that differs from ADR-196, the ADR applies.

This specification defines the target contract for Phase 3 card [P3-02](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-02--sessions-and-csrf-protection): browser cookie sessions, server-side session storage and revocation, CSRF proof and `Origin` verification, REST serving alongside gRPC on the single controller endpoint, HTTP server limits and deadlines, RFC 9457 error behavior, and secret-free telemetry. It connects [Identity and Sessions](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), [API Standards](../../docs/API/00-API-STANDARDS.md), [Management API](../../docs/API/01-MANAGEMENT-API.md), [Console](../../docs/FRONTEND/00-CONSOLE.md), accepted ADRs, and backlog entry `SG-07` to the current controller code. Accounts, password verification, Argon2id parameters, recovery codes, and TOTP enrollment/verification belong to `P3-01`; this document names only the interface between `P3-01` and `P3-02`.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | `P3-02`, Phase 3 (Policy, Identity, and DNS). Surfaces: `controller`, `protocol` (HTTP REST boundary), `db`. Prerequisites: Phase 2 exit gate (not yet accepted) and `P3-01`. |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-27. |
| Decision status | Accepted inputs: [ADR-004](../DECISIONS.md), [ADR-010](../DECISIONS.md), [ADR-012](../DECISIONS.md), [ADR-018](../DECISIONS.md), [ADR-021](../DECISIONS.md), [ADR-024](../DECISIONS.md), [ADR-025](../DECISIONS.md), [ADR-026](../DECISIONS.md), [ADR-034](../DECISIONS.md), [ADR-035](../DECISIONS.md), [ADR-036](../DECISIONS.md), [ADR-037](../DECISIONS.md), [ADR-039](../DECISIONS.md), [ADR-040](../DECISIONS.md), [ADR-046](../DECISIONS.md), [ADR-049](../DECISIONS.md), [ADR-060](../DECISIONS.md), [ADR-061](../DECISIONS.md), [ADR-062](../DECISIONS.md), [ADR-066](../DECISIONS.md), [ADR-067](../DECISIONS.md), [ADR-069](../DECISIONS.md), [ADR-070](../DECISIONS.md), [ADR-075](../DECISIONS.md), [ADR-076](../DECISIONS.md), [ADR-080](../DECISIONS.md), [ADR-082](../DECISIONS.md), [ADR-084](../DECISIONS.md), [ADR-085](../DECISIONS.md), [ADR-087](../DECISIONS.md), [ADR-119](../DECISIONS.md), [ADR-121](../DECISIONS.md), [ADR-123](../DECISIONS.md), [ADR-124](../DECISIONS.md), [ADR-125](../DECISIONS.md), [ADR-128](../DECISIONS.md), [ADR-137](../DECISIONS.md), [ADR-138](../DECISIONS.md), [ADR-141](../DECISIONS.md), [ADR-147](../DECISIONS.md), [ADR-153](../DECISIONS.md), [ADR-156](../DECISIONS.md), [ADR-159](../DECISIONS.md), [ADR-160](../DECISIONS.md), [ADR-161](../DECISIONS.md), [ADR-163](../DECISIONS.md). Proposed (unresolved): [ADR-019](../DECISIONS.md) (network lock, P5). Open decisions for this card: `OD-P302-1` through `OD-P302-12` (section 22). |
| Traceability | Functional: `FR-27`, `FR-28`, `FR-36`, `FR-37`, `FR-38` ([requirements](../../docs/PLAN/02-REQUIREMENTS.md)). Non-functional: `NFR-10`, `NFR-11`, `NFR-12`, `NFR-13`, `NFR-18`, `NFR-27`, `NFR-29`, `NFR-30` ([NFRs](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md)). Acceptance: `AC-13`, `AC-14`, `AC-18` ([acceptance criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md)). Abuse cases: `AB-14` (primary), `AB-21` (primary), `AB-25` (primary); regressions `AB-04`, `AB-05`, `AB-10`, `AB-15`. Backlog items: `SG-07`, `SG-12`, `SG-15`, `SG-17`, `PG-07`, `PG-12`, `PG-22`, `PG-25`, `PG-29`, `Q-04`, `Q-05`, `Q-10`, `Q-11` ([backlog](../../TASKS/BACKLOG.md)). |
| Review roles | Controller/storage reviewer, HTTP/TLS transport reviewer, security reviewer, future console integrator. No named assignees. |

## 02 — Problem and intended outcome

Today, remote management over `/api/v1` fails closed. In [`internal/controller/admin/admin.go`](../../internal/controller/admin/admin.go), `runServe` passes a `nil` `RESTHandler` to [`serve.Run`](../../internal/controller/serve/serve.go). `serve.Run` substitutes [`httpapi.NewHandler()`](../../internal/controller/httpapi/httpapi.go), which returns `403 Forbidden` with RFC 9457 Problem Details for every `/api/v1` request ([ADR-035](../DECISIONS.md)). There is no session table in migrations `00001`–`00008`, no cookie handling, no CSRF validation, and no authentication middleware.

This card belongs in Phase 3 so that session authentication, revocation, CSRF protection, and login throttling are implemented and tested at the HTTP boundary before the embedded SvelteKit console ships in Phase 4 ([ADR-018](../DECISIONS.md), [Phase 3 card](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-02--sessions-and-csrf-protection)).

Specified outcome once `P3-02` is implemented:

1. The controller serves REST authentication and session routes under `/api/v1` alongside gRPC `ControlService` and `RelayControlService` on its single TLS 1.3 HTTP/2 listener ([ADR-039](../DECISIONS.md)).
2. Browser sessions use opaque CSPRNG cookies backed by a SQLite `sessions` table that stores only cryptographic hashes of session values and CSRF tokens, never raw values.
3. Idle lifetime (`30 min`, `initial value`) and absolute lifetime (`12 h`, `initial value`) are enforced server-side ([ADR-137](../DECISIONS.md)).
4. Login completion and privilege changes issue fresh session and CSRF values; logout and revocation take effect immediately in SQLite ([ADR-137](../DECISIONS.md)).
5. Every state-changing cookie-authenticated request enforces CSRF proof and `Origin` checks. Unauthenticated login and TOTP completion routes enforce `Origin` checks and login rate limits (`5/min`, `initial value`, [ADR-128](../DECISIONS.md)).
6. Errors follow RFC 9457 Problem Details without disclosing session validity details or secrets. No raw session value, cookie header, CSRF token, password, TOTP secret, or internal error string enters logs, metrics, audit payloads, or error bodies (`AB-21`).

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| Included | Shared HTTP/2 listener multiplexing contract for REST and gRPC; `sessions` table and repository methods; cookie attributes; idle/absolute expiry and renewal rules; logout and revoke-all semantics; CSRF proof and `Origin`/`Sec-Fetch-Site` enforcement; behavior behind Cloudflare Tunnel (`ADR-021`, `ADR-034`, `ADR-147`); HTTP request size caps, deadlines, and login throttling; RFC 9457 error catalog; operational log events and audit records; `P3-01` interface boundary; test and abuse plan. |
| Excluded | Local account schema, Argon2id password hashing, password enrollment/reset, one-time recovery codes, TOTP secret storage, and TOTP verification (`P3-01`); optional OIDC flow and provider trust (`P3-03`, `Q-05`, `SG-12`); role permission matrix and route-level RBAC enforcement (`P3-04`); API tokens (`P4`, `SG-15`); embedded SvelteKit console UI (`P4`, `ADR-018`); backup/restore command implementation (`P5-03`, `ADR-159`); `cloudflared` origin client-certificate verification and `CF-Connecting-IP` trust (`P5`, `ADR-147`, `SG-17`). |
| Out of baseline scope | L2 bridging, mobile apps, Kubernetes operators, SaaS dependencies, third-party VPN compatibility, PostgreSQL backend for 1.0 (`Q-04`, `Q-11`, `ADR-024`), HA controllers, CORS for third-party web origins. |
| Prerequisites | Phase 2 exit gate (not yet accepted; no Phase 3 implementation starts before it). `P3-01` supplies the account/password/TOTP verification interface named in section 04 and section 15. |

## 04 — Actors, ownership and permissions

Session lifecycle operations authenticate a principal; they grant no administrative role by themselves ([Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md), [ADR-026](../DECISIONS.md)). Route-level permission checks belong to `P3-04`.

| Actor | Scope | Permitted `P3-02` actions | Denied actions and boundary |
|---|---|---|---|
| Unauthenticated caller | None | `POST /api/v1/auth/login` (rate-limited, `Origin`-checked); `POST /api/v1/auth/totp` only with a valid pre-TOTP challenge (rate-limited, `Origin`-checked); `GET /healthz`. | All other `/api/v1/*` routes return `401 Unauthorized` (or `403` for host-disabled/CSRF failures; section 17). |
| Pre-TOTP challenge holder (`P3-01` password passed, TOTP pending) | Login flow only | `POST /api/v1/auth/totp` with the bound challenge and valid TOTP code. | Holds no session cookie and no session row; rejected with `401` on `GET /api/v1/me` and every protected route (`AB-25`, [Identity and Sessions](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md)). |
| Authenticated session holder (any role: `owner`, `network-admin`, `network-auditor`, `member`) | Own session | `GET /api/v1/me` (principal metadata and CSRF token); `POST /api/v1/auth/logout` (ends own session). May access other `/api/v1` routes only when `P3-04` authorizes them. | Cannot read or revoke another user's sessions unless granted `user:manage` in `P3-04` (only `owner`). Cannot inspect raw session hashes or other users' CSRF tokens. |
| Global `owner` (via `P3-04`) or local root `zedhub-controller admin` | Installation-global | Triggers revoke-all-sessions on a target user when disabling, deleting, resetting password/TOTP, or changing roles. | Cannot retrieve a user's plaintext session cookie value (only hashes are stored). |
| `zedhubd` agent | Control gRPC stream | Connects to `/zedhub.control.v1.*` over TLS 1.3 HTTP/2 (`ControlService.Connect`). | Never receives or sends session cookies. Sending `application/grpc` to `/api/v1/*` returns `415 Unsupported Media Type` (existing [`server.go`](../../internal/controller/transport/server.go)). |
| Cloudflare Tunnel edge ([ADR-021](../DECISIONS.md), [ADR-034](../DECISIONS.md)) | Control-plane transit (reference topology) | Trusted edge and trusted web origin for HTTPS/gRPC on TCP 443. | Can read and alter cookies, CSRF tokens, passwords, TOTP codes, and API bodies in transit. `HttpOnly`, `Secure`, `SameSite`, CSRF tokens, and log redaction do **not** protect against Cloudflare ([ADR-034](../DECISIONS.md)). |

### Interface between `P3-01` and `P3-02`

`P3-01` owns local accounts, Argon2id password verification, account lockout/throttling policy for passwords and TOTP, recovery codes, and TOTP enrollment/verification. `P3-02` depends only on the following logical interface (exact Go package and symbol names are settled at implementation time):

| Direction | Logical operation | Inputs | Outputs | Contract |
|---|---|---|---|---|
| `P3-02` → `P3-01` | `VerifyPassword` | `ctx`, identifier (username/email), password bytes, optional trusted source IP | `userID` (`store.ID`), `accountState`, `totpRequired` (`bool`), `totpEnrolled` (`bool`), `authLevel`, `privilegeVersion` (`uint64`) — or fixed error class (`invalid_credentials`, `account_disabled`, `rate_limited`, `locked`) | Constant-time/uniform failure response; zero secret echo; enforces `P3-01` brute-force controls (`AB-25`). |
| `P3-02` → `P3-01` | `VerifyTOTP` | `ctx`, `userID` (`store.ID`), 6-digit TOTP code bytes (or recovery code if `P3-01` defines it on this path), optional trusted source IP | `verified` result, updated `authLevel` (`totp`), `privilegeVersion` (`uint64`) — or fixed error class (`invalid_code`, `replay`, `rate_limited`, `locked`, `account_disabled`) | Rejects replayed TOTP step and enforces per-account throttling (`AB-25`). |
| `P3-02` → `P3-01` | `GetPrincipal` | `ctx`, `userID` (`store.ID`) | `userID`, `accountState`, `totpRequired`, `totpEnrolled`, `privilegeVersion`, display metadata for `/me` | Called on every authenticated request (or via the same read tx) so disabled accounts fail immediately. |
| `P3-01` / `P3-04` → `P3-02` | `RevokeUserSessionsTx` | `ctx`, `*sql.Tx` (or inside same repository write method), `userID`, `reason`, `nowUnix`, `AuditInput` | count of revoked rows | Runs inside the **same** `BEGIN IMMEDIATE` transaction as password change, TOTP reset, account disable/delete, or role change ([ADR-061](../DECISIONS.md), Hard rule 8). |

## 05 — User flows and state transitions

### 5.1 Session states

A persisted session is in one of four effective states:

- **Absent:** no matching `token_hash` row (or deleted by pruning).
- **Active:** `revoked_at IS NULL`, `now < idle_expires_at`, and `now < abs_expires_at`.
- **Expired:** `revoked_at IS NULL`, and `now >= idle_expires_at` or `now >= abs_expires_at`.
- **Revoked:** `revoked_at IS NOT NULL`. Terminal; cannot be reactivated.

A pre-TOTP login challenge is **not** a session and has no row in `sessions` (see `OD-P302-7`).

### 5.2 Transition table

| Initiating actor | Prior state | Authorization / check | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| Unauthenticated caller | Absent (or existing cookie discarded) | `Origin` check + login rate limit + `P3-01` `VerifyPassword` ok; `totpRequired == false` and `totpEnrolled == false` | `POST /api/v1/auth/login` | New `Active` session (fresh CSPRNG token and CSRF secret); any prior session cookie presented on the request is revoked (`reason = 'relogin'`) | `200 OK`, `Set-Cookie` (section 17.2), JSON body with `csrfToken` and user summary, `audit_events` row (`session.create`) committed in same tx. |
| Unauthenticated caller | Absent | `Origin` check + login rate limit + `P3-01` `VerifyPassword` ok; `totpEnrolled == true` | `POST /api/v1/auth/login` | No session created; short-lived pre-TOTP challenge created (`P3-01`/`OD-P302-7`) | `200 OK` (or `202`), no session cookie set, body indicates `totpRequired: true` and returns opaque challenge handle bound to `userID`. |
| Unauthenticated caller | Absent | `Origin` check + login rate limit + `P3-01` `VerifyPassword` ok; `totpRequired == true` and `totpEnrolled == false` | `POST /api/v1/auth/login` | No session created | Fails closed per `P3-01` contract (no admin session without TOTP; [ADR-137](../DECISIONS.md), `AB-25`). |
| Pre-TOTP challenge holder | Challenge active | `Origin` check + rate limit + valid unexpired unused challenge + `P3-01` `VerifyTOTP` ok | `POST /api/v1/auth/totp` | Challenge consumed atomically; new `Active` session (`auth_level = 'totp'`) created | `200 OK`, `Set-Cookie`, JSON body with `csrfToken` and user summary, `audit_events` row (`session.create`) committed in same tx. |
| Pre-TOTP challenge holder | Challenge active | Bad TOTP code, expired/replayed challenge, or rate limit hit | `POST /api/v1/auth/totp` | No session created; challenge consumed or counted per `P3-01` | `401 Unauthorized` (or `429`), no cookie set, sanitized log event. |
| Authenticated caller | `Active` | Valid cookie, `now < idle_expires_at`, `now < abs_expires_at`, `P3-01` account active, `privilegeVersion` matches | Safe request (`GET`, `HEAD`, `OPTIONS`) | `Active`; `last_seen_at` and `idle_expires_at = min(now + 1800, abs_expires_at)` updated if throttle interval elapsed (`OD-P302-8`) | Request proceeds to `P3-04` authorization. |
| Authenticated caller | `Active` | Valid cookie + active account + `Origin` check + constant-time CSRF proof match | State-changing request (`POST`, `PUT`, `PATCH`, `DELETE`) | `Active`; `last_seen_at` / `idle_expires_at` updated as above | Request proceeds to `P3-04` authorization. |
| Authenticated caller | `Active` | Missing/invalid CSRF proof or hostile `Origin` | State-changing request | Unchanged (`Active`) | `403 Forbidden` (RFC 9457), zero state mutation, no secret logged (`AB-14`). |
| Authenticated caller | `Active` | Valid cookie + `Origin` check + CSRF proof match | `POST /api/v1/auth/logout` | `Revoked` (`revoked_at = now`, `revoked_reason = 'logout'`) | `204 No Content`, `Set-Cookie` clearing cookie (`Max-Age=0`), `audit_events` row (`session.logout`) in same tx (`ADR-137`). |
| Caller with expired/revoked/unknown cookie | `Expired`, `Revoked`, or `Absent` | Cookie lookup fails validity | Any protected request | Unchanged | `401 Unauthorized` (identical RFC 9457 body for all three cases), clearing cookie optional on `401` (`Max-Age=0`). |
| `P3-01` / `P3-04` admin action | `Active` (1..N sessions of user) | Password change, TOTP reset, account disable/delete, or role downgrade/revocation | `RevokeUserSessionsTx` | All matching rows `Revoked` (`revoked_reason` set) | Commits atomically with the account/role mutation and its `audit_events` row. Subsequent requests with old cookies return `401` immediately. |
| `P3-01` / `P3-04` self-service privilege elevation | `Active` | User completes TOTP enrollment or gains a role on an already-logged-in session | Session renewal (`OD-P302-4`) | Old row `Revoked` (`revoked_reason = 'rotated'`); new row `Active` with fresh token, CSRF secret, and new `privilege_version` | New `Set-Cookie` and fresh `csrfToken` returned; old cookie immediately invalid (`AB-14`). |
| Restore procedure (`P5-03`) | Any | Database backup restore ([ADR-123](../DECISIONS.md), [ADR-161](../DECISIONS.md)) | Restore transaction | All rows `Revoked` (`revoked_reason = 'restore'`) or deleted | Commits in one transaction with restore audit event before listener binds. |

### 5.3 Denied, interrupted, and retry flows

- **Interrupted login / commit failure:** If SQLite returns `store.ErrBusy` or the audit insert fails during `POST /auth/login` or `POST /auth/totp`, the transaction rolls back, **no** `Set-Cookie` header is written, and the controller returns `503 Service Unavailable` (for `ErrBusy`) or `500 Internal Server Error`. No partial session row exists.
- **Interrupted logout:** If `POST /auth/logout` fails to commit, the controller returns `503`/`500` and does **not** report `204`. The session remains valid until retried or expired; the client must retry logout before clearing UI state as "signed out".
- **Retry / idempotency:** Auth endpoints (`POST /auth/login`, `POST /auth/totp`, `POST /auth/logout`) **do not** store or replay responses via `Idempotency-Key` ([API Standards](../../docs/API/00-API-STANDARDS.md) forbids replaying secrets). Submitting an `Idempotency-Key` on those routes is either ignored or rejected with `400`; `Set-Cookie` and `csrfToken` are never cached.
- **Concurrent login and revocation:** Because SQLite writes run sequentially inside `withWriteTx` (`BEGIN IMMEDIATE`, [ADR-061](../DECISIONS.md), [`open.go`](../../internal/controller/store/sqlite/open.go)), a revocation committing before session creation marks the user disabled (or bumps `privilege_version`); a revocation committing after session creation marks the new session revoked. No race produces an active session for a disabled user.

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Planned test reference |
|---|---|---|---|
| `FR-27` | Local login completes through `P3-01` password and required TOTP checks; a pre-TOTP state grants no session. | `POST /auth/login` issues no session cookie when TOTP is required/enrolled; `POST /auth/totp` issues one only after valid TOTP proof. | `TestAB25_PreTOTPChallengeDeniedOnProtectedRoutes` |
| `FR-28` | Every protected `/api/v1` request resolves the session from the database and validates expiry, revocation, account status, and `privilege_version` before `P3-04` authorization. | Revoked, expired, unknown, and malformed cookies all return `401` on every route. | `TestAB14_ExpiredRevokedAndUnknownSessionsRejected` |
| `FR-36` | Session creation, logout, rotation, and revocation commit their `audit_events` row in the same transaction (`OD-P302-9` scopes failed logins). | Forced audit failure rolls back session insertion/revocation and sends no `Set-Cookie`. | `TestSQLite_SessionAuditFailureRollsBack` |
| `FR-37` | Serve `/api/v1/auth/login`, `/api/v1/auth/totp`, `/api/v1/auth/logout`, and `/api/v1/me` on the single controller HTTPS/HTTP/2 endpoint alongside gRPC. | REST and `ControlService.Connect` share port 8443/443 without cross-protocol interference. | `TestTransport_RESTBesideGRPCAndHealthz` |
| `FR-38` | Same-origin cookie session and CSRF proof protect every state-changing cookie-authenticated `/api/v1` request before the P4 console exists. | Missing/invalid CSRF token or wrong `Origin` returns `403` with no mutation. | `TestAB14_CSRFAndOriginChecks` |

No existing functional requirement is weakened.

## 07 — Quality targets and measurement

Scale context: `Q-02` ([ADR-126](../DECISIONS.md)) targets up to `5` networks, `50` nodes per network, and a small administrator count on a single SQLite controller (`ADR-024`, `ADR-069` pool of `4` open and `4` idle connections, `initial value`).

No latency or throughput number for REST sessions has been measured. All numeric values below are `initial value` and not measured capacity:

| Parameter | Value | Label | Basis |
|---|---|---|---|
| Idle session lifetime | `30 minutes` (`1800 s`) | `initial value` | [ADR-137](../DECISIONS.md) |
| Absolute session lifetime | `12 hours` (`43200 s`) | `initial value` | [ADR-137](../DECISIONS.md) |
| Login rate limit | `5` requests/min per source address and account | `initial value` | [ADR-128](../DECISIONS.md) |
| Session token entropy | `32` bytes (`256` bits, CSPRNG) | `initial value` | Matches [ADR-032](../DECISIONS.md) credential entropy scale |
| CSRF token entropy | `32` bytes (`256` bits, CSPRNG) | `initial value` | Matches session token entropy |
| `last_seen_at` DB update throttle | `60 s` | `initial value` | `OD-P302-8` (reduces SQLite write contention) |
| Active sessions per user | `10` | `initial value` | `OD-P302-6` |
| Global active session rows | `1000` | `initial value` | Bounds SQLite size under small `Q-02` scale |
| Auth endpoint request body cap | `4 KiB` (`4096` bytes) | `initial value` | Prevents oversized auth JSON (`AB-04`) |
| General REST request body cap (until per-route limits in P3-05) | `1 MiB` (`controlproto.MaxControlMessageBytes`) | `initial value` | Existing [`server.go`](../../internal/controller/transport/server.go) |
| REST request handler deadline | `10 s` (matching `UnaryRPCDeadline`) | `initial value` | Matches [ADR-046](../DECISIONS.md) unary deadline |
| HTTP header read timeout | `10 s` | `initial value` | Existing [`server.go`](../../internal/controller/transport/server.go) |
| HTTP max header bytes | `64 KiB` (`65536` bytes) | `initial value` | Existing [`server.go`](../../internal/controller/transport/server.go) |
| HTTP/2 `WriteByteTimeout` | `5 s` | `initial value` | Existing [`server.go`](../../internal/controller/transport/server.go) |
| Shutdown timeout | `5 s` | `initial value` | Existing [`serve.go`](../../internal/controller/serve/serve.go), [ADR-121](../DECISIONS.md) |
| Operational log retention | `30 days` | `initial value` | `Q-10`, [ADR-125](../DECISIONS.md) |
| Audit event retention | `1 year` | `initial value` | `Q-10` |
| Controller resident memory at `Q-02` scale | `<= 256 MiB` | `target` | [ADR-126](../DECISIONS.md) (`PG-05`) |

## 08 — Architecture and trust boundaries

```text
+-------------------+       TLS 1.3 / HTTP/2 (TCP 443)       +---------------------------+
| Browser (P4 SPA)  | -------------------------------------> | Cloudflare edge (optional |
| or HTTP client    |   Cookie __Host-zedhub_session         | reference topology,       |
|                   |   Header: Origin, X-CSRF-Token         | ADR-021, ADR-034)         |
+-------------------+                                        +-------------+-------------+
                                                                           |
                                                             TLS 1.3 / h2 (TCP 8443 origin;
                                                             origin mTLS deferred to P5,
                                                             ADR-147, SG-17)
                                                                           v
+-------------------+       TLS 1.3 / h2 (gRPC)              +---------------------------+
| zedhubd agent     | -------------------------------------> | zedhub-controller         |
+-------------------+   /zedhub.control.v1.*                 | transport.Server          |
                        /zedhub.relay.v1.*                   |  routeHTTP2:              |
                                                             |   gRPC -> grpcServer      |
                                                             |   /healthz -> liveness    |
                                                             |   /api/v1/* -> REST mux:  |
                                                             |    Origin + rate limit    |
                                                             |    Body cap + deadlines   |
                                                             |    Session + CSRF mw      |
                                                             |    P3-01 auth interface   |
                                                             |    P3-04 RBAC middleware  |
                                                             +-------------+-------------+
                                                                           |
                                                             BEGIN IMMEDIATE (WAL, FULL)
                                                                           v
                                                             +---------------------------+
                                                             | SQLite controller.db      |
                                                             |  sessions (hashes only)   |
                                                             |  audit_events             |
                                                             |  (P3-01 users/TOTP)       |
                                                             +---------------------------+
```

### 8.1 Serving REST beside gRPC on the one controller endpoint

[`internal/controller/transport/server.go`](../../internal/controller/transport/server.go) already binds one TLS 1.3 HTTP/2 listener (`MinVersion: tls.VersionTLS13`, `MaxVersion: tls.VersionTLS13`, `NextProtos: []string{"h2"}`) and dispatches inside `routeHTTP2`:

1. Requests not using TLS 1.3 and HTTP/2 (`r.ProtoMajor != 2 || r.TLS == nil || r.TLS.Version != tls.VersionTLS13`) receive `426 Upgrade Required`. (See section 22 `OD-P302-10` regarding HTTP/1.1.)
2. `Content-Type` matching `application/grpc`, `application/grpc+`, or `application/grpc;` routes **only** to `/zedhub.control.v1.*` or `/zedhub.relay.v1.*`. Any gRPC request to `/api/v1`, `/healthz`, or unknown paths receives `415 Unsupported Media Type`.
3. Non-gRPC requests to `/healthz` return liveness without authentication. (See section 22.3 contradiction 1 on response body.)
4. Non-gRPC requests to `/api/v1` or `/api/v1/*` receive `Cache-Control: no-store`, are wrapped in `http.MaxBytesReader`, and pass to `s.cfg.RESTHandler`.
5. **Required changes in `transport/server.go` for `P3-02`:**
   - Set `X-Content-Type-Options: nosniff` on `/api/v1` responses at the router boundary as well as inside the REST handler, so even early rejections carry it.
   - Pass resolved `sourceInfo` via `withSourceInfo(r.Context(), resolveHTTPSource(...))` to `RESTHandler` (currently `routeHTTP2` calls `resolveHTTPSource` only for gRPC paths, not `/api/v1`).
   - Apply a per-request REST body-read and write deadline via `http.ResponseController` (do **not** set global `http.Server.ReadTimeout` or `http.Server.WriteTimeout`, which would terminate long-lived gRPC netmap streams).
   - Keep `default` returning `404` in Phase 3; static SPA fallback serving via `go:embed` belongs to Phase 4 ([ADR-018](../DECISIONS.md)).
   - Wire a real `RESTHandler` in [`serve.Run`](../../internal/controller/serve/serve.go) / [`admin.go`](../../internal/controller/admin/admin.go) only once `P3-01`, `P3-02`, and `P3-04` are ready; keep routes failing closed with `403` when auth dependencies are `nil`.
   - Normalize or reject unexpected path encodings (avoid double-slash or traversal bypasses when matching route prefixes such as `/api/v1/auth/login` vs `/api/v1//auth/login`).
   - Align the `RESTHandler == nil` fallback body in `transport/server.go` with full RFC 9457 (`type`, `title`, `status`, `detail`) matching [`httpapi/httpapi.go`](../../internal/controller/httpapi/httpapi.go).

### 8.2 Behavior behind Cloudflare Tunnel

- Under [ADR-021](../DECISIONS.md) and [ADR-034](../DECISIONS.md), Cloudflare terminates public TLS on TCP 443 and forwards to the private controller origin on TCP 8443 (`initial value`). Cloudflare is an accepted trusted edge and trusted web origin.
- Plaintext cookies, CSRF tokens, passwords, and TOTP codes pass through Cloudflare. No security control in `P3-02` hides them from Cloudflare.
- **Origin mTLS and `CF-Connecting-IP` status:** [ADR-049](../DECISIONS.md) and [ADR-084](../DECISIONS.md) require private-CA mTLS between `cloudflared` and the origin and allow trusting `CF-Connecting-IP` only when that dedicated client certificate is verified, the tunnel path is mandatory, and Cloudflare overwrites the header. However, [ADR-147](../DECISIONS.md) defers origin client-certificate verification and `SG-17` to Phase 5 release acceptance. The current [`serve/config.go`](../../internal/controller/serve/config.go) and [`serve/serve.go`](../../internal/controller/serve/serve.go) **reject** `--cloudflare-overwrites-ip` and `SourceAttributionCloudflareMTLS`.
- Therefore, in Phase 3 behind Cloudflare Tunnel:
  - `transport.TrustedSourceIP(ctx)` returns `ok == false`.
  - Forwarded headers (`CF-Connecting-IP`, `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`) are **never** trusted for source attribution, cookie `Secure` flag decisions, or `Origin` comparison.
  - Because `transport.Server` always terminates TLS 1.3, the cookie `Secure` attribute is unconditionally `true`.
  - Per-source login rate limiting (`5/min`, [ADR-128](../DECISIONS.md)) degrades according to `OD-P302-5` when `TrustedSourceIP` is unavailable.
- **Operators who reject Cloudflare as a trusted edge** run `zedhub-controller` directly on a public address ([ADR-021](../DECISIONS.md)) with `--source-attribution direct-tcp`, where `TrustedSourceIP` uses the TCP peer address (`r.RemoteAddr`).
- **HTTP/2 to origin:** Current `transport/server.go` accepts HTTP/2 only. Behind Cloudflare Tunnel, `cloudflared` must be configured with HTTP/2 origin support (see `OD-P302-10`). The P1-14 tunnel stream test passed on `be62601` ([ADR-156](../DECISIONS.md)) for gRPC streams only; it did not test REST cookie sessions or `Origin` headers.

## 09 — Control protocol contract

Not directly changed by `P3-02`. The gRPC `ControlService.Connect` stream, `RelayControlService.FetchState`, protobuf schemas, `buf breaking` rules, and protocol version negotiation remain unchanged ([ADR-046](../DECISIONS.md), [ADR-067](../DECISIONS.md)). REST session cookies never authenticate gRPC streams, and machine-key authentication never creates a REST session.

## 10 — Data plane and WireGuard

Not applicable. `P3-02` handles management-plane HTTP sessions only; it does not touch WireGuard peer keys, `AllowedIPs`, MTU, or packet filtering.

## 11 — Agent and local host integration

Not applicable. `zedhubd` and the `zedhub` local CLI do not use browser sessions or cookies. The controller's local host CLI (`zedhub-controller admin`) continues to use effective UID 0 direct database access ([ADR-070](../DECISIONS.md), [ADR-075](../DECISIONS.md)), unaffected by REST sessions except when revoking sessions for an affected user.

## 12 — NAT traversal, roaming and path selection

Not applicable. Browser sessions and CSRF checks do not participate in STUN, disco probing, candidate exchange, or path selection.

## 13 — Relay behavior and resource limits

Not applicable. Relays forward WireGuard ciphertext using controller-signed relay tokens and do not accept or verify administrator session cookies.

## 14 — Keys, enrollment and lifecycle

Not changed by `P3-02`. Machine Ed25519 keys, WireGuard Curve25519 node keys, disco Curve25519 keys, pre-auth keys, and relay signing keys remain completely separate from browser session tokens and CSRF secrets. Session tokens are opaque bearer credentials stored as hashes (section 16), not cryptographic signing keys.

## 15 — Identity, admin authorization and network ACL

### 15.1 Authentication order on every `/api/v1` request

1. **Transport guard:** TLS 1.3 + HTTP/2 (`transport/server.go`). Non-gRPC content type.
2. **Response safety headers:** `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY` (and `Content-Security-Policy: frame-ancestors 'none'` on JSON API errors/responses).
3. **Route class:**
   - **Public/pre-auth routes:** `POST /api/v1/auth/login`, `POST /api/v1/auth/totp`. Apply `Origin` check, `Content-Type: application/json` check, `4 KiB` body cap, and login rate limit (`ADR-128`). Skip session cookie requirement.
   - **Session-authenticated routes:** `POST /api/v1/auth/logout`, `GET /api/v1/me`, and all other `/api/v1/*` routes. (Phase 4 API tokens add an alternate bearer branch before CSRF; cookie-authenticated requests always execute steps 4–7.)
4. **Session cookie extraction & parsing:** Read cookie named per `OD-P302-2`. Reject duplicate cookies of the same name (mitigates cookie-tossing). Enforce exact encoded length and character set (`base64url` unpadded, 43 chars for 32 raw bytes) before hashing or querying SQLite.
5. **Database lookup & validity checks:** Compute `token_hash = SHA-256(raw_session_bytes)` (`OD-P302-12`). Query `sessions` by `token_hash` (constant-time comparison of `token_hash` after indexed lookup is redundant for SHA-256 equality, but keep uniform `401` error path). Check:
   - Row exists;
   - `revoked_at IS NULL`;
   - `now < idle_expires_at` and `now < abs_expires_at`;
   - `P3-01` `GetPrincipal` confirms account is active (not disabled/deleted);
   - If `totpRequired` is true on the principal, `auth_level` must be `'totp'`;
   - `sessions.privilege_version == principal.privilegeVersion`.
   Any failure returns the identical `401 Unauthorized` Problem Details body.
6. **CSRF and `Origin` check (state-changing methods: `POST`, `PUT`, `PATCH`, `DELETE`):**
   - **Allowed safe methods:** `GET`, `HEAD`, `OPTIONS` (must perform zero state mutation).
   - **`Origin` check:** Compare request `Origin` header (exact scheme, host, and port — case-normalized scheme/host, default port stripped) against the configured canonical controller origin (`OD-P302-11`). Reject any mismatch or malformed/multiple `Origin` headers with `403`. Reject `Origin: null`. If `Origin` is absent, follow `OD-P302-3`.
   - **`Sec-Fetch-Site` check:** When present, reject `cross-site` and `same-site` (different subdomain on same registrable domain) with `403`; accept `same-origin` (and `none` only if `OD-P302-3` permits).
   - **CSRF proof check:** Require exactly one `X-CSRF-Token` header (`43` chars unpadded base64url = `32` bytes). Compute HMAC-SHA-256 of the fixed label under the raw session token from the cookie and compare with `hmac.Equal` (ADR-196). Never accept CSRF token in query string or form/JSON body.
   - **Content-Type check:** Require `application/json` (ignoring optional `; charset=utf-8` parameter) on `POST`, `PUT`, `PATCH` routes that accept a body, preventing simple HTML form submissions.
   - **CORS:** Emit **no** `Access-Control-Allow-Origin` headers. Preflight `OPTIONS` requests from foreign origins receive no CORS grant.
7. **Idle window update:** If `now - last_seen_at >= 60 s` (`initial value`, `OD-P302-8`), update `last_seen_at = now` and `idle_expires_at = min(now + 1800, abs_expires_at)` in a short conditional `UPDATE ... WHERE session_id = ? AND revoked_at IS NULL AND idle_expires_at > ? AND abs_expires_at > ?`.
8. **Downstream RBAC (`P3-04`) and network ACL:** Pass authenticated principal (`userID`, `sessionID`, `authLevel`) in `r.Context()` to `P3-04`. Cookie validity alone grants no network or admin permission.

### 15.2 Session fixation, renewal, and revocation

- **Login completion:** Always generate a brand-new `session_id` (UUIDv4), 32-byte `raw_session_token`, and 32-byte `raw_csrf_token` from `crypto/rand`. Never reuse a client-supplied token or a pre-login cookie. If a valid cookie was already presented to `POST /auth/login`, revoke that old session in the same transaction (`revoked_reason = 'relogin'`).
- **TOTP completion:** `POST /auth/totp` consumes the pre-TOTP challenge atomically and mints a fresh session (`auth_level = 'totp'`) and fresh CSRF token.
- **Change of rights (`OD-P302-4`):**
  - Role grant removed/downgraded, account disabled/deleted, password changed/reset, TOTP reset/rotated: `P3-01`/`P3-04` calls `RevokeUserSessionsTx` inside the same `BEGIN IMMEDIATE` transaction, revoking **all** active sessions for that user immediately.
  - Self-service TOTP enrollment or privilege elevation on an active session: revoke the old session row (`revoked_reason = 'rotated'`) and issue a fresh session cookie and CSRF token in the same transaction.
- **Logout:** `POST /auth/logout` revokes the current session row (`revoked_reason = 'logout'`) in the same transaction as its audit event and returns `Set-Cookie` with `Max-Age=0`.
- **Residual risk of a valid stolen session (`AB-14`):** Until it expires (`30 min` idle / `12 h` absolute) or is revoked (logout, password/TOTP/role change, admin revocation, restore), a stolen valid session cookie (together with its CSRF token if the attacker also has same-origin access or XSS, or cookie alone for safe `GET` reads) remains accepted. Server-side CSRF proof protects against cross-site forgery, **not** against theft of a live cookie. Operators respond by disabling the user or revoking all sessions for that user.

### 15.3 Login rate limiting (`ADR-128`)

- Configurable rate limit defaulting to `5` requests per minute per source address and account (`initial value`, [ADR-128](../DECISIONS.md)).
- Enforce in bounded memory (mirroring `maxTrackedAdmissionBuckets = 8192` in [`admission.go`](../../internal/controller/transport/admission.go)) using a monotonic clock and zero waiting queues. Evict full/oldest buckets rather than growing unboundedly (`AB-05`).
- Check the rate limit **before** invoking `P3-01` Argon2id verification so unauthenticated floods cannot saturate CPU (`AB-25`, `AB-05`).
- On limit exhaustion, return `429 Too Many Requests` with RFC 9457 body and a bounded integer `Retry-After` header. Do not reveal whether the account exists.
- When `TrustedSourceIP(ctx)` returns `false` (Cloudflare Tunnel before Phase 5 closes `SG-17`), apply `OD-P302-5`.

## 16 — Data model, transactions and migration

### 16.1 Existing schema baseline

Current implemented migrations in [`internal/controller/store/sqlite/migrations/`](../../internal/controller/store/sqlite/migrations/) are `00001_p1_schema.sql` through `00008_relays.sql`:
- `00001`: `networks`, `nodes`, `node_public_keys`, `address_allocations`, `preauth_credentials`, `enrollment_retry_bindings`, `audit_events`, `netmap_outbox`, `echo_grants`
- `00002`: `installation`
- `00003`: rebuilds `audit_events` with nullable `network_id` and no FK to `networks` ([ADR-087](../DECISIONS.md))
- `00004`: `nodes.endpoint`
- `00005`: unique index `nodes_network_name`
- `00006`: `history_epoch`
- `00007`: `node_address_reservations`
- `00008`: `relays`, `relay_map_state`, `relay_signing_keys`, `relay_revocations`

Neither a `users`/`accounts` table nor a `sessions` table exists yet. `P3-01` will introduce the accounts table (e.g., migration `00009`). `P3-02` adds the **next** Goose migration after `P3-01` (exact file number assigned when `P3-01` merges; `zedhub-controller serve` migrates forward under `fileMigrationLocker` per [ADR-036](../DECISIONS.md) and [ADR-080](../DECISIONS.md); `zedhub-controller admin` refuses older, dirty, or newer schemas).

All columns follow SQLite `STRICT`, 16-byte UUIDv4 `BLOB` primary keys ([`store/id.go`](../../internal/controller/store/id.go), [ADR-062](../DECISIONS.md)), UTC signed Unix seconds (`INTEGER`), and parameterized SQL exclusively inside `internal/controller/store/sqlite`.

### 16.2 `sessions` table

```sql
-- +goose Up
-- P3-02: browser session records (ADR-137, SG-07).
-- Stores cryptographic hashes only; never raw session cookies or raw CSRF tokens.
-- References the accounts table created by P3-01 (table/PK name matched when P3-01 merges).
CREATE TABLE sessions (
    session_id BLOB PRIMARY KEY CHECK (length(session_id) = 16),
    user_id BLOB NOT NULL CHECK (length(user_id) = 16)
        REFERENCES users(user_id) ON DELETE CASCADE,
    token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    auth_level TEXT NOT NULL CHECK (auth_level IN ('password', 'totp')),
    privilege_version INTEGER NOT NULL CHECK (typeof(privilege_version) = 'integer' AND privilege_version >= 0),
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    idle_expires_at INTEGER NOT NULL,
    abs_expires_at INTEGER NOT NULL,
    revoked_at INTEGER NULL,
    revoked_reason TEXT NULL CHECK (revoked_reason IS NULL OR revoked_reason IN (
        'logout', 'relogin', 'rotated', 'evicted',
        'password_changed', 'totp_changed', 'role_changed',
        'user_disabled', 'user_deleted', 'admin_revoke', 'restore'
    )),
    CHECK (idle_expires_at >= created_at),
    CHECK (abs_expires_at >= created_at),
    CHECK (idle_expires_at <= abs_expires_at),
    CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL))
) STRICT;

-- Active sessions by user for revocation and per-user concurrency enforcement (OD-P302-6).
CREATE INDEX sessions_user_active
    ON sessions(user_id, created_at, session_id)
    WHERE revoked_at IS NULL;

-- Maintenance pruning of expired and revoked rows (ADR-141 batch <= 1000).
CREATE INDEX sessions_prune_idle ON sessions(idle_expires_at, session_id);
CREATE INDEX sessions_prune_abs ON sessions(abs_expires_at, session_id);
CREATE INDEX sessions_prune_revoked ON sessions(revoked_at, session_id) WHERE revoked_at IS NOT NULL;
```

Notes:
- **No raw secrets:** `token_hash` is `SHA-256(raw_session_token)` (`OD-P302-12`). The CSRF token is not stored: it is HMAC-SHA-256 of a fixed label under the raw session token (ADR-196). Neither `raw_session_token`, `raw_csrf_token`, IP address, nor `User-Agent` is stored in `sessions`.
- **Single-row lookup:** `token_hash` has a `UNIQUE` index, giving O(log n) lookup.
- **No `users` table assumption:** The foreign key target name (`users(user_id)`) is aligned with `P3-01` when `P3-01` lands.
- **Restore behavior ([ADR-123](../DECISIONS.md), [ADR-161](../DECISIONS.md)):** Restore (`P5-03`) marks every non-revoked row `revoked_at = restore_unix, revoked_reason = 'restore'` in the single restore transaction before serving.
- **Retention & pruning:** [`maintainedPublisher`](../../internal/controller/serve/maintenance.go) calls `PruneExpiredSessions(ctx, nowUnix, store.MaxMaintenanceBatchRows)` (batch cap `1000`, `initial value`, [ADR-141](../DECISIONS.md)). Delete rows where `revoked_at IS NOT NULL` and older than a short post-revocation grace (e.g., `24 h`, `initial value`), or where `idle_expires_at <= nowUnix` or `abs_expires_at <= nowUnix`. Failed pruning retries with `1 s`–`30 s` backoff without stopping the controller ([ADR-153](../DECISIONS.md)).

### 16.3 Repository interface additions (`internal/controller/store/repository.go`)

All writes run through `withWriteTx` (`BEGIN IMMEDIATE`, pool `4`/`4`, no automatic retry on `store.ErrBusy`; [ADR-061](../DECISIONS.md), [ADR-069](../DECISIONS.md)):

- `CreateSession(ctx, CreateSessionParams) (*Session, error)` — inserts the session, optionally revokes a prior session (`relogin`/`rotated`), enforces per-user session cap (`OD-P302-6`) and global cap, and writes `audit_events` (`network_id = NULL`, `insertAuditEvent`) in **one** transaction. Audit failure rolls back the session insert.
- `GetSessionByTokenHash(ctx, tokenHash [32]byte) (*Session, error)` — read-only WAL snapshot lookup.
- `TouchSession(ctx, sessionID ID, nowUnix, newIdleExpiresAt int64) (bool, error)` — conditional write updating `last_seen_at` and `idle_expires_at` only if still active and unrevoked.
- `RevokeSession(ctx, RevokeSessionParams) (bool, error)` — sets `revoked_at`/`revoked_reason` and writes `audit_events` in one transaction.
- `RevokeAllUserSessions(ctx, RevokeAllUserSessionsParams) (int64, error)` — revokes all active rows for `user_id` and writes `audit_events` in one transaction (also usable as a tx helper by `P3-01` and `P3-04` mutations so account/role change, revocation, and audit commit atomically).
- `RevokeAllSessionsForRestore(ctx, nowUnix int64, audit AuditInput) (int64, error)` — bulk-revokes all sessions inside the `P5-03` restore transaction ([ADR-123](../DECISIONS.md), [ADR-161](../DECISIONS.md)).
- `PruneExpiredSessions(ctx, nowUnix int64, limit int) (int64, error)` — bounded maintenance delete (`<= 1000` rows per tx).

### 16.4 Migration and rollback

Add the table name `sessions` to `laterApplicationTables` in [`internal/controller/store/sqlite/migrate.go`](../../internal/controller/store/sqlite/migrate.go) at its assigned migration number so startup schema validation fails closed if missing. On a dirty or failing migration, startup halts before binding any listener and recovers from verified backup ([ADR-061](../DECISIONS.md)); never auto-downgrade.

## 17 — REST API, CLI and console

### 17.1 Endpoints owned or gated by `P3-02`

All paths are under `/api/v1`, use JSON `camelCase`, RFC 3339 UTC timestamps, and `Cache-Control: no-store` ([API Standards](../../docs/API/00-API-STANDARDS.md), [Management API](../../docs/API/01-MANAGEMENT-API.md)):

| Method and path | Auth / CSRF / `Origin` | Request body (strict JSON, `4 KiB` cap) | Success response | Key error codes |
|---|---|---|---|---|
| `POST /api/v1/auth/login` | Public; `Origin` check + login rate limit | `{"identifier": "...", "password": "..."}` (exact field names aligned with `P3-01`) | `200 OK`: either `{"totpRequired": false, "csrfToken": "<b64url>", "expiresAt": "<rfc3339>", "user": {...}}` + `Set-Cookie`; or `{"totpRequired": true, "challengeId": "<opaque>"}` (no cookie) | `400`, `401`, `403` (bad `Origin`), `413`, `415`, `429`, `503` |
| `POST /api/v1/auth/totp` | Pre-TOTP challenge; `Origin` check + rate limit | `{"challengeId": "<opaque>", "code": "<6-digits>"}` | `200 OK`: `{"csrfToken": "<b64url>", "expiresAt": "<rfc3339>", "user": {...}}` + `Set-Cookie` | `400`, `401`, `403` (bad `Origin`), `413`, `415`, `429`, `503` |
| `POST /api/v1/auth/logout` | Session cookie + `Origin` check + `X-CSRF-Token` | Empty (or `{}`) | `204 No Content` + clearing `Set-Cookie` | `401`, `403`, `413`, `503` |
| `GET /api/v1/me` | Session cookie (no CSRF required on `GET`) | None | `200 OK`: `{"user": {...}, "roles": [...], "totpEnrolled": bool, "csrfToken": "<rotated-or-session-note>", "sessionIdleExpiresAt": "<rfc3339>", "sessionAbsExpiresAt": "<rfc3339>"}` (see note below) | `401`, `503` |

Note on `csrfToken` in `GET /api/v1/me`: the server computes it from the session cookie (ADR-196), so a reloaded page and several tabs get the same value.

For every other `/api/v1/*` route in [Management API](../../docs/API/01-MANAGEMENT-API.md), `P3-02` runs steps 1–7 of section 15.1 and hands the validated principal to `P3-04`. Routes whose owning card is not implemented stay `403`/`404` as appropriate.

### 17.2 Cookie attributes

Subject to `OD-P302-2`:

```text
Name:       __Host-zedhub_session
Attributes: Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=43200
```

- **Prefix `__Host-`:** enforces `Secure`, `Path=/`, and **no** `Domain` attribute in compliant browsers, binding the cookie to the exact controller origin.
- **`HttpOnly`:** blocks JavaScript access (`document.cookie`) against XSS exfiltration.
- **`Secure`:** always set; listener is TLS 1.3 only ([ADR-039](../DECISIONS.md)).
- **`SameSite=Strict`:** prevents browsers from sending the cookie on cross-site requests (defense-in-depth alongside CSRF proof).
- **`Max-Age=43200` (`12 h`, `initial value`, [ADR-137](../DECISIONS.md)):** matches absolute lifetime; clearing cookie uses `Max-Age=0` with identical `Path=/; HttpOnly; Secure; SameSite=Strict`. Server-side `idle_expires_at` and `abs_expires_at` remain authoritative.
- **No cookie value in JSON, URL, query string, or `Authorization` header.**

### 17.3 RFC 9457 error catalog (`application/problem+json`)

Matches `ProblemDetails` in [`internal/controller/httpapi/httpapi.go`](../../internal/controller/httpapi/httpapi.go) (`type`, `title`, `status`, `detail`; `Cache-Control: no-store`; `X-Content-Type-Options: nosniff`):

| Status | `type` | Trigger | Safe `detail` (non-disclosure) |
|---|---|---|---|
| `400` | `urn:zedhub:problem:bad-request` | Malformed JSON, unknown/duplicate fields, invalid field syntax, invalid path encoding | Fixed category message; never echoes input value. |
| `401` | `urn:zedhub:problem:unauthenticated` | Missing, malformed, duplicate, unknown, expired, or revoked session cookie; bad login password/TOTP/challenge; disabled account | Identical generic message for all invalid-session cases (`"Authentication is required."`) and all bad-credential cases (`"Invalid credentials."`). |
| `403` | `urn:zedhub:problem:csrf-failed` | Missing/invalid `X-CSRF-Token`, mismatched/disallowed `Origin`, disallowed `Sec-Fetch-Site` | Fixed generic message (`"Request origin or CSRF verification failed."`); never reveals token comparison details. |
| `403` | `urn:zedhub:problem:remote-management-disabled` | `RESTHandler == nil` fallback (existing) | Same as [`httpapi/httpapi.go`](../../internal/controller/httpapi/httpapi.go). |
| `405` | `urn:zedhub:problem:method-not-allowed` | Wrong HTTP method; sets `Allow` header | Fixed message. |
| `413` | `urn:zedhub:problem:payload-too-large` | Body exceeds `http.MaxBytesReader` (`4 KiB` auth, route cap otherwise) | Fixed message naming no internal buffer detail. |
| `415` | `urn:zedhub:problem:unsupported-media-type` | Missing/wrong `Content-Type` on body-bearing REST request, or `application/grpc` on non-gRPC path | Fixed message. |
| `426` | (existing `transport/server.go`) | Non-TLS 1.3 or non-HTTP/2 | Existing `"TLS 1.3 HTTP/2 required"`. |
| `429` | `urn:zedhub:problem:rate-limited` | Login/TOTP rate limit exceeded ([ADR-128](../DECISIONS.md)); includes `Retry-After` | Fixed message; no bucket internals or account existence disclosure. |
| `500` | `urn:zedhub:problem:internal-error` | Unexpected failure, failed audit commit, storage error | Fixed message; no SQL, paths, stack trace, or driver error text. |
| `503` | `urn:zedhub:problem:service-unavailable` | `store.ErrBusy` after `busy_timeout` | Fixed retryable message. |

### 17.4 Console contract (Phase 4, [Console](../../docs/FRONTEND/00-CONSOLE.md))

- The console stores `csrfToken` in memory only (never `localStorage`, `sessionStorage`, IndexedDB, URL, or console logs).
- On `401`, the console clears in-memory views and redirects to the login view without showing stale authenticated data.
- On `403` CSRF failure, the console reports failure and does not retry a state change silently.
- On logout, the console shows signed-out state only after `POST /api/v1/auth/logout` returns `204`.
- All states (loading, empty, denied, rate-limited, busy, failed) have explicit UI treatment in Phase 4 (`P4-02`, `P4-03`).

### 17.5 Logging, audit events, and metrics

Operational logs use [`serve.EventLogger`](../../internal/controller/serve/events.go) (`slog` text to `stderr`, UTC host clock, mutex-serialized, fixed allowlisted fields only, no sensitive diagnostic mode; [ADR-125](../DECISIONS.md), [Observability](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md), `AB-21`).

**Proposed new controller events** (must be added to [Observability](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) in the implementation commit):

| `event` | `outcome` | Allowlisted `reason` values | Forbidden fields |
|---|---|---|---|
| `auth_session` | `success` / `failure` | `created`, `logout`, `rotated`, `revoked`, `expired`, `invalid`, `busy`, `failure` | Cookie, token, hash, CSRF token, `session_id`, `user_id`, username, email, IP, `User-Agent`, raw header, raw error text |
| `csrf_rejected` | `failure` | `missing_token`, `invalid_token`, `origin_mismatch`, `fetch_site_rejected`, `missing_origin` | Cookie, CSRF token, `Origin` value, path query, raw header |
| `login_limited` | `failure` | `rate_account`, `rate_source`, `rate_global` | Account identifier, IP address |

**Audit records (`audit_events` table, `network_id = NULL`, committed atomically in `withWriteTx`):**

- `session.create`: `actor` = user UUID text (canonical 36-char), `action` = `"session.create"`, `target_type` = `"session"`, `target_id` = `session_id`, `outcome` = `"success"`, `metadata_json` = `{"authLevel":"password"|"totp"}`.
- `session.logout`: `action` = `"session.logout"`, `target_type` = `"session"`, `target_id` = `session_id`, `metadata_json` = `{"reason":"logout"}`.
- `session.revoke`: `action` = `"session.revoke"` (or `session.revoke_all` with `target_type` = `"user"`), `metadata_json` = `{"reason":"<revoked_reason>","count":<n>}`.
- Failed logins follow `OD-P302-9`.
- **Never** place raw session tokens, hashes, CSRF tokens, cookies, passwords, TOTP codes, or IPs in `metadata_json` (`AB-21`).
- Retention: `1 year` for `audit_events`, `30 days` for operational logs (`Q-10`, `initial value`).

**Planned Prometheus metrics ([ADR-124](../DECISIONS.md), internal listener only, never on public tunnel, bounded labels only):**
- `zedhub_http_session_events_total{outcome,reason}`
- `zedhub_http_csrf_rejected_total{reason}`
- `zedhub_http_login_limited_total{reason}`

## 18 — Addressing, routing and DNS

Not applicable. `P3-02` does not allocate overlay addresses, approve subnet/exit routes, or resolve internal DNS names.

## 19 — Failures, recovery and compatibility

| Failure class | Specified behavior |
|---|---|
| Controller restart | Persisted `sessions` survive in SQLite; valid active sessions remain usable until expiry or revocation. Pre-TOTP volatile challenges (`OD-P302-7`) are discarded and users re-enter their password. |
| SQLite `store.ErrBusy` | No automatic transaction retry ([ADR-069](../DECISIONS.md)); returns `503 Service Unavailable`. Login emits no `Set-Cookie`. Logout does not claim success. |
| Audit write failure | Rolls back the entire `withWriteTx` transaction; no session created, rotated, or revoked without its audit event (Hard rule 8). |
| Controller outage / unreachable | Browser clients fail closed (`401`/network error). Established WireGuard agent tunnels are unaffected ([ADR-045](../DECISIONS.md)). |
| Backup restore (`P5-03`) | All sessions are revoked (`revoked_reason = 'restore'`) in the restore transaction before the listener binds ([ADR-123](../DECISIONS.md), [ADR-161](../DECISIONS.md)). |
| Clock skew | Idle and absolute expiry use controller UTC wall clock (`ADR-125`). A backward clock jump can transiently extend a session until corrected; operators run NTP/chrony. (Optional note: process-local monotonic ceiling on a cached in-memory check would not survive restart.) |
| Mixed versions | Additive `/api/v1` auth routes do not affect `zedhub.control.v1` or `zedhub.relay.v1` wire compatibility. Older Phase 1/2 agents ignore REST entirely. |
| Request cancellation / slow client | Request context cancels downstream SQLite queries. `http.ResponseController` read/write deadlines close stalled HTTP/2 REST streams without closing healthy gRPC streams on other HTTP/2 streams. |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Planned negative test |
|---|---|---|---|---|
| `AB-14` | Session fixation, stolen cookie replay after logout/expiry/revocation, cross-site state change (CSRF), hostile `Origin`, `Sec-Fetch-Site: cross-site`, cookie tossing, missing `Content-Type: application/json`, login CSRF. | Fresh CSPRNG session/CSRF on login and rotation; server-side hashed store; `HttpOnly`/`Secure`/`SameSite=Strict`/`__Host-`; immediate revocation; constant-time CSRF proof + `Origin`/`Sec-Fetch-Site` check; duplicate-cookie rejection; non-disclosure `401`/`403` (`SC-10`, `SC-19`). | `DET-07`: `auth_session`, `csrf_rejected`, audit events | `TestAB14_*` (section 21) |
| `AB-21` | Raw session token, cookie header, CSRF token, password, TOTP secret, `token_hash`, or raw dependency/SQL error leaked in logs, metrics, audit, or RFC 9457 error bodies. | Fixed-category `serve.EventLogger`; sanitized `audit_events`; sentinel `store` errors; zero secret echo in HTTP responses; bounded metric labels; synthetic canary checks (`SC-11`). | `DET-08`: secret-pattern scan in tests | `TestAB21_SessionsAndCSRF_NoSecretInTelemetry` |
| `AB-25` | Password/TOTP brute force, distributed attempts, pre-TOTP bypass to admin routes, lockout/CPU exhaustion before Argon2id. | Rate limiting checked before Argon2id ([ADR-128](../DECISIONS.md)); no session row/cookie before TOTP completes; `P3-01` throttling and lockout (`SC-10`). | `DET-07`: `login_limited`, `auth_session` failures | `TestAB25_LoginRateLimitBeforeArgon2`, `TestAB25_PreTOTPChallengeDeniedOnProtectedRoutes` |
| `AB-04` | Oversized auth JSON, JSON fields that are unknown or repeated, malformed/oversized cookie or `X-CSRF-Token`, malformed `Origin`, weird path encodings (`//api/v1/auth/login`). | `http.MaxBytesReader` (`4 KiB` auth), strict JSON parser (`internal/strictjson` or `DisallowUnknownFields` + dup-key check), bounded header checks, exact `Origin`/cookie parsers, fuzzing (`SC-08`, [ADR-082](../DECISIONS.md)). | `DET-02`: `400`/`413`/`415` bounded rejection counts | `TestAB04_AuthHTTP_BoundsAndMalformedInput`, `FuzzParseSessionCookie`, `FuzzParseOrigin` |
| `AB-05` | Flood of unauthenticated REST requests starving gRPC `ControlService.Connect` streams or exhausting SQLite pool (`4`/`4`). | Tight per-request deadlines; bounded rate-limit bucket map (`8192`); `last_seen_at` write throttle (`OD-P302-8`); separate per-request `ResponseController` deadlines; gRPC streams unaffected by REST overload (`SC-08`). | `DET-02`: `login_limited`, `503` busy responses | `TestAB05_RESTFloodDoesNotStallGRPCStream` |
| `AB-10` | Downgrade to plaintext HTTP or non-TLS 1.3; cookie sent without `Secure`. | Existing TLS 1.3 + HTTP/2 enforcement (`426`); `Secure` flag always set; no HTTP listener (`SC-01`, `SC-02`). | `DET-05` / `transport_error` | `TestAB10_SessionCookiesRequireTLS13AndSecure` |
| `AB-15` | Session cookie used to access another user's session or another network's resource. | `P3-02` binds `logout` and `/me` to the session's own `session_id`/`user_id` only; never trusts caller-supplied `userId`/`sessionId`; `P3-04` enforces network RBAC (`SC-10`, `SC-12`). | `DET-07`: denied requests | `TestAB15_LogoutCannotRevokeOtherUserSession` |

Existing baseline tests verified in the repository (unrelated to unimplemented `P3-02`, kept as regressions):
- `TestParseCFConnectingIP`, `TestAdmissionControllerADR060Budgets`, `TestServerFailClosedWithoutSeamsAndDispatchIsolation`, `FuzzParseCFConnectingIP` ([`internal/controller/transport/server_test.go`](../../internal/controller/transport/server_test.go))
- `TestAB05_ShutdownUsesFiveSecondBudget` ([`internal/controller/serve/shutdown_limits_test.go`](../../internal/controller/serve/shutdown_limits_test.go))
- `TestAB21_ControllerEventsCanary`, `TestAB21_ControllerEventsConcurrentAndDisabled`, `TestAB21_ControllerEventsChallengePreservesFailure` ([`test/abuse/ab_controller_events_test.go`](../../test/abuse/ab_controller_events_test.go))
- `TestAB21_LogHygieneFailureBoundaries` ([`test/abuse/ab_log_hygiene_test.go`](../../test/abuse/ab_log_hygiene_test.go))
- `TestOpen_ADR061PragmasVerifiedPerPoolConnection`, `TestSQLite_ForeignKeysAndDeleteRestrict`, `TestSQLite_DirtyAndIncompatibleMigrationsRefused` ([`internal/controller/store/sqlite/sqlite_test.go`](../../internal/controller/store/sqlite/sqlite_test.go))

## 21 — Test plan, acceptance and evidence

All tests below are **planned** (none exists or has run). Use synthetic users, passwords, TOTP seeds, cookies, and CSRF tokens only. No CI exists ([ADR-025](../DECISIONS.md)): record local `make check`, `make test`, `make test-abuse`, and `go test -fuzz` runs (corpus + `60 s`, `initial value`, [ADR-082](../DECISIONS.md)) with host, Go version, and commit.

| Layer | Planned test / fuzz name | Covers |
|---|---|---|
| Repository (`internal/controller/store/sqlite`) | `TestSQLite_SessionsMigrationAndConstraints` | Forward migration from prior schema, `STRICT` checks, unique `token_hash`, `CHECK (revoked_at IS NULL) = (revoked_reason IS NULL)`, `idle_expires_at <= abs_expires_at`. |
| Repository | `TestSQLite_SessionsStoreHashesOnly` | Raw token and raw CSRF bytes absent from DB dump, WAL, and struct formatting. |
| Repository | `TestSQLite_SessionAuditFailureRollsBack` | Forced `audit_insert` fault rolls back `CreateSession`, `RevokeSession`, `RevokeAllUserSessions`, and rotation (zero partial state). |
| Repository | `TestSQLite_SessionCreateConcurrencyAndCap` | Concurrent logins and revocations serialize cleanly; per-user cap (`OD-P302-6`) enforced atomically. |
| Repository | `TestSQLite_SessionRestoreRevokesAll` | `RevokeAllSessionsForRestore` marks every active session revoked in one tx (`ADR-123`, `ADR-161`). |
| Repository | `TestSQLite_SessionPruneBatched` | Expired/revoked rows pruned `<= 1000`/batch; active rows untouched. |
| Unit / HTTP (`internal/controller/httpapi`, `transport`) | `TestTransport_RESTBesideGRPCAndHealthz` | `/api/v1` and `ControlService.Connect` share TLS 1.3 HTTP/2 listener; `application/grpc` on `/api/v1` gets `415`; headers include `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`. |
| HTTP integration | `TestSession_CookieAttributesAndLifecycle` | `__Host-` prefix, `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, no `Domain`, `Max-Age=43200`; `30 min` idle (injected clock) and `12 h` absolute expiry; `last_seen_at` throttle. |
| HTTP integration | `TestSession_RenewalAtLoginAndPrivilegeChange` | Login revokes prior session and issues new cookie + CSRF token; role downgrade, password change, and TOTP reset immediately revoke all sessions (`401`). |
| HTTP integration | `TestSession_LogoutFailureReportsErrorAndKeepsCookie` | Injected DB error / `ErrBusy` during logout returns `500`/`503`, not `204`, and leaves session unchanged. |
| HTTP integration | `TestSession_LoginFailureLeavesNoPartialRowAndNoCookie` | Injected DB/audit fault during login returns `500`/`503` with no `Set-Cookie` and zero rows inserted. |
| HTTP integration | `TestSession_IdempotencyKeyNeverReplaysCookie` | `Idempotency-Key` on login/totp/logout never replays `Set-Cookie` or `csrfToken`. |
| HTTP integration | `TestSession_ErrorFormatNonDisclosure` | RFC 9457 `application/problem+json` on every error; identical `401` body for missing, malformed, duplicate, unknown, expired, and revoked cookies. |
| Abuse (`test/abuse`) | `TestAB14_ExpiredRevokedAndUnknownSessionsRejected` | Expired, revoked, unknown, duplicate, and wrong-length cookies fail with `401` (`AC-14`). |
| Abuse | `TestAB14_CSRFAndOriginChecks` | Missing/wrong/reused-from-other-session `X-CSRF-Token`, hostile `Origin`, `Origin: null`, `Sec-Fetch-Site: cross-site`/`same-site`, wrong `Content-Type`, and login CSRF rejected with `403` and zero mutation (`AC-14`). |
| Abuse | `TestAB14_CookieFixationAndRotation` | Pre-supplied cookie rejected and never adopted on login; old cookie fails immediately after rotation (`AC-14`). |
| Abuse | `TestAB15_LogoutCannotRevokeOtherUserSession` | User A cannot revoke User B's session through `logout` or crafted parameters (`AC-14`). |
| Abuse | `TestAB21_SessionsAndCSRF_NoSecretInTelemetry` | Synthetic session cookie, raw CSRF token, `token_hash`, password, and TOTP canaries absent from `stderr` logs, `audit_events`, metrics, and HTTP error bodies (`AC-18`). |
| Abuse | `TestAB25_PreTOTPChallengeDeniedOnProtectedRoutes` | Pre-TOTP challenge rejected on `/me`, `logout`, and protected routes; single-use challenge replay rejected (`AC-13`). |
| Abuse | `TestAB25_LoginRateLimitBeforeArgon2` | `6th` request within `1 min` returns `429` with `Retry-After` without calling `VerifyPassword`; both direct-TCP and unavailable-`TrustedSourceIP` modes tested (`AC-13`). |
| Abuse | `TestAB04_AuthHTTP_BoundsAndMalformedInput` | `4 KiB + 1` body returns `413`, duplicate/unknown JSON keys return `400`, path traversal/double slash rejected, oversized cookie rejected. |
| Abuse | `TestAB05_RESTFloodDoesNotStallGRPCStream` | Concurrent unauthenticated REST flood and slow HTTP/2 REST readers do not interrupt an active `ControlService.Connect` stream. |
| Abuse | `TestAB10_SessionCookiesRequireTLS13AndSecure` | TLS 1.2/HTTP/1.1 refused (`426` / TLS error); `CF-Connecting-IP` and `X-Forwarded-Proto` ignored when untrusted. |
| Fuzz (`go test -fuzz`) | `FuzzParseSessionCookie`, `FuzzParseOrigin`, `FuzzDecodeAuthRequest` | Corpus + `60 s` each ([ADR-082](../DECISIONS.md)): no panic, unbounded allocation, or normalization bypass. |

## 22 — Delivery, operations, documentation and open decisions

### 22.1 Delivery, operations, and documentation notes

- **Phase gating:** Do not start `P3-02` implementation until Phase 2 exit is accepted and `P3-01` supplies the account/password/TOTP interface.
- **Documentation updates (in the implementation commit, not this draft):** Update [Identity and Sessions](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) (closing the session parts of `SG-07`), [Data Model](../../docs/DATABASE/00-DATA-MODEL.md) (`sessions` table), [Observability](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) (`auth_session`, `csrf_rejected`, `login_limited`, bounded metrics), and [Management API](../../docs/API/01-MANAGEMENT-API.md) (auth response shapes and `/healthz` reconciliation). Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect (Hard rule 15).
- **Completion record:** Add a `MEMORY/records/` entry and update `TASKS/PROGRESS.md` and `TASKS/PHASE-3-POLICY-IDENTITY-DNS.md` in the implementation commit.
- **Deployment notes:** Document the `--public-origin` flag (if `OD-P302-11` selects `(a)`), `http2Origin` requirement for `cloudflared` (if `OD-P302-10` selects `(a)`), and the Phase 3 trust limit that `CF-Connecting-IP` is not trusted behind Cloudflare Tunnel until Phase 5 closes `SG-17`.

### 22.2 Decisions (closed by ADR-196)

The recommendations below are accepted, except: `OD-P302-1` uses a token derived from the session, `OD-P302-5` has no installation-wide limit (ADR-195), and `OD-P302-7` keeps the step for 5 minutes.

Only questions left unanswered by `docs/` and existing ADRs are listed below.

| ID | Question | Options and cost | Recommendation |
|---|---|---|---|
| `OD-P302-1` | Which CSRF proof mechanism is used (and how does a reloaded SPA recover it)? | **(a)** Server-stored `csrf_token_hash` (32 B CSPRNG), returned in login/TOTP JSON and sent in `X-CSRF-Token`; `GET /api/v1/me` rotates it only when a client explicitly requests rotation or keeps it in memory (re-login on hard refresh). Cost: hard refresh drops in-memory token unless `/me` rotates it (which breaks multi-tab use if rotated unconditionally). **(b)** `HMAC-SHA-256(csrf_key, session_id)` derived with a separate controller-host secret file; `/me` can recompute it safely across tabs and reloads. Cost: adds one more root-only secret file outside SQLite to provision and rotate (like [ADR-076](../DECISIONS.md)). **(c)** Double-submit cookie (`__Host-zedhub_csrf`, `HttpOnly=false`) echoed in `X-CSRF-Token`. Cost: weakest against subdomain/cookie-tossing flaws and exposes a token cookie to JS. | **(a)** (with opt-in or tab-local reload handling settled in P4), or **(b)** if multi-tab hard reload without re-login is mandatory before P4. Recommend **(a)** to avoid adding a new host secret file. |
| `OD-P302-2` | What cookie name and `SameSite` value are used? | **(a)** `__Host-zedhub_session`, `SameSite=Strict`. Cost: never sent on top-level cross-site GET redirects (acceptable because `P3-03` OIDC uses its own short-lived `SameSite=Lax` state cookie). **(b)** `__Host-zedhub_session`, `SameSite=Lax`. Cost: slightly wider browser sending on top-level GET navigations. **(c)** `zedhub_session` without `__Host-` prefix. Cost: loses browser-enforced origin/Path/`Secure` locking. | **(a)**. |
| `OD-P302-3` | How are missing `Origin` headers handled on state-changing cookie-authenticated requests? | **(a)** Fail closed: reject with `403` unless `Origin` is present and matches canonical origin. Cost: non-browser scripts using cookies must explicitly send `Origin` (automation uses P4 API tokens anyway). **(b)** Accept missing `Origin` only when `Sec-Fetch-Site: same-origin` is present. Cost: depends on browser Fetch Metadata; still rejects CLI scripts. **(c)** Allow missing `Origin` and `Sec-Fetch-Site` if `X-CSRF-Token` is valid. Cost: weakens defense-in-depth if a browser proxy strips `Origin`. | **(a)**. |
| `OD-P302-4` | What happens to existing sessions on a change of rights (role grant/removal, password change, TOTP reset)? | **(a)** Rotate the current session token and CSRF token only. Cost: other stolen sessions stay alive across a role downgrade. **(b)** Revoke **all** sessions of the affected user immediately on downgrade/revocation/password/TOTP change; rotate only on self-service TOTP enrollment/login. Cost: user must sign in again on other tabs/devices. **(c)** Keep session IDs and rely solely on `privilege_version` check. Cost: does not rotate session/CSRF tokens after privilege change. | **(b)**. |
| `OD-P302-5` | How is login rate limiting (`5/min` per source and account, [ADR-128](../DECISIONS.md)) enforced behind Cloudflare Tunnel before Phase 5 closes `SG-17`? | **(a)** When `TrustedSourceIP` is unavailable, enforce per-account (`5/min`, `initial value`) plus a bounded global login bucket (e.g., `60/min`, `initial value`). Cost: one attacker can rate-limit an account by identifier (mitigated by `P3-01` lockout rules and alerts); no untrusted header is used. **(b)** Trust `CF-Connecting-IP` early in Phase 3 without closing `SG-17`. Cost: contradicts [ADR-084](../DECISIONS.md), [ADR-121](../DECISIONS.md), and [ADR-147](../DECISIONS.md); spoofable if origin is misconfigured. **(c)** Block remote password login behind the tunnel until Phase 5 closes `SG-17`. Cost: blocks Phase 3/4 usability on the reference deployment. | **(a)**. |
| `OD-P302-6` | What is the concurrent active session limit per user, and what happens at the cap? | **(a)** Cap at `10` (`initial value`) per user; new login revokes the oldest active session (`revoked_reason = 'evicted'`). Cost: an attacker with credentials could evict an admin's session; visible in audit. **(b)** Cap at `10` (`initial value`); reject new login with `429`/`403` until logout/expiry. Cost: stale sessions can temporarily lock out a legitimate admin. **(c)** No per-user cap; global `1000` (`initial value`) row cap only. Cost: one user can exhaust the global table. | **(a)**. |
| `OD-P302-7` | Where are pre-TOTP login challenges stored between `POST /auth/login` and `POST /auth/totp`? | **(a)** SQLite table (hashed challenge ID, short TTL). Cost: DB write per password-valid login attempt and pruning job. **(b)** Volatile bounded in-memory ledger (mirroring [ADR-040](../DECISIONS.md), `60 s` TTL, `initial value`). Cost: controller restart forces re-entering password (rare on single controller, [ADR-024](../DECISIONS.md)). | **(b)**. |
| `OD-P302-8` | How often is `last_seen_at` / `idle_expires_at` written to SQLite for active sessions? | **(a)** On every authenticated request (including `GET`). Cost: serializes every dashboard poll through `withWriteTx` on the `4`-connection pool ([ADR-069](../DECISIONS.md)). **(b)** Only when `now - last_seen_at >= 60 s` (`initial value`). Cost: effective idle timeout is `30–31 min` instead of exact `30 min`. | **(b)**. |
| `OD-P302-9` | Which session events write rows to `audit_events`? | **(a)** All session events including failed logins. Cost: unauthenticated brute force (`AB-25`) inflates `audit_events` and competes for SQLite writes. **(b)** Commit `session.create`, `session.logout`, `session.revoke`, and `session.revoke_all` in `audit_events`; log failed logins and CSRF/rate rejections to operational `slog` only. Cost: failed-login forensics live in `30 day` operational logs (`Q-10`) rather than `1 year` audit. **(c)** Audit admin-triggered revocations only. Cost: misses user login/logout history. | **(b)**. |
| `OD-P302-10` | Should HTTP/1.1 be enabled alongside HTTP/2 on the controller listener? | **(a)** Keep HTTP/2 only (current [`server.go`](../../internal/controller/transport/server.go)). Cost: `cloudflared` must enable HTTP/2 origin support; rare HTTP/1.1-only probes get `426`. **(b)** Enable HTTP/1.1 for `/api/v1` and `/healthz` while keeping gRPC strictly HTTP/2. Cost: larger HTTP parser attack surface and separate header/body handling to test. | **(a)**. |
| `OD-P302-11` | Where does the canonical expected `Origin` come from? | **(a)** Explicit `--public-origin` flag (`https://<host>[:<port>]`), required when REST auth is enabled. Cost: one more flag in `serve` configuration. **(b)** Compare `Origin` against the incoming HTTP `Host` header. Cost: vulnerable if a misconfigured proxy or edge alters `Host`. | **(a)**. |
| `OD-P302-12` | How are session tokens hashed at rest in SQLite? | **(a)** Unsalted `SHA-256(raw_session_token)` for a 256-bit CSPRNG token. Cost: no secret pepper protection, though 256-bit random entropy makes offline guessing infeasible even on DB theft (`AB-22`). **(b)** `HMAC-SHA-256(pepper, raw_session_token)` reusing the [ADR-076](../DECISIONS.md) pre-auth pepper. Cost: couples session validity to pre-auth pepper rotation/loss. **(c)** Separate session pepper file outside SQLite. Cost: one more root-only secret file to manage, back up separately, and lose-check. | **(a)**. |

### 22.3 Contradictions between existing documents and code

None of the contradictions below are decided silently here; resolve each deliberately when updating target docs or implementing `P3-02`:

1. **`/healthz` response format:** [Management API](../../docs/API/01-MANAGEMENT-API.md) says "`GET /healthz` returns `200 ok` with no other content"; [`internal/controller/httpapi/httpapi.go`](../../internal/controller/httpapi/httpapi.go) returns `text/plain` `"ok\n"` with no DB check; [`internal/controller/transport/server.go`](../../internal/controller/transport/server.go) intercepts `/healthz` before `RESTHandler`, calls `HealthCheck` (`Repo.Ping`), and returns JSON `{"status":"ok"}` or `503 {"status":"unavailable"}`.
2. **`RESTHandler == nil` error payload:** [`internal/controller/transport/server.go`](../../internal/controller/transport/server.go) writes `{"title":"forbidden","status":403}` (omitting `type` and `detail`), whereas [API Standards](../../docs/API/00-API-STANDARDS.md) and [`httpapi/httpapi.go`](../../internal/controller/httpapi/httpapi.go) require full RFC 9457 Problem Details.
3. **Who requires TOTP:** [Identity and Sessions](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) says "TOTP is required for all administrators (ADR-137)" (and [ADR-137](../DECISIONS.md) says "admins"), while [ADR-012](../DECISIONS.md), `FR-27`, [card P3-01](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-01--local-accounts-and-totp), [Console](../../docs/FRONTEND/00-CONSOLE.md), and `AB-25` say "global administrators" (`owner`). This affects the `totpRequired` flag passed across the `P3-01`/`P3-02` interface (whether `network-admin` also requires TOTP).
4. **Origin mTLS and `CF-Connecting-IP` timing vs login rate limiting:** [ADR-049](../DECISIONS.md) and [ADR-084](../DECISIONS.md) allow trusting `CF-Connecting-IP` with cloudflared origin mTLS, and [ADR-128](../DECISIONS.md) sets a Phase 3 per-source-address login limit (`5/min`). However, [ADR-147](../DECISIONS.md) defers origin client-certificate verification and `SG-17` to Phase 5, and [`serve/config.go`](../../internal/controller/serve/config.go)/[`serve/serve.go`](../../internal/controller/serve/serve.go) refuse `--cloudflare-overwrites-ip`. Resolved conditionally by `OD-P302-5`.
5. **Restore reconciliation:** [ADR-123](../DECISIONS.md) requires reconciling revocations from an external admin audit record kept outside the database. [ADR-161](../DECISIONS.md) amends ADR-123: no external audit record is required, and restore revokes all pre-auth keys, admin sessions, and API tokens in one transaction.
6. **Gap ownership for session storage:** [Data Model](../../docs/DATABASE/00-DATA-MODEL.md) marks session validation representation as `PG-12`, whereas [Backlog](../../TASKS/BACKLOG.md) assigns cookie/session storage to `SG-07` (with `PG-12` covering physical schema, SQLite driver, and Goose verification).
7. **REST HTTP version:** [ADR-039](../DECISIONS.md) specifies REST over HTTP/2, and [`transport/server.go`](../../internal/controller/transport/server.go) accepts HTTP/2 only (returning `426` on HTTP/1.1), while [API Standards](../../docs/API/00-API-STANDARDS.md) does not warn that HTTP/1.1 clients and default `cloudflared` origins without HTTP/2 enabled fail. Tracked by `OD-P302-10`.
8. **Idempotency replay vs one-time auth cookies:** [API Standards](../../docs/API/00-API-STANDARDS.md) says `POST` requests accept `Idempotency-Key` and replay responses without one-time secrets, without explicitly exempting `POST /auth/login`, `POST /auth/totp`, and `POST /auth/logout` (which carry session cookies and CSRF tokens). This specification exempts those three endpoints.

### 22.4 Pre-readiness check

- Status is Draft; nothing in this specification is implemented, and Phase 2 exit is not claimed as accepted.
- All 22 template sections are present; inapplicable sections (`09`, `10`, `11`, `12`, `13`, `14`, `18`) state why.
- Every unmeasured number is labelled `initial value` or `target`.
- No invented ADR numbers; Proposed `ADR-019` remains Proposed.
- No secrets, real keys, real cookies, or real user data appear.
