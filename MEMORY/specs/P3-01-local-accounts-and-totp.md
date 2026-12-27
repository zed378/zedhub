# P3-01 — Local Accounts and TOTP

**Status:** Implemented in round 82 (ADR-195, ADR-196). The user routes of the management API belong to P3-04. Where a section still shows an option or a value that differs from these decisions, the decision applies.

This specification defines the target contract for Phase 3 card [P3-01](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-01--local-accounts-and-totp): local administrator and user accounts, Argon2id password verification, required TOTP enrollment and verification, single-use recovery codes, brute-force throttling, first-owner handoff from the Phase 1 host bootstrap, minimal role-binding persistence, and atomic audit events. It connects the card to [Identity and Sessions](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md), [Key Management](../../docs/SECURITY/03-KEY-MANAGEMENT.md), [Data Model](../../docs/DATABASE/00-DATA-MODEL.md), [API Standards](../../docs/API/00-API-STANDARDS.md), [Management API](../../docs/API/01-MANAGEMENT-API.md), and accepted decisions `ADR-012`, `ADR-026`, `ADR-034`, `ADR-035`, `ADR-037`, `ADR-049`, `ADR-061`, `ADR-070`, `ADR-071`, `ADR-075`, `ADR-076`, `ADR-084`, `ADR-125`, `ADR-126`, `ADR-128`, `ADR-137`, `ADR-147`, and `ADR-159` to `ADR-161`. Sessions, cookies, and CSRF protection belong to `P3-02`; this document names only the interface between `P3-01` and `P3-02`.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | `P3-01`, Phase 3 (Policy, Identity, and DNS). Surfaces: `controller`, `db`. Prerequisite: Phase 2 exit gate (`P2-12`). Phase 2 exit is not accepted yet ([PROGRESS](../../TASKS/PROGRESS.md)). |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-27. |
| Decision status | **Accepted inputs:** `ADR-001`, `ADR-004`, `ADR-010`, `ADR-012`, `ADR-018`, `ADR-021`, `ADR-024`, `ADR-025`, `ADR-026`, `ADR-034`, `ADR-035`, `ADR-036`, `ADR-037`, `ADR-049`, `ADR-061`, `ADR-062`, `ADR-066`, `ADR-069`, `ADR-070`, `ADR-071`, `ADR-075`, `ADR-076`, `ADR-080`, `ADR-082`, `ADR-084`, `ADR-124`, `ADR-125`, `ADR-126`, `ADR-128`, `ADR-137`, `ADR-138`, `ADR-141`, `ADR-147`, `ADR-159`, `ADR-160`, `ADR-161`, `ADR-163`. **Proposed (unresolved):** `ADR-019` (network lock, P5). **Open gaps:** `SG-07` (primary), `PG-01` (P1-to-P3 bootstrap handoff), `PG-05` (capacity measurement), `PG-12` (encryption/custody of TOTP secrets, migration parity), `PG-25` (per-route rate limits), `SG-05` (at-rest volume and key custody), `SG-17` (origin mTLS and `CF-Connecting-IP` verification, deferred to Phase 5 by `ADR-147`), `PG-44` (P3-04 RBAC questions). **Open decisions in this spec:** `OD-P3-01-1` through `OD-P3-01-8` (section 22). |
| Traceability | **FR:** `FR-10`, `FR-22`, `FR-27`, `FR-28`, `FR-36`, `FR-37` ([02-REQUIREMENTS](../../docs/PLAN/02-REQUIREMENTS.md)). **NFR:** `NFR-08`, `NFR-10`, `NFR-12`, `NFR-13`, `NFR-18`, `NFR-22`, `NFR-27`, `NFR-29`, `NFR-30` ([03-NON-FUNCTIONAL-REQUIREMENTS](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md)). **Constraints:** `C-01`, `C-17`, `C-27`, `C-28`, `C-30`, `C-31`, `C-32`, `C-33`, `C-37`. **Acceptance:** `AC-13`, `AC-18` ([06-ACCEPTANCE-CRITERIA](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md)). **Controls & detection:** `SC-10`, `SC-11`, `SC-12`, `SC-15`, `SC-18`, `SC-20`; `DET-07`, `DET-08`, `DET-10`. **Abuse cases:** `AB-25` (primary), `AB-21` (primary); regressions `AB-04`, `AB-05`, `AB-14` (boundary), `AB-15` (boundary), `AB-20` (host CLI boundary), `AB-22` (at-rest context). |
| Review roles | Controller/identity implementer, storage/migration reviewer, security reviewer (cryptography, throttling, secret redaction, no-bypass recovery), operator reviewer. No named assignees. |

No new `FR`, `NFR`, `C`, `AC`, `AB`, `SC`, or `DET` IDs are allocated here.

## 02 — Problem and intended outcome

Phase 1 restricts controller administration to the Linux host root CLI (`ADR-035`, `ADR-070`, `ADR-075`). All `/api/v1/*` routes return `403 Forbidden` via `internal/controller/httpapi/httpapi.go`. No user account, password hash, TOTP secret, or role-binding table exists in migrations `1`–`8`.

Once implemented, `P3-01` delivers:

1. Persistent local accounts, Argon2id password verifiers, TOTP credentials, one-time recovery codes, minimal role bindings, and login throttle state in migration `00009_local_accounts_and_totp.sql`.
2. A one-time first-`owner` account creation path that builds on the Phase 1 `installation` record (`00002_installation.sql`, `ADR-071`) with no default password and no unauthenticated remote setup endpoint.
3. Bounded-memory Argon2id password verification (`64 MiB`, `3` passes, `1` lane, `initial value`, `ADR-137`) that stays within the controller memory budget (`256 MiB`, `target`, `ADR-126`) under parallel logins.
4. Required TOTP enrollment and verification with no bypass for roles subject to `OD-P3-01-1`, persistent atomic replay rejection, and a bounded clock window.
5. One-time recovery codes stored as cryptographic verifiers only, plus a host-only recovery path that forces fresh TOTP enrollment instead of bypassing the second factor.
6. Equal HTTP answers and bounded timing behavior for unknown accounts and wrong passwords.
7. Login throttling per account, globally, and per trusted source address only when `ADR-049`/`ADR-084` source attribution is actually verified (never trusting forged forwarded headers while `ADR-147` defers origin mTLS to Phase 5).
8. Atomic transaction commits coupling every account, credential, TOTP, recovery-code, and role-binding mutation with its secret-free `audit_events` row (`Hard rule 8`).
9. A narrow interface to `P3-02` for session creation and immediate revocation.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included** | Migration `00009_local_accounts_and_totp.sql` (`users`, `totp_credentials`, `totp_recovery_codes`, `role_bindings`, `login_throttle_state`); `store.Repository` extensions and SQLite adapter methods; first-owner host bootstrap handoff (`PG-01`); Argon2id password hashing/verification with concurrency cap; TOTP RFC 6238 enrollment, confirmation, verification, replay protection, clock window; at-rest protection of TOTP secrets (`OD-P3-01-3`); one-time recovery codes and rotation; account/source throttling, progressive delay, and lockout; equal error responses for unknown account vs. wrong password; local account CRUD and credential-change contracts matching [Management API](../../docs/API/01-MANAGEMENT-API.md); atomic audit events; `P3-01`/`P3-02` interface contract; `AB-25` and `AB-21` test plan. |
| **Excluded** | Browser sessions, session storage table, cookie attributes, `POST /auth/logout` session deletion, CSRF tokens, and Origin checks (`P3-02`); OIDC provider trust, callback, claim mapping, and account linking (`P3-03`, optional under `Q-05`, `SG-12`); full RBAC permission matrix enforcement across all `/api/v1` route groups (`P3-04`, `PG-44`); ACL policy compiler and packet filter (`P3-05`..`P3-07`); interactive node enrollment binding and node approval (`P3-08`, `SG-15`); internal DNS (`P3-09`); audit query API (`P3-10`); scoped API tokens (`P4-01`, `SG-15`); embedded SvelteKit console UI (`P4-02`, `P4-03`, `ADR-018`); automated backup/restore implementation (`P5-03`, `ADR-159`). |
| **Out of baseline scope** | L2 bridging, mobile clients, SaaS identity services, email/SMS OTP delivery, magic links, Kubernetes operators, copied VPN code ([01-PRODUCT-SCOPE](../../docs/PLAN/01-PRODUCT-SCOPE.md), `ADR-020`). |
| **Prerequisites** | Phase 2 exit (`P2-12`). `P3-02` and `P3-04` depend on `P3-01`. `P3-01` cannot start implementation before Phase 2 exits (`Hard rule 13`). |

## 04 — Actors, ownership and permissions

Permission names follow [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) (`ADR-026`). UI hiding never supplies authorization (`Hard rule 5`).

| Actor | Scope | Permitted `P3-01` actions | Denied actions and boundaries |
|---|---|---|---|
| Host OS administrator (Linux effective UID 0, `ADR-035`, `ADR-075`) | Controller host | Run `admin bootstrap` (already implemented, one-time). Proposed `P3-01` host commands: create first `owner` while zero `owner` bindings exist (`OD-P3-01-2`), break-glass TOTP reset (`OD-P3-01-6`), break-glass unlock of a locked-out account. Every mutation writes an atomic `audit_events` row with actor `"host command: admin <subcommand>"` (never `SUDO_USER`). | Cannot read or print a stored password hash, TOTP secret, or previously issued recovery code. Cannot mint a TOTP-bypass session (`ADR-137`). |
| `owner` (global administrator) | Installation-global | `user:read`, `user:manage` (create, read, update, disable, enable, delete users; trigger TOTP reset), `role:read`, `role:grant` (any role at any scope). Self-service password change, TOTP enrollment/confirmation, recovery-code regeneration (after fresh password + TOTP check). | Cannot remove or disable the last `owner` binding (`01-ADMIN-RBAC.md`). Cannot read another user's password hash, TOTP secret, or recovery codes. Cannot bypass required TOTP (`ADR-137`). |
| `network-admin` | One assigned network | `user:read` for users bound to their network only; `role:read` for their network; `role:grant` limited by `ADR-026` (subject to `PG-44(b)`). Self-service password change and TOTP management (TOTP mandatory if `OD-P3-01-1` selects `(b)` or `(c)`). | Denied `user:manage`. Denied reading users bound only to other networks (`AB-15`). Cannot grant `owner` or `network-admin`. |
| `network-auditor` | One assigned network | `user:read` for users bound to their network only; `role:read` for their network. Self-service password change and optional/required TOTP per `OD-P3-01-1`. | Denied `user:manage` and `role:grant`. Denied cross-network reads (`AB-15`). |
| `member` | Own account / own nodes | Self-service read (`GET /me`), password change, and TOTP enrollment/management per `OD-P3-01-1`. | Denied `user:read`, `user:manage`, `role:read`, `role:grant`. |
| Unauthenticated caller | Login endpoints only | Submit `POST /api/v1/auth/login` (throttled) and `POST /api/v1/auth/totp` (only with a valid short-lived pre-auth challenge from `P3-02`). | Denied all protected endpoints. Receives no oracle on whether an account exists, is disabled, or has TOTP enrolled. |
| Cloudflare Tunnel edge (`ADR-021`, `ADR-034`) | Control-plane transit (reference deployment) | Trusted TLS-terminating edge. Can observe and modify login passwords, TOTP codes, and responses in tunnel deployments. | Does not hold `totp.key` or SQLite files on disk. HttpOnly cookies, TOTP, and log redaction do not protect against a malicious edge (`ADR-034`). Operators who reject that trust boundary run the controller directly on a public address (`ADR-021`). |

## 05 — User flows and state transitions

### 5.1 Account lifecycle states

Account rows use the states below (distinct from node lifecycle states `pending`/`active`/`expired`/`disabled`/`removed` in [Enrollment and Node Lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md)):

- `active`: may authenticate (subject to required TOTP enrollment and completion).
- `disabled`: may not authenticate; existing sessions must be revoked at once via `P3-02`.
- `deleted`: terminal tombstone (`state = 'deleted'`, `deleted_at` set, credentials/TOTP/recovery codes purged, username freed or reserved per implementation; `audit_events` retained).

`totp_state` on `totp_credentials`:
- `absent` (no row): TOTP not yet enrolled.
- `pending`: secret generated and encrypted/stored; waiting for a valid code confirmation. Cannot satisfy second-factor authentication yet.
- `enabled`: confirmed with a valid TOTP code; recovery codes issued once. Required for every protected login when the user's role requires TOTP (`OD-P3-01-1`).

### 5.2 Transition table

| Initiating actor | Prior state | Authorization / precondition | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| Host OS admin (`root`) | `installation` bootstrapped (or unbootstrapped — see 5.3) and zero `owner` bindings exist | Effective UID 0 (`ADR-075`), strong password, zero existing `owner` bindings (`OD-P3-01-2`) | `admin user create-owner` | `users`: `active`; `role_bindings`: global `owner`; `totp_credentials`: `pending` (or `absent` until first CLI/login enrollment) | Prints `user_id` and non-secret metadata; atomic `user.create` + `role.grant` audit rows. Never prints password. |
| Host OS admin (`root`) | At least one `owner` binding exists | Effective UID 0 | `admin user create-owner` (repeat) | Unchanged | Refused (`ExitConflict`); zero mutation. |
| Unauthenticated caller | User `active`, password correct, TOTP `enabled` | Within throttle/Argon2id limits | `POST /api/v1/auth/login` | Pre-auth TOTP challenge created (interface to `P3-02`) | `200` with `{"status": "totp_required", "methods": ["totp", "recovery_code"]}` and challenge handle from `P3-02`. **No authenticated session granted yet.** |
| Unauthenticated caller | User `active`, password correct, TOTP **required** (`OD-P3-01-1`) and `absent`/`pending` | Within throttle/Argon2id limits | `POST /api/v1/auth/login` | Enrollment-only restricted challenge created (`P3-02` interface) | `200` with `{"status": "totp_enrollment_required"}`. **Cannot authorize any admin API route until enrollment finishes.** |
| Unauthenticated caller | User `active`, password correct, TOTP **not required** and `absent` | Within throttle/Argon2id limits | `POST /api/v1/auth/login` | Authenticated session created (`P3-02` interface) | `200` with user summary; throttle failure counters reset. |
| Unauthenticated caller | User unknown, `disabled`, `deleted`, or password wrong | Within throttle/Argon2id limits | `POST /api/v1/auth/login` | Unchanged; throttle failure incremented (if account exists, on account bucket too) | Identical `401` RFC 9457 Problem Details body (`invalid credentials`), after dummy Argon2id verification on unknown/disabled/deleted account. |
| Caller with TOTP challenge | `totp_credentials`: `enabled` | Valid 6-digit RFC 6238 code with `step > last_used_totp_step` inside clock window | `POST /api/v1/auth/totp` | `last_used_totp_step = step`; failure count reset; challenge consumed; session issued (`P3-02`) | `200` authenticated response; `auth.login.totp` audit event committed atomically with `last_used_totp_step`. |
| Caller with TOTP challenge | `totp_credentials`: `enabled` | Replayed code (`step <= last_used_totp_step`), expired challenge, wrong code, or throttled | `POST /api/v1/auth/totp` | Unchanged (failure count incremented) | `401` (`invalid credentials`) or `429` (`too many attempts`); **no session granted.** |
| Caller with TOTP challenge | `totp_credentials`: `enabled` | Unused valid one-time recovery code | `POST /api/v1/auth/totp` (recovery mode) | Recovery code marked `used_at = now` atomically; session issued (`P3-02`); `auth.recovery_code.used` audit row committed | `200` authenticated response with `remainingRecoveryCodes` count. Code cannot be reused. |
| Authenticated caller / enrollment challenge | `totp_credentials`: `absent` or `pending` | Fresh password check (if already authenticated) or enrollment challenge | Start TOTP enrollment | New secret generated, stored as `pending` | Returns base32 secret + `otpauth://` URI **once** (`Cache-Control: no-store`). Not logged or audited. |
| Authenticated caller / enrollment challenge | `totp_credentials`: `pending` | Valid 6-digit code matching pending secret | Confirm TOTP enrollment | `totp_credentials`: `enabled`, `last_used_totp_step = step`; `10` (`initial value`) recovery codes inserted (verifiers only); `totp.enroll` audit row committed | `200` with plaintext recovery codes shown **once**. If enrollment challenge was used, upgrades to full session via `P3-02`. |
| Authenticated user | `active` | Current password verified (+ current TOTP if `enabled`) | Change password | New Argon2id hash saved; all other sessions revoked via `P3-02`; `user.password_change` audit committed | `200`; old password rejected immediately. |
| `owner` or host OS admin | Target user `active` (not last `owner` if disabling/deleting) | `user:manage` or UID 0 | Disable / delete user | `state = 'disabled'` or `'deleted'`; sessions revoked via `P3-02`; audit committed | `200` / `204`. |
| `owner` or host OS admin | Target user is the **last** `owner` | Any attempt to disable, delete, or revoke `owner` binding | Disable / delete / revoke | Unchanged | `409 Conflict` (`last owner cannot be removed or disabled`); zero mutation. |
| `owner` or host OS admin | Target user has `totp_credentials`: `enabled` | `user:manage` (with re-auth) or host UID 0 (`OD-P3-01-6`) | Reset TOTP | `totp_credentials` deleted (or `pending`), all recovery codes deleted, all sessions revoked via `P3-02`, `totp.reset` audit committed | Next login forces fresh TOTP enrollment if role requires TOTP. **No TOTP-bypass session issued.** |
| Any mutating flow | Pre-commit | Audit write fails or `store.ErrBusy` | Fault / busy | Unchanged (rolled back) | `500` / `503` RFC 9457 (or `ExitBusy` on CLI); zero partial state. |

### 5.3 First administrator handoff from P1 bootstrap (`PG-01`)

In Phase 1, `zedhub-controller admin bootstrap` (`internal/controller/admin/admin.go`) inserts the single row into `installation` (`00002_installation.sql`, `ADR-071`) with `singleton_key = 1`, `installation_id` (36-char lowercase UUID `TEXT`), and `bootstrapped_at`, and commits `system.bootstrap` in `audit_events`. It creates no user account.

Under `P3-01`, the handoff rules are:
1. **No implicit account or default password:** Upgrading from migration `8` to `9` leaves `users` and `role_bindings` empty. Remote `/api/v1` management cannot log anyone in until an `owner` account exists.
2. **Precondition check:** First-`owner` creation succeeds **only** when zero active global `owner` rows exist in `role_bindings` (checked inside the serialized `BEGIN IMMEDIATE` write transaction). If the installation row is missing, `admin user create-owner` either refuses (requiring `admin bootstrap` first) so the installation ID and `system.bootstrap` audit remain mandatory.
3. **Delivery mechanism (`OD-P3-01-2`):** The recommended mechanism is a root-only host CLI command `zedhub-controller admin user create-owner`, reading the password from a protected file (`--password-file`, `0600` regular file, `O_NOFOLLOW`, bounded read matching `internal/controller/pepper/pepper_linux.go`) or `--password-stdin` (matching `internal/cli/secret.go`), never from a CLI flag or environment variable (`AB-21`). It inserts the `users` row, the global `owner` row in `role_bindings`, and atomic `audit_events` rows (`user.create`, `role.grant`). TOTP must be enrolled before any protected `/api/v1` route accepts the account (either via an interactive enrollment-only challenge on first login, or during the CLI command).
4. **Remote `/api/v1` stays closed to unauthenticated setup:** No unauthenticated `POST /api/v1/users` or remote first-owner route exists.
5. **Existing P1 host CLI stays available for break-glass:** `zedhub-controller admin` (effective UID 0) remains the host-only break-glass tool (`ADR-035`, `ADR-070`, `ADR-075`).

### 5.4 Interrupted and retry flows

- **Interrupted login before TOTP:** Leaving a pre-auth challenge unused grants zero authority; it expires cleanly (`P3-02` owns challenge lifetime, e.g., `5 min` `initial value`).
- **Interrupted TOTP enrollment:** If the user never confirms the `pending` secret, the row stays `pending`. Starting enrollment again atomically replaces the unconfirmed `pending` secret and invalidates the prior one.
- **Ambiguous network error on TOTP or recovery-code submission:** Re-submitting the same 6-digit TOTP code after the server already committed `last_used_totp_step = step` is rejected as a replay (`AB-25`). Re-submitting a consumed recovery code is rejected. The caller must use the next 30-second code or another unused recovery code (or check session status via `P3-02`).
- **Database busy (`store.ErrBusy`):** Follows `ADR-069`: no automatic business-transaction retry. Return `503 Service Unavailable` with RFC 9457 body (or `ExitBusy` = `6` on CLI).

## 06 — Functional requirements

| Requirement | `P3-01` obligation | Observable result | Planned test |
|---|---|---|---|
| `FR-10` | Persist accounts, Argon2id hashes, protected TOTP secrets, recovery-code verifiers, role bindings, and throttle state in SQLite via `store.Repository`. Never persist plaintext passwords, raw recovery codes, or node private keys. | State survives controller restart; DB inspection finds zero plaintext passwords or raw recovery codes. | `TestSQLite_Migration9_AccountsAndTOTP`, `TestP301_NoPlaintextCredentialsStored` |
| `FR-22` | Fail closed on missing `totp.key` (if `OD-P3-01-3` selects `(a)`), dirty/incompatible schema, unconfirmed TOTP, expired challenge, exhausted Argon2id slots, or audit failure. Never fall back to password-only login for roles requiring TOTP. | Startup refuses unsafe key file; login refuses partial auth; zero unauthenticated bypass. | `TestAB25_RequiredTOTPEnforcedNoBypass`, `TestP301_TOTPKeyCustodyFailClosed` |
| `FR-27` | Hash local passwords with Argon2id (`64 MiB`, `3` passes, `1` lane, `initial value`, `ADR-137`). Require TOTP for roles per `OD-P3-01-1`. Optional OIDC remains `P3-03`. | Stored verifier uses PHC `$argon2id$v=19$m=65536,t=3,p=1$...`; login requires valid TOTP when enrolled/required. | `TestP301_Argon2idParametersAndVerify`, `TestAB25_RequiredTOTPEnforcedNoBypass` |
| `FR-28` | Persist `role_bindings` (global `owner`, network-scoped `network-admin`, `network-auditor`, `member`) and enforce last-`owner` protection so `P3-04` can evaluate permissions at every boundary. | Last `owner` cannot be disabled, deleted, or stripped of `owner`. | `TestP301_LastOwnerProtectionAtomic` |
| `FR-36` | Commit every account, password, TOTP, recovery-code, and role-binding state change with its `audit_events` row in the exact same `BEGIN IMMEDIATE` transaction (`Hard rule 8`). | Forced fault at any step (domain write, audit insert, commit) leaves zero partial change. | `TestSQLite_Accounts_AuditFailureRollsBack` |
| `FR-37` | Define `/api/v1` local account and auth endpoint contracts matching [Management API](../../docs/API/01-MANAGEMENT-API.md) (`camelCase`, RFC 9457, `Cache-Control: no-store`). Keep unauthenticated `/api/v1` routes denied except rate-limited login/challenge endpoints. | API responses conform to `00-API-STANDARDS.md`; secret fields are absent from all GET/LIST responses. | `TestAB21_Accounts_NoSecretsInResponsesLogsOrAudit` |

No existing functional requirement is weakened.

## 07 — Quality targets and measurement

Scale context (`Q-02`): `5` networks, `50` nodes per network (`250` nodes). Human administrator population is small (typically `1`–`50` local accounts, `estimate`).

| Parameter | Value | Label | Basis |
|---|---|---|---|
| Argon2id memory | `65536 KiB` (`64 MiB`) | `initial value` | `ADR-137` |
| Argon2id passes (time) | `3` | `initial value` | `ADR-137` |
| Argon2id lanes (parallelism) | `1` | `initial value` | `ADR-137` |
| Argon2id salt length | `16` bytes CSPRNG | `initial value` | RFC 9106 recommendation |
| Argon2id hash output length | `32` bytes | `initial value` | RFC 9106 recommendation |
| Max concurrent Argon2id evaluations | `2` (`128 MiB` peak working memory) | `initial value` | Fits inside `ADR-126` `256 MiB` RSS `target` (`OD-P3-01-4`) |
| Controller resident memory at Q-02 scale | `<= 256 MiB` | `target` | `ADR-126` |
| Password min / max length | `12` chars min / `128` UTF-8 bytes max (reject before Argon2id) | `initial value` | Bounded input (`Hard rule 9`) |
| Login request rate limit | `5` per minute per source address and account | `initial value` | `ADR-128` (`OD-P3-01-5`) |
| Global login rate limit | None | decision | An outsider could use it up and keep every administrator out (ADR-195) |
| Account progressive delay | `0 s` (fails 1–3), `2 s`, `4 s`, `8 s`, `16 s`, `30 s` cap; temporary lockout `15 min` after `10` consecutive failures | `initial value` | `ADR-137` ("growing delay and lockout") |
| Tracked in-memory throttle buckets | `8192` max | `initial value` | Matches `maxTrackedAdmissionBuckets` in `internal/controller/transport/admission.go` |
| TOTP algorithm / digits / step | HMAC-SHA-1 (RFC 6238 compat) / `6` digits / `30 s` | `initial value` | Standard authenticator app interoperability |
| TOTP clock-skew window | `±1` step (`±30 s`, max 3 candidate steps per submission) | `initial value` | Matches `30 s` clock-skew scale of `ADR-135` |
| TOTP secret raw entropy | `20` bytes (`160` bits) CSPRNG | `initial value` | RFC 4226 / RFC 6238 |
| Recovery codes per enrollment | `10` codes, `80` bits CSPRNG each (base32 grouped, e.g., `XXXX-XXXX-XXXX-XXXX`) | `initial value` | `ADR-137` |
| Recovery-code verifier | `SHA-256(salt \|\| normalized_code)` with 32-byte per-code salt (`verifier_version = 1`) | `initial value` | High-entropy random code; constant-time compare |
| Pre-auth login HTTP body cap | `4096` bytes (stricter than `1 MiB` global `MaxBytesReader`) | `initial value` | `Hard rule 9` (`AB-04`) |
| `users` / `role_bindings` pagination | Default `50`, max `200` | `initial value` | [00-API-STANDARDS](../../docs/API/00-API-STANDARDS.md) |

### 7.1 Argon2id memory cost under parallel logins

Under `ADR-137`, one Argon2id verification allocates **`64 MiB`** of heap memory. Under Go's garbage collector, freed buffers can remain resident briefly after a burst.

| Concurrent Argon2id calls | Active working memory | Headroom left in `ADR-126` `256 MiB` `target` | Assessment |
|---:|---:|---:|---|
| `1` | `64 MiB` | `192 MiB` | Safe; serializes all logins (one slow client delays others slightly). |
| `2` (`initial value`, recommended) | `128 MiB` | `128 MiB` | Fits `ADR-126` budget with room for SQLite, TLS, gRPC, and netmap hub. |
| `4` | `256 MiB` | `0 MiB` | Consumes entire `ADR-126` controller memory `target`; GC spike risks OOM on small VPS. |
| `10` | `640 MiB` | `-384 MiB` (exceeds `target` by 2.5×) | Unacceptable DoS vector (`AB-05`, `AB-25`). |

**Required control:** Put Argon2id behind a dedicated semaphore of size `2` with a bounded wait (ADR-195) (`initial value`, `OD-P3-01-4`) acquired **outside** any database transaction (`00-DATA-MODEL.md`: no CPU-heavy crypto inside `BEGIN IMMEDIATE`). When all slots are occupied, fail closed immediately with `429 Too Many Requests` (or `503` with `Retry-After`) — never queue requests indefinitely and never spawn unbounded goroutines. Zero out the plaintext password byte buffer with `clear(...)` immediately after `argon2.IDKey` returns (`AB-21`).

**Measurement plan:** Measure single-hash latency, GC heap peak, and RSS under `1`, `2`, and `4` concurrent login attempts on the Linux target host before ratifying `OD-P3-01-4` and `PG-05`. No latency number is claimed here.

## 08 — Architecture and trust boundaries

```text
+----------------------------------------------------------------------+
| Browser / REST client                                                |
+---------------------------------+------------------------------------+
                                  | HTTPS (TLS 1.3; TCP 443)
                                  | Reference deploy: Cloudflare Tunnel
                                  | (ADR-021, ADR-034; origin mTLS in P5)
                                  v
+----------------------------------------------------------------------+
| zedhub-controller (internal/controller)                              |
|                                                                      |
|  transport.Server (server.go, source.go)                             |
|    - Resolves trusted source IP via TrustedSourceIP(ctx) ONLY when   |
|      verified (DirectTCP or future ADR-084 mTLS; else none)          |
|    - Routes /api/v1/auth/* and /api/v1/users* to httpapi handler     |
|                                                                      |
|  auth / accounts service (NEW, e.g. internal/controller/auth)        |
|    - Enforces throttle (per-account + conditional source)            |
|    - Acquires bounded Argon2id semaphore (outside DB tx)             |
|    - Always runs Argon2id (real or dummy hash) -> equal response     |
|    - Verifies RFC 6238 TOTP / single-use recovery code               |
|    - Encrypts/decrypts TOTP secret via totp.key (if OD-P3-01-3 (a))  |
|    - Calls P3-02 session interface (CreateChallenge / CreateSession /|
|      RevokeAllUserSessions)                                          |
|                                                                      |
|  store.Repository -> store/sqlite (withWriteTx, BEGIN IMMEDIATE)     |
|    - Migration 9: users, totp_credentials, totp_recovery_codes,      |
|      role_bindings, login_throttle_state                             |
|    - Atomic commit: domain mutation + audit_events row               |
|                                                                      |
|  Host secrets outside DB dir (root 0700 / 0600, O_NOFOLLOW):         |
|    - pepper.key (existing, ADR-076)                                  |
|    - totp.key   (proposed, OD-P3-01-3 (a))                           |
+----------------------------------------------------------------------+
```

Trust boundaries:
- **No node keys or user traffic:** Accounts and TOTP never touch WireGuard keys, disco keys, machine keys, or overlay traffic (`Hard rules 1–2`).
- **Argon2id outside write transactions:** Password hashing runs before opening `withWriteTx` so slow CPU work never blocks SQLite writers or hits `DefaultBusyTimeoutMS` (`5000 ms`, `initial value`, `ADR-061`).
- **No source-IP trust behind Cloudflare until `ADR-084` / `SG-17`:** `internal/controller/serve/serve.go` currently rejects `SourceAttributionCloudflareMTLS` and `CloudflareOverwritesIP=true`, and `ADR-147` defers origin client-certificate verification and `SG-17` to Phase 5. Therefore, behind Cloudflare Tunnel, `TrustedSourceIP(ctx)` returns `false`, and throttling **must** fall back to global + per-account limits without trusting `CF-Connecting-IP` or `X-Forwarded-For` (`ADR-049`, `ADR-084`).
- **Database theft (`AB-22`):** If `OD-P3-01-3` selects `(a)`, stealing SQLite + WAL + backups without `totp.key` exposes Argon2id password hashes and recovery-code verifiers, **not** raw TOTP shared secrets. Full-volume encryption (`ADR-037`) and `age` backups (`ADR-160`) remain mandatory regardless.

## 09 — Control protocol contract

Not applicable to `P3-01`. Local accounts and TOTP use the management HTTPS REST API (`/api/v1`) and the host-local `zedhub-controller admin` CLI, not the gRPC `ControlService.Connect` stream (`proto/zedhub/control/v1/control.proto`). No protobuf messages change, so `buf lint` and `buf breaking` are unaffected. Interactive node enrollment binding to a user account belongs to `P3-08` (`SG-15`).

## 10 — Data plane and WireGuard

Not applicable to `P3-01`. User accounts, passwords, TOTP, and role bindings do not configure WireGuard interfaces, `AllowedIPs`, or `inet zedhub_filter` rules. An account's administrative role grants zero overlay packet access (`01-ADMIN-RBAC.md`).

## 11 — Agent and local host integration

Not applicable to `zedhubd` or the member CLI `zedhub`. Host integration applies solely to the **controller host** (`zedhub-controller`):

- `zedhub-controller admin` enforces Linux effective UID `0` via `HostGuard.CheckAdminPrivilege()` (`internal/controller/admin/hostguard_linux.go`, `ADR-075`).
- New root-only subcommands follow `internal/controller/admin/admin.go` exit codes (`ExitOK=0`..`ExitNotFound=7`), fixed sentinel errors (`safeExitMessage`), and `HostGuard.VerifyExistingDB` (`sqlite.OpenExisting`, refusing older/dirty/newer schemas per `ADR-080`).
- Secret inputs (`--password-file`, `--password-stdin`) reuse bounded read + `clear(...)` patterns (`internal/cli/secret.go`, `internal/controller/pepper/pepper_linux.go`). No password or TOTP secret is ever accepted via command-line flag value (visible in `/proc/<pid>/cmdline` and shell history, `AB-21`).
- If `OD-P3-01-3` selects `(a)`, `totp.key` (32 bytes) lives outside `dbDir` in a root-owned `0700` directory with mode `0600`, `nlink == 1`, opened with `O_NOFOLLOW|O_NONBLOCK`, wrapped in a two-pointer redacted `Secret` struct returning `"[REDACTED]"` for `String`, `GoString`, `Format`, `LogValue`, and refusing `MarshalJSON`/`MarshalText` (matching `internal/controller/pepper/pepper.go` and `internal/controller/relaykey/relaykey.go`).

## 12 — NAT traversal, roaming and path selection

Not applicable to `P3-01`. Identity and TOTP run solely on the controller HTTPS endpoint and have no interaction with STUN, disco, port mapping, relay selection, or roaming.

## 13 — Relay behavior and resource limits

Not applicable to `P3-01`. `zedhub-relay` holds no accounts, passwords, TOTP secrets, or role bindings and has no connection to the identity tables.

## 14 — Keys, enrollment and lifecycle

### 14.1 Credential inventory and custody

| Credential | Format / algorithm | Storage | Shown to user | Rotation / revocation |
|---|---|---|---|---|
| Local password | UTF-8 (`12`–`128` bytes, `initial value`); PHC Argon2id (`m=65536,t=3,p=1`, `initial value`, `ADR-137`) | `users.password_hash` (`TEXT`); never plaintext | Never returned after submission | Changed by user (with current password + TOTP if enabled) or reset by `owner`/root. Triggers session revocation via `P3-02`. |
| Dummy Argon2id hash | Generated at controller startup with same `m=65536,t=3,p=1` parameters over a CSPRNG secret | In memory only | Never | Regenerated each process start. Used on unknown/disabled/deleted accounts so timing matches real verification. |
| TOTP shared secret | `20` random bytes (`160` bits, `initial value`), RFC 6238 HMAC-SHA-1, `6` digits, `30 s` step | `totp_credentials.secret_ciphertext` (AEAD sealed with `totp.key` under `OD-P3-01-3 (a)`) + `nonce` + `key_version` | Base32 + `otpauth://` URI returned **once** at enrollment start only | Replaced on re-enrollment (old secret deleted); reset via `owner` re-auth or host CLI `OD-P3-01-6`. |
| TOTP encryption key (`totp.key`, if `OD-P3-01-3 (a)`) | `32` random bytes CSPRNG | Root-owned `0600` regular file outside `dbDir` (mirrors `ADR-076` `pepper.key`) | Never printed or exported | Excluded from SQLite backups (`ADR-160`). Loss requires operator restore from offline key copy or forced TOTP re-enrollment for all users. Key version column supports future rotation (`key_version = 1`). |
| One-time recovery codes | `10` codes (`initial value`), `80` bits CSPRNG each; `SHA-256(salt \|\| normalized_code)` with 32-byte per-code salt (`verifier_version = 1`) | `totp_recovery_codes` | Plaintext shown **once** at TOTP confirmation or regeneration | Single use (`used_at` set atomically). Regenerating codes invalidates all prior unused codes in one transaction. |

### 14.2 TOTP replay and clock window

- RFC 6238 time step: `step = floor(now_utc_unix_s / 30)` (`initial value`).
- Accepted window: `step - 1`, `step`, `step + 1` (`±30 s`, `initial value`). Always check all 3 steps with constant-time byte comparison (no early exit leak on matching step).
- **Replay prevention (durable and atomic):** Inside the serialized `BEGIN IMMEDIATE` transaction (`withWriteTx`), verify `matched_step > totp_credentials.last_used_totp_step` (NULL treated as `-1`). If true, execute `UPDATE totp_credentials SET last_used_totp_step = ? WHERE user_id = ? AND (last_used_totp_step IS NULL OR last_used_totp_step < ?)` and verify `RowsAffected() == 1`.
- Because `last_used_totp_step` is persisted in SQLite inside `withWriteTx`, neither concurrent requests nor a controller restart allow reusing an accepted code inside the same 30-second step (`AB-25`).
- A backward wall-clock jump at the controller cannot allow replay of a previously accepted step because `matched_step > last_used_totp_step` remains strict. (A backward jump exceeding `30 s` causes login failure until the clock catches up — fail closed, never weaken the check.)
- Note on `totp_credentials` confirmation: confirming a `pending` enrollment also records `last_used_totp_step = matched_step` so the confirmation code itself cannot be replayed to open a second login immediately.

### 14.3 Recovery without bypassing the second factor (`ADR-137`, `AB-25`)

- **No password-only login or TOTP skip:** For any role required to have TOTP (`OD-P3-01-1`), neither a forgotten-password flow nor an API flag allows skipping TOTP.
- **Path 1 — One-time recovery code:** During `POST /api/v1/auth/totp`, a user submits one unused recovery code instead of the 6-digit TOTP code. Inside `withWriteTx`, the controller hashes the normalized code with the stored per-code salt (constant-time compare over unused rows for that `user_id` — at most `10` rows, `initial value`), atomically sets `used_at = now` with `WHERE recovery_code_id = ? AND used_at IS NULL`, resets throttle failures, writes `auth.recovery_code.used` (never logging the code, only `remainingCount`), and calls `P3-02` to issue the session.
- **Path 2 — Regenerating recovery codes:** Requires an active session **plus** fresh password verification and a valid current TOTP code. Deletes old unused codes, inserts `10` new codes, writes `totp.recovery_codes_rotated`, and returns the new codes once.
- **Path 3 — Lost authenticator AND all recovery codes (`OD-P3-01-6`):** Host-only root CLI `zedhub-controller admin user reset-totp <id|username>` (or an `owner` resetting a non-self account if `OD-P3-01-6` permits it) deletes `totp_credentials` and all `totp_recovery_codes`, calls `P3-02` to revoke all active sessions for that user, and writes `totp.reset` in the same transaction. It **never** creates a session. The user's next password login lands in `totp_enrollment_required` state and must enroll and confirm a new TOTP secret before receiving any protected API authority.
- **No self-service email reset:** Zedhub has no outbound mailer (`ADR-130`, `NFR-30`). Password reset for a locked-out user uses another `owner` (`PATCH /api/v1/users/{user}`) or the host-only root CLI.

## 15 — Identity, admin authorization and network ACL

### 15.1 Equal answers for unknown account and wrong password

To prevent username enumeration (`AB-25`, `SG-07`):
1. Parse and bound the request body first (`4096` bytes max, `initial value`). Normalize `username` (per `OD-P3-01-7`). Reject malformed JSON or over-length password (`> 128` bytes, `initial value`) with `400` without touching the database.
2. If the source address is verified, check its throttle. On limit hit, return `429 Too Many Requests` with `Retry-After` (identical regardless of username existence).
3. Look up the user record by normalized `username` in a short read transaction.
4. **Always** acquire an Argon2id semaphore slot and compute `argon2.IDKey`:
   - If the user exists and is `active`: verify against `users.password_hash` using `subtle.ConstantTimeCompare`.
   - If the user does not exist, is `disabled`, or is `deleted`: run `argon2.IDKey` against the in-memory `dummyHash` (same `m=65536,t=3,p=1` parameters) and discard the match.
5. Check account-level lockout and progressive delay after password verification, and return the same `401` RFC 9457 body (`urn:zedhub:problem:invalid-credentials` / `"Authentication failed"`) for unknown account, wrong password, disabled account, deleted account, and locked-out account. Return `429` only for rate limits triggered before lookup or Argon2id slot exhaustion. See section 17.
6. Never include `username`, `user_id`, failure reason (`"no such user"`, `"wrong password"`, `"user disabled"`), or TOTP enrollment state in failed login responses or headers.

### 15.2 Throttling for account and source address behind Cloudflare Tunnel (`ADR-049`, `ADR-084`, `ADR-128`, `ADR-147`)

| Layer | Key | Limit (`initial value`) | Backing store | When enforced |
|---|---|---|---|---|
| Source IP rate | `transport.TrustedSourceIP(ctx)` | `5` per minute (`ADR-128`, `initial value`) | In-memory bounded map (`8192` max, matching `admission.go`) | **Only** when `TrustedSourceIP(ctx)` returns `ok == true` |
| Account rate | `user_id` (existing user) or keyed HMAC of unknown username (bounded map) | `5` per minute (`ADR-128`, `initial value`) | In-memory + `login_throttle_state` | Always |
| Account progressive delay & lockout | `user_id` | After `3` fails: `2, 4, 8, 16, 30 s` delay; after `10` consecutive fails: `15 min` lockout (`initial value`, `ADR-137`) | Persisted in `login_throttle_state` (survives restart!) | Always |
| Argon2id concurrency | Fixed singleton | `2` in-flight evaluations (`initial value`, `OD-P3-01-4`) | In-memory semaphore; up to 8 callers wait at most 2 s, then `429` (`initial value`, ADR-195) | Before `argon2.IDKey` |

**Behind Cloudflare Tunnel (`ADR-049`, `ADR-084`, `ADR-147`):**
- `internal/controller/transport/source.go` defines `SourceAttributionNone`, `SourceAttributionDirectTCP`, and `SourceAttributionCloudflareMTLS`, with `ParseCFConnectingIP` (`maxCFConnectingIPBytes = 64`).
- `internal/controller/serve/serve.go` currently **refuses** `SourceAttributionCloudflareMTLS` and `CloudflareOverwritesIP == true`, because `ADR-147` defers `ADR-084` origin client-certificate verification and `SG-17` to Phase 5 release acceptance.
- Therefore, until Phase 5 verifies origin mTLS, a mandatory tunnel path, and Cloudflare header overwrite:
  1. Never read `CF-Connecting-IP` or `X-Forwarded-For` directly in HTTP auth handlers.
  2. Call `transport.TrustedSourceIP(ctx)` only. Behind Cloudflare Tunnel before `SG-17` closes, it returns `ok == false`, so per-source throttling is **inactive** and only the global, per-account, progressive-delay, lockout, and Argon2id-concurrency limits apply.
  3. On a direct-public-address deployment (`ADR-021`) configured with `--source-attribution=direct-tcp`, `TrustedSourceIP(ctx)` returns the direct TCP peer IP, enabling per-source throttling immediately.
  4. Once `SG-17` closes in Phase 5 (`ADR-084`), `SourceAttributionCloudflareMTLS` activates `TrustedSourceIP(ctx)` for `CF-Connecting-IP` without changing `P3-01` handler code.
- **Anti-DoS note on `login_throttle_state`:** Temporary lockout (`15 min`, `initial value`) auto-expires without manual intervention, so an attacker who knows an admin username cannot permanently lock out the installation. Root break-glass `admin user unlock <id|username>` clears it immediately (audited).
- **Unknown-username bucket bound:** If unknown usernames enter an in-memory map, cap entries at `8192` (`initial value`, matching `maxTrackedAdmissionBuckets` in `admission.go`) and key by `HMAC-SHA-256(process_random_key, normalized_username)` so random sprays cannot grow memory or store attacker input.

### 15.3 Interface between `P3-01` and `P3-02` (sessions and cookies)

`P3-02` owns session tables, cookie attributes (`HttpOnly`, `Secure`, `SameSite`), idle/absolute expiry (`30 min` / `12 h`, `initial value`, `ADR-137`), CSRF tokens, Origin checks, and `POST /api/v1/auth/logout`. `P3-01` exposes and consumes **only** this contract:

- **Provided by `P3-01` to `P3-02`:**
  - `Principal`: `{UserID store.ID, Username string, State UserState, Roles []RoleBinding, TOTPRequired bool, TOTPEnrolled bool}` (re-loaded fresh by `P3-02` on every authenticated request so role changes, disable, or delete take effect immediately — no stale cached role grant).
  - `VerifyPassword(ctx, username, password, srcIP) -> (AuthStep, Principal, error)` where `AuthStep` is one of `StepAuthenticated`, `StepTOTPRequired`, `StepTOTPEnrollmentRequired`.
  - `VerifySecondFactor(ctx, userID, totpOrRecovery, isRecovery, srcIP) -> error`.
  - `ConfirmTOTPEnrollment(ctx, userID, code) -> (recoveryCodes []string, err error)`.
- **Consumed by `P3-01` from `P3-02` (injected interface):**
  - `BeginChallenge(ctx, w, userID, kind)` where `kind` is `ChallengeTOTP` or `ChallengeTOTPEnrollment` (grants **zero** access to protected routes).
  - `ReadChallenge(ctx, r) -> (userID store.ID, kind ChallengeKind, ok bool)` and `ConsumeChallenge(ctx, r) -> error`.
  - `IssueSession(ctx, w, userID) error` (called only after `StepAuthenticated`, valid TOTP/recovery code, or confirmed TOTP enrollment).
  - `RevokeAllUserSessions(ctx, tx, userID) error` (called inside the **same** DB transaction when `P3-01` changes a password, resets TOTP, changes a role binding, or disables/deletes a user, so revocation takes effect atomically with the mutation per `ADR-137`).
  - `RequireAuthenticated(ctx, r) -> (Principal, error)` (for `GET /me`, self-service credential endpoints, and admin `/users` endpoints, enforcing CSRF for cookie-authenticated mutations inside `P3-02`).

## 16 — Data model, transactions and migration

Current repository state has migrations `1`–`8` in `internal/controller/store/sqlite/migrations/` (`00001_p1_schema.sql` through `00008_relays.sql`). Next migration: **`00009_local_accounts_and_totp.sql`**, applied forward by `zedhub-controller serve` under Goose lock (`ADR-036`, `ADR-080`). `zedhub-controller admin` opens existing databases with `sqlite.OpenExisting` and refuses older, dirty, or newer schemas (`ADR-080`). Register all five new table names with version `9` in `laterApplicationTables` in `internal/controller/store/sqlite/migrations.go`.

Conventions match existing migrations: SQLite `STRICT`, 16-byte random UUID `BLOB` IDs (`store.ID`), constrained `INTEGER` booleans (`IN (0, 1)`), and signed 64-bit UTC Unix seconds (`INTEGER`). Never store plaintext passwords, raw TOTP secrets (if `OD-P3-01-3 (a)`), raw recovery codes, or session cookies.

### 16.1 Proposed DDL (`00009_local_accounts_and_totp.sql`)

```sql
-- +goose Up
-- P3-01: local accounts, Argon2id password verifiers, protected TOTP secrets,
-- single-use recovery codes, minimal role bindings, and persistent login throttling.

CREATE TABLE users (
    user_id BLOB PRIMARY KEY CHECK (length(user_id) = 16),
    username TEXT NOT NULL UNIQUE CHECK (length(username) >= 3 AND length(username) <= 64),
    display_name TEXT NOT NULL DEFAULT '' CHECK (length(display_name) <= 128),
    password_hash TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('active', 'disabled', 'deleted')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    disabled_at INTEGER NULL,
    deleted_at INTEGER NULL,
    CHECK ((state = 'deleted' AND password_hash = '') OR (state <> 'deleted' AND length(password_hash) BETWEEN 64 AND 512)),
    CHECK (state <> 'disabled' OR disabled_at IS NOT NULL),
    CHECK (state <> 'deleted' OR deleted_at IS NOT NULL)
) STRICT;
CREATE INDEX users_state_created ON users(state, created_at, user_id);

-- TOTP secret protection follows OD-P3-01-3 (ciphertext + nonce + key_version for option (a)).
CREATE TABLE totp_credentials (
    user_id BLOB PRIMARY KEY CHECK (length(user_id) = 16)
        REFERENCES users(user_id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK (state IN ('pending', 'enabled')),
    key_version INTEGER NOT NULL CHECK (typeof(key_version) = 'integer' AND key_version >= 1),
    nonce BLOB NOT NULL CHECK (length(nonce) = 24), -- XChaCha20-Poly1305 (or 12 for AES-256-GCM per final choice)
    secret_ciphertext BLOB NOT NULL CHECK (length(secret_ciphertext) >= 36 AND length(secret_ciphertext) <= 128),
    last_used_totp_step INTEGER NULL,
    created_at INTEGER NOT NULL,
    confirmed_at INTEGER NULL,
    CHECK (state <> 'enabled' OR confirmed_at IS NOT NULL)
) STRICT;

-- Single-use recovery codes (ADR-137). Verifiers only; raw codes never stored.
CREATE TABLE totp_recovery_codes (
    recovery_code_id BLOB PRIMARY KEY CHECK (length(recovery_code_id) = 16),
    user_id BLOB NOT NULL CHECK (length(user_id) = 16)
        REFERENCES users(user_id) ON DELETE CASCADE,
    verifier_version INTEGER NOT NULL CHECK (verifier_version = 1),
    salt BLOB NOT NULL CHECK (length(salt) = 32),
    verifier BLOB NOT NULL CHECK (length(verifier) = 32),
    created_at INTEGER NOT NULL,
    used_at INTEGER NULL
) STRICT;
CREATE INDEX totp_recovery_codes_user_unused
    ON totp_recovery_codes(user_id, recovery_code_id) WHERE used_at IS NULL;

-- Minimal role bindings introduced for P3-01 first-owner/TOTP check and reused by P3-04.
CREATE TABLE role_bindings (
    binding_id BLOB PRIMARY KEY CHECK (length(binding_id) = 16),
    user_id BLOB NOT NULL CHECK (length(user_id) = 16)
        REFERENCES users(user_id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'network-admin', 'network-auditor', 'member')),
    network_id BLOB NULL CHECK (network_id IS NULL OR length(network_id) = 16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    CHECK (
        (role = 'owner' AND network_id IS NULL) OR
        (role <> 'owner' AND network_id IS NOT NULL)
    )
) STRICT;
-- SQLite treats NULLs as distinct in UNIQUE constraints; use two partial unique indexes.
CREATE UNIQUE INDEX role_bindings_global_unique
    ON role_bindings(user_id, role) WHERE network_id IS NULL;
CREATE UNIQUE INDEX role_bindings_network_unique
    ON role_bindings(user_id, role, network_id) WHERE network_id IS NOT NULL;
CREATE INDEX role_bindings_network_role
    ON role_bindings(network_id, role, user_id) WHERE network_id IS NOT NULL;
CREATE INDEX role_bindings_owner_active
    ON role_bindings(role, user_id) WHERE role = 'owner';

-- Persistent per-account brute-force delay and lockout state (ADR-137).
CREATE TABLE login_throttle_state (
    user_id BLOB PRIMARY KEY CHECK (length(user_id) = 16)
        REFERENCES users(user_id) ON DELETE CASCADE,
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (typeof(failed_attempts) = 'integer' AND failed_attempts >= 0),
    last_failed_at INTEGER NULL,
    next_allowed_at INTEGER NULL,
    locked_until INTEGER NULL,
    updated_at INTEGER NOT NULL
) STRICT;
```

Notes:
- **No FK from `audit_events` to `users`:** `audit_events.actor` is already `TEXT` (`00003_audit_events_retain_deleted_network.sql`), so historical audit events survive user deletion (`ADR-087` pattern). Actor format for authenticated users: `"user:" + user_id.String()` (never username, which may change or be PII; never email or secret).
- **Network deletion interaction:** `role_bindings.network_id` references `networks(network_id) ON DELETE RESTRICT`, matching `nodes` and `preauth_credentials`. Deleting a network with role bindings fails cleanly with `store.ErrForeignKey`.
- **Deleted users:** Soft-deleting sets `state = 'deleted'`, `deleted_at = now`, clears `password_hash` to `''` (permitted only when `state = 'deleted'` by the table `CHECK`), deletes `totp_credentials`, `totp_recovery_codes`, `role_bindings`, and `login_throttle_state`, revokes sessions via `P3-02`, and writes `user.delete` audit in one transaction.
- **Repository boundary:** Add typed methods to `store.Repository` (`internal/controller/store/repository.go`) and implement all SQL solely inside `internal/controller/store/sqlite/` using parameterized queries through `withWriteTx` / `withReadTx`.
- **Atomic audit guarantee:** Every mutating method accepts `store.AuditInput` and inserts into `audit_events` inside the exact same `BEGIN IMMEDIATE` transaction. Add test fault hooks (matching `sqlite.FaultStep` in `sqlite_test.go`) on user insert, role insert, TOTP update, recovery-code consumption, session-revoke callback, audit insert, and commit.
- **Migration rollback:** Follow `ADR-061`: dirty migrations halt startup until restored from verified backup; never auto-downgrade schema `9` to `8`.
- **Last-owner atomicity:** Check `COUNT(*)` of `role_bindings WHERE role = 'owner'` joined to `users WHERE state = 'active'` inside `withWriteTx` before disabling a user, deleting a user, or revoking an `owner` binding. Two concurrent requests trying to remove the two remaining owners serialize on `withWriteTx` / `writeGate`, so one succeeds and the second fails with `store.ErrConflict`.
- **Note on `username` reuse on deleted accounts:** If tombstoned users keep their `username` in `UNIQUE`, deleting `alice` prevents creating a new `alice` (avoiding audit/identity confusion). Alternatively, rename the tombstoned username to `deleted:<user_id>` — implementation choice to document cleanly in tests.
- **Argon2id cost of `deleted` tombstone check:** Never compare against an empty password hash; `state != 'active'` always triggers the dummy Argon2id hash.

### 16.2 Planned audit action constants (`store/types.go`)

`user.create`, `user.update`, `user.disable`, `user.enable`, `user.delete`, `user.password_change`, `user.password_reset`, `user.unlock`, `role.grant`, `role.revoke`, `totp.enroll`, `totp.reset`, `totp.recovery_codes_rotated`, `auth.login.failed`, `auth.login.success`, `auth.login.totp`, `auth.recovery_code.used`, `auth.throttled`.

Audit `metadata_json` **must never** contain: passwords, password hashes, TOTP secrets, TOTP codes, `otpauth://` URIs, recovery codes, recovery-code hashes, `totp.key` bytes, session cookies, or CSRF tokens (`AB-21`). Safe fields: `userId`, `role`, `networkId` (if scoped), `remainingRecoveryCodes`, `reason` (fixed category such as `wrong_credentials`, `replay`, `rate_limited`, `locked_out`).

Note on audit write amplification: do **not** write an `audit_events` row for every unauthenticated login flood request once global/source throttling triggers (emit bounded `slog` operational event instead via `serve.EventLogger`, `ADR-125`), so an attacker cannot exhaust SQLite disk with `auth.throttled` rows (`AB-05`). Rate-limit `auth.login.failed` audit rows or record them only for known accounts inside the account throttle allowance (`5/min`).

## 17 — REST API, CLI and console

### 17.1 `/api/v1` routes (`00-API-STANDARDS.md`, `01-MANAGEMENT-API.md`)

All responses set `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Errors use RFC 9457 `ProblemDetails` (`internal/controller/httpapi/httpapi.go`). JSON fields use `camelCase`. Request bodies on auth routes are capped at `4096` bytes (`initial value`).

| Method and path | Auth / permission | Request / response notes | Status codes |
|---|---|---|---|
| `POST /api/v1/auth/login` | None (throttled) | Req: `{"username": "...", "password": "..."}`. Resp: `{"status": "authenticated" \| "totp_required" \| "totp_enrollment_required", ...}` (`P3-02` sets challenge/session cookie). Unknown/wrong/disabled/deleted return identical `401`. | `200`, `400`, `401`, `429`, `503` |
| `POST /api/v1/auth/totp` | Challenge in progress (`P3-02`) | Req: `{"code": "123456"}` or `{"recoveryCode": "..."}` (mutually exclusive). Resp: `{"status": "authenticated", "remainingRecoveryCodes": 9}` (omitted for TOTP). | `200`, `400`, `401`, `429`, `503` |
| `POST /api/v1/auth/totp/enroll` *(proposed addition — see doc gap below)* | Authenticated (re-auth password) or enrollment challenge | Starts enrollment; returns `{"secretBase32": "...", "otpauthUri": "...", "issuer": "Zedhub", "digits": 6, "periodSeconds": 30}` once. | `200`, `401`, `403`, `409`, `429` |
| `POST /api/v1/auth/totp/confirm` *(proposed addition)* | Same as enroll | Req: `{"code": "123456"}`. Enables TOTP, returns `{"recoveryCodes": [...]}` **once**. | `200`, `400`, `401`, `409`, `429` |
| `POST /api/v1/auth/recovery-codes/rotate` *(proposed addition)* | Authenticated + fresh password + current TOTP | Deletes old unused codes; returns `{"recoveryCodes": [...]}` **once**. | `200`, `401`, `403`, `429` |
| `POST /api/v1/me/password` *(proposed addition)* | Authenticated + current password (+ TOTP if enabled) | Req: `{"currentPassword": "...", "newPassword": "...", "totpCode": "..."}`. Revokes all other sessions via `P3-02`. | `200`, `400`, `401`, `429` |
| `GET /api/v1/me` | Authenticated | Resp: `{"userId", "username", "displayName", "state", "roles", "totpRequired", "totpEnrolled"}`. **Never** includes hashes, secrets, or recovery codes. | `200`, `401` |
| `GET /api/v1/users` | `user:read` | Cursor-paginated list (`limit` default `50`, max `200`, `initial values`). Scoped by caller's network for `network-admin`/`network-auditor` (`AB-15`). | `200`, `400`, `401`, `403` |
| `POST /api/v1/users` | `user:manage` (`owner`) | Req: `username`, `displayName`, `password`, optional initial role bindings. Supports `Idempotency-Key` (without replaying secrets). | `201`, `400`, `401`, `403`, `409`, `422` |
| `GET /api/v1/users/{user}` | `user:read` | Non-secret metadata + `ETag` + `totpEnrolled` + `remainingRecoveryCodes` count. Never secret bytes. | `200`, `401`, `403`, `404` |
| `PATCH /api/v1/users/{user}` | `user:manage` (`owner`), `If-Match` | Update `displayName`, `state` (`active`/`disabled`), `password` (admin reset), or `resetTotp: true`. Last-owner check enforced. | `200`, `400`, `401`, `403`, `404`, `409`, `412` |
| `DELETE /api/v1/users/{user}` | `user:manage` (`owner`) | Soft-delete user, purge credentials/TOTP/codes, revoke sessions. Last-owner check enforced. | `204`, `401`, `403`, `404`, `409` |

*Document alignment note:* [01-MANAGEMENT-API.md](../../docs/API/01-MANAGEMENT-API.md) currently lists `POST /auth/login`, `POST /auth/totp`, `POST /auth/logout`, `GET /me`, and `/users`, but omits dedicated routes for TOTP enrollment/confirmation, recovery-code rotation, and self-service password change. Those four proposed routes must be added to `01-MANAGEMENT-API.md` and the Phase 3 OpenAPI spec when `P3-01` is approved.

**Equal-answer RFC 9457 error for login failure:**
```json
{
  "type": "urn:zedhub:problem:invalid-credentials",
  "title": "Authentication failed",
  "status": 401,
  "detail": "The supplied credentials are invalid."
}
```

### 17.2 Host admin CLI (`zedhub-controller admin`)

Root-only (effective UID 0, `ADR-075`, `internal/controller/admin/admin.go`):
- `admin user create-owner --username <name> (--password-file <path> | --password-stdin) [--display-name <text>] [--db <path>]` (fails with `ExitConflict` if any `owner` already exists).
- `admin user list [--db <path>] [--limit 1..200] [--cursor <c>]` (non-secret metadata only).
- `admin user reset-totp <id|username> [--db <path>]` (clears TOTP and recovery codes, revokes sessions via `P3-02` DB revocation in same tx; no bypass session; `OD-P3-01-6`).
- `admin user reset-password <id|username> (--password-file <path> | --password-stdin) [--db <path>]` (updates hash, revokes sessions).
- `admin user unlock <id|username> [--db <path>]` (clears `login_throttle_state`).

No CLI command prints a password, password hash, TOTP secret, or `totp.key`. All mutating CLI commands commit with `audit_events` actor `"host command: admin <subcommand>"`.

### 17.3 Console boundary

The embedded SvelteKit console ships in Phase 4 (`P4-02`, `P4-03`, `ADR-018`). Every capability above uses these exact `/api/v1` routes with zero console-only shortcuts (`Hard rule 7`).

## 18 — Addressing, routing and DNS

Not applicable to `P3-01`. Accounts and TOTP do not allocate overlay addresses, alter subnet/exit routes, or configure DNS.

## 19 — Failures, recovery and compatibility

| Failure class | Specified behavior |
|---|---|
| `totp.key` missing, wrong size, symlinked, or wrong mode (`OD-P3-01-3 (a)`) | `zedhub-controller serve` refuses to start (`ExitDenied`), never falling back to plaintext TOTP storage (`Hard rule 3`). |
| Database locked / `store.ErrBusy` | No automatic transaction retry (`ADR-069`). Returns `503` (or `ExitBusy` = `6` on CLI); zero partial change. |
| Audit write failure inside transaction | Entire transaction rolls back (`Hard rule 8`). Returns `500` without leaking SQL or secret details. |
| Argon2id semaphore saturated | Returns `429` immediately without queueing (`OD-P3-01-4`), protecting the `256 MiB` RSS `target` (`ADR-126`). |
| Controller restart | In-memory rate buckets reset; persistent `login_throttle_state` and `last_used_totp_step` survive restart, so locked-out accounts stay locked and accepted TOTP codes cannot be replayed. |
| Clock skew | `±30 s` (`±1` step, `initial value`) tolerates small skew. Backward clock jump cannot replay a step `<= last_used_totp_step`. Large clock drift fails TOTP verification closed. |
| Controller unreachable | Browser/REST logins fail closed. Existing agent tunnels are unaffected within the `ADR-045` `24 h` (`initial value`) offline lease and key cutoff. |
| Backup restore (`ADR-159`–`ADR-161`, `P5-03`) | `ADR-161` revokes every pre-auth key, admin session, and API token, disables active nodes, and raises `history_epoch` and `policy_revision`, but does **not** reset passwords or specify TOTP/recovery-code treatment (`OD-P3-01-8`). `totp.key` is outside SQLite backups (`ADR-160`). |
| Mixed versions | Older binaries reject schema `9` with `store.ErrSchemaTooNew` (`ADR-080`). `zedhub-controller serve` upgrades schema `8` forward to `9` under Goose lock. Agents on protocol `1.0`/`1.1` are unaffected. |

## 20 — Threats, abuse cases, controls and detection

| AB ID | Scenario in `P3-01` | Preventive control | Detection reference | Planned negative test |
|---|---|---|---|---|
| `AB-25` | Password guessing, TOTP brute force, TOTP code replay (concurrent or across restart), recovery-code replay, password-only bypass of required TOTP, username enumeration, distributed guessing. | Argon2id (`64 MiB`, `3`, `1`, `initial value`), required TOTP with no bypass (`ADR-137`), atomic `last_used_totp_step`, single-use hashed recovery codes, `5/min` account + conditional source throttling (`ADR-128`), progressive delay + `15 min` lockout (`ADR-137`), equal `401` answers + dummy Argon2id hash (`SC-10`). | `DET-07`: fixed-category `serve.EventLogger` events (`auth_login_failed`, `auth_throttled`, `totp_replay`) + bounded `audit_events` for known accounts. | `TestAB25_*` (section 21) |
| `AB-21` | Password, Argon2id hash, TOTP secret, `otpauth://` URI, TOTP code, recovery code, or `totp.key` leaked in HTTP responses, logs, errors, metrics, CLI output, or `audit_events`. | Two-pointer redacted `Secret` wrappers (`pepper.go` pattern), `clear(...)` on plaintext buffers, strict response DTOs, secret-free audit `metadata_json`, fixed CLI sentinels, `diag.ScanForSecretPatterns` (`SC-11`, `SC-12`). | `DET-08`: synthetic canary scans on logs, errors, audit, CLI stdout/stderr, HTTP bodies. | `TestAB21_Accounts_*` (section 21) |
| `AB-04` | Oversized login/TOTP JSON bodies, invalid UTF-8, duplicate/unknown JSON keys, malformed usernames/codes. | `4096`-byte body cap (`initial value`), `128`-byte password cap, strict JSON parsing, fuzz targets (`SC-08`, `ADR-082`). | `DET-02`: bounded rejection categories. | `TestAB04_AuthJSON_BoundsAndStrictness`, `FuzzParseAuthRequests` |
| `AB-05` | Parallel login flood attempting to exhaust controller RAM via Argon2id (`64 MiB` each) or exhaust SQLite disk via `auth.throttled` audit rows. | Non-blocking Argon2id semaphore (`2` slots, `initial value`), global `60/min` rate limit, bounded `8192`-entry throttle map, no DB audit insert on unauthenticated floods (`SC-08`). | `DET-02`: bounded throttle counters. | `TestAB05_Argon2idConcurrencyCapAndNoAuditFlood` |
| `AB-14` | Pre-auth TOTP challenge used as an authenticated session cookie on protected routes; stale session surviving password change/TOTP reset. | Separate challenge vs. session kinds in `P3-02` interface; atomic `RevokeAllUserSessions` inside `P3-01` mutation transaction (`SC-10`). | `DET-07`: unauthorized access rejection. | `TestAB14_PreAuthChallengeGrantsNoAuthority`, `TestAB14_CredentialChangeRevokesSessions` |
| `AB-15` | `network-admin` attempting `user:manage`, creating `owner`, or listing users in another network. | Strict role/scope checks and `users` query filtering by caller's real network binding (`SC-10`, `SC-12`). | `DET-07`: denied cross-scope access. | `TestAB15_Users_CrossNetworkAndRoleBoundary` |
| `AB-20` | Unprivileged local host user running `admin user create-owner` or `reset-totp`, or reading `totp.key`. | Linux effective UID `0` check (`HostGuard`), `0700`/`0600` `O_NOFOLLOW` custody (`SC-14`). | `DET-09`: local denial. | `TestAB20_AdminUserCLI_UnprivilegedDenied` |
| `AB-22` | Stolen SQLite DB/WAL/backup exposes password hashes and (if `OD-P3-01-3 (b)`) raw TOTP secrets. | `ADR-037` FDE, `ADR-160` `age` backups, and `totp.key` AEAD separation under `OD-P3-01-3 (a)` (`SC-15`). | `DET-10`: storage custody checks. | `TestP301_TOTPSecretEncryptedAtRest` |

## 21 — Test plan, acceptance and evidence

Every test below is **planned** (none exists or has run). Synthetic credentials and sentinels only (`Hard rule 12`). No CI exists (`ADR-025`): retain local `make check`, `make test`, `make test-abuse`, and `go test -fuzz` records with host, Go version, and commit.

| Layer | Planned test / fuzz name | Covers |
|---|---|---|
| Unit (`internal/controller/auth`) | `TestP301_Argon2idParametersAndVerify` | Verifies `$argon2id$v=19$m=65536,t=3,p=1$`, valid/invalid passwords, length caps `12..128`, buffer zeroing. |
| Unit (`internal/controller/auth`) | `TestP301_TOTP_RFC6238AndWindow` | RFC 6238 test vectors, `±1` step (`±30 s`) accepted, `±2` steps rejected, constant-time compare. |
| Unit (`internal/controller/auth`) | `TestP301_TOTPKeyCustodyFailClosed` | Missing, wrong-size, symlink, FIFO, hardlink (`nlink > 1`), permissive mode/owner `totp.key` rejected; `Secret` redacts `%s`/`%v`/`%#v`/`slog`/`MarshalJSON`. |
| Unit (`internal/controller/auth`) | `TestP301_TOTPSecretEncryptedAtRest` | Ciphertext differs from raw base32 secret; tampering nonce/ciphertext/AAD (`user_id`, `key_version`) fails decryption. |
| Unit (`internal/controller/auth`) | `TestP301_SourceAttributionCloudflareGuard` | Forged `CF-Connecting-IP` and `X-Forwarded-For` ignored when `TrustedSourceIP(ctx)` is false; direct TCP IP used only in `direct-tcp` mode. |
| Repository (`internal/controller/store/sqlite`) | `TestSQLite_Migration9_AccountsAndTOTP` | Forward upgrade from schema `8` preserves existing tables/rows; `STRICT` checks, partial unique indexes on `role_bindings`, `OpenExisting` refuses v8 without migrating. |
| Repository (`internal/controller/store/sqlite`) | `TestSQLite_Accounts_AuditFailureRollsBack` | Fault injection (`FaultAuditInsert`, `FaultCommit`, `FaultSessionRevoke`) on `create-owner`, `user.create`, `user.update`, `user.disable`, `user.delete`, `password_change`, `totp.enroll`, `totp.reset`, `recovery_code.used`, `role.grant`, `role.revoke` leaves **zero partial change**. |
| Repository (`internal/controller/store/sqlite`) | `TestP301_LastOwnerProtectionAtomic` | Concurrent disable/delete/revoke of the last two `owner` accounts leaves exactly one active `owner`. |
| Repository (`internal/controller/store/sqlite`) | `TestP301_NoPlaintextCredentialsStored` | Raw SQLite inspection confirms zero plaintext passwords, raw recovery codes, or plaintext TOTP secrets in all 5 tables. |
| Admin CLI (`internal/controller/admin`) | `TestAdminUser_CreateOwnerOnceAndResetTOTP` | `create-owner` works once with zero owners, rejects repeat (`ExitConflict`), rejects unbootstrapped DB, rejects flag passwords, `reset-totp` clears factor + recovery codes + sessions. |
| Abuse (`test/abuse`) | `TestAB25_RequiredTOTPEnforcedNoBypass` | Role requiring TOTP cannot reach any protected route with password only, pending enrollment, or after `reset-totp`. |
| Abuse (`test/abuse`) | `TestAB25_TOTPReplayConcurrentAndRestart` | Concurrent double submission of same 6-digit code admits at most one; replay after controller restart rejected via persisted `last_used_totp_step`; confirmation code cannot be replayed. |
| Abuse (`test/abuse`) | `TestAB25_RecoveryCodeSingleUseAndRotation` | Valid code works once; concurrent double use admits at most one; rotation invalidates unused prior codes; wrong code fails. |
| Abuse (`test/abuse`) | `TestAB25_ThrottleDelayLockoutAndEqualAnswers` | `5/min` per account and conditional per source (`ADR-128`), progressive delay, `15 min` lockout after `10` fails, lockout survives restart, auto-expires; unknown/disabled/deleted/wrong-password return byte-identical `401` RFC 9457 bodies and invoke Argon2id. |
| Abuse (`test/abuse`) | `TestAB21_Accounts_NoSecretsInResponsesLogsOrAudit` | Canary password, TOTP secret, `otpauth://` URI, TOTP code, recovery code, and `totp.key` never appear in HTTP responses (except one-time issuance), `slog` stderr, CLI stderr, or `audit_events.metadata_json` (checked with `diag.ScanForSecretPatterns`). |
| Abuse (`test/abuse`) | `TestAB04_AuthJSON_BoundsAndStrictness` | Over-`4096`-byte bodies, too long passwords, fields that are unknown or repeated, invalid UTF-8 rejected safely. |
| Abuse (`test/abuse`) | `TestAB05_Argon2idConcurrencyCapAndNoAuditFlood` | `10` parallel logins admit at most `2` Argon2id calls simultaneously (`128 MiB` peak), return `429` for excess without queueing, and create zero flood `audit_events` rows. |
| Abuse (`test/abuse`) | `TestAB14_PreAuthChallengeGrantsNoAuthority` | Challenge cookie from password step cannot access `GET /me`, `/users`, or any admin route. |
| Abuse (`test/abuse`) | `TestAB14_CredentialChangeRevokesSessions` | Password change, TOTP reset, disable, delete, and role change invoke `RevokeAllUserSessions` atomically inside the tx; rollback keeps sessions valid. |
| Abuse (`test/abuse`) | `TestAB15_Users_CrossNetworkAndRoleBoundary` | `network-admin` cannot manage users, grant `owner`/`network-admin`, or view another network's users. |
| Abuse (`test/abuse`) | `TestAB20_AdminUserCLI_UnprivilegedDenied` | Non-root caller denied `admin user create-owner`, `reset-totp`, `reset-password`, `unlock` before DB/key access. |
| Fuzz (`go test -fuzz`, `ADR-082`: corpus + `60 s` `initial value`) | `FuzzParseAuthRequests`, `FuzzParseTOTPAndRecoveryCode` | No panic, unbounded allocation, or normalization bypass. |

Existing tests referenced as baseline context (already in repo, unrelated to unimplemented `P3-01` behavior):
- `TestAdminCLI_BootstrapAndNetworkLifecycle`, `TestAdminCLI_OlderDirtyAndNewerSchemasRefused`, `TestAdminCLI_BusyReturnsDistinctErrorWithoutRetry`, `TestServe_RequiresPepperAndTLS` (`internal/controller/admin/admin_test.go`).
- `TestSQLite_BootstrapAuditFailureRollsBack`, `TestSQLite_InstallationTableConstraints`, `TestSQLite_FaultInjectionAtomicRollback`, `TestSQLite_ImmediateWriteContentionSerializes`, `TestSQLite_DirtyOlderAndNewerRefused` (`internal/controller/store/sqlite/sqlite_test.go`).
- `TestSQLite_Migration8_RelaysAndRevocations`, `TestSQLite_RelayCRUD_AuditAndOutboxAtomic` (`internal/controller/store/sqlite/relays_test.go`).
- `TestAB21_ControllerEventsCanary`, `TestAB21_ControllerEventsConcurrentAndDisabled`, `TestAB21_ControllerEventsChallengePreservesFailure` (`test/abuse/ab_controller_events_test.go`).
- `storetest.RunConformance` (`internal/controller/store/storetest/conformance.go`).

## 22 — Delivery, operations, documentation and open decisions

### 22.1 Delivery, operations, and documentation notes

- **Gate:** Do not start implementation until Phase 2 exits (`P2-12`). `P3-02` and `P3-04` build directly on `P3-01`.
- **Dependencies:** `golang.org/x/crypto` (already pinned at `v0.60.0` in `go.mod`) supplies `argon2` and `chacha20poly1305` (if selected). RFC 6238 TOTP needs only standard-library `crypto/hmac`, `crypto/sha1`, `encoding/binary`, and `encoding/base32` (zero new dependencies).
- **Deployment / operations:** Provision `totp.key` (32 bytes, root `0600`, outside `dbDir`, if `OD-P3-01-3 (a)`) alongside `pepper.key`. Document key custody, loss impact, and `admin user create-owner` / `reset-totp` runbooks (`PG-23`). Bounded `zedhub_*` auth metrics (`outcome`, `reason`) belong to `PG-27` / `P4-08`.
- **Documentation updates (separate deliberate change after approval):** Update [01-MANAGEMENT-API.md](../../docs/API/01-MANAGEMENT-API.md) with TOTP enrollment/confirmation, recovery-code rotation, and password-change routes; reconcile [00-DATA-MODEL.md](../../docs/DATABASE/00-DATA-MODEL.md) migration count (currently says "1–7" and "twelve tables" while listing migration `8`); reconcile "global administrators" vs. "all administrators" after `OD-P3-01-1`; reconcile `ADR-161` restore wording after `OD-P3-01-8`. Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect (`Hard rule 15`).
- **Completion record:** After implementation, add a `MEMORY/records/` entry and update `TASKS/PROGRESS.md` and `TASKS/PHASE-3-POLICY-IDENTITY-DNS.md` in the same commit.

### 22.2 Decisions (closed by ADR-195)

The recommendations below are accepted, except the installation-wide limit in `OD-P3-01-5`, which is dropped.

Only decisions not settled by `docs/` or an accepted ADR appear below.

| ID | Question and options | Cost of each option | Recommendation |
|---|---|---|---|
| `OD-P3-01-1` | **Which roles require TOTP?** (`ADR-012`/`FR-27`/`AC-13`/`P3-01` say *global administrators* / `owner`; `ADR-137`/`00-IDENTITY-AND-SESSIONS.md`/`00-API-STANDARDS.md` say *all administrators*.)<br>(a) Global `owner` only.<br>(b) `owner` and `network-admin`.<br>(c) Every local account (`owner`, `network-admin`, `network-auditor`, `member`). | (a) Lowest friction for network admins, but weaker than `ADR-137` wording if a network admin account is compromised.<br>(b) Protects every write-capable admin role; requires TOTP setup for network admins.<br>(c) Strongest default, but adds enrollment friction for read-only auditors and members enrolling nodes. | **(b)** `owner` and `network-admin` require TOTP with no bypass. Update `01-ADMIN-RBAC.md` and `00-IDENTITY-AND-SESSIONS.md` together once accepted. |
| `OD-P3-01-2` | **How does the first `owner` account get created after P1 `admin bootstrap` (`PG-01`)?**<br>(a) Root-only host CLI `zedhub-controller admin user create-owner` (allowed only while zero `owner` bindings exist; password from file/stdin).<br>(b) `admin bootstrap` prints a one-time token redeemed on remote `POST /api/v1/auth/bootstrap`.<br>(c) Remote unauthenticated `POST /api/v1/auth/bootstrap` allowed while zero `owner` bindings exist. | (a) Operator needs shell access on the controller host once; zero remote unauthenticated setup surface.<br>(b) Adds token storage, expiry, replay, and Cloudflare exposure of the bootstrap secret (`ADR-034`).<br>(c) Race window where first internet caller can claim `owner` before the real operator. | **(a)** Root-only CLI `admin user create-owner` matches `ADR-035`, `ADR-070`, and `ADR-075`. |
| `OD-P3-01-3` | **How are TOTP shared secrets protected at rest?** (`ADR-037` defers field-level encryption unless separately decided; `03-KEY-MANAGEMENT.md` and `00-DATA-MODEL.md` leave it open under `SG-07`/`PG-12`.)<br>(a) Application-level AEAD (`XChaCha20-Poly1305` via `golang.org/x/crypto/chacha20poly1305` or `AES-256-GCM`) with a separate 32-byte root-owned `0600` `totp.key` file outside `dbDir` (mirroring `ADR-076` `pepper.key`), excluded from DB backups.<br>(b) Plaintext secret inside SQLite, relying solely on `ADR-037` full-volume encryption and `ADR-160` `age` backups.<br>(c) External KMS / OS keyring. | (a) One more root-only key file to back up and custody (loss forces TOTP re-enrollment); amends `ADR-037` note. Protects live TOTP secrets if SQLite or a decrypted backup leaks.<br>(b) Zero extra key file, but any stolen DB file or decrypted backup yields usable TOTP codes immediately (`AB-22`).<br>(c) Adds external service/hardware dependency, conflicting with `NFR-30` / single-host simplicity. | **(a)** Separate `totp.key` file with AEAD (`XChaCha20-Poly1305`), reusing `internal/controller/pepper` and `internal/controller/relaykey` custody checks. |
| `OD-P3-01-4` | **How to bound Argon2id (`64 MiB`, `3`, `1`, `initial value`) memory under parallel logins vs. `ADR-126` `256 MiB` RSS `target`?**<br>(a) Non-blocking semaphore of `2` concurrent evaluations (`128 MiB` peak); excess returns `429`.<br>(b) Non-blocking semaphore of `1` (`64 MiB` peak).<br>(c) Reduce Argon2id memory parameter (e.g., `32 MiB`) to fit `4` concurrent calls. | (a) Leaves ~`128 MiB` headroom in `256 MiB`; one burst of `3+` simultaneous logins briefly gets `429`.<br>(b) Maximum RAM headroom, but one slow client serializes every login.<br>(c) Weakens accepted `ADR-137` `64 MiB` resistance against offline cracking if DB leaks (`AB-22`). | **(a)** Cap of `2` concurrent evaluations (`initial value`), keeping `ADR-137` parameters unchanged; re-measure under `PG-05`. |
| `OD-P3-01-5` | **How to interpret `ADR-128` "`5` per minute per source address and account"?**<br>(a) Independent `5/min` per account AND `5/min` per trusted source IP (plus `60/min` global ceiling, progressive delay, and auto-expiring `15 min` lockout after `10` fails).<br>(b) Single compound `(source IP, account)` bucket of `5/min` only, plus hard lockout.<br>(c) Per-account hard lockout (`15 min`) only, no source IP bucket. | (a) Stops both single-IP spraying and distributed guessing on one account; attacker knowing a username can temporarily trigger `5/min` rejections or `15 min` lockout, never permanent lockout.<br>(b) Weak against distributed guessing from many IPs against one account.<br>(c) Weak against credential stuffing across many accounts from one IP. | **(a)** Both independent buckets when `TrustedSourceIP(ctx)` is verified; global + per-account only behind Cloudflare Tunnel until `ADR-084` / `SG-17` closes in Phase 5. |
| `OD-P3-01-6` | **How does an `owner` recover when both their TOTP device AND all recovery codes are lost?**<br>(a) Host-only root CLI `admin user reset-totp <id\|username>` clears TOTP and recovery codes, revokes sessions, and forces fresh TOTP enrollment on next login (never issues a bypass session).<br>(b) No reset command; require a second pre-enrolled `owner` or backup restore.<br>(c) Allow another `owner` over `/api/v1` to issue a temporary password-only login. | (a) Requires root host access (same boundary as `ADR-035`), keeps zero bypass session.<br>(b) Single-admin self-hosters are permanently locked out on total factor loss.<br>(c) Violates `ADR-137` ("no bypass"). | **(a)** Root-only CLI `reset-totp` with forced re-enrollment before any protected API access. |
| `OD-P3-01-7` | **What is the login identifier format and normalization rule?**<br>(a) Lowercase ASCII username (`[a-z0-9._@-]`, `3..64` bytes `initial value`), normalized to lowercase on input.<br>(b) Email address only.<br>(c) Case-sensitive exact string without normalization. | (a) Works offline with no email infra, prevents `Admin`/`admin` duplicates.<br>(b) Implies email semantics even though Zedhub sends no email (`ADR-130`).<br>(c) Confusing duplicate-looking accounts (`Admin` vs `admin`). | **(a)** Lowercase ASCII username (`3..64` bytes, `initial value`). |
| `OD-P3-01-8` | **What does `ADR-161` database restore do to `totp_credentials`, `totp_recovery_codes`, and `login_throttle_state`?** (`ADR-161` revokes pre-auth keys, sessions, and API tokens, and leaves passwords alone; it does not mention TOTP or recovery codes.)<br>(a) Preserve encrypted TOTP secrets and recovery codes (requiring out-of-band `totp.key`), clear `login_throttle_state`, invalidate pending login challenges, and document manual TOTP reset if backup theft is suspected.<br>(b) Wipe all TOTP enrollments and recovery codes on restore, forcing every admin to re-enroll via CLI/enrollment-only login. | (a) Minimal recovery friction; a stolen backup combined with `totp.key` could reuse pre-backup recovery codes until rotated.<br>(b) Safer if backup custody is compromised, but forces full re-enrollment for every account after any restore drill or outage. | **(a)** Preserve TOTP and recovery codes, clear throttle state and challenges, revoke all sessions/tokens; rotate `totp.key` and reset TOTP on suspected compromise. |

### 22.3 Pre-readiness check

- All 22 sections are filled; inapplicable sections (`09`, `10`, `12`, `13`, `18`) explain why.
- Status line states: `Draft, nothing in this specification is implemented yet.`
- Every unmeasured numeric value is labelled `initial value` or `target` (`ADR-126`).
- No product code, secrets, real keys, real usernames, or invented ADR numbers appear.
- Proposed `ADR-019` remains Proposed; `ADR-147` deferral of `ADR-084`/`SG-17` to Phase 5 is preserved.
- No existing file was edited.
