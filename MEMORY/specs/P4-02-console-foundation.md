# P4-02 — Embedded console foundation

**Status:** Specified. ADR-215 decides the open points of section 22. Implemented in round 96 ([record](../records/2026-12-28-P4-02-round96-console-foundation.md)); PG-59 lists what was not checked.

This specification covers the page served by `zedhub-controller`, local sign-in, session handling and device confirmation. It defines the browser contract against the existing Go handlers. Sections 01 to 21 were written before the implementation and keep the future tense.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P4-02](../../TASKS/PHASE-4-CONSOLE-ROUTING-PLATFORMS.md#p4-02--embedded-console-foundation), Phase 4, console, routing and platforms. Surfaces: `console`, `controller`. |
| Baseline and date | Design baseline 2026-12-02. Written 2026-12-28 against the Phase 3 controller, through ADR-212. |
| Entry | The owner accepted Phase 3 exit in ADR-212. See the [evidence map](../records/2026-12-28-phase-3-exit-evidence.md) and [progress board](../../TASKS/PROGRESS.md). PG-57 tracks residual work. Q-07 is answered. PG-26 still needs design details. |
| Decisions | [Decision log](../DECISIONS.md): ADR-018 and ADR-129 settle delivery and browser targets. ADR-021, ADR-034, ADR-035, ADR-084 and ADR-147 define deployment and trust. ADR-026, ADR-128, ADR-137, ADR-195, ADR-196, ADR-198, ADR-199 and ADR-205 through ADR-208 govern accounts, requests and device login. ADR-019 remains Proposed and is not a prerequisite. See [backlog](../../TASKS/BACKLOG.md) and section 22. |
| Product | [FR-03..05, FR-10, FR-12, FR-27..28, FR-33, FR-36..38](../../docs/PLAN/02-REQUIREMENTS.md). [NFR-08, NFR-10..13, NFR-16, NFR-18, NFR-21, NFR-26..30](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md). |
| Constraints and risks | [C-08, C-16, C-17, C-23, C-27, C-29, C-30, C-35](../../docs/PLAN/04-CONSTRAINTS-AND-ASSUMPTIONS.md). [R-03, R-05, R-11, R-17, R-19](../../docs/PLAN/07-RISK-REGISTER.md): shared listener, outage, credentials, diagnostics and stale decisions. |
| Evidence | [AC-20](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md) foundation only. Regress AC-13, AC-14, AC-16 and AC-18. Supply evidence for AC-23 and AC-27. [AB-14, AB-15, AB-21, AB-25](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) are mandatory. Retain AB-01 for device login. |
| Review | Controller and console maintainers check dispatch and wire types. Security reviews identity, scope, secret handling and CSP. Operators check packaging and recovery. Keyboard, screen-reader and bilingual reviewers check both languages. The owner resolves policy and design gaps. |

## 02 — Problem and intended outcome

The controller already accepts local logins and device codes over REST. [The CLI](../../internal/cli/run.go) prints a sign-in origin, a separate code and a machine fingerprint. Today the browser has no page there to finish the operation. [The console directory](../../console/README.md) contains a reservation. The [Makefile](../../Makefile) has no console target.

With the planned build and accounts enabled, a person can open that origin, sign in, check the account and network, compare the fingerprint with the device, and confirm or stop. The page must distinguish a device waiting for approval from an active node. A person can sign out. A denied or expired session must never leave an actionable private view. Demonstrate these outcomes against the embedded build on the real controller listener.

## 03 — Scope, exclusions and dependencies

| Boundary | Work |
|---|---|
| P4-02 | Static SPA, embedded delivery, shell, typed REST client, password, TOTP or recovery code, required TOTP setup, one-time recovery display, account and role summary, logout, expiry and device lookup/confirmation. Include both languages, themes, accessible controls and failure states. |
| Dependencies | P3-01 and P3-02 supply local identity and sessions. P3-04 supplies per-request checks. [P3-08](P3-08-expiry-approval-and-tags.md) supplies interactive enrollment and reauthentication. P3-10 supplies the audit contract. Use the installed controller API. P4-01 is independent. |
| Later work | P4-03 owns network and node administration, approval/rejection, pre-auth keys, policy, routing, DNS administration, users, role editing, tokens, audit, relays and health screens. Account changes, voluntary TOTP setup and recovery-code rotation are outside this foundation. P4-01 owns token support. OIDC is optional and unbuilt (Q-05, SG-12, PG-57). Show no unavailable actions. |
| Product boundary | Follow [product scope](../../docs/PLAN/01-PRODUCT-SCOPE.md). L3 only. No mobile app, other VPN compatibility, SaaS dependency, Kubernetes operator, separate console server or browser access to privileged host services. |

## 04 — Actors, ownership and permissions

Use the [RBAC contract](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md). A global `owner` and a node's `owner_user_id` mean different things. A role in one network confers no authority in another. The controller checks the real request network. A route guard or a hidden button grants nothing.

| Actor | Allowed operation and boundary |
|---|---|
| Visitor, foreign site or untrusted client | Public static files when configured. Password login needs proof of origin. A login challenge authorizes only its matching next step. No private account or device data before a session. |
| Signed-in person, including a user with no roles | Read own `/me`. End current session. An empty role list is valid. Without a qualifying binding, the person cannot look up or confirm a device code. |
| `owner` | Global. TOTP required. Can confirm a new device in any network and becomes its node owner. Can confirm a new login for an existing node without changing its owner. |
| `network-admin` | TOTP required. In the bound network, can confirm new devices and existing node logins. An admin confirmation satisfies the approval requirement. |
| `member` | In the bound network, can confirm a new device for oneself. The network may still require approval. Can confirm `reauth` only for an owned node. |
| `network-auditor` | The role table says read-only. The current join store counts this binding as network access. It follows the non-admin branch, including the ownership test for `reauth`. ADR-215 point 1: this role alone can neither look up nor confirm a code. |
| Device and operator | The device proves machine identity separately. Neither a code nor a machine key is a human session. Root on the controller host manages first-owner creation, unlock and lost-factor reset. No remote bootstrap. |

The [join repository](../../internal/controller/store/sqlite/repo_join.go) checks an active user and global ownership or a binding in the target network on lookup and again at commit. A non-admin also needs matching node ownership for `reauth`. An ownerless node needs an administrator. Approval of an already pending request requires `node:approve` and belongs to P4-03.

## 05 — User flows and state transitions

The page starts with no trusted account. Keep one pending submission per action. Disable duplicate submission and expose progress. Bind each result to the current session and screen. Discard late responses after logout, replacement, cancellation or a change of code. Never replay a POST on navigation, reload or reconnection.

| Actor | Prior state | Authority | Event | Result | Visible output |
|---|---|---|---|---|---|
| Browser | Cold start or reload | Cookie if present | `GET /me` | `200` replaces the account and CSRF state. `401` clears it. | Loading first, then home or sign-in. No flash of the old account. |
| Person | Signed out | Correct password, no further factor | Login returns `authenticated` | New session | Own account and roles, or an explicit no-roles message. |
| Person | Password form | Correct password, factor enabled | `totp_required` | Login challenge only | Choose authenticator or recovery code. Clear the password. |
| Person | Second factor | Matching challenge and one valid proof | Submit one code | New session. The proof is consumed. | Home with current recovery count. Never show the submitted value. |
| Person | Password form | Correct password, factor required but absent | `totp_enrollment_required` | Enrollment challenge only | Explain setup. No home or device details. |
| Person | Setup ready | Enrollment challenge | Start enrollment once | Pending secret | Show the setup key only here. Ask for a code from the authenticator. |
| Person | Pending setup | Same challenge and fresh code | Confirm enrollment | Factor enabled and new session | Replace setup material with the one-time recovery list. Explain safe storage. Dismissal clears the list and opens home. |
| Person | Any login step | Invalid credentials | `401 invalid-credentials` | No new authority | Clear submitted proof. Show a generic failure and allow deliberate retry on that step. |
| Browser | Challenge | Missing, wrong, exhausted or expired step, or controller restart | `401 login-expired` | Step discarded | Clear setup and factor data. Start from password. Reload cannot recover a setup secret. |
| Person | Signed in | Live session and CSRF | Enter code and look it up | Review only | Identify account, network name and ID, purpose, device suggestion, times and full fingerprint. No automatic confirmation. |
| Person | Reviewing | No consent, different device or changed input | Cancel, disagree or edit | Review invalidated | Stop. Clear the code and details on exit. A changed code needs a fresh lookup. Cancellation does not revoke a server request. |
| Person | Reviewing `enroll` | Matching device, explicit consent and permitted account | Confirm | `active` or `awaitingApproval` | Show the returned network and node ID, or pending request ID and new expiry. Direct the person back to the device. |
| Node owner or admin | Reviewing `reauth` | Ownership or admin scope and fingerprint agreement | Confirm | Existing eligible node becomes `active` | State that the existing device login was confirmed. No second approval. |
| Browser | Lookup or review | Code unavailable or fingerprint changed | `404` or `409` | No confirmed result | Drop review. Give the same unavailable message for all hidden codes. For a mismatch, stop and compare again from a new lookup. |
| Person | Signed in | Session and CSRF | Logout | On `204`, session ended | Hide private content while waiting. Show signed out only on `204`. Handle loss as in section 19. |
| Browser | Protected view | Missing, expired or revoked session | `401 session-required` | Signed out | Cancel pending work. Clear private state, show expiry or sign-in and move focus. |
| Browser | Protected action | Origin, CSRF or access denied | `403` | Action refused | Remove affected data and consent. Report denial. Recheck identity as appropriate. Require fresh intent. |
| Browser | Any request | Unknown result | Timeout, interruption or invalid reply | No assumed success | Show service failure or uncertain outcome. Reconcile before any retry. |

## 06 — Functional requirements

These obligations apply the [functional catalog](../../docs/PLAN/02-REQUIREMENTS.md). Test labels refer to section 21.

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| FR-37, FR-38 | Deliver only embedded public files when accounts are enabled. Keep management operations on REST. | Direct navigation and refresh load the SPA. API, health and RPC responses retain their types. | Delivery, Build |
| FR-27, FR-38 | Follow the returned login step, use cookies and submit the session proof on protected POSTs. | No password-only admin session. Reload recovers the CSRF token from `/me`. Logout ends access. | Client, Identity, AB-14, AB-25 |
| FR-28, FR-38 | Display actual role scopes and remove obsolete authority. | A roleless account has an empty view. A foreign code yields no details or change. | Identity, Device, AB-15 |
| FR-03..05, FR-33 | Require separate lookup, comparison and confirmation. Distinguish enrollment from reauthentication. | No mutation on GET or lookup. Pending is not active. The device observes the server decision. | Device, Lab |
| FR-10, FR-12, FR-36 | Rely on audited controller commits. Keep private keys off the web surface and secrets out of diagnostics. | A failed audit cannot produce a success screen. No sensitive value escapes its intended use. | Store, AB-21 |
| FR-38, NFR-28 | Support both languages and accessible success, loading, empty, invalid, denied, busy and offline states. | Keyboard users can complete every flow at the target widths. A lost reply never looks like success. | Client, Browser |

## 07 — Quality targets and measurement

Apply the [quality requirements](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md), [console baseline](../../docs/FRONTEND/00-CONSOLE.md) and [measurement method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md).

- ADR-129 targets the latest two releases each of Chrome, Firefox, Safari and Edge, widths from 360 CSS px, and WCAG 2.2 AA. English and Indonesian are required from 1.0. Exercise both system color schemes. P4-03 owns the full conformance review.
- Record build revision, host CPU, RAM, OS, architecture, frontend toolchain, browser release, viewport, locale and theme. Measure cold load and warm reload separately. Record path to the origin, latency, cache state, concurrent clients and number of runs. Use synthetic accounts with empty, ordinary and large role sets.
- Record embedded and transferred bytes, asset count, request durations and time to an operable sign-in or home screen in ms. Report failures, missing chunks, blocked resources and timeouts alongside successful samples. Keep controller time separate from browser rendering. No console size or latency budget is approved. Section 22 covers thresholds.
- The limits in sections 14, 15 and 17 are initial values from the controller. They are not measurements. Overlay path, capacity and roaming targets are outside this browser change.

## 08 — Architecture and trust boundaries

```text
console/ -> static build -> internal/controller/console/dist -> go:embed -> zedhub-controller

Browser -> HTTPS origin -> controller TLS 1.3 / HTTP/2 listener
                           |-- control and relay RPCs -> existing gRPC handlers
                           |-- /healthz -> existing probe
                           |-- /api/v1 -> httpapi -> auth and repository -> SQLite and audit
                           `-- eligible GET/HEAD -> embedded public files, if accounts enabled

Device -> existing signed control exchange -> join request <- authorized REST confirmation
```

[Server dispatch](../../internal/controller/transport/server.go) currently sends only `/api/v1` and its descendants to `RESTHandler`. Its default is `404` or `415` for gRPC media. Wrapping the API alone cannot serve `/`. [Serve startup](../../internal/controller/serve/serve.go) must provide a separate static handler to the listener only after successful account configuration. The handler needs no repository, session service or disk path. The shell contains no injected identity, environment secrets or user data.

The browser sees the form input and authorized responses. The controller processes credentials and owns membership and authorization. Under ADR-021 and ADR-034 the Cloudflare Tunnel topology trusts the TLS terminator for both code delivery and credentials. It can read or change either. CSP, cookies, TOTP and CSRF do not remove that trust. The private-CA origin mTLS requirement and SG-17 verification remain subject to ADR-084 and ADR-147. A direct public controller is the alternative. No trust in forwarded source headers follows from a successful browser test.

Node private keys and plaintext tunnel traffic stay at endpoints. See [system architecture](../../docs/ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md), [component boundaries](../../docs/ARCHITECTURE/01-COMPONENTS-AND-BOUNDARIES.md) and [trust boundaries](../../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md).

## 09 — Control protocol contract

Not applicable to wire changes. The browser never opens a control stream. The existing device uses `Connect`, `EnrollRequest`, `EnrollPending` and the enrollment result on the protocol 1.3 interactive flow. It polls on fresh streams. Confirmation changes controller state through REST. Existing outbox and netmap delivery handle committed membership changes.

Preserve TLS 1.3, machine challenge binding, authentication errors, stream limits, cancellation, retries, sequence checks and resync. No new message, field, digest or version. Maintain same-major compatibility and run `buf breaking` through the contract checks. See [control](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) and [netmap](../../docs/PROTOCOL/01-NETMAP.md).

## 10 — Data plane and WireGuard

Not applicable. The console cannot configure peers, install routes or inspect packets. [WireGuard](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md) maps public node keys to peers. `AllowedIPs` remain exactly assigned peer addresses plus admin-approved routes. The receiving agent checks every packet. No new kernel or userspace behavior, plaintext path or unauthenticated fallback.

## 11 — Agent and local host integration

The Linux CLI flow starts with `zedhub up --network <uuid> --login` or an interactive `zedhub up --reauth`. Open the printed origin. Enter the code separately. The [CLI](../../internal/cli/run.go) asks the person to compare the locally computed fingerprint. It polls the controller at a 20 s interval (initial value). The browser does not poll for the agent, accept a login link or claim a tunnel is up. Stopping the browser does not cancel the device's operation.

No new command, host callback or platform integration. [The agent](../../docs/ARCHITECTURE/03-AGENT.md) owns keys, interfaces, local state, routes, DNS and cleanup. Its local socket remains restricted to root/Administrators and an explicitly configured operator group. Browser support does not establish agent support on another OS.

## 12 — NAT traversal, roaming and path selection

Not applicable. The page calls only its HTTPS origin. It sends no endpoint candidates or probes and makes no mapping or path choices. Network changes interrupt web requests as in section 19. [Traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md) and [disco](../../docs/PROTOCOL/02-DISCO-MESSAGES.md) remain agent responsibilities.

## 13 — Relay behavior and resource limits

Not applicable to relay forwarding. No browser relay connection, token, map or quota. Preserve the [relay protocol](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md), ciphertext-only forwarding and relay state feed. Bound static requests independently on the shared listener. A slow browser must not hold an unbounded read or block control streams.

## 14 — Keys, enrollment and lifecycle

The device generates and retains the Ed25519 machine identity, Curve25519 WireGuard node key and Curve25519 disco key. Only public material participates in controller membership. The browser needs a fingerprint, never a key pair. Key rotation remains a device operation. The node-key lifetime is configurable (180 days initial value). The 5 min expiry margin is not the key lifetime. Offline validity remains SG-01. See [keys](../../docs/SECURITY/03-KEY-MANAGEMENT.md) and [lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md).

- [Code syntax](../../internal/joincode/joincode.go): eight symbols from `23456789ABCDEFGHJKLMNPQRSTUVWXYZ`, displayed `XXXX-XXXX`. Accept ASCII case, spaces and hyphens as the server does. Limit input to 32 bytes before normalization. A code lasts 10 min (initial value). Never confuse it with a factor or recovery code.
- Display the entire `machineFingerprint` as eight groups of four lowercase hex digits separated by hyphens. Preserve every group and leading zero. The agent and controller compute it independently from the machine public key. Show the selected account, network and purpose alongside it. Treat `suggestedName` as untrusted text. Require the person to compare with their own device and explicitly confirm. A mismatch or an unsolicited code means stop.
- Freeze the reviewed code and fingerprint together. Only submit that pair. Editing, expiry, a new lookup, a change of session or leaving the view voids consent. A local clock is only a display aid. Use the controller's result. A wrong fingerprint does not close the request.
- A pending device has a `join_requests` row, no new node address, no peers and no new access. `awaiting_user` becomes `awaiting_approval` when a non-admin confirms a new device with `require_approval` set. The code is consumed. The new wait is 24 h from confirmation (initial value). Use the returned `expiresAt`. Later approval checks the confirming account again. An admin confirmation or a network without required approval can activate directly.
- `reauth` applies to the same machine on an `active` or `expired` node. It preserves ownership and tags and needs no new approval. A `disabled` node cannot log in again while disabled. Time alone does not change it. A `removed` node cannot be revived. Neither a browser retry nor a pending request overrides revocation.

## 15 — Identity, admin authorization and network ACL

Follow [identity and sessions](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), [API middleware](../../internal/controller/httpapi/api.go), [authentication service](../../internal/controller/auth/service.go) and [session storage](../../internal/controller/store/sqlite/repo_sessions.go). The browser follows the server's `status`. It cannot infer assurance from a role or create a session from the challenge.

| Check | Existing controller contract |
|---|---|
| Origin | Every scoped POST requires exactly one `Origin` equal to the parsed `--public-origin`. The parser lowercases the host and removes default port `:443`. If sent, `Sec-Fetch-Site` must occur once and equal `same-origin`. Missing Origin fails. Browsers supply these headers. |
| `AccessLogin` | Password, second-factor and required setup POSTs use the origin check. They do not require a session CSRF token. After the password step, exactly one valid `__Host-zedhub_login` cookie supplies the challenge. No JSON challenge ID. |
| `AccessSession` | `/me` needs a valid `__Host-zedhub_session`. Logout and both device POSTs also need exactly one `X-CSRF-Token` for that session. Lookup needs it even though it reads. Duplicate credentials are not a choice between accounts. A bearer header cannot substitute for the cookie. |
| Cookies | Both cookies have `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/` and no `Domain`. Initial `Max-Age`: 300 s for login and 43200 s for the session. Authenticated completion clears the challenge and sets a new session. Logout clears the session cookie. JavaScript never reads, creates or deletes either cookie. |
| Challenge | [In-memory step](../../internal/controller/auth/challenge.go): 5 min, 5 tries and at most 1024 open challenges (initial values). Starting setup and confirming it each spend a try. Starting again replaces a pending secret. Do not start on every render. Restart, eviction, exhaustion or expiry can require a new password login. |
| Credentials | Argon2id on the controller. Canonical usernames are 3–64 ASCII bytes using lowercase letters, digits, `.`, `_`, `@`, `-`. Login lowercases names. Preserve passwords verbatim. Owner and network-admin require TOTP. Any enabled factor requires a proof even when the role does not. A valid recovery code can substitute for an enabled factor at login, never for initial setup. |
| Factors | [TOTP](../../internal/controller/auth/totp/totp.go): six decimal digits as text, including leading zeroes. Issuer `Zedhub`, SHA1, 30 s steps, one adjacent step either way. A used or older step is refused. [Recovery](../../internal/controller/auth/totp/recovery.go): ten single-use codes initially, each 16 RFC 4648 base32 symbols in four groups. Case, ASCII spaces and hyphens normalize. Raw input limit 64 bytes. |
| Session | A fresh 256-bit cookie identifies a session by its server-side hash. The controller derives the CSRF token from it. Keep only the returned token in memory. `GET /me` restores it on reload. Server limits: 30 min idle, 12 h absolute, at most ten sessions per user, oldest evicted at capacity (initial values). Last use updates at most once per minute. Authentication can touch the session even on `/me`. |
| Loss of access | Password or factor change, role change, disablement, deletion or revocation can end access immediately. The server checks current status and assurance. Logout ends the current session. Never use a background keepalive. There is no session deadline in the response. See sections 19 and 22. |

**Browser state.** Keep the principal, roles, CSRF token and device review in volatile memory. Keep password, setup key, `otpauthUri`, one-time codes and recovery list only for the step that needs them. Remove input values and references after use. Clear sensitive views, pending actions, timers and outstanding requests on sign-out or authority loss. Invalidate prior work before adopting a different identity. A restored page must revalidate before showing protected data. Do not let history restore secrets or a confirmation.

Never put secrets or fetched API data in `localStorage`, `sessionStorage`, IndexedDB, Cache Storage, history state, URLs, fragments, logs, telemetry or persisted application stores. Do not cache private data in a service worker. Use only the controller's two HTTP cookies for authentication. Treat the setup URI as secret data, never a navigation target or external image request. Render remote strings as text. Do not interpolate input into error messages, HTML, document titles or diagnostics.

Network ACL changes are not applicable. The browser supplies no selectors, policy tests, ports or peer data. [ACL compilation](../../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md) limits visibility. Default denial and receiving-agent filtering apply even after an active result.

## 16 — Data model, transactions and migration

No new table, field, index or migration. Use the existing [SQLite model](../../docs/DATABASE/00-DATA-MODEL.md) (Q-04, accepted ADR-004, Q-11). The SPA performs no SQL. Browser navigation and asset reads need no database write.

| Operation | Existing persistent effects and audit boundary |
|---|---|
| Account and session | `users` and `role_bindings` determine the current principal. `login_throttle` tracks failures. `sessions` stores `token_hash`, assurance, last use, idle and absolute deadlines and revocation. Successful creation records `session.create`. Logout records `session.logout`. Failed login is an operational outcome, not a successful audit mutation. |
| Setup and factor use | `totp_credentials` holds the sealed pending or enabled secret and last used step. Start writes `totp.enroll_start`. Confirmation checks the pending nonce, enables the factor, consumes the step, replaces `totp_recovery_codes` with salted verifiers, ends prior sessions and creates a session with `totp.enroll` and `session.create` in one transaction. Normal factor use and session creation must not consume the same proof twice. |
| Device | `join_requests.code_hmac` identifies the waiting request. Lookup grants no reservation. Confirm rechecks time, network access, ownership and machine key in the write transaction. It consumes the code, records the confirmer and either updates the waiting request or closes it and creates or renews the node. Activation includes the existing revision and outbox effects. The REST action is `join_request.confirm`. |

Every persistent admin mutation and required `audit_events` entry commit together. Audit failure rolls back the mutation. A lost response after commit is a different case. No UI audit write or compensating client-side change. Rolling back this delivery means replacing the binary and its embedded assets together. It does not undo confirmed enrollment or restore a consumed credential.

## 17 — REST API, CLI and console

Use [API standards](../../docs/API/00-API-STANDARDS.md), the [route catalog](../../docs/API/01-MANAGEMENT-API.md) and the [console contract](../../docs/FRONTEND/00-CONSOLE.md). The following field inventory follows [authroutes.go](../../internal/controller/httpapi/authroutes.go) and [joinroutes.go](../../internal/controller/httpapi/joinroutes.go). No generated OpenAPI schema is present in this checkout.

### Screen and action contract

All paths below are relative to `/api/v1`. Names inside braces are the complete field sets. IDs are opaque strings. Timestamps are UTC RFC 3339 strings. Codes, passwords, names, status values, fingerprints, secrets, URIs and CSRF tokens are strings.

- `Role` = `{role, networkId?}`. `owner` omits `networkId`. Network bindings include it. Show each role with its own scope, never a merged global label.
- `User` = `{userId, username, displayName, roles, totpRequired, totpEnabled, remainingRecoveryCodes}`. `roles` is `Role[]`, possibly `[]`. Both `totp` fields are booleans. `remainingRecoveryCodes` is an integer, not the codes.
- `Authenticated` = `{status: "authenticated", csrfToken, user: User}`. Only successful setup confirmation adds `recoveryCodes: string[]`. A challenge response has just `status`.

| Screen or action | Method and path | Body and authority | Success and screen effect |
|---|---|---|---|
| Start, reload, account and roles home | `GET /me` | No body. Session. | `200 {userId, username, displayName, roles, totpRequired, totpEnabled, remainingRecoveryCodes, csrfToken}`. Flat fields. Replace the entire snapshot. Show name, username, ID, bindings, factor state and count. No fetching network lists to fill gaps. |
| Password | `POST /auth/login` | `{username, password}`. Origin. | `200 Authenticated`, `200 {status: "totp_required"}` or `200 {status: "totp_enrollment_required"}`. Take exactly that branch. |
| Verify second factor | `POST /auth/totp` | `{code}` or `{recoveryCode}`, exactly one nonempty proof. Origin and factor challenge. | `200 Authenticated`. Read the remaining count from `user`. |
| Start forced setup | `POST /auth/enroll` | `{}` as JSON. Origin and enrollment challenge. | `200 {secret, otpauthUri}`. Present the base32 key once. No authenticated view. |
| Finish forced setup | `POST /auth/enroll/confirm` | `{code}`. Origin and enrollment challenge. | `200 {status: "authenticated", csrfToken, user: User, recoveryCodes: string[]}`. Display codes once before continuing. No later read can recover them. |
| Sign out | `POST /auth/logout` | No body. Origin, session and CSRF. | `204 No Content`. Do not parse JSON. Clear the session view. |
| Find device | `POST /enrollments/lookup` | `{userCode}`. Origin, session, CSRF and network access. | `200 {requestId, networkId, networkName, purpose, suggestedName, machineFingerprint, createdAt, expiresAt}`. `purpose` is `enroll` or `reauth`. Show review only. |
| Confirm this device | `POST /enrollments/confirm` | `{userCode, machineFingerprint}`. Same checks plus explicit comparison in the UI. Never send `requestId`, `networkId`, owner or desired state. | `200 {state: "active", nodeId, networkId}` or `200 {state: "awaitingApproval", requestId, networkId, expiresAt}`. Check the reviewed scope and the pending request ID when returned. Clear the code. Show only the matching result. |

### Client and limits

Use a small typed client with fixed same-origin paths, browser credentials `same-origin`, no HTTP cache and no redirect following. No bearer token, proxy API, query, cursor, `If-Match` or `Idempotency-Key` on these operations. `roles` is part of the user, not a paged collection. Send one `application/json` object in UTF-8 on rows with JSON bodies. The server caps decoded-route input at 4096 bytes per body, rejects unknown fields and checks strict JSON. Logout and `/me` take no input in this client. Do not assume they run the JSON decoder.

Check HTTP status and media type before parsing. Bound response reads and elapsed time. Validate required fields, types and known discriminants at runtime. Ignore harmless additive fields. Reject a missing proof, inconsistent scope, unknown login branch or impossible result without granting access. Cancel obsolete calls. The API sets `Cache-Control: no-store` and uses a 10 s read/context deadline and 20 s write deadline (initial values). Client bounds are open in section 22.

Login attempts share the [login limiter](../../internal/controller/auth/loginlimit/loginlimit.go) across password and factor checks: 5/min per account and, where trusted, per source. Delay grows after three failures. Ten failures lock the account for 15 min. At most two password checks run with eight waiting up to 2 s. Lookup and confirm share a **separate combined 5/min per account** before decoding. There is no per-code counter. Both also count against signed-in [load limits](../../internal/controller/httpapi/load.go): 120 reads and 30 writes per minute per account across sessions, 32 concurrent requests across callers. Logout bypasses that load gate. All are initial values. Do not issue speculative lookups or retries.

### Errors and recovery

[ProblemDetails](../../internal/controller/httpapi/httpapi.go) uses `application/problem+json` with `{type, title, status, detail}`. `status` is an integer. [Problem types](../../internal/controller/httpapi/problem.go) below have the exact prefix `urn:zedhub:problem:`. Select local copy by status and type. Do not render arbitrary server text, response bodies, stack traces or submitted values. Unknown types, HTML, malformed bodies and transport errors get a safe generic failure. Never parse an error as a successful login.

| HTTP | Type suffix | Browser behavior |
|---|---|---|
| 400 | `invalid-request`, `invalid-query`, `idempotency-key-unsupported` | Identify correctable input locally. Otherwise report an incompatible request. Do not resend it. |
| 401 | `invalid-credentials` | Same feedback for wrong proof, unknown, disabled or locked user. Clear the proof. Do not disclose which credential failed. |
| 401 | `login-expired` | Clear challenge screens. Restart at password. |
| 401 | `session-required` | Clear authenticated state. On initial load offer sign-in. After access loss explain the session ended. |
| 403 | `origin-rejected` | Stop. Direct the person to the configured HTTPS origin. Never relax the check. |
| 403 | `csrf-rejected` | Clear stale proof and review. Show refusal. Refresh via `/me` before a new user action. No silent replay. |
| 403 | `forbidden`, `remote-management-disabled` | Show denial or unavailable management, respectively. Clear protected data. No local workaround. |
| 404 | `not-found` | For either device call, give one response for malformed, unknown, expired, consumed or unpermitted codes. For other routes report unavailable operation. |
| 405 | `method-not-allowed` | API method mismatch. The API supplies `Allow`. No method fallback. |
| 409 | `totp-already-enabled`, `fingerprint-mismatch`, `conflict` | Discard superseded setup and restart sign-in, stop device confirmation, or report changed state and require a fresh review, respectively. |
| 413, 415 | `request-too-large`, `unsupported-media-type` | Report input size or client format failure. Do not echo payloads. |
| 429 | `rate-limited` | Announce the wait. Honor `Retry-After` in whole seconds, including the shared device allowance. Require manual retry. |
| 500 | `internal` | Report service failure. Reconcile any uncertain mutation. |
| 503 | `unavailable`, `overloaded` | Report unavailability or capacity pressure. Respect `Retry-After` when present. Do not claim a commit. |

### Embedded HTTP contract

1. [Configuration](../../internal/controller/serve/config.go) requires `--totp-key-file` and `--public-origin` together. Neither means accounts off. A partial or invalid configuration fails startup. Gate the SPA on `cfg.Accounts != nil`, not a non-nil `RESTHandler` or a logged-in user. With accounts off, ordinary non-API paths including `/` and assets keep `404`. Ordinary API calls keep `403 remote-management-disabled`.
2. Preserve `routeHTTP2` order. The TLS 1.3 and HTTP/2 guard precedes dispatch (`426` if reached with the wrong transport). `/zedhub.control.v1.` and enabled `/zedhub.relay.v1.` RPC prefixes keep POST and gRPC media checks. `/healthz` keeps GET/HEAD JSON `200` or `503`. `/api/v1` and `/api/v1/…` keep the REST handler, body limit and trusted source context, including unknown routes. Preserve rejection of gRPC media outside RPC paths (`415`). Further reserve RPC names when the feed is off. Never return the SPA for an API error or probe.
3. Only GET and HEAD can read the console. HEAD has GET status and headers without a body. Serve `/` and `/index.html` from the embedded index. Serve exact regular public files with correct MIME types. Unknown clean extensionless page paths fall back to `index.html`. Missing files with extensions return `404`. Exclude directories, listings, filesystem fallback, traversal, ambiguous separators, redirects to cleaned paths, private build inputs and source maps. Set deadlines and avoid reading request bodies. Decide remaining routing edges in section 22.
4. Keep `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and frame denial. Keep the API CSP `default-src 'none'; frame-ancestors 'none'` on API responses. The page needs a separate restrictive CSP to load its own modules and CSS and call the same origin. No `unsafe-inline`, `unsafe-eval`, third-party sources or inline event handlers. Use external CSS, including for the SvelteKit mount element.
5. At handler startup, identify the emitted SvelteKit start script in the embedded index. Hash its exact content bytes between the tags, including whitespace, with SHA-256. Base64-encode the digest for the CSP `script-src` hash source. Reuse that policy for all index responses. Do not hash the tags, rewrite HTML after hashing, derive a hash from a request or relax CSP on failure. Check the generated HTML and the script-free placeholder separately. See section 22 for the policy and failure choice.
6. Send `Cache-Control: no-store` on the index, all SPA fallbacks, placeholder and errors. Give only build-identified, content-hashed assets long immutable caching. A file extension alone proves nothing. Do not give an old missing chunk an HTML success response. Keep asset responses independent of cookies.

### Build and interface

Follow [repository structure](../../docs/ENGINEERING/01-REPOSITORY-STRUCTURE.md). Put strict TypeScript, SvelteKit routes, shared controls, client and typed catalogs in `console/`. Use the static adapter in SPA mode with an `index.html` fallback and root-relative asset paths. No runtime Node service, server actions, heavy UI framework, external resources, analytics or remote fonts. Pin direct dependencies exactly. Commit the npm lockfile. Keep dependencies few and review their licenses.

`make console` must produce a clean static build in `internal/controller/console/dist` before compiling the controller. Use the locked npm dependency graph. Commit only a small inert placeholder page in that output tree. Keep generated files untracked. The build must leave the tracked placeholder unchanged and never mix prior assets into a release. Embed the full intended public tree, including SvelteKit's `_app` subtree. Go's default directory embedding skips underscore-prefixed entries. Verify actual chunk bytes through the binary. A clean Go-only checkout must compile and run Go checks without npm. With accounts on, the placeholder explains the missing build and collects no credentials. Release builds must fail on placeholder-only, absent, incomplete or stale assets. See section 22 for the layout and release check.

Use a small shared set of page headings, labeled inputs, buttons, status text, error summaries and scope labels. Use a single logical reading order. Keep fingerprint groups, long IDs and Indonesian text legible at 360 px without clipping or horizontal page scrolling. Use system light/dark preference. Make focus visible, associate errors with fields, announce asynchronous outcomes, and move focus to the heading or error summary. Use text as well as color. Support paste, password managers and keyboard-only form completion. Prevent native form navigation from sending credentials in URLs if scripts fail.

Use typed `en` and `id` catalogs for labels, instructions, status, validation, errors and accessible names. Test missing keys in both directions and matching interpolation arguments. Set the document language. Localize presentation of times without changing wire values. Never translate codes, fingerprint groups or IDs. Layout tokens and language selection remain open under PG-26.

## 18 — Addressing, routing and DNS

Not applicable to browser configuration. Pending requests allocate no new addresses. Activation uses the controller's existing per-network allocator. Reauthentication retains the node identity. The browser neither selects IPv4 or ULA addresses nor edits DNS, resolver forwarding or routes. [Routing](../../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) still requires admin approval and ACL checks. [DNS](../../docs/ARCHITECTURE/08-DNS.md) visibility remains tied to the authorized view.

## 19 — Failures, recovery and compatibility

Follow [failure modes](../../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md). A failed fetch is not proof of either logout or a failed commit.

| Failure | Required recovery |
|---|---|
| Controller loss or partition | Stop submissions and hide unverified data. Show disconnected state. On deliberate recovery fetch `/me` before resuming. Do not queue offline changes. Established tunnels retain only the existing SG-01 last-netmap rights. |
| Lost password, factor or logout response | Clear inputs. Check `/me` once when reachable. A live account identifies the current session, not which request committed. If logout is unconfirmed, say so. Offer a new logout only for the rechecked account. `401` means authentication is needed. |
| Lost setup response | A new start replaces pending setup. Warn before restarting. If confirmation might have committed, check `/me`. Never request the old list again or invent codes. If enabled and codes were lost, use the documented authenticated replacement process. Loss of both factors requires the host operator. |
| Lost device confirmation | Ask the person to check the originating device. A fresh user-initiated lookup can show an open request. A `404` cannot distinguish consumption from expiry or denial. Never infer success or repeat confirmation without new review. |
| Tab, host or controller interruption | Discard local secrets on navigation or page exit. Revalidate on restoration. Suppress stale replies and reset consent on a changed account, role set or token. Controller restart loses login challenges. A persisted session still needs `/me`. Do not infer logout from a closed tab. |
| Clock skew and expiry | Server time governs factor validity, lockout, code and session expiry. At an expired step restart login. For a rejected TOTP suggest checking the clock and using a fresh step. Never widen the acceptance window. No local countdown proves a session is live. |
| Relay or direct-path loss | Browser reachability does not establish device connectivity. No browser fallback to a relay, a different API host or plaintext. The agent selects an authenticated path or fails closed. |
| Mixed builds | Keep `/api/v1` compatible. Strictly check known success shapes. If an old tab needs a missing chunk, discard private state and offer a fresh page load. Never reload into an automatic POST. An incompatible server gets a clear error. Roll back binary and assets together. |

## 20 — Threats, abuse cases, controls and detection

Use the [abuse catalog](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [controls](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md) and [detection rules](../../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md). This is the planned P4-02 negative test matrix. Use isolated test origins and synthetic accounts.

| AB reference | Asset, actor and scenario | Preventive control | Detection | Negative test and required observation |
|---|---|---|---|---|
| AB-14 | A foreign page submits a change. A stale browser retains session state. | SC-10. Protected cookies, exact Origin, Fetch Metadata, session-bound CSRF, revocation and expiry. | DET-07 | Playwright: check both cookie attributes and script invisibility. Submit from a second origin. Verify no server change. Go HTTP: missing, duplicate, null or foreign Origin, non-same-origin site, absent, wrong, duplicate or prior-session CSRF on each protected POST. Expect `403` with the matching type. A missing, ended or expired session yields `401` with a valid origin. No automatic replay. |
| AB-15 | A user in network A sees or changes a device in B. A review outlives a role. | SC-10, SC-12. Check real network, node ownership and active account on both calls. | DET-07 | Run owner, admin, auditor, member, mixed bindings and no roles against two networks. Check identical hidden/missing `404`, foreign `reauth`, ownerless nodes, role removal after lookup and extra IDs rejected as invalid input. No leaked details, node, ownership change or successful audit on denial. Repeat the existing list/detail/write matrix. |
| AB-21 | A reader of diagnostics, storage or test artifacts obtains a submitted or issued secret. | SC-11. Volatile state, no-store, text rendering, fixed errors, no request or response logging. | DET-08 | Generate markers at runtime for password, TOTP, seed, URI, recovery set, device code, cookies and CSRF. Check success, failure, cancellation, debug and panic paths. Inspect URLs, browser storage, errors, logs, audit, metrics and test output without printing values. Check removal from the DOM and history after exit. No marker outside its intended channel. |
| AB-25 | Guessing, reused factors, induced lockout or an unfinished setup grants admin access. | SC-10. Argon2id, mandatory factors, limited attempts, single-use proof and uniform errors. | DET-07 | Test both admin roles, optional enrolled user and password-only user. Compare failure responses for wrong, unknown, disabled and locked accounts. Exercise account limits across sources, trusted-source limits across accounts, challenge expiry, five tries, restart, replayed steps and used recovery codes. Verify no partial session, correct wait feedback, recovery without factor removal and required setup after admin reset. |
| AB-01 | A person confirms the wrong machine or a waiting device gets access. | ADR-205, ADR-206, SC-10, SC-12. Expiring code, explicit comparison, transactional confirmation and approval. | DET-01, DET-07 | No confirmation on GET, lookup or cancel. A wrong fingerprint gives `409` without consuming the request. Race confirmations. At most one commits. A waiting device gets no address or peer access. |

An unexpired stolen session remains a credential. An origin check does not protect against a trusted origin serving hostile script. Bound parser and request work, reject malformed paths without reflecting them, and fuzz new path and start-script parsers from introduction (AB-04, PG-19). Local privilege and packet reflection are outside the web handler. It must not invoke the local socket or forward arbitrary requests. Use fixed operational categories. Detection references describe required evidence, not deployed alerts.

## 21 — Test plan, acceptance and evidence

Write security tests before implementation. Follow the [test strategy](../../docs/TESTING/00-TEST-STRATEGY.md), [lab contract](../../docs/TESTING/01-NAT-LAB.md) and [acceptance criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md). These are planned checks, not results.

| Test and layer | Acceptance | Required assertions |
|---|---|---|
| Delivery, Go handler and listener | AC-20, AC-14 | Accounts off, incomplete config, placeholder and real build. Exercise `/`, nested extensionless refresh, direct index, fonts or images if emitted, `_app` JS/CSS, missing assets, unclean paths, HEAD parity, bad methods and gRPC media. Verify API errors stay JSON, health stays a probe and RPC dispatch still works. Compare CSP against exact emitted bytes, including whitespace. Reject missing or extra bootstrap scripts per the selected rule. Check no injected script, inline style or external request is needed. |
| Build, local integration | AC-20, AC-23, AC-27 | Go-only clean checkout without Node. Then build twice with pinned tools, compare outputs and check tracked placeholder integrity. Compile after generating assets. Serve without the source tree. Fail the release gate with placeholder, stale manifest or missing chunk. Record artifact and dependency checks. |
| Client, Vitest | AC-20, AC-13, AC-14 | Exercise all section 17 variants, exact body keys, headers, non-JSON errors, `204`, bounds, wait handling, cancelled and reordered replies, changed user, no roles, both locale catalogs and interpolation. Delete a key in an in-memory test copy and require a failure. No credentials in snapshots. |
| Identity, Playwright and Go | AC-13, AC-14, AC-20 | Run a real `zedhub-controller` binary with the actual embedded build, isolated SQLite, temporary TLS and generated synthetic accounts. Verify cookies, same-origin POST, hostile origin, CSRF refusal, reload, login branches, fresh and reused proofs, lost responses, logout, two tabs, back/forward restore, server expiry and revocation. Check idle and absolute boundaries separately. A browser-only clock change is not server expiry evidence. |
| Device, browser and HTTP | AC-14, AC-16, AC-20 | Create a real waiting request via the device flow. Compare with the device. Exercise both purposes, direct and approval outcomes, non-consent, wrong fingerprint, changed input, consumed code, 32/33-byte boundary, expiry and the sixth combined call in a minute. Verify a successful response against repository or device state. |
| Store, Go repository | AC-13, AC-16, AC-18 | Exercise concurrent factor use and competing confirmations. Inject failed audit insertion, reopen SQLite and verify no partial credential, session, node, join, revision or audit change. Check one committed action on success. Record uncovered PG-57 cases explicitly. |
| Browser, accessibility and performance | AC-20, NFR-28 | Run axe and keyboard-only journeys for every screen and error in each locale and theme. Check focus order, visible focus, accessible names, live announcements, contrast, zoom, reflow, paste and long strings at 360 px and wider. Include screen-reader review. Record actual browser versions and measurements from section 07. Engine coverage alone does not prove the release matrix. |
| Lab, protocol and abuse | AC-14, AC-16, AC-18, AC-20 | Run section 20 and regress existing protocol, session, role and join tests. Run the Linux lab including `test/lab/join.sh`. Confirm no access while waiting and device reconciliation after approval. Lab evidence alone cannot establish browser behavior. |

**Commands for the implementation gate.** Run `make setup`, `make check`, `make test`, `make test-abuse`, `make build-all` and `make test-lab` on the required hosts. Include a clean Go-only build. For the planned frontend run `make console`, compile `go build ./cmd/zedhub-controller` with the generated tree, then run the pinned local Vitest and Playwright executables from `console/` (`npm exec --offline -- vitest run` and `npm exec --offline -- playwright test` after locked dependency setup). Require strict type checking and the release rejection check. Exact script wiring is in section 22. Exercise the real listener over HTTP/2 with a trusted test certificate. Use a controlled second origin. Mocked responses are useful for client fault tests only.

Keep the revision, exact commands, tool and browser versions, configuration class, counts, boundary outcomes, remaining gaps and cleanup results. Use ephemeral browser profiles and test data. Disable secret-bearing screenshots, videos, traces, HAR, saved browser state and verbose request dumps. Scan in memory and report only the failing category. Remove temporary profiles, credentials, database and certificates. Each required AB row needs positive controls and explicit refusal evidence. Mark skipped, missing or failed runs incomplete. Full AC-20 also needs P4-03. No CI claim (ADR-025).

## 22 — Delivery, operations, documentation and open decisions

### Delivery and operation

- P4-02 follows the accepted Phase 3 exit. Resolve blocking items below before implementing the affected part. P4-03 depends on P4-01 and P4-02. This document does not close either card.
- Use the existing controller certificate, HTTPS port and public origin. Serve the compiled SPA from the same Linux amd64/arm64 controller binary. No separate service, port or runtime npm install. Verify the public origin and HTTP/2 origin transport during deployment. The Go-only placeholder is not a distributable console.
- Follow [release rules](../../docs/DEVOPS/01-CI-CD-AND-RELEASE.md). Build assets from tagged inputs before embedding, include frontend dependencies in license and SBOM review, compare rebuilds and sign the resulting binaries under the accepted keyless policy. Updater signature verification is unchanged. Release acceptance remains separate.
- Follow [observability](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md). Keep fixed outcomes for login failure, denied proof, overload and asset failure. Avoid raw paths, headers, account identifiers, query strings, bodies or secret-bearing CSP reports in operational logs. Investigate unusual outcomes under DET-07 and suspected exposure under DET-08. Q-10 initial retention: one year for audit, 30 days for operational logs. No browser backup. Existing database and key recovery rules apply. Restore ends sessions. PG-57 and SG-17 remain open where applicable.
- At implementation, update console setup, build and packaging instructions, the route and identity references and runbooks for an unavailable build, origin mismatch, expiry, lost recovery display and uncertain device confirmation. Record evidence under [MEMORY](../README.md) in `MEMORY/records/` with the phase card and progress update per [task conventions](../../TASKS/00-TASK-CONVENTIONS.md). Treat changes to PLAN or SECURITY as separate owner decisions.

### Document and code discrepancies

| Reference | Difference and consequence |
|---|---|
| Phase 4 entry/card, `console/README.md`, FR-38, C-23, AC-20 and older ADR-018 wording | Some still call Q-07 pending or the stack Proposed. Q-07 and accepted ADR-018 settle SvelteKit. This is stale decision text. FR-03 assigns the page to P3, but the controller has REST confirmation only. P3-08 and the current API catalog place the page in P4-02. |
| [P3-02 §17](P3-02-sessions-and-csrf.md) | Describes `identifier`, body `challengeId`, a `totpRequired` login branch, nested `/me`, `totpEnrolled` and session expiry fields. Go uses `username`, a login cookie, `status`, flat `/me`, `totpEnabled` and no session times. Its errors split `unauthenticated` and `csrf-failed` into the distinct section 17 types. Go also uses `invalid-request`, `request-too-large`, `internal`, `unavailable` and `overloaded`. |
| [P3-01 §17](P3-01-local-accounts-and-totp.md) and API catalog | Older proposals use `/auth/totp/enroll`, `/auth/totp/confirm`, `secretBase32`, extra setup metadata and a top-level recovery count. Go uses `/auth/enroll`, `/auth/enroll/confirm`, `secret` and a nested login count. `/me` has no `state`. The catalog groups self-service `/me/totp` and `/me/totp/confirm` under one password requirement. Go takes `password` on start and `code` on confirm. These are distinct from forced setup. |
| Identity CSRF row and API standards | Blanket Origin plus token wording misses `AccessLogin`, which checks origin without session CSRF. The idempotency exceptions omit both device POSTs. The catalog and Go reject that header on both. The standards describe configurable rates. The current login and signed-in limiters use constants. |
| ADR-196 consequences | The text allows up to a minute **longer** than 30 min idle. SQLite compares against the last persisted deadline. A request inside the touch interval can leave **less** than 30 min since the latest request. A busy touch may also be skipped. |
| ADR-195 point 7 and identity recovery row | Both say the next login after reset must enroll. `ResetTOTP` removes the factor and codes. `Login` challenges only for an enabled or role-required factor. A user with an optional factor need not enroll again after reset. |
| RBAC role summary, P3-08 summary and API lifecycle wording | The read-only auditor description conflicts with the store's any-binding check. The P3-08 summary says every new device waits when approval is required. Admin confirmations activate directly. The API overview's “5-minute key expiry” describes a margin, not a lifetime. |

### Decisions of ADR-215

ADR-215 follows the recommendation of every row below. The rows stay as the record of the alternatives. The details that were left to the implementation:

| Point | Built |
|---|---|
| Pins | Node 26, npm 12, SvelteKit 3.7.0, Svelte 5.63.0, Vite 8.4.6, TypeScript 7.1.2, Vitest 5.1.2, Playwright 1.66.1. All exact in [package.json](../../console/package.json) and the lock file, without install scripts. |
| Look | [Design notes](../../console/DESIGN.md), a draft that the owner has not seen. The unit tests check the contrast of both themes. |
| Reply limits | 64 KiB, and 1 MiB for replies with an account (initial values). |
| Build check | `manifest.json` holds the SHA-256 sum of every file. `ZEDHUB_RELEASE=1 make build-all` refuses a tree without a built console. |
| SvelteKit announcer | SvelteKit hides it with an inline style, which the policy blocks. The build removes the attribute and fails if it is not found. |


| Question and deadline | Options | Recommendation and reason |
|---|---|---|
| May an auditor-only binding confirm a new device or renew an owned one? Before permission sign-off, ADR-026/206. | Count any binding as Go does, or require member/admin authority in addition to ownership where applicable. | Ask the owner to reconcile both texts explicitly. Prefer requiring a member or admin grant for mutation to preserve read-only auditing. A restriction belongs on the controller. Do not implement it only in the UI. |
| Who must enroll after a host reset? Before recovery acceptance, SG-07/PG-57. | Require every reset user to enroll, or only roles that currently require it. | Keep the current role-based behavior for this client and clarify the recovery wording. A universal reset flag needs a separate server contract. |
| How does the bare origin lead to device entry? Which paths survive refresh? Before routing, PG-26. | One root view with local steps, or stable public routes for sign-in, home and device entry. | Use `/` for bootstrap and home, `/login` and `/device` for direct entry. Offer a visible device action at the origin. Carry only a fixed destination through sign-in. Keep challenge, review and secret steps out of history. This matches the printed origin without an open redirect. |
| How does an idle page clear private content without extending the session? Before session work, SG-07. | React only to requests, add non-touching deadline metadata, or mask locally and recheck on return. | Mask on inactivity and restoration. Use a conservative 29 min initial local limit since the last validated interaction, then require a deliberate `/me` check. Never poll. A local timer cannot know absolute expiry or revocation. If exact unattended removal is required, specify a non-touching server contract first. |
| How do tabs handle login, logout and concurrent setup? Before session work. | Revalidate on foreground only, or also broadcast invalidation. | Send a data-free `BroadcastChannel` invalidation and revalidate on return as a fallback. Cancel old work and discard competing challenges. Cookies are shared. Never pass account data or proof between tabs. |
| How should setup and recovery material be presented and dismissed? Before enrollment UI, PG-26. | Manual key only or a locally generated QR plus key. Selectable codes with acknowledgement or explicit copy/download. | Start with the manual key, issuer and parameters, selectable codes and an explicit saved acknowledgement. Avoid clipboard and file copies by default. No QR dependency or external disclosure. If QR is required, review a pinned local renderer and CSP first. |
| How should the person attest the fingerprint comparison? Before device UI, PG-26. | Explicit match confirmation beside the full value, or retype selected groups. | Use a labeled match control and a separate confirm button, with a visible cancel path. This supports keyboard and screen-reader use without transcription errors. |
| How is locale chosen and retained? Before catalog integration, PG-26. | Fixed initial language, browser preference with an in-memory switch, or save a non-sensitive preference. | Match `id` and `en` language ranges, fall back to English and allow a session-local switch from sign-in onward. This needs no durable storage. |
| Which tokens and layouts implement the small design system? Before visual approval, PG-26. | Stacked forms and role rows, or a responsive split view with tables. | Start with a single column, system fonts, 1 rem body text, 1.5 line height, 0.5 rem spacing unit, 32 rem form width, 44 px controls and a 2 px focus outline (initial values). Use paired system light/dark surface, text, border, focus, danger and success colors. Choose exact swatches after contrast checks. Stack role rows at small widths and widen only when both translations fit. |
| What are the exact Node, npm, SvelteKit, adapter, TypeScript, build and test pins? Before scaffolding. | Use an existing supported local toolchain or qualify a current supported LTS with compatible packages. | Qualify one supported LTS and npm pair with the smallest compatible set, including Svelte, Vite, type checker, Vitest, Playwright and axe. Record exact versions and lockfile after an offline compatibility and license review. No versions are established by the repository. |
| How do the tracked placeholder and clean builds coexist? Which check blocks releases? Before embedding and packaging. | Separate tracked placeholder and generated index with validated manifest, or select distinct embed inputs using build tags. | Keep `dist/placeholder.html` separate. Stage the SPA in a clean temporary tree, replace only generated output and validate `index.html`, its bootstrap, every reachable chunk and source/build identity before release compilation. Reuse the check in packaging and smoke-test the binary. This catches stale output without a tracked diff. |
| Which reserved paths, method errors and static request limits apply? Before listener work, PG-07. | Reserve just existing endpoints or whole service namespaces. Unhandled methods can keep `404` or return `405`. Reuse existing deadlines or set asset-specific bounds. | Reserve `/api` and descendants, probe and RPC namespaces, and the generated asset namespace from SPA fallback. Return `405` with `Allow: GET, HEAD` for other console methods when enabled. Reject malformed paths and missing chunks with `404`. Use the API read/write bounds initially and no request body processing. This protects future API versions and limits slow requests. |
| What exact cache policy and CSP cover the generated tree? What if bootstrap extraction fails? Before delivery tests. | Shorter immutable TTL or one year. Hash a uniquely identified inline start block or validate it against a build manifest. Disable the console or fail configured startup on invalid output. | Use `public, max-age=31536000, immutable` for verified hashes only (initial value), `no-store` otherwise. Require a unique build-identified block. Start from `default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; script-src 'self' 'sha256-<digest>'; style-src 'self'; connect-src 'self'; img-src 'self'`. Use no script permission for the placeholder. Reject invalid release output and fail closed for the console with a fixed diagnostic so device control stays available. |
| What client read bounds and performance gates apply? Before client and load tests. | One cap for all replies, or tighter limits for small responses and a measured role-list bound. Gate latency immediately or collect baselines first. | Bound streamed bytes before JSON parsing and use one abort deadline. Start with 64 KiB for small replies and 20 s overall (initial proposals). Measure and agree a separate maximum for user-bearing replies because roles have no documented page or count limit. Fail safely on overflow. Set transfer and latency gates only after representative measurements. |
| How will real expiry, browser versions and local test commands be covered? Before acceptance, PG-26/PG-57. | Real elapsed expiry or an isolated clock-controlled test binary plus real-duration runs. Playwright engines alone or supplementary vendor-browser runs. Separate scripts or a local aggregate target. | Use isolated server-time control for boundary cases and a real production-timeout run for expiry. Never add an HTTP clock override. Use pinned npm scripts for checking, unit and E2E work behind a local console check target. Supplement Playwright with actual latest-two vendor releases, including Safari, and record OS and assistive technology. This preserves Go-only checks and identifies coverage gaps. |

The stack, npm, output directory, account gate, endpoints, languages, accessibility target and test frameworks are settled. No unanswered security question above is an implicit permission to change the API.
