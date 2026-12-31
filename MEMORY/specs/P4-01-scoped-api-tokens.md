# P4-01 — Scoped API Tokens

**Status:** Implemented in the controller (ADR-213). See the [round 94 record](../records/2026-12-28-P4-01-round94-api-tokens.md) for the evidence.

This specification defines the form, scopes, lifecycle and storage of management API tokens for card [P4-01](../../TASKS/PHASE-4-CONSOLE-ROUTING-PLATFORMS.md#p4-01--scoped-management-api-tokens).

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | `P4-01`, Phase 4. Surfaces: `controller`, `db`. Depends on the Phase 3 exit (ADR-212). |
| Authoring date | 2026-12-28 |
| Decision status | ADR-213 decides the open contract. ADR-026 sets the permissions and the rule against escalation, ADR-128 the request limit, ADR-196 the sessions, ADR-198 and ADR-199 the shared API controls. No open decision is left. |
| Traceability | [FR-37, FR-39](../../docs/PLAN/02-REQUIREMENTS.md); [NFR-12](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md); [AC-19](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md); [SC-10, SC-11](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md); [AB-04, AB-15, AB-16, AB-21](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) |
| Review roles | Controller and SQLite maintainer, security reviewer. No named people. |

## 02 — Problem and intended outcome

Since P3-04 the management API works only with a browser session. Such a session ends after 12 hours and needs a second factor, so a script cannot use it. An API token lets a script do a chosen part of what its maker may do, in one network if wanted, and for a limited time.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| Included | Creating, listing, reading and revoking tokens; bearer authentication; scopes and network limit; limits; audit; pruning; migration 17. |
| Excluded | The console screen (P4-03), service accounts, token rotation in place, OAuth, tokens for agents or relays, limits by source address. |
| Uses | Password and TOTP checks of P3-01, sessions of P3-02, the permission table and guard of P3-04, audit catalog of P3-10. |

## 04 — Actors, ownership and permissions

| Actor | Can |
|---|---|
| Any signed-in user | Create tokens with scopes they hold, list and revoke their own |
| `owner` | Also list and revoke the tokens of every user. An owner cannot create a token for someone else. |
| Holder of a token | Use the scopes of the token within the current rights of its user. Never list, create or revoke tokens. |
| Host administrator | End all sessions and tokens of a user with `zedhub-controller admin user revoke-sessions`; list, revoke one or revoke all tokens with `admin api-token` (ADR-237) |

A token belongs to one user. `token:manage` in the RBAC table is this right; every role has it for own tokens.

## 05 — User flows and state transitions

1. The user signs in, chooses a name, scopes, a lifetime and perhaps a network, and confirms with the password and a code. The answer holds the token once.
2. A script sends the token in `Authorization: Bearer`.
3. The token ends by expiry, by revocation, or together with the access of its user.

| State | Condition | Next |
|---|---|---|
| usable | not revoked, `expires_at` in the future, user active, second factor enabled if a role needs it | expired, revoked |
| expired | `expires_at` reached | deleted after 30 days |
| revoked | `revoked_at` set, with a reason | deleted after 30 days |

An ended token never becomes usable again.

## 06 — Functional requirements

| ID | Requirement |
|---|---|
| F-1 | A token never permits a request that the current session rights of its user would refuse. |
| F-2 | A token never permits a request outside its scopes or its network. |
| F-3 | A role granted after the creation is never used by the token. |
| F-4 | Creation and revocation commit with their audit event or not at all. |
| F-5 | The raw token appears only in the answer to the creation. |
| F-6 | Every event listed in section 14 ends the token before the change is visible. |

## 07 — Quality targets and measurement

All are `initial value`: 600 requests a minute for each token, 24 of 32 parallel places for tokens, 20 usable tokens for each user, a last-use time exact to one hour. No latency target exists and none was measured.

## 08 — Architecture and trust boundaries

`httpapi` reads the header and picks the kind of credential. `auth` parses and hashes the token. The store resolves the hash to the user, the scopes, the network limit and the usable role bindings, and puts them in the `Principal`. `Principal.Can` is the scope check and the role check together. The guard of the store repeats both in the transaction of the request, so a revocation between the two checks wins.

The token crosses the internet inside TLS. The Cloudflare tunnel terminates TLS (SG-17), so Cloudflare can see tokens, as it can see session cookies.

## 09 — Control protocol contract

Not applicable: nodes do not use API tokens. Protocol version and messages are unchanged.

## 10 — Data plane and WireGuard

Not applicable: no change to peers, keys or `AllowedIPs`.

## 11 — Agent and local host integration

Not applicable to the agent. On the controller host, `admin user revoke-sessions`, `disable`, `reset-password` and `reset-totp` also end the tokens of the user.

## 12 — NAT traversal, roaming and path selection

Not applicable: tokens are used only on the management API.

## 13 — Relay behavior and resource limits

Not applicable: relays authenticate with their own token (ADR-166).

## 14 — Keys, enrollment and lifecycle

| Property | Value |
|---|---|
| Form | `zhat_` and 43 unpadded base64url characters, 48 in total. The prefix lets people and secret scanners recognize it. |
| Randomness | 256 bits from `crypto/rand` |
| Stored | SHA-256 of `zedhub api token v1`, a zero byte, and the raw 32 bytes. A slow hash is not needed for a random value of this size. |
| Lifetime | 3,600 to 31,536,000 seconds, 7,776,000 by default |

| Event | Tokens that end | Reason stored |
|---|---|---|
| `DELETE /api-tokens/{token}` | that token | `request` |
| Password changed or reset | all of the user | `password_changed` |
| Second factor changed or reset | all of the user | `totp_changed` |
| Account disabled | all of the user | `user_disabled` |
| Account deleted | all of the user, then the rows go with the account | `user_deleted` |
| An administrator ends the sessions | all of the user | `admin_revoke` |
| Network deleted | those limited to it | `network_deleted` |
| Backup restored (P5-03, not implemented) | all | `restore` |

Logout and an expired session do not end tokens. A role change ends sessions only.

## 15 — Identity, admin authorization and network ACL

Order of the checks for a request with a bearer token:

1. A session cookie in the same request: `400 ambiguous-credentials`.
2. A route that needs a session (`/me`, `/api-tokens`, `/enrollments`): `401 session-required`. The login routes ignore the header.
3. Exactly one header, scheme `Bearer`, right form, known, not ended, user active: otherwise `401 token-invalid`, the same for each cause.
4. The request limit of the token: `429`; the parallel places: `503`.
5. Scope, network limit and role: `403`, or `404` where the caller may not know the object. In the store again within the transaction.

The 22 scopes are the permission names of the [RBAC table](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) except `token:manage`, `user:manage` and `role:grant`. A right that a member has only on own nodes stays limited to own nodes. A token limited to one network is never treated as an `owner` of the installation, so it sees no global audit events.

Network policies between nodes are not affected.

## 16 — Data model, transactions and migration

Migration [`00017_api_tokens.sql`](../../internal/controller/store/sqlite/migrations/00017_api_tokens.sql) adds two tables.

| Table | Content |
|---|---|
| `api_tokens` | ID, user (cascade), name, unique hash, scopes as a JSON array, network without a foreign key, times of creation, expiry, last use and revocation, reason |
| `api_token_bindings` | Token and role binding, both with cascade. Holds the bindings that the user had at creation: all, or for a limited token those of its network and `owner`. |

The network has no foreign key, so that deleting a network revokes the token with an audit event instead of removing it silently.

Creation runs in one write transaction: load the user and roles, check network and scopes, compare the password hash with the verified one, use up the code, count the usable tokens, insert token and bindings, write the audit event. Each revocation writes one `token.revoke` in the transaction of its cause.

There is no downgrade. An older controller refuses schema 17.

## 17 — REST API, CLI and console

| Route | Answer |
|---|---|
| `GET /api/v1/api-tokens` | `200`, a page, oldest first. Own tokens; an `owner` gets all. Ended tokens stay visible for 30 days. |
| `POST /api/v1/api-tokens` | `201` with the token in `secret` |
| `GET /api/v1/api-tokens/{token}` | `200`, or `404` for a foreign token |
| `DELETE /api/v1/api-tokens/{token}` | `204`, also if it has ended by revocation already |

Body of the creation: `name` (1 to 64 characters), `scopes` (at least one, no duplicates), optional `networkId` and `expiresInSeconds`, `password`, and `code` or `recoveryCode` when a second factor is enabled.

A token in an answer has `tokenId`, `userId`, `name`, `scopes`, `networkId`, `createdAt`, `expiresAt`, `lastUsedAt`, `revokedAt` and, if revoked, `revokedReason`.

| Problem type | Status | Cause |
|---|---|---|
| `token-invalid` | `401`, with `WWW-Authenticate: Bearer` | See section 15 |
| `ambiguous-credentials` | `400` | Cookie and header together |
| `token-limit` | `409` | 20 usable tokens exist |
| `forbidden` | `403` | A scope that the user does not hold |
| `not-found` | `404` | A network that the user cannot see |

`POST` does not take `Idempotency-Key`, because its body holds a password (as `POST /users`, ADR-199). There is no CLI command. The console screen follows in P4-03 on the same routes.

## 18 — Addressing, routing and DNS

Not applicable: no change.

## 19 — Failures, recovery and compatibility

| Failure | Behavior |
|---|---|
| The audit event or the commit fails | Nothing changes; the token was never usable |
| The answer to the creation is lost | The token exists but nobody knows it. Revoke it and make a new one. |
| Writing the last use meets a busy database | The request goes on; the next one tries again |
| The controller restarts | Tokens stay valid. The request counters start again. |
| The clock jumps ahead | Tokens end too early, as sessions do |

Existing clients are not affected: requests without the header behave as before.

## 20 — Threats, abuse cases, controls and detection

| Case | Control | Evidence |
|---|---|---|
| AB-16: a stolen token is used for more than its scopes | Scope, network and role checks on every request and in the transaction | `TestAB16_TokenRouteMatrix`, `TestAB16_TokenScopeAndNetwork`, `TestAB16_TokenIsLimitedToItsMaker` |
| AB-16: a stolen token makes a successor | Three scopes never delegated, session-only routes | `TestAB16_DelegableScopes`, `TestAB16_TokenCredentials` |
| AB-16: a stolen session makes a token | Password and code again | `TestAB16_TokenCredentials` |
| AB-16: a token outlives the access | Revocation in the same transaction | `TestAB16_TokenEndsWithTheAccess`, `TestAB16_TokenEndsWithThePassword` |
| AB-15: use in a foreign network | The guard filters rows by scope, limit and binding | `TestAB16_TokenRouteMatrix` |
| AB-14: a foreign page uses the header | A browser does not add it; the login routes ignore it; both credentials together are refused | `api_test.go` |
| AB-21: the token leaks through logs | The type prints `[REDACTED]`; reads never return it | `TestAB16_APITokenForm` |
| AB-04: a script overloads the API | Limits of section 07 | `TestAB04_TokenLoad`, `TestAB04_TokensLeavePlaces` |

Detection: `token.create`, `token.revoke`, and `apiTokenId` in the events of a token request. The runbook has [steps for a leaked token](../../docs/DEVOPS/03-RUNBOOKS.md#leaked-api-token).

Remaining risk: whoever holds a token can use it until it ends or is revoked. There is no limit by source address.

## 21 — Test plan, acceptance and evidence

| Layer | Tests |
|---|---|
| Unit | [`store/apitokens_test.go`](../../internal/controller/store/apitokens_test.go), [`auth/apitoken_test.go`](../../internal/controller/auth/apitoken_test.go) with `FuzzAPIToken` |
| Database | [`sqlite/apitokens_test.go`](../../internal/controller/store/sqlite/apitokens_test.go): rights, role changes, revocation by each cause, faults, limit, pruning |
| HTTP | [`httpapi/token_test.go`](../../internal/controller/httpapi/token_test.go), and the route matrix with a token in `manage_test.go` |
| Regression | Session matrix, migration, audit catalog and maintenance tests |

Acceptance is AC-19 without its console part. The lab has no test for tokens, because no agent uses them.

## 22 — Delivery, operations, documentation and open decisions

- Delivery: one change with migration 17. Tokens work as soon as accounts are configured. There is no flag.
- Operations: the [runbook](../../docs/DEVOPS/03-RUNBOOKS.md#leaked-api-token) describes the answer to a leaked token.
- Documentation: API, RBAC, identity, data model, observability and runbook documents change with the code.
- Open decisions: none. The restore command of P5-03 must revoke all tokens.
