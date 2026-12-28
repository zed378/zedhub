# 00 — Identity and Sessions

**Status:** Specified. Local accounts, TOTP and browser sessions are implemented in the controller (P3-01, P3-02; ADR-195, ADR-196). Management routes check roles since P3-04 (ADR-198). Interactive login and manual approval are implemented in round 88 (P3-08, ADR-205, ADR-206; verified on the lab VM); the console login page is planned for `P4-02`. Online key rotation and `zedhub up --reauth` are implemented in round 89 (ADR-208, verified on the lab VM, Linux only on the agent). API tokens are implemented in P4-01 (ADR-213). OIDC is not implemented. Baseline: 2026-12-02.

This document specifies how people and nodes authenticate to Zedhub, how browser sessions relate to administrative authority, and which identity decisions remain open. Parts that are not implemented are named as planned. Administrative permissions belong to [Admin RBAC](01-ADMIN-RBAC.md); packet access belongs to [Network ACL Policy](02-NETWORK-ACL-POLICY.md).

## Identity boundaries

| Principal or credential | Purpose | Authority boundary |
|---|---|---|
| Local account | User or administrator login | Authentication alone grants no administrative permission |
| Optional OIDC identity | Login through an operator-selected provider | Q-05 accepts optional later integration; SG-12 governs integration and account mapping |
| Browser session | Same-origin console and management API access | Server checks the current principal and scope on every request |
| API token | Programmatic management API access | Scoped, always with an end, stored as a hash (ADR-213) |
| Machine key | Ed25519 device identity for the control protocol | Does not grant a human administrator role |
| Node key | Curve25519 WireGuard peer identity | Subject to expiry, membership and ACL |
| Disco key | Curve25519 NAT-traversal message protection | Does not authorize enrollment or administration |
| Pre-auth key | Enrollment of a node into a network | Opaque, network-scoped, expiring and revocable; single-use default; optional immutable tags since round 87 (P3-08, ADR-205), copied to enrolled nodes with no owner |
| Relay token | Controller-authorized relay use | Does not grant management API access |

Private machine, node and disco keys stay on the node that generated them. The controller stores and distributes their public keys only. Controller TLS and relay-token signing keys are separate assets; this rule does not imply that the controller has no secrets. See [Key Management](../SECURITY/03-KEY-MANAGEMENT.md).

## Local accounts

Local accounts with TOTP in P3 are the accepted initial identity path (Q-05, ADR-012); OIDC remains optional for later enablement. Passwords use Argon2id; plaintext passwords must not be persisted, returned in errors, or logged. Account records and password hashes belong to the [data model](../DATABASE/00-DATA-MODEL.md).

TOTP is required for `owner` and `network-admin` (ADR-137, ADR-195). Any other user may enroll it. A partially completed password/TOTP login must not acquire administrative authority. Role scope follows the [permission table](01-ADMIN-RBAC.md) (ADR-026).

| Behavior | Contract |
|---|---|
| Argon2id cost parameters | `64 MiB` memory, `3` passes, `1` lane (`initial value`, ADR-137). At most `2` checks run at once; up to `8` more wait at most `2 s`, then the answer is `429` (ADR-195) |
| Password rules | `12` to `128` bytes of UTF-8, no composition rules |
| Recovery | `10` one-time recovery codes, shown once and stored as hashes. Without the factor and the codes, root removes the factor on the controller host and the next login must enroll again |
| TOTP secret | Encrypted with XChaCha20-Poly1305 under the separate file `totp.key`; the account ID is bound to the ciphertext. A used time step is refused |
| Login limits | `5` attempts per minute per account, and per source address where that address is trusted. The delay grows after `3` failures; `10` failures lock the account for `15 min`. Someone who knows a user name can cause that lock; root can lift it (AB-25) |
| First owner and break-glass | Root on the controller host (PG-01, ADR-075, ADR-195). There is no remote setup route |

All numeric values above are `initial value`. This specification supplies no implicit password, recovery bypass, or default account.

## Browser sessions

Accepted ADR-018 (Q-07) selects a SvelteKit static SPA using the static adapter and TypeScript strict mode, embedded in the controller with `go:embed`. The planned console uses same-origin cookie sessions with CSRF protection. ADR-137 sets the session lifetimes below.

Under [ADR-034](../../MEMORY/DECISIONS.md#adr-034--cloudflare-accepted-as-a-trusted-edge-for-the-control-plane-and-console), the ADR-021 Cloudflare Tunnel deployment accepts Cloudflare as a trusted edge and trusted web origin. Cloudflare can read and alter control-plane traffic and SPA delivery, including netmaps, enrollment pre-auth keys, console passwords, TOTP submissions and session cookies. Node private keys and plaintext user traffic are not exposed. There is no inner encrypted channel. The cloudflared-to-controller origin path requires private-CA mTLS (ADR-084). ADR-147 defers origin client-certificate verification and SG-17 to Phase 5 release acceptance. Phase 1 stream evidence establishes neither origin authentication nor trust in `CF-Connecting-IP`. HttpOnly cookies, TOTP, CSRF tokens and log redaction do not protect against the TLS terminator. Machine signatures prove machine-key possession but do not make a malicious edge harmless. Operators who cannot accept this trust boundary must run the controller on its own public address, a supported ADR-021 topology.

SG-17 still requires tunnel tests for enrollment, replay, redaction and long-lived streams.

~~~text
Browser -> controller login -> local authentication or optional OIDC
        -> required administrator TOTP assurance
        -> cookie session
        -> API request -> principal + scope + resource authorization
                       -> state change + audit in one transaction
~~~

The diagram states required checks, not an approved endpoint sequence. OIDC assurance and its interaction with required TOTP remain SG-12.

Every state-changing browser action needs CSRF protection. The management API must enforce authorization even when a console button is hidden or a request is issued outside the console. Authentication, CSRF validation and network scope must be tested independently.

Session cookies, passwords and TOTP secrets must never appear in logs, metrics, errors, fixtures or project artifacts. Session behavior must not depend on a browser being the only caller of the API.

| Session contract item | Baseline requirement or unresolved detail |
|---|---|
| Origin | Same-origin console and API |
| CSRF | State-changing requests need an `Origin` equal to `--public-origin` and `X-CSRF-Token`, an HMAC of a fixed label under the session token. A missing `Origin` is refused (ADR-196) |
| Cookie and storage | `__Host-zedhub_session`, `Secure`, `HttpOnly`, `SameSite=Strict`, 256 random bits. The database holds its SHA-256 only (ADR-196) |
| Idle and absolute lifetime | `30 minutes` idle and `12 hours` absolute (`initial value`, ADR-137). The last use is written at most once a minute |
| Logout, revocation and concurrent sessions | Take effect at once. A user has at most `10` sessions (`initial value`); a new login ends the oldest |
| Password, TOTP or role change, disabled or deleted account | Ends all sessions of the user in the same transaction (ADR-196). All but a role change also end all API tokens (ADR-213) |
| Step between password and second factor | In memory only, at most `5 min` and `5` tries (`initial value`); grants nothing and is lost on a restart |
| Authentication and CSRF errors | Follow [API Standards](../API/00-API-STANDARDS.md). An unknown user, a wrong password, a disabled and a locked account get the same answer |
| Audit and operational retention | Q-10 accepts audit events for one year and operational logs for 30 days, both initial values |

## API tokens

A user creates a token in a browser session and confirms with the password and, if enabled, a second factor. A token has a name, scopes, an optional network and an end between 1 hour and 365 days (`initial values`). It can use only the role bindings that the user had at that time and still has. A user has at most `20` usable tokens (`initial value`). An `owner` sees and revokes the tokens of everyone. See ADR-213 and the [API routes](../API/01-MANAGEMENT-API.md#api-tokens).

## Optional OIDC

OIDC is optional, not a third-party SaaS dependency. Q-05 accepts local accounts with TOTP first and optional OIDC later; P3-03 is not required for the P3 exit. ADR-138 approves the direction of optional OIDC with strict account binding, with the detailed design written and approved in Phase 3 (`P3`); no Phase 1 work depends on it, and it is not implemented (Hard rule 19).

Provider trust configuration, issuer/audience validation, login response validation, account linking, claim-to-group mapping and role assignment are specified in Phase 3 (`SG-12`). No email address, display name or group claim is an automatic grant of administrator authority.

Before enabling OIDC, its feature specification must settle how administrator TOTP is enforced, how provider unavailability affects login, and how local recovery avoids an authentication bypass. Optional OIDC does not remove the local-account baseline without an owner decision.

## Node authentication and enrollment

The agent opens an outbound gRPC connection over TLS 1.3 to controller port 443 by default. Under ADR-034, it authenticates with an Ed25519 machine-key signature over a canonical, domain-separated challenge transcript bound to a controller-created attempt/session identifier, rather than TLS channel binding. AB-02 requires challenge replay resistance. The [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md) defines the transcript and connection-scoped session. Reconnect requires a fresh challenge (ADR-048, ADR-054).

P1 enrollment requires a pre-auth key and rejects networks that require approval. Round 87 (P3-08, ADR-205, ADR-206) added node owners, tags, the 5-minute expiry margin, the expiry sweep, and forced expiry. Round 88 (verified on the lab VM) added join requests, manual approval (`require_approval = true`), and interactive login with a short code on protocol `1.3` (requiring configured accounts and `--public-origin`; `POST /api/v1/enrollments/lookup` and `POST /api/v1/enrollments/confirm`, sharing a `5/min` per-account rate limit, `initial value`). Confirmation takes `userCode` and `machineFingerprint` (not `requestId`). Malformed, unknown, expired, and unpermitted codes (no role in the network, or wrong user for a `reauth` node) all return the same `404`. Today a user confirms a code only through the REST routes; the console page is planned for `P4-02`. Online key rotation without a new login (`zedhub up --rotate-key`), `zedhub up --reauth` (via `EnrollRequest`), and removal of a single expired peer on protocol `1.3` are implemented in round 89 (ADR-208, verified on the lab VM, Linux only on the agent). Possession of an enrollment credential must not bypass its expiry, permitted use count, network binding or approval requirements.

Machine-key authentication, enrollment approval and node-key validity are separate checks. A successful challenge does not make an expired, disabled or removed node active.

The lifecycle states are pending, active, expired, disabled and removed. Their transitions are specified in [Enrollment and Node Lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md). Node-key expiry forces re-authentication; the default expiry is 180 days, an initial value under ADR-006.

Under [ADR-032](../../MEMORY/DECISIONS.md#adr-032--enrollment-identity-bound-retry-and-opaque-scoped-pre-auth-keys), pre-auth keys are opaque CSPRNG credentials containing at least 256 random bits (`initial value`), shown once with only a verifier stored. Only administrators issue or revoke them within ADR-026 authority. Keys have immutable network scope and mandatory expiry. P1 limits validity to 24 hours (`initial value`) for both single-use and explicitly selected reusable keys. Single use is the default. Reads and lists return metadata only; renewal issues a new key. Since round 87 (ADR-205), pre-auth keys may carry optional immutable tags (`tagIds`, requiring `node:tag`); enrolled nodes copy them with no owner. Redemption checks committed scope, expiry, use count and revocation state transactionally, without a positive authorization cache. Revocation prevents future enrollment only; existing membership requires separate disable/remove.

ADR-032 requires identity-bound retry: one transaction checks the key, binds machine and node public keys to the network, allocates addresses and consumes the key according to its use mode. The same proven identity and exact enrollment tuple receive the same nonsecret result after fresh proof and current membership checks; another identity or changed tuple is rejected. The [lifecycle contract](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md#transition-boundaries) defines the transition subset. ADR-205, ADR-206, ADR-207, and ADR-208 decide tag assignment, owners, interactive-login binding, approval, key rotation, and re-authentication (PG-18 and the enrollment part of SG-15); login and approval are implemented in round 88 (verified on the lab VM), and online key rotation and `zedhub up --reauth` are implemented in round 89 (verified on the lab VM). ADR-213 decides the API token lifecycle. Credentials a person pastes into chat must never be written into any file.

## Authority and failure behavior

| Situation | Required behavior |
|---|---|
| Authenticated caller requests another network's resource | Apply resource-level authorization; identifiers are not authority |
| Authentication or required TOTP is incomplete | Do not grant the protected authority |
| Pending node proves its machine key | Keep the approval requirement |
| Node key expires | Require re-authentication. The agent stops use 5 minutes before `not_after` (`initial value`, ADR-045). |
| Controller is unavailable | Existing tunnels may use the last authenticated snapshot until the earlier of lease expiry (at most 24 hours from issue, `initial value`) and the key cutoff (ADR-045). |
| Controller host is compromised | Membership is fully trusted to that controller until optional network lock |

Network lock is in scope by direction under ADR-138 (signed with offline admin keys; detailed design written and approved in Phase 5); ADR-019 remains Proposed until that design is accepted, and no Phase 1 work depends on it. The baseline must not claim protection against a compromised controller enrolling a rogue node; AB-24 tests the later option.

## Delivery and security evidence

Phase 1 includes machine-key authentication, pre-auth enrollment and protected local socket access. Phase 3 includes local accounts, TOTP, sessions, optional OIDC, roles, manual approval and node-key re-authentication. Phase 4 adds API tokens. PG-01 blocks any assumption that the later identity system can be replaced by an unauthenticated early-phase management API.

| Abuse case | Required evidence |
|---|---|
| AB-01 | Leaked, expired or already-consumed enrollment credentials cannot exceed their authority |
| AB-02 | A captured machine-key challenge response cannot authenticate a replay |
| AB-13 | Expiry cannot be bypassed through reconnect or stale state |
| AB-14 | Stolen-session and CSRF scenarios exercise the approved session contract |
| AB-15 | Cross-network API access is rejected |
| AB-20 | The local agent socket permits only root/Administrators and an explicitly configured operator group |
| AB-21 | Authentication failures and diagnostics expose no secrets |
| AB-25 | Password and TOTP brute-force controls have abuse tests |

All PG, SG and Q references resolve through the [backlog](../../TASKS/BACKLOG.md). Security behavior is not complete until its applicable automated abuse tests pass.
