# 00 — Identity and Sessions

**Status:** Specified — needs owner decision. Baseline: 2026-12-02.

This document specifies how people and nodes authenticate to Zerohub, how browser sessions relate to administrative authority, and which identity decisions remain open. It describes target behavior, not an available authentication service. Administrative permissions belong to [Admin RBAC](01-ADMIN-RBAC.md); packet access belongs to [Network ACL Policy](02-NETWORK-ACL-POLICY.md).

## Identity boundaries

| Principal or credential | Purpose | Authority boundary |
|---|---|---|
| Local account | User or administrator login | Authentication alone grants no administrative permission |
| Optional OIDC identity | Login through an operator-selected provider | Q-05 accepts optional later integration; SG-12 governs integration and account mapping |
| Browser session | Same-origin console and management API access | Server checks the current principal and scope on every request |
| API token | Programmatic management API access in Phase 4 | Scope and lifecycle contract remains SG-15 |
| Machine key | Ed25519 device identity for the control protocol | Does not grant a human administrator role |
| Node key | Curve25519 WireGuard peer identity | Subject to expiry, membership and ACL |
| Disco key | Curve25519 NAT-traversal message protection | Does not authorize enrollment or administration |
| Pre-auth key | Enrollment of a node into a network | Opaque, network-scoped, expiring and revocable; single-use default; P1 rejects tag requests (ADR-032) |
| Relay token | Controller-authorized relay use | Does not grant management API access |

Private machine, node and disco keys stay on the node that generated them. The controller stores and distributes their public keys only. Controller TLS and relay-token signing keys are separate assets; this rule does not imply that the controller has no secrets. See [Key Management](../SECURITY/03-KEY-MANAGEMENT.md).

## Local accounts

Local accounts with TOTP in P3 are the accepted initial identity path (Q-05, ADR-012); OIDC remains optional for later enablement. Passwords use Argon2id; plaintext passwords must not be persisted, returned in errors, or logged. Account records and password hashes belong to the [data model](../DATABASE/00-DATA-MODEL.md).

TOTP is required for global administrators. A partially completed password/TOTP login must not acquire global administrative authority. Whether a role is global, and how that role is assigned, must follow the approved PG-02 permission model.

| Unspecified behavior | Required decision |
|---|---|
| Argon2id cost parameters and password policy | SG-07 |
| Password enrollment, reset and account recovery | SG-07 |
| TOTP provisioning, recovery, replacement and secret protection | SG-07 |
| Login throttling, lockout and challenge limits | SG-07; tests cover AB-25 |
| Bootstrap and break-glass authentication | PG-01 |

Values must be approved and labelled as initial values where unmeasured. This specification supplies no implicit password, recovery bypass, or default account.

## Browser sessions

Accepted ADR-018 (Q-07) selects a SvelteKit static SPA using the static adapter and TypeScript strict mode, embedded in the controller with `go:embed`. The console uses same-origin cookie sessions with CSRF protection; exact session parameters remain SG-07.

Under [ADR-034](../../MEMORY/DECISIONS.md#adr-034--cloudflare-accepted-as-a-trusted-edge-for-the-control-plane-and-console), the ADR-021 Cloudflare Tunnel deployment accepts Cloudflare as a trusted edge and trusted web origin. Cloudflare can read and alter control-plane traffic and SPA delivery, including netmaps, enrollment pre-auth keys, console passwords, TOTP submissions and session cookies. Node private keys and plaintext user traffic are not exposed. There is no inner encrypted channel; the cloudflared-to-controller origin path must be authenticated and encrypted, with its exact authentication method still open in SG-17. HttpOnly cookies, TOTP, CSRF tokens and log redaction do not protect against the TLS terminator. Machine signatures prove machine-key possession but do not make a malicious edge harmless. Operators who cannot accept this trust boundary must run the controller on its own public address, a supported ADR-021 topology. SG-17 still requires tunnel tests for enrollment, replay, redaction and long-lived streams; this decision does not settle SG-07 session lifecycle or implement P3 login early.

~~~text
Browser -> controller login -> local authentication or optional OIDC
        -> required global-admin TOTP assurance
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
| CSRF | Required for state-changing cookie-authenticated operations |
| Cookie attributes and session storage | Exact contract OPEN, SG-07 |
| Idle and absolute lifetime | OPEN, SG-07; no duration is assumed |
| Logout, revocation and concurrent sessions | OPEN, SG-07 |
| Session changes after password, TOTP or role changes | OPEN, SG-07 |
| Authentication and CSRF errors | Follow [API Standards](../API/00-API-STANDARDS.md); disclosure details remain SG-07 |
| Audit and operational retention | Q-10 accepts audit events for one year and operational logs for 30 days, both initial values |

## Optional OIDC

OIDC is optional, not a third-party SaaS dependency. Q-05 accepts local accounts with TOTP first and optional OIDC later; P3-03 is not required for the P3 exit. The operator may use an external provider once the integration contract is approved.

Provider trust configuration, issuer/audience validation, login response validation, account linking, claim-to-group mapping and role assignment are unresolved in SG-12. No email address, display name or group claim is an automatic grant of administrator authority.

Before enabling OIDC, its feature specification must settle how global-admin TOTP is enforced, how provider unavailability affects login, and how local recovery avoids an authentication bypass. Optional OIDC does not remove the local-account baseline without an owner decision.

## Node authentication and enrollment

The agent opens an outbound gRPC connection over TLS 1.3 to controller port 443. Under ADR-034, it authenticates with an Ed25519 machine-key signature over a canonical, domain-separated challenge transcript bound to a controller-created attempt/session identifier, rather than TLS channel binding. Challenge replay resistance is required by AB-02; exact fields, encoding, lifetime, limits, session handoff and lifecycle remain PG-08/SG-02 in the [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md).

Enrollment uses a pre-auth key or interactive login through the controller login page. Optional manual approval leaves a node pending until approval. Possession of an enrollment credential must not bypass its expiry, permitted use count, network binding or approval requirements.

Machine-key authentication, enrollment approval and node-key validity are separate checks. A successful challenge does not make an expired, disabled or removed node active.

The lifecycle states are pending, active, expired, disabled and removed. Their transitions are specified in [Enrollment and Node Lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md). Node-key expiry forces re-authentication; the default expiry is 180 days, an initial value under ADR-006.

Under [ADR-032](../../MEMORY/DECISIONS.md#adr-032--enrollment-identity-bound-retry-and-opaque-scoped-pre-auth-keys), pre-auth keys are opaque CSPRNG credentials containing at least 256 random bits (`initial value`), shown once with only a verifier stored. Only administrators issue or revoke them within ADR-026 authority. Keys have immutable network scope, mandatory expiry and a proposed maximum validity of 24 hours (`initial value`), for both single-use and explicitly selected reusable mode; single use is the default. Confirm the numeric parameters in the P1-05 specification. Reads and lists return metadata only; renewal issues a new key. P1 rejects tag requests. Redemption checks committed scope, expiry, use count and revocation state transactionally, without a positive authorization cache. Revocation prevents future enrollment only; existing membership requires separate disable/remove.

ADR-032 requires identity-bound retry: one transaction checks the key, binds machine and node public keys to the network, allocates addresses and consumes the key according to its use mode. The same proven identity and exact enrollment tuple receive the same nonsecret result after fresh proof and current membership checks; another identity or changed tuple is rejected. The [lifecycle contract](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md#transition-boundaries) defines the P1 subset. Interactive-login binding (P3), tag assignment semantics (P3) and API token lifecycle (P4) remain SG-15; the full later lifecycle remains PG-18. Credentials a person pastes into chat must never be written into any file.

## Authority and failure behavior

| Situation | Required behavior |
|---|---|
| Authenticated caller requests another network's resource | Apply resource-level authorization; identifiers are not authority |
| Authentication or required TOTP is incomplete | Do not grant the protected authority |
| Pending node proves its machine key | Keep the approval requirement |
| Node key expires | Require re-authentication; offline enforcement details remain SG-01 |
| Controller is unavailable | Existing tunnels use the last netmap; expiry and freshness limits remain SG-01 |
| Controller host is compromised | Membership is fully trusted to that controller until optional network lock |

Network lock is Proposed for Phase 5 under ADR-019. The baseline must not claim protection against a compromised controller enrolling a rogue node; AB-24 tests the later option.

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
