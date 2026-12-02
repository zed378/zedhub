# 03 — Key Management

**Status:** Specified — baseline dated 2026-12-02.

This document specifies the key roles, custody boundaries, lifecycle requirements, and unresolved key-management contracts for Zerohub. Read it with [assets and trust boundaries](00-ASSETS-AND-TRUST-BOUNDARIES.md), the [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md), and the [key-related abuse cases](02-ATTACK-SURFACE-AND-SCENARIOS.md). Parameters not decided in the baseline remain security gaps.

## 1. Governing rules

- A node private key is generated and held on the node that owns it; it never leaves that node.
- The controller stores and distributes public keys only for node machine, node, and disco identities.
- No private key, pre-auth key, API token, session cookie, password, or TOTP secret is logged or written to repository artifacts, test fixtures, or test output.
- Key secrecy does not imply identity authorization: machine-key authentication, network membership, ACL, and endpoint policy remain separate checks.
- Failed key validation or secure-channel establishment fails closed. There is no plaintext fallback.
- Key operations and lifecycle changes must be auditable without recording key material.

## 2. Key inventory

| Key / credential | Algorithm or form | Owner and location | Use and lifecycle |
|---|---|---|---|
| Machine key | Ed25519 | Agent host; private part stays on originating node | Long-lived device identity; signs controller challenge; public key registered with controller |
| Node key | Curve25519 WireGuard | Agent host; private part stays on originating node | Rotated tunnel identity; default expiry is 180 days, labelled initial value; expiry requires re-authentication |
| Disco key | Curve25519 | Agent host; private part stays on originating node | Protects NAT traversal probe messages; peer uses authorized public material |
| Controller TLS key | TLS certificate private key | Controller deployment | Terminates agent control TLS and relay TCP/TLS; operator supplies certificate or uses automatic TLS per deployment choice |
| Relay-token signing key | Signing-key algorithm and rotation details unspecified | Controller deployment | Signs relay-use authorization tokens; private signing key never belongs at relay |
| Relay token | Signed bearer credential | Agent and verifying relay | Authorizes relay use; must have bounded scope and expiry; token validation details require SG-04 |
| Admin session cookie | Opaque/session credential | Browser and controller session store | Authenticates browser requests; CSRF protection required |
| API token | Opaque bearer credential | Issuing client; controller stores hash | API authentication subject to scope and per-request authorization |
| Pre-auth key | Enrollment credential | Issuer and joining agent | Enrollment only; single-use or reusable, expiry and optional tags; no log/artifact storage |
| Account password | Human secret; Argon2id verifier | User and controller account verifier | Local account login; global admins also require TOTP |
| TOTP secret | Shared second-factor secret | Authenticator and protected controller storage | Required for global admin authentication; exact recovery and storage contract is SG-07 |
| Release signing key | Custody mechanism unresolved by Q-13 | Release signing authority | Signs release artifacts; custody and recovery require SG-09 |
| Network-lock administrator keys | Offline signing keys, if proposed ADR-019 is accepted and implemented | Trusted administrator-controlled nodes | Optional Phase 5 membership signatures; not a baseline guarantee; design requires SG-08 |

## 3. Generation and storage

The agent generates machine, node, and disco key pairs locally.
The controller receives public keys and associates them with the authenticated device and enrollment state.
Implementations must not offer a controller export, backup, debug, or recovery path for node private keys.
Whether local key storage uses an OS keystore, protected files, or another platform facility is unresolved as SG-10.
Platform-specific permissions must prevent unprivileged users from reading private material.
Root/Administrator compromise remains capable of exposing keys on that host.

Controller TLS and relay-token signing keys are server-side secrets, not node keys.
They require deployment-specific protection and rotation procedures.
The controller database may contain password and API-token hashes and other identity data; it must not contain raw API tokens or node private keys.
TOTP secret protection, server signing-key encryption at rest, backup key custody, and key rotation grace periods require owner decisions (SG-05, SG-07, SG-09).

## 4. Authentication and distribution

On control-session establishment, the agent verifies the controller TLS identity and proves possession of its registered machine private key by signing a server challenge.
The controller verifies that signature against the corresponding registered public key and checks the device's lifecycle and authorization state.
Challenge freshness, proof binding, and replay handling must meet AB-02; see SG-02.
The controller must not accept proof for another node or network.

The controller distributes peer public keys only where per-node policy allows peer visibility.
Public keys are still inventory and are not distributed to every enrolled node by default.
WireGuard AllowedIPs for each peer are exactly that peer's assigned addresses plus explicitly admin-approved routes.
Receiving nodes enforce ACL on every packet.
Relay tokens authorize forwarding and do not replace endpoint WireGuard authentication.

## 5. Rotation, expiry, and revocation

Node keys are rotatable and have an expiry; the default node-key lifetime is an initial value of 180 days.
Expiry requires re-authentication and must not be bypassed by a cached netmap, a still-running tunnel, controller outage, or clock manipulation.
The exact overlap, renew-before-expiry, invalidation, offline enforcement, and revocation timing are not defined; SG-01 must be resolved before implementation claims.
Machine key rotation/recovery and disco key rotation cadence are also not specified (SG-10).

On node disable/removal, controller distribution and new relay authorization must stop according to the lifecycle contract.
The behavior of existing tunnels while disconnected from the controller must align with the failure-mode specification and AB-13.
Do not invent immediate revocation guarantees that the control path cannot deliver.

Pre-auth credentials support single-use or reusable modes, expiry, and optional tags.
Usage consumption and enrollment creation must be atomic where a key is single-use.
Revocation must prevent future enrollment attempts.
API-token revocation and session invalidation must take effect at their defined point of use; exact caches and times require SG-07.

## 6. Backup, recovery, and compromise

Controller backups protect identity and membership data and must not add node private keys.
Recovery procedures must restore policy and audit integrity without logging raw secrets.
Backup encryption, server signing-key backup/rotation, TOTP recovery, and release signing-key recovery are owner decisions or gaps, not implied by having backups.
See AB-22, AB-23 and the [backup specification](../DEVOPS/02-BACKUP-AND-RESTORE.md).

On suspected node-key exposure, disable the node, block its old public identity from new netmaps and relay authorization, rotate/re-enroll on the host, and assess traffic exposure.
On controller-signing-key exposure, treat relay tokens as suspect and rotate/revoke according to SG-04.
On controller TLS-key exposure, replace the certificate/key and assess endpoint trust according to the operator's certificate mechanism.
On release-key exposure, stop releases, validate distributed artifacts, rotate trust material and notify operators through the documented release channel.
Detailed response sequences are in [SECURITY/04](04-DETECTION-AND-INCIDENT-RESPONSE.md).

## 7. Required verification

| Requirement | Verification evidence |
|---|---|
| Node private keys remain local | Controller/database and relay inspection show only public keys; instrumentation and synthetic secret sentinels show no private material in logs or errors |
| Machine proof is bound to current challenge and device | AB-02 replay, cross-device and tampering tests pass |
| Node-key expiry is enforced | AB-13 tests cover active, cached, offline, restart, re-authentication and clock conditions after SG-01 is resolved |
| Public-key visibility is minimized | AB-12 tests inspect full and delta netmaps for disallowed peers |
| Relay authorization cannot be forged | AB-08 tests reject invalid, expired and wrong-scope tokens on each supported relay transport |
| Update trust is verified | AB-23 tests reject unsigned and tampered artifacts before installation |
| Secret handling is clean | AB-21 synthetic-sentinel tests cover debug, failure, metrics and test output |

## 8. Open key-management gaps

Track SG-01 through SG-11 in [TASKS/BACKLOG.md](../../TASKS/BACKLOG.md).
In particular, do not treat node expiry, relay authorization, local key storage, identity recovery, backup encryption, network lock, or release signing custody as implementation-ready until their gaps are resolved.
