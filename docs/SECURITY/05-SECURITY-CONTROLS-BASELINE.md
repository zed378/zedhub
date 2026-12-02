# 05 — Security Controls Baseline

**Status:** Specified — baseline dated 2026-12-02.

This document states the minimum security properties required across Zerohub components and maps them to verification evidence. It is a specification baseline, not an implementation checklist marked complete. Read it with the [threat actors](01-THREAT-ACTORS.md), [abuse cases](02-ATTACK-SURFACE-AND-SCENARIOS.md), and [incident response](04-DETECTION-AND-INCIDENT-RESPONSE.md).

## 1. Control catalog

| ID | Required control | Scope / evidence |
|---|---|---|
| SC-01 | User traffic is end-to-end encrypted with WireGuard between endpoints; controller and relay never receive plaintext user traffic. No plaintext or unauthenticated fallback is allowed; loss of secure paths fails closed. | Agent, relay; AB-09, AB-10, AB-19 |
| SC-02 | Control sessions use TLS 1.3 on outbound gRPC; agents verify server identity and authenticate with a signed server challenge using the registered Ed25519 machine public key. | Agent, controller; AB-02 |
| SC-03 | Enrollment credentials have explicit network scope, usage mode, expiry and optional tags; single-use consumption is atomic; a configured network approval requirement keeps nodes pending. | Controller, agent; AB-01 |
| SC-04 | Machine, node and disco private keys remain on the node that generated them. Node keys are rotatable and expire; expiry requires re-authentication. | Agent, controller; AB-13, AB-20, AB-21 |
| SC-05 | Default deny; controller compiles peer visibility and receiving-node ACL. The receiving agent enforces ACL on every packet; a node receives only peers it may reach. | Controller, agent; AB-03, AB-11, AB-12 |
| SC-06 | Per-peer WireGuard AllowedIPs are exactly that peer's assigned addresses plus admin-approved routes, never wider. Route advertisements have no effect before approval and remain subject to ACL. | Agent, controller; AB-03, AB-18, AB-19 |
| SC-07 | Disco probes are authenticated/encrypted with disco-key material, bound to the intended peer and bounded traversal behavior; WireGuard authenticates user traffic regardless of selected path. | Agent, relay/STUN; AB-06, AB-07 |
| SC-08 | Every network protocol parser has an explicit size limit, bounded reads and fuzz tests. Controller and relay work, queues, subscriptions and probes are bounded. | All network-facing components; AB-04, AB-05, AB-07 |
| SC-09 | Relay forwards only encrypted WireGuard packets for controller-authorized nodes; it verifies controller-signed relay tokens, supports documented TCP/TLS and UDP transports, and cannot decrypt traffic. | Relay, controller, agent; AB-08, AB-09, AB-10 |
| SC-10 | Every API request is authorized at use against identity, role, network, resource and token scope. Cookie sessions use CSRF protection. Global administrators require TOTP; passwords use Argon2id. | Controller, console, API; AB-14, AB-15, AB-16, AB-25 |
| SC-11 | No private key, pre-auth key, API token, session cookie, password, TOTP secret, or real user traffic/data is written to logs, errors, metrics, fixtures, repository artifacts, or test output. | All components and CI; AB-21 |
| SC-12 | Every state-changing administrative action records an audit event in the same transaction as that state change. Audit records exclude secret values. | Controller, API, console; AB-15, AB-24 |
| SC-13 | Agent DNS answers and split-DNS configuration derive from authorized network data; all other names follow the configured host's previous resolver path. | Agent, controller; AB-17 |
| SC-14 | Local agent control socket access is limited to root/Administrators and an explicitly configured operator group. Local inputs are validated and cannot export private keys. | Agent, CLI; AB-20 |
| SC-15 | Controller database, SQLite WAL, backups and snapshots are restricted; database theft is treated as disclosure of stored identity/membership data, never node private keys. | Controller, deployment; AB-22 |
| SC-16 | Release binaries are reproducible from tagged source and signed; agent updater verifies signatures before installing. Third-party dependencies are tracked in an SBOM. | Build pipeline, distribution, updater; AB-23 |
| SC-17 | Baseline trust explicitly includes the controller as membership authority. Network lock is a proposed Phase 5 option and is not claimed until approved, specified, implemented and tested. | Controller, agent; AB-24 |
| SC-18 | Every security-relevant feature includes its linked AB-nn abuse tests; control/protocol changes are versioned and backward compatible within a major version, with `buf breaking` passing. | All components; phase test criteria |
| SC-19 | API capabilities and console capabilities have parity; console hiding is never an authorization boundary. | Controller, console; AB-14, AB-15, AB-16 |
| SC-20 | Security events provide bounded, secret-free signals and documented response actions; retention is governed by Q-10, whose proposed values are not accepted defaults. | All components and operators; DET-01..DET-11 |

## 2. Required security properties

### Keys and secret handling

Private keys are generated and retained by the endpoint that owns them.
The controller stores and transmits public keys for node identities only.
Server-side TLS and relay signing keys are protected secrets and require separate deployment custody.
Credential values must not appear in logs, error details, test artifacts, metrics, sample configuration, or documentation.
Synthetic sentinel values may be used to verify secret redaction.

### Data plane and authorization

Controller and relay must not gain a plaintext traffic path.
The direct and relayed paths carry end-to-end WireGuard-protected traffic.
Default deny applies to peer reachability and peer visibility.
Authorization is enforced at the receiving agent for every packet and by the controller for every API request.
AllowedIPs are exact; routes beyond assigned addresses require administrator approval.
Subnet-router and exit-node traffic have their own endpoint trust implications and must not be described as relay confidentiality.

### Protocol and availability

All parsers that process network input have size limits, bounded reads and fuzz coverage.
Rate and resource limits must be sufficient to bound unauthenticated parsing, authenticated subscriptions, candidate probing, and relay forwarding.
The actual numeric limits require deployment scale and protocol contracts; see SG-03/SG-04.
The system has no plaintext or unauthenticated fallback.
When a secure path or required authentication cannot be established, the relevant operation fails closed.

### Administrative state and evidence

Every state-changing admin action atomically updates state and appends its audit event.
API authorization is checked at point of use, including object ownership and network scope.
The console has no privileged backend-only shortcut and no console-only capability.
Audit and security telemetry do not include secrets or user packet payload.
Audit retention remains Q-10; do not infer the proposed one-year period as a decided policy.

## 3. Verification gate

A control is not accepted because its design statement exists.
Its implementation task must link tests to relevant AB-nn IDs and record results in the phase evidence.
Verification includes at least one negative and one permitted-path case where applicable.
Tests must cover transport integrations and supported platforms as they enter their planned phase.
Security-impacting failures are blocking; findings are tracked with owner, severity, evidence and remediation in the phase/release process.
The Phase 5 exit criterion requires no open critical/high security finding.

| Review point | Minimum evidence |
|---|---|
| P1 | Machine challenge replay rejection, enrollment constraints, exact peer source ranges, parser size/fuzz checks, local socket boundary, secret-redaction checks |
| P2 | Disco authentication, candidate abuse limits, relay-token enforcement, relay ciphertext handling, no downgrade/fallback |
| P3 | ACL compile/enforcement matrix, peer-visibility checks, expiry behavior, API authorization, CSRF/session/TOTP tests, DNS authorization |
| P4 | Token scope tests, route approval and exit-node tests, console/API parity, cross-platform local socket and agent security tests |
| P5 | Database theft/backup controls, release signature rejection, controller compromise trust statement/network-lock option tests, parser fuzzing campaign, external security review |

## 4. Residual trust and limitations

The controller is trusted to determine baseline membership and distribute policy.
A compromised controller can admit a rogue peer before network lock exists; this is AB-24 and an explicit baseline limitation.
A relay can observe traffic metadata and disrupt forwarding but must not see plaintext user traffic.
An approved subnet router or exit node is an endpoint and may observe traffic it routes after decryption.
A compromised member host controls its own keys and local plaintext.
Security controls limit unauthorized lateral reach but cannot repair a compromised endpoint's operating system.

No anonymity guarantee, fixed revocation interval, measured capacity target, or universal availability guarantee is implied by this document.

## 5. Cross-reference index

| Topic | Source of detailed contract |
|---|---|
| Assets and boundaries | [SECURITY/00](00-ASSETS-AND-TRUST-BOUNDARIES.md) |
| Threat actors | [SECURITY/01](01-THREAT-ACTORS.md) |
| Abuse and test catalog | [SECURITY/02](02-ATTACK-SURFACE-AND-SCENARIOS.md) |
| Key lifecycle | [SECURITY/03](03-KEY-MANAGEMENT.md) |
| Detection and response | [SECURITY/04](04-DETECTION-AND-INCIDENT-RESPONSE.md) |
| Identity and API authorization | [AUTHORIZATION/00..02](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) |
| Protocol and data model | [PROTOCOL/](../PROTOCOL/00-CONTROL-PROTOCOL.md), [DATABASE/](../DATABASE/00-DATA-MODEL.md) |
| Test execution | [TESTING/](../TESTING/00-TEST-STRATEGY.md) |
| Decisions and remaining questions | [MEMORY/DECISIONS.md](../../MEMORY/DECISIONS.md), [TASKS/BACKLOG.md](../../TASKS/BACKLOG.md) |

## 6. Open security gaps

SG-01 through SG-11 are tracked in [TASKS/BACKLOG.md](../../TASKS/BACKLOG.md) and stay open until decided. The descriptions here identify missing contracts; they do not select values.

| Gap | Missing contract | Affected controls / cases |
|---|---|---|
| SG-01 | Offline expiry/revocation, cached netmap and tunnel behavior, clock skew tolerance, and revocation propagation expectations | SC-04, SC-05; AB-12, AB-13 |
| SG-02 | Machine-key challenge nonce lifetime, binding, one-time use, concurrency and replay-cache behavior | SC-02; AB-02 |
| SG-03 | Numeric parser, message, queue, subscription, rate, candidate and probe limits; refusal behavior at the limits | SC-08; AB-04, AB-05, AB-07 |
| SG-04 | Relay-token audience/scope, expiry, replay, revocation, active-session behavior and TCP/UDP parity | SC-09; AB-08 |
| SG-05 | Controller database encryption-at-rest and backup encryption/key custody requirements | SC-15; AB-22 |
| SG-06 | Local operator-group permissions and exact local socket transport/OS access contract; DNS configuration lifecycle restoration details | SC-13, SC-14; AB-17, AB-20 |
| SG-07 | TOTP secret protection, factor recovery, rate/lockout behavior, session/API-token expiry and revocation propagation; OIDC factor assurance mapping | SC-10; AB-14, AB-16, AB-25 |
| SG-08 | Network-lock signature format, offline administrator key enrollment/rotation/quorum, recovery, and threat boundary | SC-17; AB-24 |
| SG-09 | Release signing-key custody, rotation/revocation, recovery and compromise-window handling | SC-16; AB-23 |
| SG-10 | Platform-specific private-key storage, machine-key recovery/rotation and disco-key lifecycle | SC-04, SC-14; AB-06, AB-20 |
| SG-11 | Disco probe freshness, peer/candidate binding and replay/correlation semantics | SC-07; AB-06, AB-07 |

Cross-document owner decisions remain Q-01..Q-13 in the backlog, including deployment reachability, scale, relay cost, database choice, identity integration, license, platforms, retention, HA and signing custody.
Any new gap discovered during implementation should be recorded as SG-nn in that same backlog rather than resolved by assumption.
