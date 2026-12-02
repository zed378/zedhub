# 09 — Enrollment and node lifecycle

**Status:** Specified

This document specifies how a device joins a network, which lifecycle states describe its membership, and how keys and administrative decisions constrain access. Baseline date: 2026-12-02. Wire details belong to the [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md); persistence belongs to the [data model](../DATABASE/00-DATA-MODEL.md).

## Identities and keys

| Key | Purpose | Custody |
|---|---|---|
| Machine key | Long-lived Ed25519 device identity; signs the controller's authentication challenge | Private key remains on its generating node |
| Node key | Curve25519 WireGuard identity; rotated and expiring | Private key remains on its generating node |
| Disco key | Curve25519 identity for encrypted, authenticated traversal probes | Private key remains on its generating node |

The controller stores and transmits public keys only. A node-key expiry defaults to 180 days (initial value). Expiry forces re-authentication; rotation and recovery details remain PG-18.

Machine-key authentication and WireGuard node-key identity serve different purposes. Possession of an enrollment credential does not permit a caller to upload private key material to the controller.

## Enrollment methods

| Method | Specified behavior |
|---|---|
| Pre-auth key | Single-use or reusable; has expiry and optional tags |
| Interactive login | User authenticates through the controller's login page |
| Manual approval | A network may require approval; the joining node remains `pending` until approved |

The node joins exactly one network in the baseline. Q-06 covers multi-network membership. Local accounts and optional OIDC are specified by [identity and sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md); integration with an existing identity service remains Q-05.

Enrollment secrets, passwords, TOTP secrets, session cookies, API tokens, and private keys must not appear in logs, errors, fixtures, or repository files.

## Enrollment flow

```text
Node generates private keys locally
               |
               v
Pre-auth key OR interactive controller login
               |
               v
Controller evaluates enrollment and network approval requirement
               |
         +-----+------+
         |            |
         v            v
      pending       active
         |
         +-- authorized approval --> active

Active node -> machine-key challenge authentication -> netmap stream
```

This is the logical flow, not a selected RPC ordering or browser-to-agent callback mechanism. Challenge binding, nonce freshness, and credential redemption details belong to the control contract and PG-18.

## State catalog

| State | Meaning | Authorization consequence |
|---|---|---|
| `pending` | Enrollment awaits required admin approval | Must not receive active-member access before approval |
| `active` | Membership is enabled and current | Access remains limited by compiled ACL and approved routes |
| `expired` | Node key has expired and re-authentication is required | Expired identity must not continue as an authorized identity |
| `disabled` | Membership has been administratively disabled | Must not retain active-member authorization |
| `removed` | Membership has been removed | Must not be admitted as an active member through stale enrollment state |

These are membership states, not connection states. An active node can be offline, use relay, or use a direct path. Losing a control session does not itself mean removal.

## Transition boundaries

| Transition or action | Specified rule | Remaining detail |
|---|---|---|
| Join requiring approval | Remain pending until authorized approval | Credential redemption timing: PG-18 |
| Join without approval requirement | Enrollment can establish active membership | Exact commit/protocol sequence: PG-18 |
| Pending approval | Administrative authorization and transactional audit required | Reject/cancel transition: PG-18 |
| Node-key expiry | Force re-authentication | Offline cutoff, clock handling, and renewal sequencing: PG-18 and SG-01 |
| Disable or remove | Administrative authorization and transactional audit required | Distribution, acknowledgements, and convergence bounds: PG-18 |
| Re-authenticate or re-enable | Must not bypass membership approval or policy | Permitted source states and preserved identity: PG-18 |

No additional lifecycle states are introduced here. Whether removal is terminal, whether disabled nodes may re-enable, and how pending enrollment expires are deliberately unresolved.

## Authorization and distribution

The controller is the coordination authority and policy decision point. It distributes per-node netmaps containing only permitted peer visibility and compiled inbound filtering policy.

Every agent is an enforcement point. Approval or successful login does not grant unrestricted network reachability. Addresses, AllowedIPs, packet filters, and routes must remain consistent with the admitted membership and current policy.

The controller is fully trusted for membership until the proposed Phase 5 network lock. A compromised controller can add a rogue node before that option exists; ADR-019 does not provide a baseline guarantee.

## Local operations and recovery

`zerohub up`, `zerohub down`, and status operations use the local agent socket. Access is restricted to root/Administrators and an explicitly configured operator group.

The distinction between local shutdown, administrative disablement, and membership removal must remain visible in CLI and API contracts. This document does not equate `zerohub down` with deleting membership.

Device key loss, replacement-device enrollment, machine-key rotation, and stolen credential recovery require the [key-management contract](../SECURITY/03-KEY-MANAGEMENT.md) and PG-18. No private-key escrow is permitted.

## Verification obligations

| Abuse case | Required evidence | Phase |
|---|---|---|
| AB-01 | Leaked, expired, or reused pre-auth keys cannot bypass enrollment constraints | P1 |
| AB-02 | Replayed machine-key challenges do not authenticate | P1 |
| AB-20 | Unauthorized local users cannot control the privileged agent | P1 |
| AB-21 | Enrollment and lifecycle diagnostics exclude secrets | P1 |
| AB-13 | Expired node keys cannot bypass re-authentication | P3 |
| AB-15 | Membership administration cannot cross network boundaries | P3 |
| AB-24 | Document controller membership trust; test network lock if adopted | P5 |

## Plan gap and decisions

Open gap PG-18 in the [backlog](../../TASKS/BACKLOG.md): specify the complete transition matrix, pre-auth redemption atomicity, interactive callback, re-authentication, key rotation/recovery, removal retention, and revocation distribution before the relevant phase begins.

ADR-005, ADR-006, ADR-010, ADR-011, ADR-012, and ADR-019 govern these boundaries. See [decisions](../../MEMORY/DECISIONS.md), [Phase 1](../../TASKS/PHASE-1-CORE-OVERLAY.md), and [Phase 3](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md).
