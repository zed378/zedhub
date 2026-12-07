# 09 — Enrollment and node lifecycle

**Status:** Phase 1 implementation in progress. Earlier unit and `test/abuse` evidence covers `up --controller`, `up --abandon-pending` (wired through `cli`, `localapi`, `lifecycle`, `daemon`, `bootstrap`, `runtime`, `enrollflow`, and `identity`), and ping selector refusal; it does not establish complete enrollment acceptance. The R39 coordinator reports S1–S4 passing, S6 failing with one lost probe (`seq=9, rc=6`) during reconnect after U233, per the R40 coordinator record, and S5/S8 and the real tunnel run not run. Omitted-`controllerURL` real-controller lab verification and end-to-end `--abandon-pending` evidence still require their own records.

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
| Pre-auth key | Opaque, network-scoped, expiring and revocable; single-use by default; P1 rejects tag requests (ADR-032) |
| Interactive login | User authenticates through the controller's login page |
| Manual approval | A network may require approval; the joining node remains `pending` until approved |

The node joins exactly one network in the baseline. Q-06 covers multi-network membership. Local accounts and optional OIDC are specified by [identity and sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md); integration with an existing identity service remains Q-05.

Enrollment secrets, passwords, TOTP secrets, session cookies, API tokens, and private keys must not appear in logs, errors, fixtures, or repository files.

Under [ADR-032](../../MEMORY/DECISIONS.md#adr-032--enrollment-identity-bound-retry-and-opaque-scoped-pre-auth-keys), only administrators issue or revoke pre-auth keys, within ADR-026 authority. Keys contain at least 256 random bits (`initial value`), are shown once, and only a verifier is stored. Network scope is immutable. Expiry is mandatory, with a proposed maximum validity of 24 hours (`initial value`) for single-use and explicitly selected reusable keys; confirm these numeric parameters in the P1-05 specification. Renewal issues a new key. Revocation prevents future enrollment; disabling or removing an already enrolled node is a separate action. Check committed credential scope, expiry, use count and revocation state at redemption, ordered transactionally against revocation; P1 has no positive authorization cache. Interactive enrollment binding (P3) and API token lifecycle (P4) remain open under SG-15.

The P1-05 pre-auth key string is `zhpa_` followed by unpadded base64url encoding of 32 random bytes, 48 ASCII bytes total (`ADR-072`). `EnrollRequest.preauth_key` carries this ASCII form. Reject inputs over 128 bytes before verifier work; accept only the exact canonical form and do not normalize it. This does not settle other enrollment field validation under `PG-08`.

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

This is the logical flow, not a selected RPC ordering or browser-to-agent callback mechanism. ADR-032 settles P1 redemption and retry below; challenge field encoding, nonce freshness, session handoff and limits remain PG-08/SG-02 in the control contract. Interactive login and manual approval remain P3 work.

Per ADR-032, one transaction checks the pre-auth key, binds the proven machine public identity and node public key to the network, allocates addresses, consumes the key according to its use mode, and creates membership. Bind the result to the client operation identity and exact enrollment tuple. After an ambiguous failure, the same identity and tuple receive the same nonsecret result after fresh machine proof and current membership checks, without consuming again or creating another member. A different identity, tuple or network is rejected. State changes and their required audit event commit together; failure rolls back the transaction. Exact wire fields and handoff remain PG-08.

The reference enrollment path uses Cloudflare Tunnel (ADR-021); Cloudflare is a trusted control-plane edge under ADR-034 and can read and alter enrollment traffic, including pre-auth keys. See the [control transport trust boundary](../PROTOCOL/00-CONTROL-PROTOCOL.md#transport). This does not expose node private keys or plaintext user traffic.

## State catalog

P1 enrollment accepts no agent-supplied name. The controller assigns `node-` followed by the first 6 bytes of the machine public key in hex; an administrator may rename the node. The protocol is unchanged (ADR-095). Name-collision behavior remains PG-08 pending its definition in P1-05; do not silently invent a suffix or accept an agent name.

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
| Join requiring approval | P1 fails closed without activation or credential consumption; P3 keeps the node pending until authorized approval (ADR-032) | P3 approval and rejection lifecycle: PG-18 |
| Join without approval requirement | P1 establishes active membership through the atomic identity-bound transaction (ADR-032) | Wire fields and handoff: PG-08 |
| Pending approval | Administrative authorization and transactional audit required | Reject/cancel transition: PG-18 |
| Node-key expiry | Force re-authentication | Offline cutoff, clock handling, and renewal sequencing: PG-18 and SG-01 |
| Disable or remove | Administrative authorization and transactional audit required | Distribution, acknowledgements, and convergence bounds: PG-18 |
| Re-authenticate or re-enable | Must not bypass membership approval or policy; ADR-032 fixes the P1 enable guard below | P3 re-authentication source states and preserved identity: PG-18 |

The accepted P1 transition subset follows ADR-032 and the accepted PG-18 option A:

| Source | Destination | P1 guard |
|---|---|---|
| Absent | `active` | Valid pre-auth redemption; network must not require approval |
| `active` | `disabled` | Explicit authorized administration and transactional audit |
| `active`, `disabled`, `expired` | `removed` | Explicit authorized administration and transactional audit |
| `disabled` | `active` | Explicit authorized enable, unexpired node key, no approval bypass |
| `active` | `expired` | Node-key expiry enforced locally and at the controller; offline timing remains SG-01 |

Under ADR-032, every unlisted P1 transition is denied. P1 rejects reactivation of expired nodes until P3 re-authentication exists. Pending enrollment and approval are not exposed in P1; enabling unsupported approval configuration also fails closed. Removed identities are terminal tombstones; re-enrollment requires fresh authorized enrollment with a fresh machine identity. Tombstone minimization and retention remain PG-12/PG-16 and Q-10. Disable/remove invalidate new subscriptions and update authorized peer views; offline revocation timing remains SG-01. Local down changes connectivity only. The full matrix beyond P1, pending expiry and rejection, interactive callbacks, re-authentication, key rotation and recovery remain open under PG-18 (with SG-10 for rotation/recovery); no additional states are introduced.

## Authorization and distribution

The controller is the coordination authority and policy decision point. It distributes per-node netmaps containing only permitted peer visibility and compiled inbound filtering policy.

Every agent is an enforcement point. Approval or successful login does not grant unrestricted network reachability. Addresses, AllowedIPs, packet filters, and routes must remain consistent with the admitted membership and current policy.

The controller is fully trusted for membership until the optional Phase 5 network lock (direction approved in ADR-138, detailed design specified and approved in Phase 5; ADR-019 remains Proposed until accepted). A compromised controller can add a rogue node before that option exists; ADR-019 does not provide a baseline guarantee, and nothing claims network lock is implemented (Hard rule 19).

## Local operations and recovery

`zedhub up`, `zedhub down`, and status operations use the local agent socket. Access is restricted to root/Administrators and an explicitly configured operator group.

First enrollment uses `zedhub up [--controller <domain|https-url>] --network <uuid>` with a pre-auth key (`--preauth-key-file` or `--preauth-key-stdin`; hidden TTY prompt remains open in PG-33) (`ADR-107`, `ADR-113`). Under ADR-113 and its 2026-12-06 PG-40 answers (`P1-15` is implemented across `cli`/`config`/`identity`/`enrollflow`/`bootstrap` and tested in unit, fuzz, and `test/abuse` suites; omitted-`controllerURL` real-controller overlay-lab verification remains pending):
- `--controller` accepts a bare domain (`host`, `host:port`, punycode IDN only) normalized to `https://host[:port]`, or an `https` URL; any other scheme, credentials, query, fragment, non-empty/`/` path, IP zone ID, over-long input, or control character is refused without echoing the input (AB-21).
- `controllerID` and the `caFile` PEM bundle (`ADR-102`) stay required in `agent.json`; the domain is an address only, with no trust on first use and no pin flag. Subnet routes remain an admin-approved controller setting, not a peer flag.
- `controllerURL` in `agent.json` becomes optional for first enrollment: `--controller` supplies the address when `agent.json` has no `controllerURL`, and if both exist and differ, `up` is refused.
- The bound controller address is stored alongside `controller_id`, `network_id`, and `client_op_id` in `enrollment-pending.json` (`ADR-105`, never storing the pre-auth key) and `identity.json` (`ADR-101`, strict JSON, root-only `0600`). After enrollment, `identity.json` supplies the authoritative controller address and network ID, and a differing `--controller` (`ADR-113`) or `--network` (`ADR-107`) is refused.
- `zedhub up` never sends the pre-auth key to an address other than the bound controller address (`AB-01`, `AB-21`, `ADR-113`).

The distinction between local shutdown, administrative disablement, and membership removal must remain visible in CLI and API contracts. This document does not equate `zedhub down` with deleting membership (`ADR-109`: `down` removes only the overlay while keeping `zedhubd` and the local socket running).

Device key loss, replacement-device enrollment, machine-key rotation, and stolen credential recovery require the [key-management contract](../SECURITY/03-KEY-MANAGEMENT.md) and PG-18. No private-key escrow is permitted.

### Pending recovery and ping selectors (ADR-116, ADR-117)

The accepted `zedhub up --abandon-pending` flow requests atomic removal of `enrollment-pending.json` only when no enrollment operation is running and the node is not enrolled, then continues with a protected pre-auth key and a new client operation ID (ADR-105). Enrolled nodes refuse with a fixed `INVALID_ARGUMENT`-class error; an active enrollment refuses without state mutation. The local `up` field is optional boolean `abandon_pending`, alongside existing `controller_url`, `network` and transient `preauth_key`. The lifecycle handler invokes optional runtime `AbandonPending(ctx context.Context) error` before `Up` when requested and supported; failure prevents `Up`.

Removal leaves the old complete file or absence, never partial JSON; a complete new pending file precedes ENROLL. Keys are never persisted or echoed and the next enrollment requires protected key input again. Abandonment does not revoke a key, undo remote membership/redemption, or reset an enrolled identity/floor; ADR-032 replay and credential checks still apply. See [P1-05 section 05](../../MEMORY/specs/P1-05-enrollment.md#05--user-flows-and-state-transitions) and [P1-11](../../MEMORY/specs/P1-11-local-socket.md) for the target flow and AB-01/AB-20/AB-21/crash tests (`cli`, `localapi`, `lifecycle`, `daemon.Supervisor`, `daemon.ForwardingHandler`, `bootstrap.prepareAndBind`, `runtime`, `enrollflow`, `identity`, and `test/abuse` tests `ab_abandon_cli_test.go`, `ab_abandon_pending_test.go`, `ab_round31_review_test.go` exist; overlay lab runs remain pending).

`zedhub ping` in P1 selects a canonical node ID or an assigned overlay address of a visible peer (ADR-116), implemented and tested in `internal/cli`, `internal/agent/adapters` (`TestAB12_PeerAddressSelectorPinsProbeAddress`, `FuzzResolvePeerSelector`), and `test/abuse` (`TestAB12_AB21_PingSelectorRefusesNamesWithoutLookupOrEcho`). Names and other selectors receive a fixed refusal without input echo or external lookup. Peer names wait for Phase 3 DNS; receiving packet policy and visibility remain enforced.

**R30 controller-binding format and compatibility (U176/U177/U181):** The local `up` wire field is `controller_url`; configuration uses `controllerURL`. Version-1 strict `identity.json` and `enrollment-pending.json` gain optional `controller_url` without changing their 4096-byte limits. New attempts persist a canonical transport origin (`https://host:port`, including explicit default `:443`); compare configured, supplied and stored values after transport canonicalization. Configuration may omit `controllerURL`, but explicit empty/null is invalid; `controllerID` and `caFile` remain required.

Address-less legacy v1 records remain readable, use the prior configured origin, and fail closed without configured `controllerURL` even when a flag is supplied. A matching flag cannot backfill them; retrying legacy pending state preserves its address-less form, including the resulting identity. No authenticated backfill/migration is specified. Older binaries reject the additive field, so downgrade compatibility is not claimed.

## Verification obligations

| Abuse case | Required evidence | Phase |
|---|---|---|
| AB-01 | Leaked, expired, or reused keys and old-operation replay after abandonment cannot bypass enrollment constraints; a fresh attempt gets a new operation ID | P1 |
| AB-02 | Replayed machine-key challenges do not authenticate | P1 |
| AB-20 | Unauthorized local users cannot control the privileged agent, including pending abandonment | P1 |
| AB-21 | Enrollment, abandonment and lifecycle diagnostics exclude secrets; stolen pending state contains no credential | P1 |
| AB-13 | Expired node keys cannot bypass re-authentication | P3 |
| AB-15 | Membership administration cannot cross network boundaries | P3 |
| AB-24 | Document controller membership trust; test network lock if adopted | P5 |

ADR-116 and ADR-117 decide PG-39 (P1 ID/address selectors implemented and tested; `up --abandon-pending` wired through `cli`, `localapi`, `lifecycle`, `daemon`, `bootstrap`, `runtime`, `enrollflow`, and `identity`, with overlay lab runs pending). Legacy address-less v1 record backfill remains unspecified.

## Plan gap and decisions

ADR-032 decides the P1 transaction, retry and transition subset and opaque pre-auth key policy above. ADR-107 decides `--network <uuid>` at first enrollment, and ADR-113 resolves PG-40 (`zedhub up --controller <domain>` normalization, optional `controllerURL` in `agent.json`, `controllerID`/`caFile` retained in `agent.json`, address persisted in `enrollment-pending.json` and `identity.json`, and refusal on mismatch; implemented and unit/fuzz/abuse tested in `P1-15`, omitted-`controllerURL` real-controller lab run pending). PG-18 remains open in the [backlog](../../TASKS/BACKLOG.md) for the complete matrix beyond P1, interactive login, re-authentication and key rotation (P3), including recovery, removal retention and revocation distribution details. SG-15 remains open for interactive enrollment binding (P3) and API tokens (P4). PG-08/SG-02 still require exact challenge encoding, handoff, limits and session lifecycle; ADR-084 settles origin mTLS via an operator private CA and trusts `CF-Connecting-IP` only from certificate-authenticated cloudflared on the private origin path. SG-17 deployment/header evidence remains; real tunnel-stream verification is required at P1-14 exit (ADR-085, ADR-119).

ADR-005, ADR-006, ADR-010, ADR-011, ADR-012, and ADR-019 govern these boundaries. See [decisions](../../MEMORY/DECISIONS.md), [Phase 1](../../TASKS/PHASE-1-CORE-OVERLAY.md), and [Phase 3](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md).
