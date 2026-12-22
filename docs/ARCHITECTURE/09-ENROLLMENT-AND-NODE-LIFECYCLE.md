# 09 — Enrollment and node lifecycle

**Status:** Phase 1 implementation in progress. The [progress board](../../TASKS/PROGRESS.md) records S1 through S6, S8, `abandon_pending_lifecycle` and `p115_omitted_controller_url` passing on `615a4b8`. S6 lost one probe within the ADR-140 budget. The lab observed the live `abandoning` status on `a4ec6e4` (ADR-143). The tunnel stream run passed on `be62601` (2026-12-22, ADR-156).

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

The node joins exactly one network in the baseline. Q-06 covers multi-network membership. Q-05 selects local accounts with TOTP for P3 and leaves OIDC optional (ADR-138). See [identity and sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md).

Enrollment secrets, passwords, TOTP secrets, session cookies, API tokens, and private keys must not appear in logs, errors, fixtures, or repository files.

Under [ADR-032](../../MEMORY/DECISIONS.md#adr-032--enrollment-identity-bound-retry-and-opaque-scoped-pre-auth-keys), only administrators issue or revoke pre-auth keys, within ADR-026 authority. Keys contain at least 256 random bits (`initial value`), are shown once, and only a verifier is stored. Network scope is immutable. Expiry is mandatory. P1 limits validity to 24 hours (`initial value`) for single-use and explicitly selected reusable keys. Renewal issues a new key. Revocation prevents future enrollment. Disabling or removing an already enrolled node is a separate action. Check committed credential scope, expiry, use count and revocation state at redemption, ordered transactionally against revocation. P1 has no positive authorization cache. Interactive enrollment binding (P3) and API token lifecycle (P4) remain open under SG-15.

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

The diagram shows the logical flow. In P1, the agent proves its machine identity with an `ENROLL` challenge bound to the requested network before redeeming the pre-auth key (ADR-048, ADR-054). Interactive login and manual approval remain P3 work.

Per ADR-032, one transaction checks the pre-auth key, binds the proven machine public identity and node public key to the network, allocates addresses, consumes the key according to its use mode, and creates membership. Bind the result to the client operation identity and exact enrollment tuple. After an ambiguous failure, the same identity and tuple receive the same nonsecret result after fresh machine proof and current membership checks, without consuming again or creating another member. A different identity, tuple or network is rejected. State changes and their required audit event commit together. Failure rolls back the transaction.

The reference enrollment path uses Cloudflare Tunnel (ADR-021); Cloudflare is a trusted control-plane edge under ADR-034 and can read and alter enrollment traffic, including pre-auth keys. See the [control transport trust boundary](../PROTOCOL/00-CONTROL-PROTOCOL.md#transport). This does not expose node private keys or plaintext user traffic.

## State catalog

P1 enrollment accepts no agent-supplied name. The controller assigns `node-` followed by the first 6 bytes of the machine public key in hex (ADR-095). If the name is taken in that network, the controller tries `-2`, `-3` and so on until it finds a free name. An administrator may rename the node to an unused name in that network (ADR-096).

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
| Join without approval requirement | P1 establishes active membership through the atomic identity-bound transaction (ADR-032) | P1 proof and session binding follow ADR-048 and ADR-054 |
| Pending approval | Administrative authorization and transactional audit required | Reject/cancel transition: PG-18 |
| Node-key expiry | Force re-authentication | ADR-045 sets the offline cutoff and clock margin. Renewal sequencing remains PG-18. |
| Disable or remove | Administrative authorization and transactional audit required | Distribution, acknowledgements, and convergence bounds: PG-18 |
| Re-authenticate or re-enable | Must not bypass membership approval or policy; ADR-032 fixes the P1 enable guard below | P3 re-authentication source states and preserved identity: PG-18 |

The accepted P1 transition subset follows ADR-032 and the accepted PG-18 option A:

| Source | Destination | P1 guard |
|---|---|---|
| Absent | `active` | Valid pre-auth redemption; network must not require approval |
| `active` | `disabled` | Explicit authorized administration and transactional audit |
| `active`, `disabled`, `expired` | `removed` | Explicit authorized administration and transactional audit |
| `disabled` | `active` | Explicit authorized enable, unexpired node key, no approval bypass |
| `active` | `expired` | The controller enforces node-key expiry. The agent stops use 5 minutes before `not_after` (`initial value`, ADR-045). |

Under ADR-032, every unlisted P1 transition is denied. P1 rejects reactivation of expired nodes until P3 re-authentication exists. Pending enrollment and approval are not exposed in P1. Enabling unsupported approval configuration also fails closed. Removal is terminal. Rejoining requires fresh authorized enrollment and, while the tombstone exists, a fresh machine identity. Maintenance prunes removed-node details older than 90 days (`initial value`), including the name and machine key reference. Address reservations remain indefinitely. This pruning leaves audit events intact (ADR-142). The owner has yet to decide name and machine-key reuse after pruning. Disable/remove invalidate new subscriptions and update authorized peer views. Offline use ends at lease expiry (at most 24 hours from snapshot issue, `initial value`) or the earlier key cutoff (ADR-045). Local down changes connectivity only. The full matrix beyond P1, pending expiry and rejection, interactive callbacks, re-authentication, key rotation and recovery remain open under PG-18 (with SG-10 for rotation/recovery).

## Authorization and distribution

The controller is the coordination authority and policy decision point. It distributes per-node netmaps containing only permitted peer visibility and compiled inbound filtering policy.

Every agent is an enforcement point. Approval or successful login does not grant unrestricted network reachability. Addresses, AllowedIPs, packet filters, and routes must remain consistent with the admitted membership and current policy.

The controller is fully trusted for membership until the optional Phase 5 network lock (direction approved in ADR-138, detailed design specified and approved in Phase 5; ADR-019 remains Proposed until accepted). A compromised controller can add a rogue node before that option exists; ADR-019 does not provide a baseline guarantee, and nothing claims network lock is implemented (Hard rule 19).

## Local operations and recovery

`zedhub up`, `zedhub down`, and status operations use the local agent socket. Access is restricted to root/Administrators and an explicitly configured operator group.

First enrollment uses `zedhub up [--controller <domain|https-url>] --network <uuid>` with a pre-auth key supplied by `--preauth-key-file` or `--preauth-key-stdin` (ADR-107, ADR-113). ADR-147 defers the hidden TTY prompt to Phase 4. ADR-113 and the PG-40 answers define the following rules.
- `--controller` accepts a bare domain (`host`, `host:port`, punycode IDN only) normalized to `https://host[:port]`, or an `https` URL; any other scheme, credentials, query, fragment, non-empty/`/` path, IP zone ID, over-long input, or control character is refused without echoing the input (AB-21).
- `controllerID` and the `caFile` PEM bundle (`ADR-102`) stay required in `agent.json`; the domain is an address only, with no trust on first use and no pin flag. Subnet routes remain an admin-approved controller setting, not a peer flag.
- `controllerURL` in `agent.json` becomes optional for first enrollment: `--controller` supplies the address when `agent.json` has no `controllerURL`, and if both exist and differ, `up` is refused.
- The bound controller address is stored alongside `controller_id`, `network_id`, and `client_op_id` in `enrollment-pending.json` (`ADR-105`, never storing the pre-auth key) and `identity.json` (`ADR-101`, strict JSON, root-only `0600`). After enrollment, `identity.json` supplies the authoritative controller address and network ID, and a differing `--controller` (`ADR-113`) or `--network` (`ADR-107`) is refused.
- `zedhub up` never sends the pre-auth key to an address other than the bound controller address (`AB-01`, `AB-21`, `ADR-113`).

The distinction between local shutdown, administrative disablement, and membership removal must remain visible in CLI and API contracts. This document does not equate `zedhub down` with deleting membership (`ADR-109`: `down` removes only the overlay while keeping `zedhubd` and the local socket running).

Device key loss, replacement-device enrollment, machine-key rotation, and stolen credential recovery require the [key-management contract](../SECURITY/03-KEY-MANAGEMENT.md) and PG-18. No private-key escrow is permitted.

### Pending recovery and ping selectors (ADR-116, ADR-117)

The accepted `zedhub up --abandon-pending` flow requests atomic removal of `enrollment-pending.json` only when no enrollment operation is running and the node is not enrolled, then continues with a protected pre-auth key and a new client operation ID (ADR-105). Enrolled nodes refuse with a fixed `INVALID_ARGUMENT`-class error; an active enrollment refuses without state mutation. The local `up` field is optional boolean `abandon_pending`, alongside existing `controller_url`, `network` and transient `preauth_key`. The lifecycle handler invokes optional runtime `AbandonPending(ctx context.Context) error` before `Up` when requested and supported; failure prevents `Up`.

Removal leaves the old complete file or absence, never partial JSON. A complete new pending file precedes ENROLL. The agent never persists or echoes the pre-auth key and the next enrollment requires protected key input again. Abandonment does not revoke a key, undo remote membership/redemption, or reset an enrolled identity/floor. ADR-032 replay and credential checks still apply. See [P1-05 section 05](../../MEMORY/specs/P1-05-enrollment.md#05--user-flows-and-state-transitions) and [P1-11](../../MEMORY/specs/P1-11-local-socket.md) for the target flow and AB-01/AB-20/AB-21/crash tests.

`zedhub ping` in P1 selects a canonical node ID or an assigned overlay address of a visible peer (ADR-116), implemented and tested in `internal/cli`, `internal/agent/adapters` (`TestAB12_PeerAddressSelectorPinsProbeAddress`, `FuzzResolvePeerSelector`), and `test/abuse` (`TestAB12_AB21_PingSelectorRefusesNamesWithoutLookupOrEcho`). Names and other selectors receive a fixed refusal without input echo or external lookup. Peer names wait for Phase 3 DNS; receiving packet policy and visibility remain enforced.

**R30 controller-binding format and compatibility (U176/U177/U181):** The local `up` wire field is `controller_url`; configuration uses `controllerURL`. Version-1 strict `identity.json` and `enrollment-pending.json` gain optional `controller_url` without changing their 4096-byte limits. New attempts persist a canonical transport origin (`https://host:port`, including explicit default `:443`); compare configured, supplied and stored values after transport canonicalization. Configuration may omit `controllerURL`, but explicit empty/null is invalid; `controllerID` and `caFile` remain required.

Address-less legacy v1 records remain readable, use the prior configured origin, and fail closed without configured `controllerURL` even when a flag is supplied. A matching flag cannot backfill them; retrying legacy pending state preserves its address-less form, including the resulting identity. No authenticated backfill/migration is specified. Older binaries reject the additive field, so downgrade compatibility is not claimed.

### Local identity reset (ADR-162)

Use `zedhubd --reset-identity [--config <path>]` when an enrolled node must enroll again as a new node—for example after removal on the controller, node-key expiry, or a controller restore that no longer knows the node (`ADR-161`). `zedhub up --abandon-pending` handles only unenrolled pending state (`ADR-117`).

Run these steps in order:
1. Remove the old node on the controller with `zedhub-controller admin node remove` (if it still exists there).
2. Stop `zedhubd`.
3. Run `zedhubd --reset-identity [--config <path>]` as root. It removes `identity.json`, `enrollment-pending.json`, `install.state`, `install-state.hmac.key`, `machine.key`, `node.key`, `disco.key`, and matching interrupted-write temporaries behind `identity-reset.pending`, then exits without starting the daemon. Exit `0` means done (also when nothing needed removal); exit `1` means refused, failed, or incomplete (repeat the command to finish); exit `2` is a usage error (including combining `--socket`).
4. Start `zedhubd`. It generates new machine, node, and disco keys.
5. Enroll again with `zedhub up --network <uuid> --preauth-key-file <path>` (or `--preauth-key-stdin`) and a new pre-auth key.
6. Set the node's endpoint and grants again for the new node ID and addresses.

What it does not do:
- It changes only the local host; it does not remove the old node or its grants on the controller.
- It exposes no local-socket or operator-group operation and refuses while `zedhubd` holds `agent.lock`.
- It cannot be undone and keeps no copy of the old keys.
- Removing files does not erase storage blocks under them; if keys may have leaked, the old node must still be removed on the controller.
- It does not remove filter tables left behind by a killed daemon; the next `up` closes and replaces them. Do not change `interfaceName` between the crash and that `up`.
- It does not remove unrelated files in `stateDir` (such as `agent.lock`).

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

ADR-116 and ADR-117 decide PG-39. ADR-143 specifies `abandoning` with `Starting` false during pending abandonment. Legacy address-less v1 record backfill remains unspecified.

## Plan gap and decisions

ADR-032 decides the P1 transaction, retry and transition subset and opaque pre-auth key policy above. ADR-107 decides `--network <uuid>` at first enrollment, and ADR-113 resolves PG-40 (`zedhub up --controller <domain>` normalization, optional `controllerURL` in `agent.json`, `controllerID`/`caFile` retained in `agent.json`, address persisted in `enrollment-pending.json` and `identity.json`, and refusal on mismatch). PG-18 remains open in the [backlog](../../TASKS/BACKLOG.md) for the complete matrix beyond P1, interactive login, re-authentication and key rotation (P3), including recovery and revocation distribution details. SG-15 remains open for interactive enrollment binding (P3) and API tokens (P4). ADR-147 requires the operator tunnel run for P1-14 and defers ADR-084 origin client-certificate verification and SG-17 to Phase 5. Phase 1 evidence establishes no trust in `CF-Connecting-IP`.

ADR-005, ADR-006, ADR-010, ADR-011, ADR-012, and ADR-019 govern these boundaries. See [decisions](../../MEMORY/DECISIONS.md), [Phase 1](../../TASKS/PHASE-1-CORE-OVERLAY.md), and [Phase 3](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md).
