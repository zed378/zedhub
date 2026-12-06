# 01 — Netmap

**Status:** Specified — ADR-029, ADR-030, ADR-045, ADR-046, ADR-051, ADR-057, ADR-058, ADR-067, ADR-068, ADR-070, ADR-088, ADR-090, ADR-091, and ADR-114 contracts accepted; SG-01 revocation-convergence evidence remains open; baseline 2026-12-02 (updated 2026-12-06).

This document defines the controller's per-node network view and the safety requirements for snapshots, deltas, sequence numbers, and local application. A netmap supplies the public information and inbound policy an agent needs to configure WireGuard and discover permitted peers. ADR-030 selects snapshot-plus-delta synchronization; ADR-051 settles the typed P1 wire contract, policy revision, outbox cutover and lease metadata, with ADR-046 bounds; ADR-114 settles the durable controller `history_epoch` counter (planned migration/wiring; on `main`, `admin.go` still constructs `Hub` with `HistoryEpoch: 0` random fallback).

## Ownership and distribution

The controller compiles a distinct view for each enrolled node.
The agent receives it through [the control protocol](00-CONTROL-PROTOCOL.md).
The controller is trusted for membership until the optional network lock (direction approved in ADR-138; detailed design specified in Phase 5; ADR-019 remains Proposed until accepted).
A netmap is not independent proof that the controller is uncompromised.
See [the decision register](../../MEMORY/DECISIONS.md).

Network and node identifiers in all netmap messages use the lowercase hyphenated RFC 9562 UUID text form of exactly 36 characters; reject any other form without normalization (ADR-062). This applies to `network_id` and recipient, self, peer, inbound-grant source, and peer-removal node IDs. The baseline admits one network per node under ADR-010.
Multi-network membership remains Q-06 in [the backlog](../../TASKS/BACKLOG.md).
A stream cannot select an arbitrary network merely by providing its identifier.

### Single-stream ordering and authority (ADR-067)

ADR-067 supersedes earlier connection-scoped/session-handoff wording. ADR-068 fixes lifecycle enum numbers; neither changes the ADR-054 signed transcript bytes.

The sole P1 control RPC is `ControlService.Connect(stream AgentMessage) returns (stream ControllerMessage)`. The session is this individual RPC stream, not its underlying TLS or HTTP/2 connection: concurrent streams on a shared cloudflared origin connection share no authentication authority. No unary hello, challenge, proof, enrollment or separate netmap RPC exists in P1. No session identifier in metadata, a request body or another call is accepted as authority; `attempt_id` identifies only a pending proof on its issuing stream. No bearer session token is returned.

| Stream state | Accepted agent message | Controller action / next state |
|---|---|---|
| New | Exactly one `AgentMessage.hello` (`VersionHelloRequest`) | Send `ControllerMessage.hello`; bind selected version to this stream. |
| Hello accepted | Exactly one `AgentMessage.challenge_request` (`IssueMachineChallengeRequest`) | Admit under ADR-040/060, bind immutable attempt and operation to this stream, send `ControllerMessage.challenge`. |
| Challenge issued, AUTHENTICATE | Exactly one `AgentMessage.proof` (`ProveMachineChallengeRequest`) | Consume and verify the stream's attempt, selected version and identity; check active membership and key expiry; send empty `ControllerMessage.proof_result` only on success. |
| Challenge issued, ENROLL | Exactly one `AgentMessage.enroll` (`EnrollRequest` containing the ENROLL proof) | Verify and consume proof first; then perform ADR-032/061 atomic credential redemption or identical retry. Send `ControllerMessage.enroll_result` and grant stream authority only after commit. |
| Authorized | `AgentMessage.netmap_request` (`SubscribeNetmapRequest`, retained as an in-stream payload only) | Check current recipient/network authority; deliver `ControllerMessage.netmap` with a full snapshot, then consecutive deltas on this same stream. Last-seen counters are diagnostic, never a replay/session credential. |

Before accepted proof (and committed ENROLL redemption), only the next message in this sequence is allowed. An early netmap request, a second hello, a repeated challenge request, a proof/ENROLL operation mismatch, an empty or unknown-only wrapper, or any other out-of-order message closes the stream without netmap disclosure or enrollment mutation. A proof for an attempt issued on another stream is rejected even on the same HTTP/2 connection, with identical identity and valid signature; neither stream gains authority from that submission. Apply ADR-040's atomic consumption rules to an eligible same-stream well-formed proof; no failure restores a consumed attempt.

Measure the ADR-046 **15 s authentication deadline (`initial value`) from stream start to accepted proof**; hello, challenge, proof verification and any required enrollment commit must complete within that budget. Receiving another message never resets it. The separate `< 60 s` attempt TTL does not extend the handshake. The `10 s` unary limit remains an ADR-046 bound for any separately specified unary surface; it is not a per-message timer or a deadline for the long-lived `Connect` RPC. Apply the `1 MiB` serialized limit to the complete outer wrapper; netmap delta and queue accounting include wrapper overhead conservatively. Retain the `5 s` send deadline, stream/queue caps and `1?60 s` full-jitter reconnect backoff (all `initial values`).

Transport failure, cancellation, client stream closure, handshake deadline, malformed/out-of-order/failed proof, failed enrollment, membership disable/remove, queue overflow or send timeout closes the affected stream and ends its authority. A normal authenticated stream remains open for netmap delivery. Snapshot resynchronization/rotation closes the old stream and opens a new `Connect` with fresh hello, challenge and proof; it never transfers a session or authenticates a sibling stream. Established overlay traffic remains subject to the independent snapshot lease rules.

Errors terminate `Connect` with gRPC status codes under the existing failure/admission semantics (including resource-exhausted for exhausted admission); there is no typed rejection message because the documents do not fix a complete rejection payload/code table. Never put credentials, proofs or raw netmaps in status details. Exact hello range validation, multi-major selection and support windows remain PG-08; tunnel stability and deployment evidence remain SG-17/PG-07. This contract is specified behavior, not runtime evidence.

### Defined ENROLL payload and remaining bounds (ADR-032, ADR-054, ADR-061, ADR-067)

`EnrollRequest.proof` reuses `ProveMachineChallengeRequest` (operation ENROLL, requested network and empty node ID); `preauth_key` carries the opaque credential bytes outside the signature transcript; `node_public_key` is the 32-byte WireGuard public key; `disco_public_key` is the optional 32-byte P2 slot; `client_op_id` carries the stable opaque retry bytes (1?128 bytes in the ADR-061 P1-01 DDL). No tag, approval, rotation, private-key or session-token field is added. Tags remain forbidden in P1, not silently accepted by ignoring unrecognized fields. `EnrollResponse.self` reuses `SelfNode` for the committed node ID, network, assigned addresses, public key, active state and key validity; it returns no secret or session handle. The subsequent authenticated snapshot supplies netmap lease metadata separately.

Credential presentation/encoding and its exact byte cap, optional disco handling in P1, treatment of attempted tag extensions and other unknown fields, and remaining enrollment field validation stay PG-08/SG-03; the draft fields do not settle these gaps or authorize shipping an incomplete parser. Identical ADR-032 retry on a new stream still needs a fresh ENROLL challenge and returns the same committed non-secret identity/result only after tuple and current membership checks. ENROLL request/response field numbers are draft contract additions for review, not additional RPCs.

**Lifecycle wire numbers (ADR-068):** unspecified `0` is always rejected; pending `1`, active `2`, expired `3`, disabled `4`, removed `5` are permanent. P1 carries active peers only; other states serve P3.

## Logical contents

This is a semantic catalog, not protobuf field definitions.
ADR-030 selects the envelope semantics below; ADR-051 selects the proposed P1 field table in the next section and ADR-046 supplies message, peer and queue bounds. Unprovided identifier grammar, address and endpoint representations, and per-field string/collection maxima still require explicit validation details (PG-09 / SG-03).

| Content | Purpose | Constraint |
|---|---|---|
| View identity and protocol version | Associate updates with an authenticated recipient and supported contract | No confusion across recipients, networks, or incompatible versions |
| Synchronization metadata | Identify snapshot state and subsequent changes | Sequence numbers detect missing, duplicate, or stale deltas |
| Local identity and lifecycle state | Configure this node's membership | Match the authenticated node |
| Local addresses | Configure assigned IPv4 and IPv6 | Stable per node per network; allocated by controller IPAM |
| Node-key validity | Enforce expiry and re-authentication | Default lifetime is 180 days, an initial value |
| Permitted peer identities | Build the authorized peer view | No unrelated network or unauthorized peer catalog |
| Peer public keys | Configure WireGuard and authenticated discovery | Node and disco public keys only |
| Peer tunnel addresses | Configure narrow peer routes | Assigned addresses plus approved routed prefixes only |
| Endpoint candidates | Attempt permitted direct connectivity | Bounded local, reflexive, and relay information |
| Relay map | Discover approved relays | Support home-relay selection by measured latency |
| Compiled inbound filter | Enforce policy on each received packet | Default deny; bound to the view being applied |
| DNS configuration | Resolve internal names and split DNS | Respect authorized name visibility |
| Approved route state | Configure subnet and exit routing in P4 | Advertisements alone confer no authority |

Relay credentials are sensitive even when node public keys are public.
Whether tokens travel in a netmap or a separate authorized response is PG-11.
Pre-auth keys, passwords, sessions, and API tokens are not netmap fields.
Do not expose a raw netmap in ordinary diagnostic output.

## Visibility and policy

A node receives only peers with which policy permits communication.
Compile the per-network policy into the recipient's view and inbound filter.
Receiving agents enforce that filter on every packet.
WireGuard peer configuration separately enforces source-address ownership.
An allowed source cannot impersonate another node by supplying its tunnel address.

ADR-029 settles SG-14 with a minimal reciprocal view: for an A-to-B permission, both endpoints learn only the other's identity, node public key and tunnel addresses.
B gains no reverse-initiation permission, and unrelated nodes remain invisible.
Return-traffic semantics (SG-13) and the P3 test matrix (SG-14) remain open.
See [network ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md).
DNS, candidates, and routes must follow the same visibility boundary.
See [DNS architecture](../ARCHITECTURE/08-DNS.md).

## Snapshots and deltas

ADR-030 selects a versioned protobuf envelope bound to the network and authenticated recipient, with a history epoch, unsigned 64-bit per-view sequence and base sequence for deltas. ADR-051 adopts the typed family refined by PG-09a in the [decision pack](../../.codex-runs/R8/U42-decision.md).

The following proposed field table is **to be written to `proto/` in P1-08 and reviewed with `buf breaking`** (ADR-051). It is not an implemented schema. Additions must remain compatible within `zedhub.control.v1`.

| Message | Proposed fields (`number: type name`) | P1 semantics |
|---|---|---|
| `NetmapEnvelope` | `1: uint32 protocol_major`, `2: uint32 protocol_minor`, `3: string network_id`, `4: string recipient_node_id`, `5: uint64 history_epoch`, `6: uint64 seq`, `7: uint64 base_seq`, `8: uint64 policy_revision`, `9: int64 generated_unix_ns` | Authenticated session supplies expected network and recipient; reject mismatches. `history_epoch` comes from a durable controller counter incremented once per `serve` start (never `0`, never decreases or repeats, independent of wall clock; ADR-114, planned wiring). Generation time is diagnostic only, never ordering or lease authority. |
| `NetmapEnvelope.payload` | `10: NetmapSnapshot snapshot`, `11: NetmapDelta delta` | Oneof payload; require a snapshot or delta. |
| `NetmapEnvelope` lease metadata | `12: int64 lease_issued_unix_s`, `13: int64 lease_expires_unix_s` | Populated only on full snapshots; deltas cannot extend the lease (ADR-045 / ADR-051). |
| `NetmapSnapshot` | `1: SelfNode self`, `2: repeated PeerView peers`, `3: repeated InboundEchoGrant inbound_grants` | Replaces the complete view, including the entire grant set. |
| `NetmapDelta` | `1: SelfNode self_update`, `2: repeated PeerView upsert_peers`, `3: repeated string remove_peer_ids`, `4: InboundFilterUpdate filter_update` | Absent self/filter update means unchanged; peer upserts and removals are explicit. |
| `SelfNode` | `1: string node_id`, `2: string network_id`, `3: NodeLifecycleState lifecycle_state`, `4: bytes node_public_key`, `5: repeated string addresses`, `6: int64 node_key_expires_unix_s` | WireGuard public key is exactly 32 bytes; expiry is controller-issued UTC `not_after`. |
| `PeerView` | `1: string node_id`, `2: bytes node_public_key`, `3: repeated string allowed_ips`, `4: repeated string endpoints`, `5: NodeLifecycleState lifecycle_state`, `6: int64 node_key_expires_unix_s`, `7: bool may_initiate_echo` | Field 7 is an ADR-055 amendment of the ADR-051 table; it is written to `proto/` in P1-08 and reviewed with `buf breaking`. Public key is exactly 32 bytes; P1 AllowedIPs contain assigned host addresses only; endpoints are bounded reachable endpoint values. |
| `InboundEchoGrant` | `1: string grant_id`, `2: string source_node_id`, `3: repeated string source_ips` | Typed P1 inbound grant; confers no reverse-initiation permission. |
| `InboundFilterUpdate` | `1: bool replace_all`, `2: repeated InboundEchoGrant grants` | `replace_all` must be true in P1; a present update replaces the complete grant set, including replacement with an empty set. |

Under ADR-051, a snapshot has `base_seq = 0` and `seq >= 1`. A delta has the installed history epoch, `base_seq` equal to the installed sequence, and `seq = base_seq + 1`. An exact duplicate `(history_epoch, seq)` with an identical canonical envelope digest is a no-op. A conflicting duplicate, stale sequence, gap, wrong base or epoch mismatch closes the stream and requests a fresh snapshot; never apply it speculatively. Under ADR-114 (planned controller migration and `serve` wiring; on `main`, `admin.go` passes `HistoryEpoch: 0` triggering random fallback), the controller increments a durable `history_epoch` counter in one transaction every time `serve` starts and uses that non-zero value for every netmap until the next start, independent of clock skew, while the agent continues refusing snapshots from a lower `history_epoch` (`AB-10`). ADR-088 fixes the canonical binary SHA-256 `EnvelopeDigest` (all fields including endpoints) and `AuthorizationDigest` (identity, keys, addresses, grants, `may_initiate_echo`, and node-key expiry, excluding endpoints and lease timestamps), whose exact byte tables and golden vectors live in `MEMORY/specs/P1-08-netmap-delivery.md`. No private keys or credentials appear in these messages.

A snapshot describes a complete authorized view at a defined state.
A delta describes changes relative to an identified preceding state.
Deltas need explicit additions, replacements, and removals.
Absence from a delta does not mean removal from the complete view.
Removal semantics cover peer keys, candidates, routes, DNS, and filters together.

| Event | Required safety behavior | Contract status |
|---|---|---|
| Initial subscription | Establish a complete validated snapshot before granting connectivity | Full snapshot, ADR-030 / ADR-051 field table |
| Normal update | Accept only consecutive deltas against the installed base | Epoch, 64-bit per-view sequence and delta base sequence, ADR-030 |
| Duplicate update | Do not duplicate effects or restore removed authority | Exact duplicate is a no-op; conflicting identity reuse triggers resubscribe, ADR-030 / accepted PG-09 option A |
| Missing, reordered or wrong-base update | Do not apply speculatively; resubscribe for a fresh snapshot | ADR-030 |
| Controller restart | Distinguish stream histories with a durable, strictly increasing non-zero `history_epoch` incremented on every `serve` start; refuse lower epochs | ADR-030, ADR-114 (planned migration/wiring); recovery details remain SG-16 |
| Reconnect | Obtain a fresh complete snapshot; no resumable replay in P1 | ADR-030 |
| Slow consumer | Bound queued work and recover explicitly | ADR-046 queue limits; overflow closes the stream; reconnect obtains a fresh snapshot |

ADR-030 selects snapshots plus deltas rather than resumable replay in P1.
Sequence numbers describe per-view ordering; timestamps alone are insufficient.
Under the accepted PG-09 option A (ADR-030), sequence exhaustion starts a fresh authenticated history rather than wrapping in place.
ADR-051 supplies the proposed field table above; ADR-046 supplies the initial numeric and queue bounds below.

## Applying a view

Validate recipient, version, lifecycle, addresses, public keys, routes, and bounds before applying.
An invalid update cannot widen access.
Policy, WireGuard peer state, routing, and DNS must converge to one coherent view.
Application failure cannot leave a new path enabled with an outdated permissive filter.
ADR-029 selects the SG-16 deny barrier: validate the complete candidate view, close the overlay packet gate, clear flows no longer allowed, install filter/peer/route state, verify installation, then reopen.
A failed install keeps the gate closed; rollback is a new higher revision, never a replayed old view.
ADR-051 requires `uint64 policy_revision` on every envelope, drawn from a durable per-network counter. The counter never decreases or reuses a value and increments on any committed change that can affect a compiled view; multiple envelopes may carry the same committed revision. A delta must be at or above the installed revision; a snapshot may establish a higher revision after an epoch change. Reject revision regression across histories as well. The same revision with different effective policy is an integrity error: resynchronize and keep the gate closed. Delivery sequence and policy revision serve distinct purposes; timestamps replace neither. These checks bind the ADR-029 deny barrier to committed policy, including across history changes. Restart recovery details remain SG-16; the enforcement hook is specified by ADR-042, with rule layout and unavailable-nftables behavior still open under PG-14.

WireGuard AllowedIPs are exactly the peer's assigned addresses plus admin-approved routes.
An exit route requires Phase 4 approval and policy checks.
Broad prefixes cannot be a shortcut for unknown peer addressing.
See [addressing and routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md).

## Disconnection and expiry

Controller restart must not drop established tunnels solely because the stream disconnected.
Agents continue using the last valid netmap subject to enforced validity.
This does not promise delivery of revocation during a partition.
ADR-045 and ADR-051 grant at most 24 h (`initial value`) of offline use from the last authenticated full snapshot, further bounded by node-key expiry. Full snapshots carry `lease_issued_unix_s` and `lease_expires_unix_s`; expiry is no later than issue plus 24 h (`initial value`) and controller-issued node-key `not_after` minus 5 min (`initial value`). Deltas cannot renew or extend the lease. When the lease ends, the agent closes the overlay gate.

Within one process lifetime, the agent measures validity with monotonic time (ADR-045). In P1, **every daemon restart closes the packet gate, clears live request state, and requires a fresh authenticated full snapshot before reopening traffic** (ADR-057). The persisted record supplies only a revision floor and diagnostics; it never reopens traffic from disk. A controller outage therefore keeps the gate closed after restart. A fast wall clock may expire authority early but cannot extend it. Revocation-convergence evidence remains open under SG-01; the lease is a validity bound, not evidence of revocation delivery during an outage.
See [failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md).

## Persistence and audit

Membership, public keys, policy, and approved routes derive from committed state.
ADR-030 requires the transactional outbox record, state change and required admin audit event in the same transaction; publication is driven from that outbox.
Uncommitted or rolled-back changes cannot become authoritative stream updates.
ADR-051 assigns every committed outbox event a monotonic commit position. Under the recipient's per-view sequencer, subscribe takes one consistent committed database snapshot and captures its high-water position. Before releasing the cutover, initialize history and sequence and queue every later relevant commit exactly once as consecutive deltas. Commits covered by the snapshot are reflected in it; later commits cannot be lost between snapshot construction and subscription. The dispatcher re-reads committed state only, never transaction-local payload. Physical outbox tables, indexes and isolation details remain PG-12.
Under ADR-114 (planned migration and `serve` wiring), `history_epoch` is stored in a durable controller counter incremented in one transaction at every `serve` start (`>= 1`, never decreases or repeats, independent of system clock). **Backup/restore note (ADR-114, ADR-123):** restoring an older database backup can lower this counter; because agents refuse snapshots from a lower `history_epoch` than they already installed (`AB-10`), restore must raise the counter above any value the lost database could have issued (a single startup increment is not sufficient if the lost controller restarted more times after the snapshot), revoke all admin sessions and API tokens, reject pre-restore netmaps, and reconcile post-snapshot revocations from the external admin audit record.

For restart diagnostics and revision-floor use, ADR-051/ADR-057/ADR-058 require a protected, versioned record containing the authenticated source snapshot, materialized effective view, lease and identity metadata, `history_epoch`, `seq`, `policy_revision`, and last observed clocks. It is HMAC-SHA-256 protected with a separate random 32-byte node-local key and written atomically; it is never restart authority in P1. A corrupt, tampered, foreign, or future-version record is rejected and the agent waits for a fresh snapshot.

The v1 record is one uncompressed binary sequence with no padding, terminator, optional fields, or trailing bytes. Integers are unsigned big-endian unless specified; signed integers use two's complement. The complete layout is:

| Field | Bytes / encoding |
|---|---|
| `magic` | 8 bytes, hex `5a 48 4e 4d 41 50 00 00` (`ZHNMAP` plus two zero bytes) |
| `format_version` | `uint16`, value `1` |
| `state` | `uint8`: `0` invalid/reserved; `1` `IN_USE`; `2` `READY`; `3` `BLOCKED`; other values invalid |
| `reserved` | `uint8`, value `0` |
| `record_len` | `uint32`, total bytes including the MAC; must equal file size |
| `boot_id` | 16 bytes, Linux boot UUID in textual hex order with hyphens removed |
| `machine_public_key` | 32 bytes, local Ed25519 public identity |
| `snapshot_received_boottime_ns` | `uint64` |
| `deadline_boottime_ns` | `uint64`, conservative and never increased |
| `last_observed_boottime_ns` | `uint64` |
| `last_observed_wall_unix_ns` | `int64`, highest retained wall-clock observation |
| `latest_history_epoch` | `uint64` |
| `latest_seq` | `uint64` |
| `latest_policy_revision` | `uint64` |
| `controller_origin_len` | `uint16`, UTF-8 length 1..2048 bytes (`initial value`) |
| `controller_origin` | Normalized configured HTTPS origin; no userinfo, path, query, or fragment |
| `source_snapshot_len` | `uint32`, 1..1,048,576 bytes (`initial value`) |
| `source_snapshot` | Exact serialized authenticated `NetmapEnvelope` snapshot bytes, without gRPC framing |
| `effective_view_len` | `uint32`, 1..1,048,576 bytes (`initial value`) |
| `effective_view` | Serialized complete validated `NetmapSnapshot` after accepted deltas |
| `tag` | 32-byte HMAC-SHA-256 |

Fixed bytes, including all length prefixes and the tag, total 162; therefore `record_len = 162 + controller_origin_len + source_snapshot_len + effective_view_len`, with a maximum of 2,099,362 bytes (`initial value`). The MAC input is ASCII `zedhub.agent/netmap-cache/v1`, one zero byte, and every preceding record byte starting at `magic`. Verify it in constant time before protobuf decoding. The source snapshot remains unchanged; the effective view records accepted deltas. No pre-auth key, session, proof, private key, relay credential, packet, or echo-request state is cached.

Writes create a random `.netmap-cache-<128-bit-random-hex>.tmp` with exclusive no-follow creation and mode `0600` in the protected directory, write and sync fully, atomically rename over `netmap.cache`, then sync the directory. Any failure means persistence failed; no older cache is promoted. Initial key creation uses the same sequence without overwriting an existing key. The separate random 32-byte key is root-owned, never transmitted or logged, and is neither the machine nor WireGuard key (ADR-058).
Storage requirements are in [the data model](../DATABASE/00-DATA-MODEL.md).
Transient path probes and subscriptions are not automatically administrative state changes.

## Bounds and verification

Every snapshot and delta parser has a size limit and fuzz tests.
Bound peer counts, candidates, routes, DNS records, and pending updates.
ADR-046 sets the following Q-02 small-deployment budgets. Every numeric budget in this table is an **initial value**, not a measured capacity result; enforce bounds before unbounded allocation or enqueue.

| Bound | Initial value | Required behavior |
|---|---|---|
| Serialized control message | 1 MiB maximum | Bound snapshot and envelope parsing. |
| Peers per recipient view | 49 maximum | Reject views beyond the small-deployment envelope. |
| Serialized delta | 256 KiB maximum | Oversize means resubscribe for a snapshot. |
| Pending delta queue per subscriber | 8 entries or 512 KiB, whichever comes first | Close the slow stream on overflow; reconnect obtains a fresh snapshot. |
| Subscriptions | 1 per authenticated node | Enforce admission bound. |
| Total controller streams | 250 maximum | Enforce global admission bound. |
| Unary RPC deadline | 10 s | Retained ADR-046 bound for separately specified unary surfaces; Connect has no unary messages (ADR-067). |
| Authentication handshake | 15 s total | From Connect stream start to accepted proof, including required ENROLL commit (ADR-067). |
| Stream write deadline | 5 s per send | Bound stalled publication. |
| Client reconnect backoff | 1 s initial, 60 s maximum, full jitter | Bound reconnect behavior. |

Per `ADR-090` (`initial values`), P1 strict content bounds additionally enforce: each node has `1` IPv4 `/32` and `1` IPv6 `/128` (`<= 2` addresses, max `64` bytes/CIDR), at most `1` numeric UDP endpoint per peer (max `64` bytes, port `1..65535`, no zone ID), at most `49` unique peers/upserts/removals and `49` unique inbound grants (`grant_id` `1..64` bytes), canonical `36`-byte lowercase UUIDs (`ADR-062`), and rejection of unknown or repeated fields. Per `ADR-091`, P1 node endpoints are set solely by the host administrator and disclosed only under existing grants.

SG-03 still leaves P2 candidate, probe and relay budgets open.
Measure fan-out latency against [performance targets and method](../PERFORMANCE/00-TARGETS-AND-METHOD.md).
No capacity or latency value here is a measured result.

| Evidence | Phase | Abuse cases |
|---|---|---|
| Source-address ownership and narrow AllowedIPs | P1 | AB-03 |
| Malformed snapshots, large collections, and fuzz corpus | P1 | AB-04 |
| Slow subscribers, reconnect storms, resynchronization | P1 | AB-05 |
| Compile/apply agreement and failed-transition denial | P3 | AB-11 |
| No peer, DNS, route, or candidate disclosure outside policy | P3 | AB-12 |
| Expiry, re-authentication, and stale cached state | P3 | AB-13 |
| Network isolation across subscriptions | P3 | AB-15 |
| Rogue controller-issued peer and optional network lock | P5 | AB-24 |

The [abuse catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) defines these scenarios.

### Single-stream abuse acceptance cases (ADR-067)

These are required runtime tests to implement with the P1-06/07/08 handlers; no executable runtime test or passing evidence is asserted here.

- `TestAB10_ControlStream_PreProofOrdering`: on fresh streams inject a netmap request, enrollment/proof before challenge, challenge before hello, empty/unknown-only wrapper and repeated challenge; assert stream closure, no snapshot, no authority, no enrollment transaction.
- `TestAB10_ControlStream_SecondHello`: send hello twice before proof and again after authentication; each second hello closes its stream and cannot renegotiate version or reset its deadline.
- `TestAB02_ControlStream_ForeignAttempt`: open two streams on one HTTP/2 connection and two on different connections; submit a correctly signed A-attempt proof on B (including ENROLL); reject B without granting authority, leaking a netmap or redeeming a key. Also replay a consumed attempt after reconnect; require a fresh challenge.
- `TestAB10_ControlStream_HandshakeDeadline`: advance a controlled clock across 15 s from stream start while delaying hello/challenge/proof/ENROLL commit; assert closure at the boundary, no deadline reset and no late authority, even with an unexpired 60 s attempt TTL (initial values).
- `TestAB01_ControlStream_EnrollCommitGate`: invalid ENROLL proof never redeems a credential; transaction rollback yields no enroll result, authority or snapshot; an ambiguous committed response retries only with fresh stream/hello/challenge and the identical ADR-032 tuple.
- `TestAB13_ControlStream_AuthorityEnds`: close/cancel the stream, disable/remove its node or restart the controller; reject copied attempt/session metadata on siblings/new streams, and require fresh authentication and a full snapshot before new authority.
- `TestAB04_ControlStream_WrapperBounds`: fuzz both outer oneof wrappers and nested messages; bound the complete serialized wrapper at 1 MiB and enforce ADR-046 send/queue limits (initial values), rejecting oversized, truncated and unknown-only inputs without unbounded allocation or disclosure.

## Gap handoff

ADR-030, ADR-051, ADR-055, ADR-057 and ADR-058 settle the typed wire contract, `may_initiate_echo`, policy revision/sequencer cutover, HMAC-protected persisted record, atomic write, and P1 restart behavior; ADR-114 settles the durable controller `history_epoch` counter (planned migration/wiring and restore-from-backup requirement). SG-01 revocation-convergence evidence remains open.
ADR-029 and ADR-051 settle the SG-16 deny-barrier and wire-revision direction; ADR-057 requires the gate to stay closed after every restart until a fresh authenticated full snapshot arrives.
ADR-029 settles the SG-14 minimal reciprocal view; return-traffic semantics (SG-13) and the P3 test matrix remain open.
ADR-045 settles SG-01 outage, expiry and clock direction; revocation-convergence evidence remains open. ADR-046 settles the listed SG-03 bounds; CPU budgets for unauthenticated work and P2 candidate, probe and relay budgets remain open. ADR-042 settles the PG-14 enforcement hook; exact rule layout and unavailable-nftables fail-closed behavior remain open.
These remaining items stay open in the [backlog](../../TASKS/BACKLOG.md).
