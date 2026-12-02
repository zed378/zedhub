# 01 — Netmap

**Status:** Specified — ADR-029, ADR-030, ADR-045, ADR-046, ADR-051, ADR-057 and ADR-058 contracts accepted; SG-01 revocation-convergence evidence remains open; baseline 2026-12-02.

This document defines the controller's per-node network view and the safety requirements for snapshots, deltas, sequence numbers, and local application. A netmap supplies the public information and inbound policy an agent needs to configure WireGuard and discover permitted peers. ADR-030 selects snapshot-plus-delta synchronization; ADR-051 settles the typed P1 wire contract, policy revision, outbox cutover and lease metadata, with ADR-046 bounds.

## Ownership and distribution

The controller compiles a distinct view for each enrolled node.
The agent receives it through [the control protocol](00-CONTROL-PROTOCOL.md).
The controller is trusted for membership until the optional network lock in ADR-019.
A netmap is not independent proof that the controller is uncompromised.
See [the decision register](../../MEMORY/DECISIONS.md).

Network and node identifiers in all netmap messages use the lowercase hyphenated RFC 9562 UUID text form of exactly 36 characters; reject any other form without normalization (ADR-062). This applies to `network_id` and recipient, self, peer, inbound-grant source, and peer-removal node IDs. The baseline admits one network per node under ADR-010.
Multi-network membership remains Q-06 in [the backlog](../../TASKS/BACKLOG.md).
A stream cannot select an arbitrary network merely by providing its identifier.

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
| `NetmapEnvelope` | `1: uint32 protocol_major`, `2: uint32 protocol_minor`, `3: string network_id`, `4: string recipient_node_id`, `5: uint64 history_epoch`, `6: uint64 seq`, `7: uint64 base_seq`, `8: uint64 policy_revision`, `9: int64 generated_unix_ns` | Authenticated session supplies expected network and recipient; reject mismatches. Generation time is diagnostic only, never ordering or lease authority. |
| `NetmapEnvelope.payload` | `10: NetmapSnapshot snapshot`, `11: NetmapDelta delta` | Oneof payload; require a snapshot or delta. |
| `NetmapEnvelope` lease metadata | `12: int64 lease_issued_unix_s`, `13: int64 lease_expires_unix_s` | Populated only on full snapshots; deltas cannot extend the lease (ADR-045 / ADR-051). |
| `NetmapSnapshot` | `1: SelfNode self`, `2: repeated PeerView peers`, `3: repeated InboundEchoGrant inbound_grants` | Replaces the complete view, including the entire grant set. |
| `NetmapDelta` | `1: SelfNode self_update`, `2: repeated PeerView upsert_peers`, `3: repeated string remove_peer_ids`, `4: InboundFilterUpdate filter_update` | Absent self/filter update means unchanged; peer upserts and removals are explicit. |
| `SelfNode` | `1: string node_id`, `2: string network_id`, `3: NodeLifecycleState lifecycle_state`, `4: bytes node_public_key`, `5: repeated string addresses`, `6: int64 node_key_expires_unix_s` | WireGuard public key is exactly 32 bytes; expiry is controller-issued UTC `not_after`. |
| `PeerView` | `1: string node_id`, `2: bytes node_public_key`, `3: repeated string allowed_ips`, `4: repeated string endpoints`, `5: NodeLifecycleState lifecycle_state`, `6: int64 node_key_expires_unix_s`, `7: bool may_initiate_echo` | Field 7 is an ADR-055 amendment of the ADR-051 table; it is written to `proto/` in P1-08 and reviewed with `buf breaking`. Public key is exactly 32 bytes; P1 AllowedIPs contain assigned host addresses only; endpoints are bounded reachable endpoint values. |
| `InboundEchoGrant` | `1: string grant_id`, `2: string source_node_id`, `3: repeated string source_ips` | Typed P1 inbound grant; confers no reverse-initiation permission. |
| `InboundFilterUpdate` | `1: bool replace_all`, `2: repeated InboundEchoGrant grants` | `replace_all` must be true in P1; a present update replaces the complete grant set, including replacement with an empty set. |

Under ADR-051, a snapshot has `base_seq = 0` and `seq >= 1`. A delta has the installed history epoch, `base_seq` equal to the installed sequence, and `seq = base_seq + 1`. An exact duplicate `(history_epoch, seq)` with an identical canonical digest is a no-op. A conflicting duplicate, stale sequence, gap, wrong base or epoch mismatch closes the stream and requests a fresh snapshot; never apply it speculatively. Canonical digest encoding remains a validation detail for P1-08 review (PG-09). No private keys or credentials appear in these messages.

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
| Controller restart | Distinguish stream histories with a history epoch | ADR-030; recovery details remain SG-16 |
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
| Unary RPC deadline | 10 s | Bound blocking calls. |
| Authentication handshake | 15 s total | Bound authentication before subscribing. |
| Stream write deadline | 5 s per send | Bound stalled publication. |
| Client reconnect backoff | 1 s initial, 60 s maximum, full jitter | Bound reconnect behavior. |

SG-03 still leaves CPU budgets for unauthenticated work and P2 candidate, probe and relay budgets open. Unprovided per-field string and collection maxima and identifier/address/endpoint validation details remain explicit P1-08 review items (PG-09 / SG-03); the serialized-size bound does not supply those values.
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

## Gap handoff

ADR-030, ADR-051, ADR-055, ADR-057 and ADR-058 settle the typed wire contract, `may_initiate_echo`, policy revision/sequencer cutover, HMAC-protected persisted record, atomic write, and P1 restart behavior. The `PeerView` field table still needs P1-08 schema writing and `buf breaking` review. SG-01 revocation-convergence evidence remains open.
ADR-029 and ADR-051 settle the SG-16 deny-barrier and wire-revision direction; ADR-057 requires the gate to stay closed after every restart until a fresh authenticated full snapshot arrives.
ADR-029 settles the SG-14 minimal reciprocal view; return-traffic semantics (SG-13) and the P3 test matrix remain open.
ADR-045 settles SG-01 outage, expiry and clock direction; revocation-convergence evidence remains open. ADR-046 settles the listed SG-03 bounds; CPU budgets for unauthenticated work and P2 candidate, probe and relay budgets remain open. ADR-042 settles the PG-14 enforcement hook; exact rule layout and unavailable-nftables fail-closed behavior remain open.
These remaining items stay open in the [backlog](../../TASKS/BACKLOG.md).
