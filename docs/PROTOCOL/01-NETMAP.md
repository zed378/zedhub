# 01 — Netmap

**Status:** Specified — ADR-029, ADR-030, ADR-045, ADR-046, ADR-051, ADR-057, ADR-058, ADR-067, ADR-068, ADR-070, ADR-088, ADR-090, ADR-091, and ADR-114 contracts accepted; SG-01 revocation-convergence evidence remains open; baseline 2026-12-02 (updated 2026-12-06).

This document defines the controller's per-node network view and the safety requirements for snapshots, deltas, sequence numbers, and local application. A netmap supplies the public information and inbound policy an agent needs to configure WireGuard and discover permitted peers. ADR-030 selects snapshot-plus-delta synchronization. ADR-051 settles the typed P1 wire contract, policy revision, outbox cutover and lease metadata, with ADR-046 bounds. Controller startup reserves a durable epoch base before opening the listener (ADR-114).

## Ownership and distribution

The controller compiles a distinct view for each enrolled node.
The agent receives it through [the control protocol](00-CONTROL-PROTOCOL.md).
The controller is trusted for membership until the optional network lock (direction approved in ADR-138; detailed design specified in Phase 5; ADR-019 remains Proposed until accepted).
A netmap is not independent proof that the controller is uncompromised.
See [the decision register](../../MEMORY/DECISIONS.md).

Network and node identifiers in all netmap messages use the lowercase hyphenated RFC 9562 UUID text form of exactly 36 characters; reject any other form without normalization (ADR-062). This applies to `network_id` and recipient, self, peer, inbound-grant source, and peer-removal node IDs. The baseline admits one network per node under ADR-010.
Multi-network membership is outside 1.0 (Q-06 in [the backlog](../../TASKS/BACKLOG.md)).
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

Measure the ADR-046 **15 s authentication deadline (`initial value`) from stream start to accepted proof**. Hello, challenge, proof verification and any required enrollment commit must complete within that budget. Receiving another message never resets it. The separate `< 60 s` attempt TTL does not extend the handshake. The `10 s` unary limit applies only to separately specified unary surfaces. Apply the `1 MiB` serialized limit to the complete outer wrapper. Netmap delta and queue accounting include wrapper overhead conservatively. Retain the `5 s` send deadline, stream/queue caps and full-jitter reconnect backoff from `1 s` initial to `60 s` maximum (all `initial values`).

Transport failure, cancellation, client stream closure, handshake deadline, malformed/out-of-order/failed proof, failed enrollment, membership disable/remove, queue overflow or send timeout closes the affected stream and ends its authority. A normal authenticated stream remains open for netmap delivery. Snapshot resynchronization/rotation closes the old stream and opens a new `Connect` with fresh hello, challenge and proof; it never transfers a session or authenticates a sibling stream. Established overlay traffic remains subject to the independent snapshot lease rules.

Errors terminate `Connect` with gRPC status codes, including resource-exhausted for exhausted admission. There is no typed rejection message. Never put credentials, proofs or raw netmaps in status details. ADR-083 fixes P1 hello validation and support at 1.0 only. Multi-major selection remains PG-08. ADR-147 retains the P1-14 operator tunnel run and defers SG-17 to Phase 5.

### Defined ENROLL payload and remaining bounds (ADR-032, ADR-054, ADR-061, ADR-067)

`EnrollRequest.proof` reuses `ProveMachineChallengeRequest` (operation ENROLL, requested network and empty node ID). `preauth_key` carries the opaque credential bytes outside the signature transcript. `node_public_key` is the 32-byte WireGuard public key. `disco_public_key` is the optional 32-byte P2 slot. `client_op_id` carries the stable opaque retry bytes (1 to 128 bytes in the ADR-061 P1-01 DDL). No tag, approval, rotation, private-key or session-token field is added. The P1 parser rejects unknown fields, including tag extensions. `EnrollResponse.self` reuses `SelfNode` for the committed node ID, network, assigned addresses, public key, active state and key validity. It returns no secret or session handle. The subsequent authenticated snapshot supplies netmap lease metadata separately.

ADR-072 fixes the credential encoding and 128-byte cap. Identical ADR-032 retry on a new stream still needs a fresh ENROLL challenge and returns the same committed non-secret identity/result only after tuple and current membership checks. `EnrollRequest` and `EnrollResponse` are payloads on `Connect`.

**Lifecycle wire numbers (ADR-068):** unspecified `0` is always rejected; pending `1`, active `2`, expired `3`, disabled `4`, removed `5` are permanent. P1 carries active peers only; other states serve P3.

## Logical contents

This is a semantic catalog, not protobuf field definitions.
ADR-030 selects the envelope semantics below. ADR-051 defines the P1 field table. ADR-046, ADR-062 and ADR-090 specify bounds, identifiers, addresses and endpoints. Disco keys, candidate exchange, relays, DNS and approved routes are planned for later phases.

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

ADR-029 settles SG-14 with a minimal reciprocal view. For an A-to-B permission, both endpoints learn the other's identity, node public key and tunnel addresses. The view also carries key expiry, lifecycle state, echo permission and any configured endpoint (ADR-051, ADR-055, ADR-091).
B gains no reverse-initiation permission, and unrelated nodes remain invisible.
P1 permits echo replies only for matching live requests (ADR-043, ADR-056). Protocol 1.2 carries the complete policy of a node (below).
See [network ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md).
DNS, candidates, and routes must follow the same visibility boundary.
See [DNS architecture](../ARCHITECTURE/08-DNS.md).

## Snapshots and deltas

ADR-030 selects a versioned protobuf envelope bound to the network and authenticated recipient, with a history epoch, unsigned 64-bit per-view sequence and base sequence for deltas. [ADR-051](../../MEMORY/DECISIONS.md#adr-051--p1-netmap-wire-contract-typed-messages-network-policy-revision-per-view-sequencer-explicit-lease) adopts the typed message family.

The following fields are defined in the [P1 protobuf schema](../../proto/zedhub/control/v1/control.proto). Additions must remain compatible within `zedhub.control.v1` and pass `buf breaking`.

| Message | Fields (`number: type name`) | P1 semantics |
|---|---|---|
| `NetmapEnvelope` | `1: uint32 protocol_major`, `2: uint32 protocol_minor`, `3: string network_id`, `4: string recipient_node_id`, `5: uint64 history_epoch`, `6: uint64 seq`, `7: uint64 base_seq`, `8: uint64 policy_revision`, `9: int64 generated_unix_ns` | Authenticated session supplies expected network and recipient. Reject mismatches. `history_epoch` derives from a durable controller counter incremented once per `serve` start. Generation time is diagnostic only, never ordering or lease authority. |
| `NetmapEnvelope.payload` | `10: NetmapSnapshot snapshot`, `11: NetmapDelta delta` | Oneof payload; require a snapshot or delta. |
| `NetmapEnvelope` lease metadata | `12: int64 lease_issued_unix_s`, `13: int64 lease_expires_unix_s` | Populated only on full snapshots; deltas cannot extend the lease (ADR-045 / ADR-051). |
| `NetmapSnapshot` | `1: SelfNode self`, `2: repeated PeerView peers`, `3: repeated InboundEchoGrant inbound_grants` | Replaces the complete view, including the entire grant set. |
| `NetmapDelta` | `1: SelfNode self_update`, `2: repeated PeerView upsert_peers`, `3: repeated string remove_peer_ids`, `4: InboundFilterUpdate filter_update` | Absent self/filter update means unchanged; peer upserts and removals are explicit. |
| `SelfNode` | `1: string node_id`, `2: string network_id`, `3: NodeLifecycleState lifecycle_state`, `4: bytes node_public_key`, `5: repeated string addresses`, `6: int64 node_key_expires_unix_s` | WireGuard public key is exactly 32 bytes; expiry is controller-issued UTC `not_after`. |
| `PeerView` | `1: string node_id`, `2: bytes node_public_key`, `3: repeated string allowed_ips`, `4: repeated string endpoints`, `5: NodeLifecycleState lifecycle_state`, `6: int64 node_key_expires_unix_s`, `7: bool may_initiate_echo` | Field 7 is an ADR-055 amendment of the ADR-051 table. Public key is exactly 32 bytes. P1 AllowedIPs contain assigned host addresses only. Each peer has at most one admin-configured numeric UDP endpoint (ADR-090, ADR-091). |
| `InboundEchoGrant` | `1: string grant_id`, `2: string source_node_id`, `3: repeated string source_ips` | Typed P1 inbound grant; confers no reverse-initiation permission. |
| `InboundFilterUpdate` | `1: bool replace_all`, `2: repeated InboundEchoGrant grants` | `replace_all` must be true in P1; a present update replaces the complete grant set, including replacement with an empty set. |

Under ADR-051, a snapshot has `base_seq = 0` and `seq >= 1`. A delta has the installed history epoch, `base_seq` equal to the installed sequence, and `seq = base_seq + 1`. An exact duplicate `(history_epoch, seq)` with an identical canonical envelope digest is a no-op. A conflicting duplicate, stale sequence, gap, wrong base or epoch mismatch closes the stream and requests a fresh snapshot. Each subscription gets its own epoch: the durable startup counter in the high 32 bits and a subscription counter in the low 32 bits (ADR-114, round 31 refinement). The agent refuses snapshots from a lower `history_epoch` (`AB-10`). ADR-088 fixes the canonical binary SHA-256 `EnvelopeDigest` (all fields including endpoints) and `AuthorizationDigest` (identity, keys, addresses, grants, `may_initiate_echo`, and node-key expiry, excluding endpoints and lease timestamps), whose exact byte tables and golden vectors live in `MEMORY/specs/P1-08-netmap-delivery.md`. No private keys or credentials appear in these messages.

### Policy filter (protocol 1.2)

ADR-202 adds the compiled ACL policy to snapshots and deltas. The controller sends it on 1.2 only. Agents offer 1.2 since P3-07.

| Message | Fields (`number: type name`) | Semantics |
|---|---|---|
| `NetmapSnapshot` | `5: PolicyFilter policy_filter` | Absent while echo grants decide. Present, it alone decides about packets, also when it is empty; `inbound_grants` is then empty. |
| `NetmapDelta` | `6: PolicyFilter policy_filter_update` | Absent means unchanged. Present replaces the whole filter. |
| `PolicyFilter` | `1: repeated PolicyRule inbound_rules`, `2: repeated PolicyRule outbound_rules` | Inbound: the peer may connect to the recipient. Outbound: the recipient may connect to the peer. |
| `PolicyRule` | `1: string peer_node_id`, `2: AddressFamily family`, `3: RuleProtocol protocol`, `4: repeated PortRange destination_ports` | At most one rule for each peer, family and protocol, sorted in this order. The peer is part of the view. |
| `PortRange` | `1: uint32 from_port`, `2: uint32 to_port` | Both ends included. Ranges are ascending and neither overlap nor touch. A rule for echo has none, every other rule has at least one. |

- A filter has at most 256 rules in each direction, and a rule at most 64 port ranges (`initial value`). A policy that needs more for some node is refused on submission. If a policy grows beyond this later because nodes join, the affected node gets an empty view and the policy status shows a warning.
- An agent on 1.0 or 1.1 can only be told about ping in both address families. If its view contains any other permission, it gets an empty view at the new policy revision, never a part of its rules.
- `AuthorizationDigest` uses the domain `authorization-digest/v2` and `EnvelopeDigest` the domain `envelope-digest/v5` exactly when a filter is present. All other digests stay as they are. The byte tables are in the [P3-06 specification](../../MEMORY/specs/P3-06-policy-compilation-and-peer-view.md).
- When a node subscribes on 1.2 after an older version, or the other way, and a policy is in force, the controller first raises `policy_revision` (ADR-203). An agent therefore never sees two contents under one revision.
- One change of the policy is one delta with the whole new filter and the peers it adds and removes.

### Internal DNS (protocol 1.4)

ADR-209 adds node names and network DNS configuration to snapshots and deltas on protocol `1.4` only (`controlproto.DNSMinor = 4`, verified on the lab VM). Streams on `1.0` to `1.3` carry no DNS fields.

| Message | Fields (`number: type name`) | Semantics |
|---|---|---|
| `NetmapSnapshot` | `6: DnsConfig dns_config` | Absent while internal DNS is off for the network. |
| `NetmapDelta` | `7: DnsConfig dns_config_update` | Absent means unchanged. Present replaces the whole configuration; an empty `DnsConfig` turns internal DNS off. |
| `DnsConfig` | `1: string base_domain`, `2: string network_name`, `3: repeated string overlay_prefixes`, `4: repeated SplitDnsRoute split_routes` | `overlay_prefixes` holds the canonical IPv4 (`>= /16`) and then IPv6 (`>= /48`) prefix. Up to `32` split routes sorted ascending by domain. |
| `SplitDnsRoute` | `1: string domain`, `2: repeated string servers` | `1` to `4` unique numeric global-unicast `"ip:port"` or `"[ipv6]:port"` entries, in order of use. |
| `SelfNode` / `PeerView` | `7: string node_name` / `11: string node_name` | Valid lower-case DNS label (`<= 63` bytes, no `xn--` prefix), or empty when the node's name is not a label. Names are never rewritten and grant no access. |

- `AuthorizationDigest` leaves out `node_name` and `DnsConfig` (names give no access).
- `EnvelopeDigest` uses the domain `zedhub.netmap.v1/envelope-digest/v6` when `dns_config` / `dns_config_update` or any non-empty `node_name` is present (`internal/netmapdigest/v6_test.go`).
- Changes to DNS settings or node/network names emit outbox events (`network.dns`, `node.renamed`) without incrementing `policy_revision`.

### Subnet routes (protocol 1.5)

ADR-214 adds approved subnet routes and route rules to snapshots and deltas on protocol `1.5` only (`controlproto.SubnetRoutesMinor = 5`). Subnet routes work on Linux agents only. Verified in the NAT lab only.

| Message | Fields (`number: type name`) | Semantics |
|---|---|---|
| `PeerView` | `12: repeated string routes` | Approved subnet routes of this peer that the recipient may use. Ascending, no overlap, at most `16` per peer (`initial value`). Never overlaps another peer's route or any overlay address. `allowed_ips` stays strictly the host addresses (`/32` and `/128`). WireGuard `AllowedIPs` are `allowed_ips` plus `routes`. |
| `PolicyFilter` | `3: repeated RouteRule inbound_route_rules`, `4: repeated RouteRule outbound_route_rules` | `inbound_route_rules`: the recipient is a subnet router, and `peer_node_id` may open connections to `destination_prefix` behind it. `outbound_route_rules`: the recipient may open connections to `destination_prefix` behind `peer_node_id`. |
| `RouteRule` | `1: string peer_node_id`, `2: string destination_prefix`, `3: RuleProtocol protocol`, `4: repeated PortRange destination_ports` | `destination_prefix` is canonical and inside one approved route of the router. `destination_ports` follows `PolicyRule.destination_ports`. |

- Route rules are strictly ordered by `(peer_node_id, destination_prefix, protocol)`. Each direction has at most `256` route rules (`initial value`), and each rule has at most `64` port ranges (`initial value`).
- In a complete view (`NetmapSnapshot`), subnet routes require a present `PolicyFilter`. Every route rule must name a visible peer. Every `PeerView.routes` entry must be covered by at least one outbound route rule. Every outbound route rule destination must lie inside a route of that peer.
- `AuthorizationDigest` uses domain `zedhub.netmap.v1/authorization-digest/v3` when `inbound_route_rules`, `outbound_route_rules`, or any `PeerView.routes` is present. It covers the `v2` fields plus each peer's `routes` (including empty lists) and both route rule slices.
- `EnvelopeDigest` uses domain `zedhub.netmap.v1/envelope-digest/v7` when `inbound_route_rules`, `outbound_route_rules`, or any `PeerView.routes` is present. It covers the `v6` fields plus each peer's `routes` and both route rule slices.
- Without route fields, earlier domains (`v1` to `v2` authorization, `v1` to `v6` envelope) stay unchanged.
- An agent on protocol `1.0` to `1.4` receives no `PeerView.routes`, no route rules, and no peer visible only because of a route. All other peers and rules stay. Affected active nodes are reported in [`nodesWithoutSubnetRoutes`](../API/01-MANAGEMENT-API.md#policy-and-routes).
- When a node switches between `< 1.5` and `>= 1.5` while the network has approved routes, the controller raises `policy_revision` before sending the snapshot, using `nodes.netmap_routes` (ADR-203, ADR-214).

### Exit nodes (protocol 1.6)

ADR-216 adds exit rules on protocol `1.6` only (`controlproto.ExitNodesMinor = 6`). Exit nodes work on Linux agents only. Verified in the NAT lab only.

| Message | Fields (`number: type name`) | Semantics |
|---|---|---|
| `PolicyFilter` | `5: repeated PolicyRule inbound_exit_rules` | The recipient is an approved exit, and `peer_node_id` may open connections to the internet through it. |
| `PolicyFilter` | `6: repeated PolicyRule outbound_exit_rules` | `peer_node_id` is an approved exit that the recipient may use, if its user selects it. |

- The rules have the form, order and limits of `inbound_rules` and `outbound_rules`. They open no overlay address.
- A default route never appears in `PeerView.allowed_ips` or `PeerView.routes`. The agent adds it only for the selected exit, and only for a family that has a rule.
- With an exit rule, `AuthorizationDigest` uses the domain `zedhub.netmap.v1/authorization-digest/v4` and `EnvelopeDigest` uses `zedhub.netmap.v1/envelope-digest/v8`. Without one, the earlier domains stay.
- An older agent receives no exit rules and no peer that it would see only because of one. `nodes.netmap_exits` works like `nodes.netmap_routes`. Affected nodes are reported in [`nodesWithoutExitNodes`](../API/01-MANAGEMENT-API.md#policy-and-routes).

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
| Controller restart | Reserve a new durable epoch base on every `serve` start. Refuse lower epochs. | ADR-030, ADR-114. Crash-ordering evidence remains under SG-16. |
| Reconnect | Obtain a fresh complete snapshot; no resumable replay in P1 | ADR-030 |
| Slow consumer | Bound queued work and recover explicitly | ADR-046 queue limits; overflow closes the stream; reconnect obtains a fresh snapshot |

ADR-030 selects snapshots plus deltas rather than resumable replay in P1.
Sequence numbers describe per-view ordering; timestamps alone are insufficient.
Under the accepted PG-09 option A (ADR-030), sequence exhaustion starts a fresh authenticated history rather than wrapping in place.
ADR-051 supplies the field table above. ADR-046 supplies the initial numeric and queue bounds below.

## Applying a view

Validate recipient, version, lifecycle, addresses, public keys, routes, and bounds before applying.
An invalid update cannot widen access.
Policy, WireGuard peer state, routing, and DNS must converge to one coherent view.
Application failure cannot leave a new path enabled with an outdated permissive filter.
ADR-029 selects the SG-16 deny barrier: validate the complete candidate view, close the overlay packet gate, clear flows no longer allowed, install filter/peer/route state, verify installation, then reopen.
A failed install keeps the gate closed; rollback is a new higher revision, never a replayed old view.
ADR-051 requires `uint64 policy_revision` on every envelope, drawn from a durable per-network counter. The counter never decreases or reuses a value and increments on any committed change that can affect a compiled view. Multiple envelopes may carry the same committed revision. A delta must be at or above the installed revision. A snapshot may establish a higher revision after an epoch change. Reject revision regression across histories as well. The same revision with different effective policy is an integrity error. Resynchronize and keep the gate closed. Delivery sequence and policy revision serve distinct purposes. Timestamps replace neither. These checks bind the ADR-029 deny barrier to committed policy, including across history changes. ADR-057 specifies restart behavior. ADR-042 and ADR-055 specify filter hooks, rule layout and detachment if nftables is unavailable.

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
ADR-051 assigns every committed outbox event a monotonic commit position. Under the recipient's per-view sequencer, subscribe takes one consistent committed database snapshot and captures its high-water position. Before releasing the cutover, initialize history and sequence and queue the effect of every later relevant commit as consecutive deltas. The hub may combine several commits into one delta and sends none when the view is unchanged (ADR-154). Commits covered by the snapshot are reflected in it. Later commits cannot be lost between snapshot construction and subscription. The dispatcher re-reads committed state only, never transaction-local payload. ADR-061 specifies the P1 SQLite outbox schema. ADR-070 specifies polling.
The controller increments the durable epoch base in one transaction at every `serve` start, independent of the system clock. **Backup and restore (ADR-114, ADR-123, ADR-161).** Restoring an older database backup can lower this counter, and one startup increment may be insufficient. Agents also refuse a `policy_revision` below their stored floor, even in a higher epoch. A restore, planned for P5-03, raises the epoch base and every `policy_revision` by a fixed margin, disables every active node and revokes every pre-auth key, admin session and API token (ADR-123, ADR-161). The administrator then enables nodes one by one.

The agent writes one HMAC-SHA-256 protected `install.state` record with the revision floor, pending candidate and last committed installation (ADR-089). Each installation entry holds the policy revision, history epoch, sequence and two digests. The v2 record omits the snapshot and lease timestamps described in ADR-051 (accepted in ADR-154). Once `identity.json` exists, a missing or corrupt record is an error (ADR-108). The record never authorizes traffic after restart (ADR-057).

The following v1 layout is historical (ADR-058). ADR-089 superseded it. The agent accepts only [version 2](../../internal/agent/state/record.go).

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

For v1, `record_len = 162 + controller_origin_len + source_snapshot_len + effective_view_len`, with a maximum of 2,099,362 bytes (`initial value`). The v1 MAC input was ASCII `zedhub.agent/netmap-cache/v1`, one zero byte, and every preceding record byte starting at `magic`.

For v2, `record_len = 354 + controller_origin_len`, with a maximum of 2,402 bytes (`initial value`). The MAC covers ASCII `zedhub.agent/install-state/v2`, one zero byte, and all record bytes before the tag. The agent creates `.install-state-<128-bit-random-hex>.tmp` with exclusive no-follow creation and mode `0600` in the protected directory, writes and syncs it, atomically renames it over `install.state`, then syncs the directory. Initial key creation uses the same sequence without overwriting an existing key. The separate random 32-byte key is root-owned and never transmitted or logged (ADR-058).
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

ADR-127 sets initial P2 candidate and probe budgets pending lab validation. Relay budgets remain under SG-03.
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

ADR-030, ADR-051, ADR-055, ADR-057, ADR-058 and ADR-089 settle the typed wire contract, `may_initiate_echo`, policy revision/sequencer cutover, HMAC-protected installation record, atomic write and P1 restart behavior. ADR-114 and ADR-123 specify the durable controller counter and restore requirements. SG-01 revocation-convergence evidence remains open.
ADR-029 and ADR-051 settle the SG-16 deny-barrier and wire-revision direction; ADR-057 requires the gate to stay closed after every restart until a fresh authenticated full snapshot arrives.
ADR-029 settles the SG-14 minimal reciprocal view. ADR-043 and ADR-056 specify P1 echo replies. ADR-202 defines how the compiled policy travels. ADR-204 defines its enforcement and the reply rules for TCP and UDP (SG-13).
ADR-045 settles SG-01 outage, expiry and clock direction. ADR-046 and ADR-060 set initial control and admission budgets. SG-03 measurements remain open. ADR-042 and ADR-055 specify the PG-14 enforcement hook, rule layout and failure behavior.
These remaining items stay open in the [backlog](../../TASKS/BACKLOG.md).
