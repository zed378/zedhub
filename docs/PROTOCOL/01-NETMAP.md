# 01 — Netmap

**Status:** Specified — needs owner decision; baseline 2026-12-02.

This document defines the controller's per-node network view and the safety requirements for snapshots, deltas, sequence numbers, and local application. A netmap supplies the public information and inbound policy an agent needs to configure WireGuard and discover permitted peers. Exact serialization and synchronization rules remain unresolved contract work.

## Ownership and distribution

The controller compiles a distinct view for each enrolled node.
The agent receives it through [the control protocol](00-CONTROL-PROTOCOL.md).
The controller is trusted for membership until the optional network lock in ADR-019.
A netmap is not independent proof that the controller is uncompromised.
See [the decision register](../../MEMORY/DECISIONS.md).

The baseline admits one network per node under ADR-010.
Multi-network membership remains Q-06 in [the backlog](../../TASKS/BACKLOG.md).
A stream cannot select an arbitrary network merely by providing its identifier.

## Logical contents

This is a semantic catalog, not protobuf field definitions.
Field layout, optionality, identifiers, and encoded bounds are PG-09.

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

Directional policy raises a contract issue: a receiver needs enough peer information to authenticate a permitted inbound sender.
How to represent this without leaking forbidden peer relationships is SG-14.
This document does not silently make ACL rules bidirectional.
Resolve that gap with [network ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md).
DNS, candidates, and routes must follow the same visibility boundary.
See [DNS architecture](../ARCHITECTURE/08-DNS.md).

## Snapshots and deltas

A snapshot describes a complete authorized view at a defined state.
A delta describes changes relative to an identified preceding state.
Deltas need explicit additions, replacements, and removals.
Absence from a delta does not mean removal from the complete view.
Removal semantics cover peer keys, candidates, routes, DNS, and filters together.

| Event | Required safety behavior | Unresolved wire detail |
|---|---|---|
| Initial subscription | Establish a complete validated view before granting connectivity | Snapshot envelope and readiness |
| Normal update | Apply only against the matching preceding state | Sequence representation and base revision |
| Duplicate update | Do not duplicate effects or restore removed authority | Duplicate recognition |
| Missing or reordered update | Detect discontinuity; do not guess omitted state | Resynchronization exchange |
| Controller restart | Distinguish new stream history from older sequences | Restart discriminator or equivalent |
| Reconnect | Recover a coherent view without restoring stale grants | Resume cursor or full-snapshot choice |
| Slow consumer | Bound queued work and recover explicitly | Buffer cap and termination status |

All unresolved cells belong to PG-09.
Delta encoding and resumability trade-offs need an explicit contract decision.
Sequence numbers describe view ordering; timestamps alone are insufficient.
Their width, scope, wrap behavior, and persistence are not selected here.

## Applying a view

Validate recipient, version, lifecycle, addresses, public keys, routes, and bounds before applying.
An invalid update cannot widen access.
Policy, WireGuard peer state, routing, and DNS must converge to one coherent view.
Application failure cannot leave a new path enabled with an outdated permissive filter.
Platform-specific apply, rollback, and deny-during-transition mechanics are PG-09.

WireGuard AllowedIPs are exactly the peer's assigned addresses plus admin-approved routes.
An exit route requires Phase 4 approval and policy checks.
Broad prefixes cannot be a shortcut for unknown peer addressing.
See [addressing and routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md).

## Disconnection and expiry

Controller restart must not drop established tunnels solely because the stream disconnected.
Agents continue using the last valid netmap subject to enforced validity.
This does not promise delivery of revocation during a partition.
Cached-state lifetime, offline expiry, clock rollback, and revocation convergence are SG-01.
Until resolved, the specification cannot claim a bounded offline revocation time.
See [failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md).

## Persistence and audit

Membership, public keys, policy, and approved routes derive from committed state.
An admin mutation and its audit event are atomic.
Uncommitted or rolled-back changes cannot become authoritative stream updates.
Snapshot races with concurrent updates are PG-09.
Storage requirements are in [the data model](../DATABASE/00-DATA-MODEL.md).
Transient path probes and subscriptions are not automatically administrative state changes.

## Bounds and verification

Every snapshot and delta parser has a size limit and fuzz tests.
Bound peer counts, candidates, routes, DNS records, and pending updates.
Concrete budgets depend on Q-02 and SG-03.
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

PG-09 covers wire schema, sequences, resynchronization, apply ordering, and stream consistency.
SG-01 covers outage, expiry, and clock semantics.
SG-14 covers directed ACLs and reciprocal cryptographic peer information.
SG-03 covers resource limits.
All four are open in the [backlog](../../TASKS/BACKLOG.md).
