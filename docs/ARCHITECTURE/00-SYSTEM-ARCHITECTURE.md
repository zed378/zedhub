# 00 — System Architecture

**Status:** Specified

This document specifies Zedhub's system shape, traffic paths, and trust assumptions at the 2026-12-02 baseline. It describes the target system, not an implementation or measurement report. Phase 1 code and limited overlay lab evidence exist; acceptance remains subject to the [progress board](../../TASKS/PROGRESS.md). NAT traversal, relay, DNS, console, updater and network lock descriptions are later-phase requirements. Component details are in [boundaries](01-COMPONENTS-AND-BOUNDARIES.md), with decisions recorded in [ADRs](../../MEMORY/DECISIONS.md).

## Product boundary

Zedhub connects devices into private L3 virtual networks using WireGuard.
Member nodes initiate outbound connections and need neither a public IP address nor port forwarding.
Direct peer traffic is preferred when NAT traversal succeeds; a self-hosted relay carries encrypted packets otherwise.
The controller, relays, and agents are self-hosted, without a third-party SaaS dependency.

Member nodes need no public IP, but a rendezvous point must be reachable by all nodes.
The controller and at least one relay must be reachable from every member.
The reference deployment puts the controller behind Cloudflare Tunnel and the planned relay on its own public VPS (ADR-021). A controller with a public address is also supported.
Cloudflare is a trusted edge that can read and alter control traffic and console content (ADR-034).

## System view

```text
 Administrator browser / API client
                 |
                 | HTTPS management REST API / embedded console
                 v
       +---------------------------+
       | zedhub-controller        |
       | identity, networks, IPAM  |----> Controller database
       | policy, netmaps, audit    |
       +------------+--------------+
                    ^
       outbound gRPC over TLS 1.3, TCP 443
              /                \
             /                  \
 +------------------+     +------------------+
 | Node A           |     | Node B           |
 | zedhubd         |<===>| zedhubd         |
 | local WireGuard  |     | local WireGuard  |
 +--------+---------+     +--------+---------+
          |    direct encrypted UDP |
          |                         |
          +----> zedhub-relay <-----+
                 ciphertext forwarding
                 TLS/TCP 443 or UDP; STUN

 Local zedhub CLI ---- local privileged socket ---- zedhubd
```

Arrows toward infrastructure represent node-initiated connections.
Peer probes and replies use available NAT mappings; there is no requirement to accept unsolicited inbound connections at a member's router.
The relay transport wraps WireGuard ciphertext; terminating relay TLS does not expose user packets.

## Planes and authority

| Plane | Responsibilities | Authority and limit |
|---|---|---|
| Control | Enrollment, public keys, addressing, policy, candidates, relay map, netmap stream | Controller is the only coordination authority; no node private keys |
| Data | Peer WireGuard tunnels, direct or relayed transport, receiving packet filter | Endpoints encrypt and decrypt; infrastructure never handles plaintext user traffic |
| Local host | WireGuard interface, routes, DNS, local CLI socket | Agent has host privileges and must restrict local callers |
| Administration | REST API, embedded console, bootstrap and break-glass CLI | Authorization on every API request; state changes audited transactionally |

One controller deployment owns installation state (ADR-003).
Networks are the tenancy unit, and baseline nodes join exactly one network (ADR-010).
SQLite is the default (ADR-004). Version 1.0 targets a single controller with backup and restore. ADR-024 drops HA and its PostgreSQL backend from 1.0.

## Connection sequence

| Step | Required behavior | Detailed contract |
|---|---|---|
| Enrollment | Agent generates private keys locally and submits public identity with enrollment evidence | [Lifecycle](09-ENROLLMENT-AND-NODE-LIFECYCLE.md) |
| Control authentication | Agent verifies controller TLS and signs the challenge transcript bound to the controller's attempt ID (ADR-034, ADR-054) | [Control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md) |
| Coordination | Controller sends authorized peers, addresses, filter, candidates, and relay map | [Netmap](../PROTOCOL/01-NETMAP.md) |
| Initial transport | Relay provides the fallback path from the first packet while traversal runs | [Relay](06-RELAY.md) |
| Direct discovery | STUN, candidate exchange, encrypted authenticated probes, and hole punching find a working pair | [Traversal](05-NAT-TRAVERSAL.md) |
| User traffic | WireGuard protects packets; receiving agent applies policy on every packet | [Data plane](04-DATA-PLANE-WIREGUARD.md) |
| Change | Agent reconnects with backoff and reacts to netmaps, key expiry, and network changes | [Failure modes](10-RELIABILITY-AND-FAILURE-MODES.md) |

## Security invariants

The controller stores only public node keys; machine, node, and disco private keys stay on their generating device.
Controller TLS and relay-token signing keys are separate infrastructure secrets.
Neither controller nor relay may gain a plaintext user-traffic path.
There is no plaintext or unauthenticated fallback when secure connectivity fails.

Policy defaults to deny, limits peer visibility, and is enforced by the receiving agent on every packet.
WireGuard AllowedIPs are exactly a peer's assigned addresses plus its admin-approved routes.
Management authorization is independent of packet policy and applies on every API request.
See the [security baseline](../SECURITY/05-SECURITY-CONTROLS-BASELINE.md) and [abuse catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md).

Until network lock, the controller is fully trusted for membership.
A compromised controller can introduce a rogue node (AB-24); WireGuard encryption alone does not prevent that membership attack.
ADR-019 proposes additional offline admin signatures as a Phase 5 option, not a baseline guarantee.

## Delivery boundaries

| Phase | Architectural scope |
|---|---|
| P0 | Foundation, contract tooling, builds, and namespace NAT lab |
| P1 | Linux agent, controller, enrollment, IPAM, authenticated control, direct WireGuard |
| P2 | Relay, traversal, roaming, port mapping, path selection, netcheck |
| P3 | Identity, management RBAC, ACL compilation and enforcement, expiry, approval, DNS |
| P4 | Console, API tokens, routing, Windows/macOS, packaging, observability |
| P5 | Backup/restore, optional network lock, review, release evidence |

Phase N+1 starts only after phase N meets its exit criteria.
Intermediate phase evidence must not be presented as evidence of complete baseline policy or platform coverage.
See the [roadmap](../PLAN/05-IMPLEMENTATION-ROADMAP.md) and [acceptance criteria](../PLAN/06-ACCEPTANCE-CRITERIA.md).

## Exclusions and unresolved details

L2 bridging, broadcast/multicast emulation, mobile apps, hosted SaaS, and Kubernetes operators are out of scope.
Zedhub is wire-incompatible with other VPN products; prior art does not authorize copying their code.
Q-02 sets initial deployment targets. Q-03 selects one relay VPS (ADR-021). Q-09 requires Linux, Windows and macOS agents for 1.0 (ADR-033).
Performance claims must use labelled targets from the [measurement method](../PERFORMANCE/00-TARGETS-AND-METHOD.md).

Open gaps for the architecture documents (PG-07, PG-13, PG-14, SG-01, SG-06, SG-14) are listed in the [backlog](../../TASKS/BACKLOG.md).
They identify unspecified contracts and do not approve new decisions.
