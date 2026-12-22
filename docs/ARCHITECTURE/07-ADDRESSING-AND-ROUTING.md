# 07 — Addressing and routing

**Status:** Specified

This document specifies network address ownership, peer routing, and the Phase 4 subnet-router and exit-node boundaries. Baseline date: 2026-12-02. It connects the [data plane](04-DATA-PLANE-WIREGUARD.md), [policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md), and [data model](../DATABASE/00-DATA-MODEL.md) with P1 allocation selected by ADR-031 and unresolved route-conflict details left open.

## Network boundary

Networks are the tenancy unit. One controller hosts many networks, and each node joins exactly one network in the baseline (ADR-010). Multi-network membership is deferred until after 1.0 (Q-06 in the [backlog](../../TASKS/BACKLOG.md)).

Address and route decisions must preserve network isolation. Matching an address or route is not permission to communicate: default-deny policy and receiving-agent enforcement still apply.

## Address model

| Address property | Specification |
|---|---|
| IPv4 allocation | Explicit admin-selected prefix; P1 accepts /16 through /26 and reserves network/broadcast addresses without a gateway reservation (ADR-031, ADR-077) |
| IPv6 allocation | Random per-network ULA /48; lowest-free /128 from host offset 0x10000, excluding :: and ::1 (ADR-031, ADR-079) |
| Node assignment | Stable per node per network |
| Allocation authority | Controller IPAM, transactional lowest-free allocation; ADR-031 |
| Persistence | Controller data model stores assignments |
| Peer ownership | WireGuard AllowedIPs identify the peer's assigned addresses and admin-approved routes exactly |

The CIDR lengths above are address-format decisions, not measured capacity claims. ADR-031 requires an explicit IPv4 prefix rather than inventing a default prefix length, random ULA /48 generation and transactional lowest-free allocation. P1 IPv4 prefixes are /16 through /26 inclusive; network and broadcast addresses are reserved and there is no reserved gateway (ADR-077). IPv6 assignments are the lowest free /128 beginning at host offset 0x10000; :: and ::1 are never allocated (ADR-079). Address assignments are not reused in P1 (ADR-031).

## Allocation flow

```text
Enrollment / network membership
             |
             v
Controller IPAM + persistent assignments
             |
             v
Per-node netmap: addresses, authorized peers, approved routes (planned for P4)
             |
             v
Agent: WireGuard AllowedIPs + host routes + inbound packet filter
```

The [node lifecycle](09-ENROLLMENT-AND-NODE-LIFECYCLE.md) governs whether a node is active. Allocation must not turn a pending, expired, disabled, or removed node into an authorized peer.

ADR-031 prohibits reuse of removed nodes' addresses in P1: retain their allocations rather than transferring them to a new identity. Address space remains consumed until a later reuse rule is approved.

Once any node record exists, including a removed node, the network prefix is frozen and the network cannot be deleted (ADR-078). When the controller host's interface prefixes are available, `zedhub-controller admin network` checks them on `create`, `get` and `update`. It warns about overlaps without changing unrelated host routes.

## Conflict handling

100.64.0.0/10 is CGNAT shared space and may already be used by an ISP or another VPN. Per-network configuration provides a way to choose a different prefix.

| Conflict | Required design treatment |
|---|---|
| Overlay prefix overlaps a local host route | Warn that the local route may shadow overlay addresses without changing unrelated host routes (ADR-078). The P1 check covers local interface prefixes only (ADR-155). |
| Advertised LAN prefix overlaps overlay addresses | Define validation and precedence; PG-16 |
| Multiple nodes advertise the same prefix | Define approval and route-selection behavior; PG-16 |
| Removed node's address is reassigned | Prohibited in P1 by ADR-031; any later reuse requires PG-16 and SG-01 stale-state rules |

This document does not choose automatic renumbering, route metrics, or competing-router failover.

## Peer routing and source ownership

Zedhub is an L3 IP overlay. It provides point-to-point WireGuard tunnels per peer pair, without Ethernet bridging or broadcast/multicast emulation.

WireGuard AllowedIPs for a peer are exactly that peer's assigned addresses plus admin-approved routes. They must never be widened for convenience. A node must not impersonate another node's tunnel address.

The controller compiles per-node policy and peer visibility. Each agent enforces inbound policy on every packet. Approved routing and ACL permission are separate requirements; neither replaces the other.

## Subnet routers — Phase 4

A node may advertise LAN prefixes. Advertisements take effect only after admin approval and remain subject to ACL policy.

```text
member node -> encrypted overlay -> approved subnet router -> LAN
                                      |
                         approved prefix and ACL required
```

The LAN beyond the subnet router is outside the WireGuard tunnel between Zedhub nodes. Endpoint encryption for onward LAN traffic is not supplied by that tunnel.

Return-path routing, forwarding configuration, source NAT, overlapping LANs, and router selection remain PG-16. No automatic LAN discovery or implicit route approval is specified.

## Exit nodes — Phase 4

A node may advertise 0.0.0.0/0 and ::/0 as an exit node. Admin approval and ACL policy are required before these advertisements take effect.

An exit node is an endpoint for forwarded traffic and can observe traffic beyond the overlay tunnel according to the application's encryption. The claim that controller and relays cannot read user traffic does not extend to an exit node's onward traffic.

User selection of an exit node, failover behavior, DNS interaction, local-LAN exceptions, and IPv4/IPv6 behavior when only one default route works remain PG-16. A failure must not introduce plaintext or unauthenticated overlay fallback.

## Verification obligations

| Abuse case | Required evidence | Phase |
|---|---|---|
| AB-03 | A peer cannot spoof another node's tunnel IP through overly broad AllowedIPs | P1 |
| AB-11 | Policy compilation cannot grant unintended routed access | P3 |
| AB-15 | Route administration cannot cross network boundaries | P3 |
| AB-18 | Unapproved subnet prefixes never become effective routes | P4 |
| AB-19 | An unapproved exit node cannot become an effective exit | P4 |

Routing tests belong to the [test strategy](../TESTING/00-TEST-STRATEGY.md) and [Phase 4](../../TASKS/PHASE-4-CONSOLE-ROUTING-PLATFORMS.md). Platform tests must inspect effective routes and packet behavior, rather than only saved configuration.

## Plan gap and decisions

ADR-031, ADR-077, ADR-078 and ADR-079 settle P1 allocation: explicit admin-selected IPv4 prefix in /16 through /26, reserved network/broadcast addresses and no gateway reservation, random ULA /48, lowest-free IPv6 /128 from host offset 0x10000, no P1 address reuse, and frozen prefixes/nondeletable networks after any node record. Overlap with a local interface prefix produces a warning without host-route changes. PG-16 Phase 4 routing work remains open in the [backlog](../../TASKS/BACKLOG.md): route competition and precedence, subnet return paths/source NAT, transit ACL semantics, and exit-node selection/failure/DNS semantics must be approved before affected behavior is implemented.

ADR-009 defines addressing, ADR-010 defines tenancy, ADR-013 defines ACL enforcement, and ADR-015 places subnet routers and exit nodes in Phase 4. See [decisions](../../MEMORY/DECISIONS.md).
