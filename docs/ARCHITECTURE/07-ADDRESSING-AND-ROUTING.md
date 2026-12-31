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
| Advertised LAN prefix overlaps overlay addresses | Rejected by agent, protocol, and controller (`ADR-214`) |
| Multiple nodes advertise the same or overlapping prefix | Approving the second route fails with `409` (`route-conflict`); no failover (`ADR-214`) |
| Removed node's address is reassigned | Prohibited in P1 by ADR-031; any later reuse requires PG-16 and SG-01 stale-state rules |

This document does not choose automatic renumbering, route metrics, or competing-router failover.

## Peer routing and source ownership

Zedhub is an L3 IP overlay. It provides point-to-point WireGuard tunnels per peer pair, without Ethernet bridging or broadcast/multicast emulation.

WireGuard AllowedIPs for a peer are exactly that peer's assigned addresses plus admin-approved routes. They must never be widened for convenience. A node must not impersonate another node's tunnel address.

The controller compiles per-node policy and peer visibility. Each agent enforces inbound policy on every packet. Approved routing and ACL permission are separate requirements; neither replaces the other.

## Subnet routers — Phase 4

Subnet routes are implemented in code for **Linux agents only** (`ADR-214`). Verified in the NAT lab only.

```text
member node -> encrypted overlay -> approved subnet router -> LAN
                                      |
                         approved prefix and ACL required
```

The LAN beyond the subnet router is outside the WireGuard tunnel between Zedhub nodes. Endpoint encryption for onward LAN traffic is not supplied by that tunnel.

### What the LAN needs

The subnet router performs **no source address translation (no SNAT or masquerade)**. Forwarded packets keep the client's overlay IPv4 or IPv6 address as the source.

Without a route back in the LAN, a subnet route does not work. Configure the LAN default gateway (or every reachable LAN host) with a static route for the network's IPv4 and IPv6 overlay prefixes pointing to the subnet router's LAN address.

### Router forwarding setting

Enable kernel IP forwarding on the Linux subnet router host:

- IPv4 routes: `net.ipv4.ip_forward=1`
- IPv6 routes: `net.ipv6.conf.all.forwarding=1`

Set these with the host's configuration (for example under `/etc/sysctl.d/`). `zedhubd` only reads `/proc/sys/net/ipv4/ip_forward` and `/proc/sys/net/ipv6/conf/all/forwarding`. It never changes sysctls. If forwarding is off for a family that the router offers, `zedhub status` lists that family in `forwardingOff` and the agent logs a `subnet_routes` event with `reason=forwarding_off`.

### Setup steps

1. List the LAN prefixes in `advertiseRoutes` in the router's `agent.json` (see [agent architecture](03-AGENT.md)) and restart `zedhubd`. The agent sends the full list on every protocol `1.5` stream.
2. Check `zedhub status` on the router. `advertisedState` shows `accepted` when the controller stored the list. This is not an approval.
3. Have an `owner` or `network-admin` approve the exact `(nodeId, prefix)` via the [management API](../API/01-MANAGEMENT-API.md#subnet-routes). Approving a route alone allows zero packets.
4. Publish an ACL policy rule using `cidr:` or `ip:` covering the destination inside the approved route (see [network ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md)). A policy rule alone creates no route.
5. Clients on protocol `1.5` receive the route automatically. Older agents (`1.0` to `1.4`) do not receive routes and appear in `nodesWithoutSubnetRoutes`.

An approval binds to one node and one exact canonical prefix. Changing a prefix (even narrowing it) withdraws the old route and creates an unapproved `advertised` row for the new prefix. Re-advertising a `withdrawn` or `revoked` prefix also needs a fresh approval. A `disabled` or `expired` router keeps its `approved` rows without effect, and those rows still block overlapping approvals on other nodes. Removing a node withdraws all its `advertised` and `approved` routes in the same transaction.

### Allowed and forbidden prefixes

A subnet route prefix must be a canonical masked IPv4 (`1..32`) or IPv6 (`1..128`) unicast prefix (`p == p.Masked()` and `p.String() == input`). Any other unicast prefix is allowed, not only RFC 1918 or ULA. The agent, protocol, and controller reject:

| Class | Refused prefixes |
|---|---|
| Default routes | `0.0.0.0/0`, `::/0` (refused because they overlap `0.0.0.0/8` and `::/127`) |
| Network overlay | Any prefix overlapping the network's `ipv4_prefix` or `ipv6_ula_prefix` |
| IPv4 special ranges | Overlaps `0.0.0.0/8` (unspecified), `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local), or `224.0.0.0/3` (multicast, reserved, and broadcast `255.255.255.255/32`) |
| IPv6 special ranges | Overlaps `::/127` (unspecified and loopback), `::ffff:0:0/96` (IPv4-mapped IPv6), `fe80::/10` (link-local), or `ff00::/8` (multicast) |

A route may cover the address of the controller or of a relay. The agent keeps its own connections out of the tunnel ([policy routing](04-DATA-PLANE-WIREGUARD.md#policy-routing-and-exit-nodes-linux-only), ADR-216).

Client local-network conflicts and packet-filter behavior are in [data plane](04-DATA-PLANE-WIREGUARD.md#subnet-route-data-plane-protocol-15-linux-only).

### Limits

All numbers below are `initial value`:

- `16` advertised prefixes per node
- `64` approved routes per network
- `43` bytes max per canonical prefix string
- `18` WireGuard `AllowedIPs` per peer (`2` host addresses plus `16` routes)
- `256` route rules per direction per node
- `64` port ranges per route rule
- `2,048` compiled filter segments per direction per node
- `64` ended (`withdrawn` or `revoked`) route rows kept per node

### Not supported

- **Failover:** Only one router may hold an approved route for any address. Approving an overlapping prefix on a second router fails with `409` (`route-conflict`). Moving a prefix requires revoking the first approval first, with a gap in between.
- **Address translation:** No SNAT or masquerade on the router.
- **Connections from the LAN:** Only overlay devices open connections to the LAN, and replies return. LAN hosts cannot open connections to overlay devices.
- **Router's own addresses:** The router's own LAN addresses are not reachable through its subnet route. Use its overlay addresses instead. Tunnel-to-tunnel forwarding through a router is dropped.
- **Exit nodes:** `0.0.0.0/0` and `::/0` are no subnet routes. See [exit nodes](#exit-nodes--phase-4).
- **Non-Linux agents:** Windows and macOS cannot offer subnet routes (PG-62). They can use approved routes of other nodes; this has not run on either system yet, also not in the Windows runs of 2026-12-31.
- **Discovery and dynamic routing:** No automatic LAN discovery, no implicit approval, no BGP/OSPF, and no L2 bridging.

## Exit nodes — Phase 4

A node may advertise 0.0.0.0/0 and ::/0 as an exit node. Admin approval and ACL policy are required before these advertisements take effect.

An exit node is an endpoint for forwarded traffic and can observe traffic beyond the overlay tunnel according to the application's encryption. The claim that controller and relays cannot read user traffic does not extend to an exit node's onward traffic.

ADR-216 decides selection, failure, DNS, the local network and address families. It is implemented for Linux agents and verified in the NAT lab only. All numbers are `initial value`.

### Set up an exit node

1. On the exit, turn on forwarding for the families it offers: `net.ipv4.ip_forward=1`, `net.ipv6.conf.all.forwarding=1`. The agent does not change this. It reports a missing setting in `zedhub status`.
2. Add `"advertiseExit": ["ipv4", "ipv6"]` (or one of them) to its `agent.json` and restart the agent. A node that offers itself cannot use another exit.
3. An administrator approves each family under [`/networks/{net}/exits`](../API/01-MANAGEMENT-API.md#exit-nodes).
4. The policy needs a rule with the destination [`exit:<node-id>`](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md#exit-node-selector-p4-05-adr-216). Allow port 53 too, or names do not resolve.
5. On the client, `zedhub exit list` shows the exits, and `zedhub exit set <node-id|name>` selects one.

### Behavior on the client

| Situation | What happens |
|---|---|
| No exit selected | Internet traffic leaves directly. An approval or a rule changes nothing |
| The exit has no path, or stops | Blocked. Traffic resumes by itself when the exit is back. No other exit is chosen |
| The approval or the rule ends | Blocked, open connections end. The user must select an exit again, also after a new approval |
| The exit or the policy does not carry one family | That family is blocked and shown in the status |
| `zedhub down`, a stop or a crash of the agent | Blocked. `zedhub down` says so |
| `zedhub exit clear` | Direct traffic again |
| The agent does not start | `zedhubd --clear-exit` as root ends the block |

- **Local network:** blocked, unless the user chose `--allow-lan`. This opens only directly attached networks, and never DNS servers in them.
- **DNS:** see [DNS](08-DNS.md#dns-with-an-exit-node).
- **Remote hosts:** `exit set` cuts connections to the public address of the host. Use an overlay address to manage it.
- **Boot:** between the boot and the start of the agent nothing is blocked.

### Limits of exit nodes

- At most `16` approved exit nodes in a network and `3` resolvers on a client.
- The exit refuses private, link-local, metadata, multicast and overlay addresses and its own networks.
- ICMP errors do not reach the client, so a service that relies on them can stall.
- No failover and no automatic choice. Linux only until P4-06 and P4-07.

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

ADR-031, ADR-077, ADR-078 and ADR-079 settle P1 allocation: explicit admin-selected IPv4 prefix in /16 through /26, reserved network/broadcast addresses and no gateway reservation, random ULA /48, lowest-free IPv6 /128 from host offset 0x10000, no P1 address reuse, and frozen prefixes/nondeletable networks after any node record. Overlap with a local interface prefix produces a warning without host-route changes. ADR-214 closes the subnet-route part of PG-16 and ADR-216 the exit-node part (both verified on the lab VM).

ADR-009 defines addressing, ADR-010 defines tenancy, ADR-013 defines ACL enforcement, and ADR-015 places subnet routers and exit nodes in Phase 4. See [decisions](../../MEMORY/DECISIONS.md).
