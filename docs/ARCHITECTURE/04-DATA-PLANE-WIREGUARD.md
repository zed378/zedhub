# 04 — Data Plane: WireGuard

**Status:** Specified

This document specifies Zedhub's L3 user-traffic path and endpoint security invariants at the 2026-12-02 baseline. ADR-002 selects WireGuard peer-pair tunnels and IP routing; exact host integration is separated from the [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md), [relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md), and [ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md).

## Encryption boundary

User packets are encrypted at the sending endpoint and decrypted at the receiving endpoint.
The controller coordinates public keys and policy but is not a data hop.
The relay forwards WireGuard ciphertext and cannot decrypt it.
Relay TLS protects the relay transport in addition to WireGuard's endpoint encryption; terminating TLS at the relay does not reveal user plaintext.

```text
 Application A
     |
 host IP routing / virtual interface
     |
 WireGuard encrypts with peer node-key relationship
     |
     +------ direct peer UDP ---------------------+
     |                                            |
     +------ relay transport -> ciphertext -------+
                                                  |
                                        WireGuard authenticates
                                        and decrypts at Node B
                                                  |
                                        source identity binding
                                        inbound packet filter
                                                  |
                                        permitted local/routed IP delivery
```

The receiving filter runs after decryption in an agent-owned `inet` nftables table, on the managed tunnel interface's input and forward paths (ADR-042).
The same policy semantics apply to wireguard-go TUN and Linux kernel WireGuard; direct and relayed traffic converges on that filter.
Policy updates are atomic, and the drop gate stays closed until the ADR-029 deny-barrier installation sequence verifies.
The agent manages only its own table and never modifies other nftables tables.
Every accepted packet must pass peer source binding and receiving policy before delivery.
No error or performance mode permits plaintext or unauthenticated fallback (AB-10).

## Overlay contract

| Concern | Required behavior | Decision |
|---|---|---|
| Network layer | L3 IP routing only; no Ethernet bridge, broadcast domain, or multicast emulation | ADR-002 |
| Peer encryption | Point-to-point WireGuard relationship per peer pair | ADR-002 |
| Node identity | Curve25519 WireGuard node public key supplied through authorized coordination | ADR-006 |
| Default implementation | wireguard-go userspace; Linux kernel WireGuard when available | ADR-002 |
| Addresses | Stable per node per network; configurable IPv4 from 100.64.0.0/10 and IPv6 ULA /48 per network | ADR-009 |
| Relay addressing | Relay forwards encrypted packets by destination node key | ADR-008 |
| Routing extensions | Subnet and default routes only after admin approval, subject to ACL | ADR-015 |

Peer-pair tunnels describe cryptographic relationships; the baseline does not decide interface counts or Go object layout.
Host routing and address-conflict behavior belong in [addressing and routing](07-ADDRESSING-AND-ROUTING.md).
The configurable IPv4 prefix is necessary because existing ISP or VPN use of 100.64.0.0/10 may conflict.

## Peer configuration and source binding

The agent derives peer configuration from its authorized netmap.
AllowedIPs for a peer are exactly that peer's assigned addresses plus admin-approved routes.
A broad network prefix must never be used merely to simplify peer configuration.
AB-03 must verify that a member cannot spoof another member's tunnel source IP.

Subnet routers may legitimately carry approved LAN sources; exit nodes may legitimately carry approved default-route traffic.
Their wider AllowedIPs must be attributable to explicit approved advertisements and the routing contract.
Route approval is independent of possession of a valid WireGuard key.
AB-18 and AB-19 test unapproved routing and exit behavior in P4.

## Receiving packet policy

The controller compiles the policy, and every agent enforces its inbound filter on every packet.
Default deny applies when the compiled policy does not permit a flow.
Transport authentication alone is insufficient authorization for application traffic.
Policy must work identically over direct and relay paths.

For P1 and P2, overlay traffic is limited to ICMP/ICMPv6 echo between two named nodes under an audited administrator grant; each initiation direction requires an explicit grant, and membership or tags do not create grants (ADR-029). Application traffic waits for P3.

For an A-to-B permission, both endpoints learn only the other's identity, node public key and tunnel addresses. B gains no reverse-initiation permission, and unrelated nodes remain invisible (ADR-029). There is no implied full-mesh peer list or implied allow-all return path. A directional P1/P2 grant permits only Echo Request initiation (ICMPv4 type 8 code 0; ICMPv6 type 128 code 0). An Echo Reply (ICMPv4 type 0 code 0; ICMPv6 type 129 code 0) is permitted only when it reverses a live request recorded by the initiating agent, matching network and policy revision, node identities, tunnel source and destination, address family, identifier, and sequence. A reply is not reverse initiation. No ICMP error classes pass in P1 (ADR-043). SG-13 still tracks live-request state bounds and timeout, and fragment handling; SG-14 still tracks the P3 test matrix.

Policy-view installation uses the ADR-029 deny barrier: validate the complete view, close the overlay packet gate, clear flows no longer allowed, install filter/peer/route state, verify it, then reopen the gate. A failed installation keeps the gate closed; rollback is a new higher revision, never a replayed old view (ADR-029). Wire revision fields and restart recovery remain open under SG-16 and PG-09. PG-14 still tracks exact rule layout, fail-closed behavior when nftables is unavailable, MTU behavior, bounded queues, and AB-10/AB-11/AB-12 evidence.
AB-11 and AB-12 verify compilation correctness and peer-list isolation.

## Transport choice and continuity

The relay is the fallback path from the first packet while candidate probing looks for a direct route.
Path upgrades and failures change the outer transport, preserving the WireGuard encryption boundary and receiving policy.
Agents select a home relay using measured latency and receive available relays from the controller's relay map.
The exact path ranking and timing are PG-13 in [NAT traversal](05-NAT-TRAVERSAL.md).

Established tunnels continue on the last netmap when the controller restarts.
Key expiry still forces re-authentication; continuity does not mean expired peers may remain authorized indefinitely.
Cached-state validity, expiry during outages, and revocation bounds remain SG-01 in the [agent document](03-AGENT.md).
Optional network lock in ADR-019 would constrain membership trust; it is not baseline protection against AB-24.

## Limits and performance evidence

Message parsers must have size limits and fuzzing evidence.
MTU selection, fragmentation behavior, relay framing ceilings, and transport backpressure must be resolved before implementing affected paths under PG-14.
This document does not select arbitrary packet sizes or buffer counts.
Direct setup time, relay overhead, and agent resource use are unmeasured and must be expressed as targets in the [performance method](../PERFORMANCE/00-TARGETS-AND-METHOD.md).

| Required comparison | Evidence purpose |
|---|---|
| Direct versus relay with the same permitted flow | Prove transport choice does not change authorization or confidentiality |
| Userspace versus Linux kernel path | Prove equivalent source binding and receiving filter enforcement |
| Normal versus spoofed source addresses | Prove AllowedIPs and route approval constrain packet identity |
| Controller restart during an established flow | Prove coordination interruption does not itself drop a valid tunnel |
| Invalid key, expired state, or failed secure path | Prove there is no plaintext or unauthenticated escape path |

## Unresolved contracts

| Gap | Required resolution |
|---|---|
| SG-13 | ADR-043 settles P1/P2 Echo Request initiation, matched Echo Reply behavior, and denial of ICMP error classes. Still open: live-request state bounds and timeout, fragment handling; non-port protocols and IPv6 control traffic beyond the settled echo classes remain open. |
| SG-14 | The P3 test matrix remains open; ADR-029 settles the P1/P2 grant direction and minimal reciprocal peer view. |
| SG-16 | ADR-029 settles deny-barrier order and higher-revision rollback; wire revision fields, restart recovery, and implementation details remain open. |
| PG-14 | ADR-042 settles the agent-owned `inet` nftables receiving filter on the managed tunnel interface's input and forward paths, common semantics for wireguard-go and kernel WireGuard, atomic updates, and a closed drop gate until deny-barrier verification; the agent never modifies other tables. Still open: exact rule layout, fail-closed behavior without nftables, MTU behavior, bounded queues, and AB-10/AB-11/AB-12 evidence. |

Both gaps are tracked in the [backlog](../../TASKS/BACKLOG.md) and must be closed in the affected feature specifications.
The [test strategy](../TESTING/00-TEST-STRATEGY.md) must cover whichever host mechanisms are selected.
