# 04 — Data Plane: WireGuard

**Status:** Specified

This document specifies Zerohub's L3 user-traffic path and endpoint security invariants at the 2026-12-02 baseline. ADR-002 selects WireGuard peer-pair tunnels and IP routing; exact host integration is separated from the [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md), [relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md), and [ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md).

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

The diagram states required security ordering, not an approved kernel hook implementation.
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

For an A-to-B permission, both endpoints learn only the other's identity, node public key and tunnel addresses. B gains no reverse-initiation permission, and unrelated nodes remain invisible (ADR-029). There is no implied full-mesh peer list or implied allow-all return path. Return-traffic semantics (SG-13) and the P3 test matrix (SG-14) remain open.

Policy-view installation uses the ADR-029 deny barrier: validate the complete view, close the overlay packet gate, clear flows no longer allowed, install filter/peer/route state, verify it, then reopen the gate. A failed installation keeps the gate closed; rollback is a new higher revision, never a replayed old view (ADR-029). Wire revision fields, restart recovery, and the enforcement hook remain open under SG-16, PG-09 and PG-14.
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
| SG-13 | Exact ICMP/ICMPv6 classes and error handling, return-traffic semantics, fragments, non-port protocols, and IPv6 control traffic remain open. |
| SG-14 | The P3 test matrix remains open; ADR-029 settles the P1/P2 grant direction and minimal reciprocal peer view. |
| SG-16 | ADR-029 settles deny-barrier order and higher-revision rollback; wire revision fields, restart recovery, and implementation details remain open. |
| PG-14 | Specify how wireguard-go and Linux kernel WireGuard share direct/relay transport and enforce inbound packet policy. Define packet interception/delivery, source-binding/filter hooks, MTU behavior, and bounded queues without routing plaintext through infrastructure; the enforcement hook for the deny barrier remains open. |

Both gaps are tracked in the [backlog](../../TASKS/BACKLOG.md) and must be closed in the affected feature specifications.
The [test strategy](../TESTING/00-TEST-STRATEGY.md) must cover whichever host mechanisms are selected.
