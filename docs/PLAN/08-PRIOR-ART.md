# 08 — Prior Art

**Status:** Specified

This document records product-level design comparisons informing the Zerohub baseline dated 2026-12-02. It uses public project documentation as context, without describing or copying other VPN projects' source code. Similar ideas do not imply compatible clients, protocols, configuration formats or operational guarantees.

## Comparison boundary

Zerohub is specified as a self-hosted L3 WireGuard overlay with a controller, separate ciphertext relays and privileged member agents. Member nodes need no public IP; the controller and at least one relay must still be reachable by every node. Q-01 in the [backlog](../../TASKS/BACKLOG.md) settles the infrastructure deployment. No third-party SaaS is required.

The baseline does not interoperate with ZeroTier, Tailscale, Headscale, NetBird or Nebula clients/protocols. WireGuard is the chosen encrypted data-plane building block, not a promise that a manually configured plain WireGuard client can enroll in or operate as a Zerohub member.

## Comparison catalog

The project descriptions below are a baseline comparison, not a current exhaustive feature matrix, benchmark, security ranking or licensing determination. Source labels resolve to official documentation in the source catalog.

| Prior art | What it does at the product level | Ideas used for comparison | Zerohub's deliberate boundary | Sources |
|---|---|---|---|---|
| ZeroTier | Provides an encrypted peer-to-peer network with virtual Ethernet semantics. | Centrally administered membership and peer connectivity independent of physical network location. | L3/IP routing only; WireGuard encryption; no L2 switch, Ethernet bridging, broadcast or multicast emulation. | S-01 |
| Tailscale | Coordinates WireGuard-based device networking with direct and encrypted relayed paths. | Separate control/data planes; encrypted relay fallback; path discovery and direct-path upgrade. | Entire installation is self-hosted; own controller/control protocol and relay protocol; no Tailscale-client compatibility. | S-02, S-03 |
| Headscale | Provides a self-hosted implementation of the Tailscale control server. | Self-operated coordination as a deployment choice. | Zerohub is an independent product and protocol, not an alternative Tailscale control server. | S-04 |
| NetBird | Coordinates authorized clients into a WireGuard mesh and supports self-hosted deployment. | Administrative coordination, identity integration and separation of coordination from packet transport. | Zerohub's own gRPC machine-key authentication, relay service, tenancy and receiving-agent policy contract are specified independently. | S-05, S-06 |
| Nebula | Provides an L3 peer network with PKI-based trust and lighthouse-assisted discovery/traversal. | Explicit trust relationships, group-oriented network access and reachable discovery infrastructure. | WireGuard data plane; live controller membership/policy; machine-key authentication rather than adopting Nebula's certificate or wire formats. | S-07, S-08 |
| Plain WireGuard | Encapsulates encrypted IP traffic over UDP using configured peers and cryptokey routing; key distribution and pushed configuration are outside its scope. | Use an established tunnel protocol and constrain peer source addresses through AllowedIPs. | Add enrollment, IPAM, policy compilation, peer distribution, traversal, relay and DNS around the tunnel building block. | S-09 |

## Design lessons and their limits

### Separate coordination from traffic transport

Tailscale's public control/data-plane model is useful prior art for distinguishing configuration authority from packet transport (S-02). Zerohub independently specifies `zerohub-controller` for coordination and `zerohubd` for endpoint encryption and policy enforcement. An established tunnel is intended to survive a controller restart using its last netmap, subject to the unresolved validity/expiry contract SG-01.

An outage-resistant tunnel does not imply a decentralized membership authority. ADR-003 retains one controller deployment as the installation's authority. The controller remains fully trusted for membership until the proposed optional network lock in ADR-019 is approved, enabled and tested.

### Make relay fallback explicit

Direct and encrypted relayed paths are documented product concepts in Tailscale (S-03). Zerohub specifies its own `zerohub-relay` TCP/TLS and UDP transports, controller-signed relay tokens and relay map. Relays forward already encrypted WireGuard packets and cannot decrypt their payloads.

The design takes no dependency on another VPN's public relay fleet or relay protocol. It does not claim to hide endpoints, packet size, timing or communication relationships from relay operators. Relay availability and bandwidth remain operational responsibilities under Q-03.

### Keep reachable infrastructure visible

Nebula's lighthouse documentation illustrates the role of explicitly reachable discovery hosts (S-08). Zerohub uses its own controller for candidate exchange and relays for STUN and fallback transport. Private member addresses do not eliminate the rendezvous requirement.

A reverse tunnel or existing port-forward may supply reachability under Q-01. Such a deployment still needs a reachable service endpoint and a defined TLS/protocol arrangement; it is not evidence that arbitrary HTTP proxies support the planned transport. PG-07 captures that integration gap.

### Keep L2 outside the baseline

ZeroTier's product documentation describes virtual Ethernet networking (S-01). That is comparison context for ADR-002, not a feature commitment. Zerohub routes IP packets and excludes L2 bridging and broadcast/multicast emulation.

The comparison supplies no claim that one design is universally faster or safer. Any future L2 proposal requires a product-owner-approved ADR, a revised threat model and explicit acceptance evidence.

### Distinguish a tunnel primitive from a managed overlay

WireGuard leaves key distribution and pushed configuration to other layers (S-09). Zerohub therefore specifies those layers explicitly rather than attributing enrollment, dynamic policy, relay transport or internal DNS to WireGuard itself.

Using WireGuard does not make Zerohub a compatible controller for another WireGuard-based VPN. The control protocol, machine identity, peer visibility, lifecycle, traversal messages and relay authorization remain Zerohub-specific contracts.

## Accepted and proposed decision connections

| Decision | Comparison relevance | Status in this baseline |
|---|---|---|
| ADR-001 | Go throughout instead of Rust or a split Go/Rust toolchain. | Accepted (specification) |
| ADR-002 | L3 WireGuard overlay instead of virtual Ethernet or hub-only traffic routing. | Accepted (specification) |
| ADR-003 | One live self-hosted coordination authority instead of decentralized coordination or static CA-only membership. | Accepted (specification) |
| ADR-005..ADR-008 | Own control authentication, key separation, traversal and ciphertext relay contracts. | Accepted (specification) |
| ADR-013 | Receiving-agent default-deny enforcement and minimized peer visibility. | Accepted (specification) |
| ADR-018 | Embedded SPA stack choice is not inferred from another project's UI. | Proposed; Q-07 |
| ADR-019 | Additional independent membership signatures are not a baseline guarantee. | Proposed; optional P5 |
| ADR-020 | Prior art is permitted; copied VPN project code is not. Libraries are subject to their licenses and SBOM tracking. | Accepted (specification); own license remains Q-08 |

Full rationale belongs in the [decision log](../../MEMORY/DECISIONS.md). This comparison neither changes ADR statuses nor selects answers to the open questions.

## Source catalog

Official source locators accompany the baseline comparison dated 2026-12-02. Live page contents were not available to verify in this drafting session; recheck the references before relying on version-specific behavior. URLs are source locators, not runtime dependencies. No project implementation source was studied for this document.

| Label | Official source | Locator |
|---|---|---|
| S-01 | ZeroTier documentation — The Protocol; product-level Ethernet/peer-network overview only | `https://docs.zerotier.com/protocol/` |
| S-02 | Tailscale documentation — Control and data planes | `https://tailscale.com/docs/concepts/control-data-planes` |
| S-03 | Tailscale documentation — Connection types | `https://tailscale.com/docs/reference/connection-types` |
| S-04 | Headscale project README — project description only | `https://github.com/juanfont/headscale` |
| S-05 | NetBird documentation — How NetBird Works | `https://docs.netbird.io/about-netbird/how-netbird-works` |
| S-06 | NetBird documentation — Advanced self-hosted guide; deployment availability only | `https://docs.netbird.io/selfhosted/selfhosted-guide` |
| S-07 | Nebula documentation — Introduction to Nebula | `https://nebula.defined.net/docs/` |
| S-08 | Nebula documentation — Lighthouse configuration; discovery-host role only | `https://nebula.defined.net/docs/config/lighthouse/` |
| S-09 | WireGuard — Conceptual Overview | `https://www.wireguard.com/` |

Future comparisons should recheck primary documentation and record the date. Version-specific feature parity, operational pricing, legal conclusions and comparative performance are not established here. Zerohub's own behavior is defined by its specification and future test evidence.
