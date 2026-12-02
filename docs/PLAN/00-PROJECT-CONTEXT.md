# 00 — Project Context

**Status:** Specified.

This document establishes the purpose, deployment context, component vocabulary, and authority of the Zerohub baseline specification dated 2026-12-02. It describes the intended system; no implementation exists at this baseline.

## Purpose

Zerohub connects devices into private virtual networks operated by the installation owner. Member nodes need no public IP address and initiate outbound connections, including when behind NAT, CGNAT, home routers, or mobile hotspots.

Member nodes need no public IP, but a rendezvous point must be reachable by all nodes. The controller and at least one relay must be reachable from every node. A small VPS with a public address is the expected deployment; an existing port-forward or reverse tunnel is an alternative. Host, domain, and certificate choices remain [Q-01](../../TASKS/BACKLOG.md).

The controller coordinates membership and connectivity. WireGuard encrypts traffic between endpoints. Agents select a direct peer path when NAT traversal succeeds and use a self-hosted relay when it does not. A relay forwards ciphertext it cannot decrypt.

## Baseline authority

| Item | Authority |
|---|---|
| Baseline date | 2026-12-02 |
| Decision maker | Product owner |
| Accepted design choices | [ADR-001 through ADR-020](../../MEMORY/DECISIONS.md), except entries explicitly marked Proposed |
| Owner decisions still needed | [Q-01 through Q-13](../../TASKS/BACKLOG.md) |
| Delivery sequence | [Implementation roadmap](05-IMPLEMENTATION-ROADMAP.md) |
| Completion evidence | [Acceptance criteria](06-ACCEPTANCE-CRITERIA.md) and task records |

The baseline specifies a target, not a report of completed work. A proposal remains a proposal until the owner records its decision. An unanswered question must not silently become a default.

## Components

| Component | Binary or surface | Intended role |
|---|---|---|
| Controller | `zerohub-controller` | Networks, nodes, public keys, IP allocation, ACL compilation, netmaps, REST API, embedded console |
| Relay | `zerohub-relay` | Ciphertext forwarding and STUN binding responses |
| Agent | `zerohubd` | Device keys, controller session, WireGuard, traversal, local filter, local DNS |
| CLI | `zerohub` | Local agent control and connectivity diagnostics |
| Admin CLI | `zerohub-controller admin ...` | Controller-host bootstrap and break-glass administration |
| Console | Browser surface embedded in controller | Administration with REST API parity |

Controller and relay hosts run Linux. Agents target Linux, Windows, and macOS; the first release platform set remains [Q-09](../../TASKS/BACKLOG.md).

## Connectivity model

```text
                       reachable controller
                      /                    \
             outbound control        outbound control
                    /                        \
        node A / zerohubd <--- WireGuard ---> node B / zerohubd
                    \                        /
                     \-- reachable relay --/
                         ciphertext only
```

Control sessions carry coordination data. Direct and relayed paths carry end-to-end encrypted user traffic. A reachable control plane does not guarantee a direct data path; hard NAT can require the relay.

The reference control transport is gRPC over TLS 1.3 on port 443. Relay forwarding uses TLS on TCP 443 and UDP. Detailed contracts belong in the [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md) and [relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md).

## Operating context

| Context | Consequence |
|---|---|
| All components are self-hosted | No third-party SaaS is required for coordination or forwarding |
| Network is the tenancy unit | A node belongs to exactly one network in the baseline |
| Members may be compromised | Receiving agents enforce ACLs; membership alone grants no general reachability |
| Relays are outside the plaintext boundary | Relay access is authenticated and forwarding remains ciphertext-only |
| Controller holds membership authority | Until network lock, a compromised controller can admit rogue nodes |
| Connectivity changes during use | Agents need roaming, path selection, and reconnect behavior |
| Existing address use may overlap | Per-network IPv4 prefixes must be configurable |

The controller never receives node private keys. It is nevertheless fully trusted for network membership until the proposed Phase 5 network-lock option in ADR-019. Encryption alone does not remove that trust.

## Specification boundaries

The baseline is an L3 IP overlay, wire-incompatible with ZeroTier, Tailscale, Headscale, NetBird, and Nebula. These projects may inform [prior-art comparison](08-PRIOR-ART.md); their source code is not a design input to copy.

L2 bridging, broadcast or multicast emulation, mobile applications, a hosted SaaS offering, and Kubernetes operators are outside the baseline. See [product scope](01-PRODUCT-SCOPE.md) for phase boundaries and conditional work.

## Document responsibilities

| Location | Meaning |
|---|---|
| [docs index](../README.md) | Target specification: what must be true |
| [TASKS](../../TASKS/README.md) | Ordered implementation work and evidence required to finish it |
| [MEMORY](../../MEMORY/README.md) | Work actually completed, decisions, and reasons |

Requirements use permanent IDs in [functional requirements](02-REQUIREMENTS.md), [non-functional requirements](03-NON-FUNCTIONAL-REQUIREMENTS.md), and [constraints](04-CONSTRAINTS-AND-ASSUMPTIONS.md). Delivery tasks must link back to the applicable specification rather than reinterpret it.

## Unresolved deployment context

Scale is [Q-02](../../TASKS/BACKLOG.md); relay hosts and bandwidth cost are [Q-03](../../TASKS/BACKLOG.md). Storage confirmation, identity integration, console stack, and HA remain Q-04, Q-05, Q-07, and Q-11 respectively in the same backlog. No deployment capacity or operating-cost claim follows from this baseline.
