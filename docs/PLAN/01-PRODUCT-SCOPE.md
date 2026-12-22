# 01 — Product Scope

**Status:** Specified.

This document defines the baseline product boundary for Zedhub, including the intended user surfaces, phase allocation, exclusions, and decisions that remain conditional. It separates specified behavior from later options without claiming delivery.

## Product boundary

Zedhub provides private L3 connectivity between enrolled devices using WireGuard. Member nodes initiate outbound connections and require neither public IP addresses nor operator-configured port forwarding.

Member nodes need no public IP, but the controller and at least one relay must be reachable by every node as rendezvous infrastructure. A public VPS is the reference deployment; an existing port-forward or reverse tunnel is an alternative. Reachability, domain, and TLS certificate source remain [Q-01](../../TASKS/BACKLOG.md).

All coordination and relay services are self-hosted. Direct peer traffic is preferred when traversal succeeds; relay forwarding is the secure fallback from the first packet when a direct path is unavailable. Neither controller nor relay receives plaintext user traffic.

## Included capabilities

| Area | Included scope | Phase |
|---|---|---|
| Foundation | Go module, quality checks, CI, target builds, NAT lab, protobuf checks, signing skeleton | P0 |
| Coordination | Networks, nodes, pre-auth keys, stable IP allocation, SQLite store, audit table | P1 |
| Control | Outbound gRPC session, machine-key challenge authentication, netmap stream | P1 |
| Overlay | Linux agent, WireGuard interface, direct connection with a reachable peer | P1 |
| Local control | `up`, `down`, `status`, `ping <peer>` through the local agent socket | P1 |
| Traversal | STUN, candidate exchange, encrypted disco probes, hole punching, roaming, port mapping | P2 |
| Relay | Authenticated TLS/TCP forwarding, relay map, home-relay selection; UDP forwarding later (ADR-168) | P2 |
| Diagnostics | `zedhub netcheck` | P2 |
| Identity | Local accounts, global-admin TOTP, sessions, optional OIDC | P3 |
| Policy | Admin RBAC, versioned ACLs, policy assertions, peer visibility, receiving-node filtering | P3 |
| Lifecycle | Manual approval, tags, node-key expiry and re-authentication | P3 |
| Naming | Local resolver, internal names, split DNS, forwarding to previous resolver | P3 |
| Administration | Embedded console, API tokens, REST coverage of every console action | P4 |
| Routing | Approved subnet routers and exit nodes subject to ACL | P4 |
| Platforms | Windows and macOS agents, alongside Linux | P4 |
| Operations | Metrics, logs, alerts, packages, container images | P4 |
| Release readiness | Backup/restore, fuzzing, external review, performance evidence, user/operator documentation | P5 |

P1 enrollment uses pre-auth keys. Interactive login is part of the enrollment design, with identity work in P3. The phase list does not imply that an early phase already satisfies the final security or product acceptance gate.

## User and operator surfaces

| Surface | Intended scope |
|---|---|
| `zedhub` | Device operator commands; local socket communication with `zedhubd` |
| REST `/api/v1` | Management of networks, nodes, enrollment, policy, routes, identity, tokens, audit, relays, health |
| Console | Browser administration using management API capabilities |
| `zedhub-controller admin ...` | Bootstrap and break-glass operations on the controller host |
| Agent control session | Machine-authenticated coordination; separate from human administration |

Roles are owner, network-admin, network-auditor, and member. Their permissions are specified in [admin RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md); no unrestricted right is inferred from a role name here.

## Conditional scope and proposals

| Item | Baseline treatment | Decision reference |
|---|---|---|
| SQLite default and PostgreSQL backend | Proposed storage split; SQLite work is planned in P1, PostgreSQL in P5 | ADR-004; [Q-04](../../TASKS/BACKLOG.md) |
| External OIDC | Optional identity integration | ADR-012; [Q-05](../../TASKS/BACKLOG.md) |
| Multi-network device membership | Deferred; exactly one network per node in baseline | ADR-010; [Q-06](../../TASKS/BACKLOG.md) |
| SvelteKit static console | Proposed stack; embedded console remains the intended surface | ADR-018; [Q-07](../../TASKS/BACKLOG.md) |
| HA controller | Later conditional work; topology details are not settled here | [Q-11](../../TASKS/BACKLOG.md) |
| Network lock | Proposed Phase 5 option, no baseline membership-protection guarantee | ADR-019 in [decisions](../../MEMORY/DECISIONS.md) |

Until network lock is available and enabled, the controller is fully trusted for membership. A controller compromise can add a rogue peer; the threat model and release documentation must preserve this limitation.

## Excluded capabilities

| Exclusion | Boundary |
|---|---|
| L2/Ethernet bridging | No virtual Ethernet switch or shared broadcast domain |
| Broadcast/multicast emulation | No overlay emulation of these traffic classes |
| Mobile applications | No iOS or Android client in the baseline |
| Other VPN compatibility | No compatible client protocol or wire format |
| Hosted SaaS | No hosted Zedhub service offering or required SaaS dependency |
| Kubernetes operators | Compose and systemd are the deployment paths |
| Port spraying | No birthday-paradox probing for hard NAT |
| Copied VPN implementation | Prior-art comparison only; separately licensed libraries are permitted |

## Delivery and completion

Phases run in order: phase N+1 starts only after phase N meets its exit criteria. The [roadmap](05-IMPLEMENTATION-ROADMAP.md) defines those gates and the [task index](../../TASKS/README.md) holds executable work cards.

The final release requires the [acceptance criteria](06-ACCEPTANCE-CRITERIA.md), abuse-case evidence, and no open critical/high security finding. A document marked Specified supplies intent only.

## Scope decisions still required

First-release platform selection is [Q-09](../../TASKS/BACKLOG.md). Scale and relay availability are Q-02 and Q-03. License, retention, repository/CI/tracker, and release-key custody are Q-08, Q-10, Q-12, and Q-13 in the [backlog](../../TASKS/BACKLOG.md). These answers may change delivery planning; they do not authorize additional features by implication.
