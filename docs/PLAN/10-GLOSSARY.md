# 10 — Glossary

**Status:** Specified

This glossary fixes terminology for the Zerohub baseline dated 2026-12-02 so specifications, tasks and records use the same component names, trust boundaries and identifier schemes. Terms describe the target design and do not claim implemented behavior.

## Product and component terms

| Term | Meaning in Zerohub | Specification |
|---|---|---|
| Zerohub | A self-hosted L3 mesh VPN with coordinated membership, WireGuard traffic and direct/relayed paths. | [Scope](01-PRODUCT-SCOPE.md) |
| Installation | One self-hosted controller deployment and its configured relays/networks. It has no required third-party SaaS dependency. | [System architecture](../ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md) |
| Network | Tenancy and policy unit hosted by a controller. A node belongs to exactly one network in the baseline. | [Components](../ARCHITECTURE/01-COMPONENTS-AND-BOUNDARIES.md) |
| Node / member | A device identity enrolled into a network and operated by an agent. | [Lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) |
| Peer | Another node made available by the controller under the compiled network policy. Visibility does not replace packet enforcement. | [Netmap](../PROTOCOL/01-NETMAP.md) |
| Controller | `zerohub-controller`: Linux coordination server for membership, public keys, IPAM, policy, netmaps, REST API and embedded console. | [Controller](../ARCHITECTURE/02-CONTROLLER.md) |
| Relay | `zerohub-relay`: Linux service forwarding WireGuard ciphertext, authenticating authorized relay use and answering STUN binding requests. | [Relay](../ARCHITECTURE/06-RELAY.md) |
| Agent | `zerohubd`: Linux/Windows/macOS endpoint service holding node private keys and managing control, WireGuard, traversal, packet filtering and local DNS. | [Agent](../ARCHITECTURE/03-AGENT.md) |
| CLI | `zerohub`: local client of `zerohubd`; planned commands are `up`, `down`, `status`, `ping <peer>` and `netcheck`. | [Agent](../ARCHITECTURE/03-AGENT.md) |
| Admin CLI | `zerohub-controller admin ...`: controller-host bootstrap and break-glass administration. | [Controller](../ARCHITECTURE/02-CONTROLLER.md) |
| Console | Browser-based administration embedded in the controller. Every console action has a REST API equivalent. | [Console](../FRONTEND/00-CONSOLE.md) |
| Reachable rendezvous | Infrastructure every member can contact for coordination and fallback. Members need no public IP, but the controller and at least one relay must be reachable. | [Topologies](../DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md); Q-01 |
| Self-hosted | Operated infrastructure under the installation operator's control; does not mean infrastructure can be unreachable. | [Context](00-PROJECT-CONTEXT.md) |

## Network and packet terms

| Term | Meaning in Zerohub | Specification |
|---|---|---|
| L3 overlay | Routed IP connectivity above an existing underlay; excludes virtual Ethernet, bridging and broadcast/multicast emulation. | [Data plane](../ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md) |
| Underlay | Existing IP connectivity carrying encrypted overlay packets and coordination traffic. | [System architecture](../ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md) |
| Control plane | Controller/agent coordination, membership, public-key distribution, candidates, policy and netmap updates. | [Control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md) |
| Data plane | IP packets encrypted/decrypted at agent endpoints and transported directly or as ciphertext through a relay. | [Data plane](../ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md) |
| WireGuard | Chosen encrypted tunnel protocol. wireguard-go is the userspace default; Linux kernel WireGuard is used when available. | [Data plane](../ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md) |
| AllowedIPs | WireGuard peer address/route binding, restricted to that peer's assigned addresses plus admin-approved routes. | [Addressing/routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) |
| Direct path | Encrypted peer-to-peer packet path without a forwarding relay. | [NAT traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md) |
| Relay path | Path carrying already encrypted WireGuard packets through a self-hosted relay. | [Relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md) |
| End-to-end encryption | WireGuard encryption between agent endpoints. Controllers and relays never receive plaintext user traffic. | [Trust boundaries](../SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md) |
| NAT | Underlay address/port translation that can obstruct unsolicited peer packets. | [NAT lab](../TESTING/01-NAT-LAB.md) |
| CGNAT | Carrier-grade NAT in an upstream network; members behind it still initiate outbound connections. | [NAT traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md) |
| STUN | Binding discovery used to learn a reflexive endpoint from a relay's STUN service. | [NAT traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md) |
| Candidate | Local, reflexive or relay endpoint information exchanged through the controller for path discovery. | [Netmap](../PROTOCOL/01-NETMAP.md) |
| Reflexive address | Public-facing address/port observed by the STUN responder for a node's probe. | [NAT traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md) |
| Hole punching | Coordinated outbound UDP probing to establish usable NAT mappings for a direct path. | [NAT traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md) |
| Disco | Authenticated encrypted path-discovery messages using a distinct disco key; includes ping/pong and rendezvous hints. | [Disco messages](../PROTOCOL/02-DISCO-MESSAGES.md) |
| Hard NAT | Endpoint-dependent mapping behavior that can prevent direct traversal, especially on both sides. Baseline symmetric-to-symmetric lab traffic uses relay. | [NAT lab](../TESTING/01-NAT-LAB.md) |
| Port mapping | UPnP-IGD, NAT-PMP or PCP attempts when offered by the local router; no manual member port-forward is required. | [NAT traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md) |
| Roaming | A member's underlay IP/network changes while the agent discovers and selects a working secure path. | [Failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md) |
| Home relay | Relay selected by an agent using measured latency from the controller-provided relay map. | [Relay](../ARCHITECTURE/06-RELAY.md) |
| Relay map | Controller-distributed description of available relay infrastructure. | [Netmap](../PROTOCOL/01-NETMAP.md) |
| IPAM | Controller allocation of stable per-node/per-network addresses from configured prefixes. | [Addressing/routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) |
| ULA | IPv6 unique local addressing; the specified per-network prefix is /48. | [Addressing/routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) |
| Subnet router | Approved agent endpoint advertising LAN prefixes; forwarding requires route approval and ACL authorization. | [Addressing/routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) |
| Exit node | Approved agent endpoint advertising `0.0.0.0/0, ::/0` for onward traffic. It decrypts at its endpoint and has a different trust role from a relay. | [Addressing/routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) |
| Internal DNS | Agent-local resolution of `<node>.<network>.<base-domain>` with forwarding of other queries to the previous resolver. `zh.internal` is the default initial value. | [DNS](../ARCHITECTURE/08-DNS.md) |
| Split DNS | Admin-configured selection of DNS handling by name/domain scope. | [DNS](../ARCHITECTURE/08-DNS.md) |

## Identity, policy and lifecycle terms

| Term | Meaning in Zerohub | Specification |
|---|---|---|
| Machine key | Long-lived Ed25519 device identity used to sign the controller's authentication challenge. Its private half remains on the node. | [Key management](../SECURITY/03-KEY-MANAGEMENT.md) |
| Node key | Rotating Curve25519 WireGuard key with expiry; 180 days is the default initial value. It is distinct from machine identity. | [Key management](../SECURITY/03-KEY-MANAGEMENT.md) |
| Disco key | Separate Curve25519 key used for authenticated encrypted traversal probes. | [Disco messages](../PROTOCOL/02-DISCO-MESSAGES.md) |
| Pre-auth key | Enrollment credential with single-use/reusable behavior, expiry and optional tags. It is not a node's private cryptographic key. | [Lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) |
| Relay token | Controller-signed authorization checked by a relay before allowing forwarding use. | [Relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md) |
| API token | Administrative API credential constrained by its defined scopes and authorization; controller storage holds its hash. | [Management API](../API/01-MANAGEMENT-API.md) |
| Session | Browser authentication state using a same-origin cookie and CSRF-protected mutations. | [Identity/sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) |
| OIDC | Optional external identity integration; whether to use an in-house service remains Q-05. | [Identity/sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) |
| TOTP | Time-based additional authentication factor required for global admins. | [Identity/sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) |
| RBAC | Role-based admin authorization using owner, network-admin, network-auditor and member with explicit network/global scope. | [Admin RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md) |
| ACL policy | Versioned validated JSON rules and assertions defining allowed source/destination/port relationships. Default deny applies. | [ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md) |
| PDP | Policy decision point: the controller validates and compiles policy. | [ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md) |
| PEP | Policy enforcement point: each receiving agent applies its inbound packet filter on every packet. | [ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md) |
| Visibility minimization | A node receives information only about peers it may talk to under compiled policy. | [Netmap](../PROTOCOL/01-NETMAP.md) |
| Netmap | Per-node controller view containing authorized peers and associated configuration, with update sequencing/resync defined by protocol. | [Netmap](../PROTOCOL/01-NETMAP.md) |
| Pending | Enrolled node awaiting required admin approval; not an authorized active member. | [Lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) |
| Active | Node authorized under lifecycle and current policy/key conditions. | [Lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) |
| Expired | Node whose node-key expiry requires re-authentication before authorized operation resumes. | [Lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) |
| Disabled | Administratively disabled membership; exact transition and propagation rules belong to lifecycle/SG-01. | [Lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) |
| Removed | Membership removed from the network; re-enrollment and historical/audit behavior follow the lifecycle contract. | [Lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) |
| Network lock | Proposed optional P5 requirement for independent admin signatures on peer node keys. Until enabled, the controller is fully trusted for membership. | [Decisions](../../MEMORY/DECISIONS.md), ADR-019 |
| Fail closed | Reject or stop unauthorized/insecure operation when a secure authorized path is unavailable; never fall back to plaintext or unauthenticated traffic. | [Security controls](../SECURITY/05-SECURITY-CONTROLS-BASELINE.md) |
| Audit event | Security-relevant admin action record written in the same transaction as its persistent state mutation. | [Data model](../DATABASE/00-DATA-MODEL.md) |
| IDOR | Insecure direct object reference: an authorization failure allowing access through a resource identifier, including cross-network access. | [Attack catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), AB-15 |

## Planning, evidence and identifier terms

| Term or prefix | Meaning | Authority |
|---|---|---|
| Specified | Target behavior is documented; implementation and passing tests are not implied. | [Documentation map](../README.md) |
| Proposed ADR | Owner decision still required; alternatives and consequences are recorded without claiming acceptance. | [Decisions](../../MEMORY/DECISIONS.md) |
| Accepted (specification) | Product-owner design decision, dated 2026-12-02 for the baseline; not proof of delivery. | [Decisions](../../MEMORY/DECISIONS.md) |
| `docs/` | What must be true: target specification. | [Documentation map](../README.md) |
| `TASKS/` | What work is planned, its order and evidence for completion. | [Task guide](../../TASKS/README.md) |
| `MEMORY/` | Completed work, decisions, rationale and changelog; feature-spec storage is documented separately. | [Memory guide](../../MEMORY/README.md) |
| `P<phase>-<nn>` | Task identifier; a phase gate must pass before the following phase starts. | [Task conventions](../../TASKS/00-TASK-CONVENTIONS.md) |
| `FR-nn`, `NFR-nn`, `C-nn` | Functional requirement, non-functional requirement and constraint identifiers. | [FRs](02-REQUIREMENTS.md), [NFRs](03-NON-FUNCTIONAL-REQUIREMENTS.md), [constraints](04-CONSTRAINTS-AND-ASSUMPTIONS.md) |
| `AC-nn`, `R-nn` | Acceptance criterion and risk identifiers. | [Acceptance](06-ACCEPTANCE-CRITERIA.md), [risks](07-RISK-REGISTER.md) |
| `AB-nn` | Canonical abuse-case identifier; baseline case meanings AB-01..AB-25 are fixed. | [Attack catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) |
| `DET-nn`, `SC-nn` | Detection rule and security-control identifiers. | [Detection](../SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md), [controls](../SECURITY/05-SECURITY-CONTROLS-BASELINE.md) |
| `Q-nn`, `PG-nn`, `SG-nn` | Open owner question, plan gap and security gap; unresolved references are not implicit decisions. | [Backlog](../../TASKS/BACKLOG.md) |
| `ADR-NNN` | Architecture decision record with context, decision, alternatives and consequences. | [Decisions](../../MEMORY/DECISIONS.md) |
| Target | Unmeasured desired result, with an explicit method/environment needed for comparison. | [Performance method](../PERFORMANCE/00-TARGETS-AND-METHOD.md) |
| Estimate | Planning judgment, distinguished from measured evidence and settled requirements. | [NFRs](03-NON-FUNCTIONAL-REQUIREMENTS.md) |
| Initial value | Starting configuration value specified for review, not an empirical claim. | [NFRs](03-NON-FUNCTIONAL-REQUIREMENTS.md) |
| NAT lab | Linux network namespaces and nftables fixtures for controlled NAT, CGNAT and path/fault tests. | [NAT lab](../TESTING/01-NAT-LAB.md) |
| SBOM | Software bill of materials tracking included third-party components and their license information. | [CI/release](../DEVOPS/01-CI-CD-AND-RELEASE.md) |
| Phase gate | Required exit evidence that blocks work on the next phase until met. | [Roadmap](05-IMPLEMENTATION-ROADMAP.md) |

## Terminology guardrails

Do not use machine key, node key, pre-auth key and API token interchangeably. Do not call a relay an exit node, equate peer visibility with authorization enforcement, or describe a controller restart test as proof of HA. Protocol version constants, address prefixes and named architecture identifiers are specification identifiers rather than measured performance values.

Wire incompatibility with other VPN products remains part of scope even where prior art uses similar words. For comparison context, see [prior art](08-PRIOR-ART.md); for unresolved meanings or contracts, use [backlog](../../TASKS/BACKLOG.md) references rather than inventing terminology that settles a design choice.
