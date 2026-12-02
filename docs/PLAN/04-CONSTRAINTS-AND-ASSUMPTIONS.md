# 04 — Constraints and Assumptions

**Status:** Specified.

This document records the fixed technical and delivery constraints of the Zerohub baseline dated 2026-12-02, distinguishes conditional proposals from accepted choices, and names assumptions that still need owner confirmation. C IDs are permanent and never reused.

## Constraint interpretation

Accepted ADRs constrain implementation. Proposed ADRs describe planned alternatives awaiting confirmation. Neither a phase assignment nor an example deployment resolves an open owner question. The authoritative decision record is [MEMORY/DECISIONS](../../MEMORY/DECISIONS.md).

## Product and implementation constraints

| ID | Constraint | Basis |
|---|---|---|
| C-01 | Controller, relay, agent, and CLI use Go with one module and a toolchain pinned in `go.mod`; no version is selected in this baseline | ADR-001 |
| C-02 | The overlay is L3 IP routing over WireGuard peer-pair tunnels; no L2 bridging or broadcast/multicast emulation | ADR-002 |
| C-03 | wireguard-go is the userspace default; Linux kernel WireGuard is used when available | ADR-002 |
| C-04 | One controller deployment is the installation's sole coordination authority and holds its state | ADR-003 |
| C-05 | Member nodes initiate outbound connections and need no public address or manual port forwarding | Product boundary |
| C-06 | Controller and at least one relay must be reachable from every node; reference deployment is a public VPS, with actual host/domain/TLS source unresolved | Q-01 |
| C-07 | Agent control uses gRPC over TLS 1.3 on port 443 with an Ed25519 machine-key nonce signature | ADR-005 |
| C-08 | Machine, node, and disco private keys stay on their generating node; controller stores/transmits public keys only | ADR-006 |
| C-09 | Node key is a rotating Curve25519 WireGuard key with expiry; default lifetime is 180 days (initial value), and expiry requires re-authentication | ADR-006 |
| C-10 | NAT traversal uses STUN, controller-mediated candidates, authenticated encrypted disco probes, and concurrent hole punching | ADR-007 |
| C-11 | Port mapping attempts use UPnP-IGD, NAT-PMP, and PCP where offered; baseline excludes birthday-paradox port spraying | ADR-007 |
| C-12 | Hard NAT on both sides can require relay; direct connectivity is not universal | ADR-007 |
| C-13 | Relay forwards WireGuard ciphertext over TLS on TCP 443 and UDP, authenticating controller-signed relay tokens | ADR-008 |
| C-14 | Per-network IPv4 prefixes are configurable, defaulting to allocation from 100.64.0.0/10; each network receives an IPv6 /48 ULA prefix | ADR-009 |
| C-15 | Network is the tenancy unit; a node belongs to exactly one network in the baseline | ADR-010; Q-06 |
| C-16 | Enrollment supports expiring single-use/reusable pre-auth keys and interactive login, with optional network approval | ADR-011 |
| C-17 | Local accounts use Argon2id and global-admin TOTP; optional OIDC integration remains an operator choice | ADR-012; Q-05 |
| C-18 | ACL defaults to deny, is compiled per node, minimizes peer visibility, and is enforced inbound on receiving agents | ADR-013 |
| C-19 | Local DNS uses configurable `<node>.<network>.<base-domain>` naming, `zh.internal` as an initial value, split DNS, and previous-resolver forwarding | ADR-014 |
| C-20 | Subnet/exit advertisements require admin approval and ACL enforcement; delivery starts in P4 | ADR-015 |
| C-21 | Agents target Linux amd64/arm64/armv7, Windows 10/11 with Wintun, and macOS with utun; controller and relay target Linux amd64/arm64 only | ADR-016; first release Q-09 |
| C-22 | Distribution uses static binaries, container images, Compose or systemd; reference deployment supports ACME or operator certificates | ADR-017 |
| C-23 | Console is embedded in the controller and every console capability exists in REST; same-origin cookie sessions require CSRF protection | Component boundary; ADR-018 stack proposed |
| C-24 | No source code is copied from other VPN projects; licensed libraries are permitted and tracked in an SBOM | ADR-020; own license Q-08 |

Port numbers, address prefixes, algorithm names, architecture names, and Windows version identifiers above are protocol or platform selections, not unmeasured performance claims.

## Security and delivery constraints

| ID | Constraint | Verification reference |
|---|---|---|
| C-25 | Controller and relay never see plaintext user traffic; secure-path failure fails closed | [WireGuard data plane](../ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), AB-10 |
| C-26 | Peer AllowedIPs contain exactly the peer's assigned addresses plus approved routes | [Routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md), AB-03 |
| C-27 | Every API request is authorized; every state-changing admin action writes an audit event in the same transaction | [API standards](../API/00-API-STANDARDS.md) |
| C-28 | Every protocol parser is size-bounded and fuzzed; network reads are never unbounded | [Test strategy](../TESTING/00-TEST-STRATEGY.md), AB-04 |
| C-29 | Local control socket permits only root/Administrators and an explicitly configured operator group | [Agent](../ARCHITECTURE/03-AGENT.md), AB-20 |
| C-30 | No secrets or real user data enter the repository, fixtures, logs, or test output; pasted chat credentials are never written to files | [Security controls](../SECURITY/05-SECURITY-CONTROLS-BASELINE.md), AB-21 |
| C-31 | Security-relevant work is incomplete without applicable AB-nn tests | [Abuse cases](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) |
| C-32 | Phase N+1 starts only after phase N passes its exit criteria | [Roadmap](05-IMPLEMENTATION-ROADMAP.md) |
| C-33 | Feature work does not alter `docs/PLAN/` or `docs/SECURITY/` as a side effect | [AGENTS](../../AGENTS.md) |
| C-34 | Protocol changes are versioned and backward compatible within a major version; `buf breaking` passes | [Control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md) |
| C-35 | L2, Kubernetes, SaaS dependencies, or copied VPN code require a product-owner-approved ADR before introduction | [AGENTS](../../AGENTS.md) |
| C-36 | Release binaries are reproducible from tagged source and signed; updater verifies signatures before installation | [Release](../DEVOPS/01-CI-CD-AND-RELEASE.md), Q-13 |
| C-37 | Every unmeasured performance quantity is labelled target, estimate, or initial value | [Non-functional requirements](03-NON-FUNCTIONAL-REQUIREMENTS.md) |

## Conditional proposals

| ID | Proposal, not an accepted guarantee | Resolution |
|---|---|---|
| C-38 | SQLite WAL default behind a repository interface, with PostgreSQL added in P5 and a shared backend test suite | Proposed ADR-004; [Q-04](../../TASKS/BACKLOG.md) |
| C-39 | Static SvelteKit SPA with static adapter, strict TypeScript, embedded using `go:embed` | Proposed ADR-018; [Q-07](../../TASKS/BACKLOG.md) |
| C-40 | Network lock adds offline-admin signatures to node keys and rejects unsigned peers as a P5 option | Proposed ADR-019; [decisions](../../MEMORY/DECISIONS.md) |

Until network lock, the controller is fully trusted for membership. A compromised controller can admit a rogue node. C-08 and C-25 do not prevent that membership attack; see AB-24 in the [attack-surface catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md).

## Deployment assumptions requiring confirmation

| Question | Assumption boundary | Effect if unanswered |
|---|---|---|
| Q-01 | Reachable controller/relay infrastructure, domain, certificate source are supplied by the operator | No deployable installation profile can be confirmed |
| Q-02 | Networks, nodes per network, and concurrent relayed sessions are specified by the owner | Numerical performance targets remain pending |
| Q-03 | Relay regions/hosts and bandwidth charging are known | No relay capacity or cost commitment |
| Q-04 | Proposed storage split is confirmed or replaced by PostgreSQL-only | Persistence implementation needs owner decision |
| Q-05 | Existing identity integration is requested or local accounts suffice initially | OIDC rollout remains conditional |
| Q-06 | Single-network membership meets baseline needs | Multi-network design remains deferred |
| Q-07 | Console stack is confirmed | Framework choice remains proposed |
| Q-08 | Own-code license is chosen | Distribution/legal terms remain unresolved |
| Q-09 | First-release platform subset is confirmed | Release matrix remains unresolved |
| Q-10 | Retention policy is confirmed | Proposed audit 1 year and operational logs 30 days are initial values only |
| Q-11 | HA need is confirmed | HA topology and recovery targets remain unresolved |
| Q-12 | Hosting, CI, and tracker are selected | No provider-specific workflow is assumed |
| Q-13 | Release-key custody is selected | No signing identity/custody mechanism is assumed |

All questions are maintained in [TASKS/BACKLOG](../../TASKS/BACKLOG.md). This table supplies dependencies, not answers.

## Known limitations

100.64.0.0/10 can overlap ISP or other VPN usage; configurable prefixes mitigate the conflict but do not prove a deployment is conflict-free. TCP 443 and outbound initiation improve reachability but do not guarantee passage through every proxy or egress policy. The [risk register](07-RISK-REGISTER.md) tracks these limitations.

The NAT lab is a reproducible test environment, not evidence that every internet NAT behaves like a lab profile. Controller outages preserve established tunnels on the last netmap while limiting receipt of new membership or policy changes; [failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md) must preserve that distinction.
