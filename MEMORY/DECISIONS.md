# 03 — Decision Log

**Status:** Specified — baseline dated 2026-12-02; Proposed decisions require owner confirmation.

This log records Zedhub's baseline architectural choices, why they were made, the alternatives considered, and their costs. Acceptance is acceptance of the specification, not a claim of implementation, measurement, or security validation.

## Format

Use this format for subsequent decisions:

```markdown
## ADR-NNN — Title

| Field | Value |
|---|---|
| Date | YYYY-MM-DD |
| Status | Proposed / Accepted (specification) / Superseded by ADR-NNN / Rejected |
| Task | P<phase>-<nn> |
| Decision maker | Named accountable owner |

**Context** — The need, constraints, and relevant evidence.

**Decision** — The chosen approach and its scope.

**Alternatives considered** — The recorded options and why they were not chosen.
Distinguish an evaluated alternative from an option still awaiting a decision.

**Consequences** — Benefits, costs, limitations, and conditions for revisiting.
Include disadvantages and link unresolved owner questions.
```

All baseline ADRs are dated 2026-12-02, have task `(baseline)`, and name the Product owner as decision maker.
ADRs use increasing identifiers that are never reused.
Keep superseded decisions and identify their successors.
A Proposed decision is unresolved and cannot be treated as an approved implementation choice.
Owner questions are tracked in the [backlog](../TASKS/BACKLOG.md).
The [baseline record](records/2026-12-02-DOC-baseline-specification.md) identifies this documentation change.

## ADR-001 — Go for every component

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — The controller, relay, agent, and CLI need a maintainable implementation with a small team's toolchain.

**Decision** — Implement every component in Go, using one module and a pinned toolchain version in `go.mod`. No particular toolchain version is selected here.

**Alternatives considered** — Rust with boringtun could reduce memory use but was judged to require slower development and offer fewer ready libraries for this design. Splitting Go and Rust would require maintaining two toolchains.

**Consequences** — A shared language and module simplify development and builds. Platform integration and performance still need validation; language selection provides no measured memory or throughput guarantee.

## ADR-002 — L3 overlay on WireGuard, no L2

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Zedhub needs encrypted device connectivity without designing a new traffic-encryption protocol or an Ethernet broadcast domain.

**Decision** — Use IP routing over point-to-point WireGuard tunnels per peer pair. Use `wireguard-go` userspace by default and Linux kernel WireGuard when available. L2 bridging is outside the baseline and requires a later ADR to revisit.

**Alternatives considered** — A ZeroTier-style L2 virtual switch would require a custom crypto and protocol design and audit, plus broadcast-domain handling. IPsec (IKEv2) has native stacks on every target OS, but each platform configures it differently, NAT traversal needs UDP encapsulation on top, and per-peer mesh configuration with IKE is much heavier than exchanging WireGuard public keys. OpenVPN hub-and-spoke sends all traffic through a server.

**Consequences** — WireGuard supplies the data-plane encryption model and L3 keeps routing explicit. Ethernet bridging and broadcast/multicast emulation are unavailable. Kernel and userspace paths need consistent policy and routing tests.

## ADR-003 — Self-hosted controller as the only coordination authority

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Membership, policy, addressing, and endpoint discovery need one administrative authority per installation.

**Decision** — Use one self-hosted controller deployment to hold installation state and coordinate nodes. It receives public node keys only and never sees plaintext user traffic.

**Alternatives considered** — Fully decentralized gossip or DHT coordination removes a single administration point but makes ACL and revocation management harder. Nebula-style static CA certificates avoid live coordination but use lighthouse-based NAT discovery.

**Consequences** — Membership and policy administration have one authority. Availability and recovery need explicit treatment. A compromised controller can add rogue members until the proposed network lock in ADR-019 is implemented and enabled; encryption alone does not remove that trust.

## ADR-004 — Storage: SQLite by default, PostgreSQL for HA

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (2026-12-02, owner answer to Q-04) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — A single-host installation needs manageable persistence, while a possible later HA controller needs shared storage.

**Decision** — Propose a single repository interface with SQLite in WAL mode as the default and a PostgreSQL backend added in Phase 5 for HA. Both backends must run the same test suite if this proposal is confirmed. Q-04 confirms the storage choice; Q-11 determines whether HA is required.

**Alternatives considered** — PostgreSQL only reduces backend variation but is heavier for a small self-hosted installation. It remains an unresolved option under Q-04.

**Consequences** — The proposed default reduces initial deployment dependencies. Supporting two backends creates migration, transaction, and test obligations. Phase cards that mention SQLite do not settle Q-04 or authorize starting later-phase HA work.

## ADR-005 — Control protocol: gRPC over TLS 1.3 on port 443, node-key challenge auth

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Agents behind NAT need outbound coordination and timely updates through restrictive egress networks.

**Decision** — The agent opens an outbound gRPC connection over TLS 1.3 on port 443. Despite the historical title's “node-key” wording, authentication uses the machine key: the agent signs a server nonce with its Ed25519 machine private key. The WireGuard node key is not the challenge-signing key. A long-lived server-streaming RPC delivers netmaps; reconnects use backoff.

**Alternatives considered** — A custom Noise protocol adds audit work. HTTP long-poll is simpler but adds latency and load. MQTT introduces another broker.

**Consequences** — Control authentication is separated from WireGuard traffic keys. Challenge freshness, replay protection, bounded parsing, and reconnect load need abuse-case tests. Use of port 443 alone does not prove compatibility with every egress policy.

## ADR-006 — Key model: machine key, node key, private keys never leave the device

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Device identity, tunnel encryption, and NAT discovery have distinct purposes and lifecycles.

**Decision** — Use a long-lived Ed25519 machine key for device identity, a rotated Curve25519 WireGuard node key with expiry, and a Curve25519 disco key for NAT-traversal probes. Node-key expiry is 180 days as an initial value and forces re-authentication. Private keys never leave the node that generated them; the controller stores only their public keys.

**Alternatives considered** — *One key for everything* (the WireGuard key also authenticates to the controller): simpler, but rotating the WireGuard key would change the device's identity, and a key used for two protocols widens the impact of a flaw in either. *Controller-generated keys pushed to devices*: simpler enrollment, but the controller would hold private keys, which breaks the rule that only the device ever has them. *X.509 device certificates from a controller CA*: familiar tooling, but adds certificate lifecycle and revocation lists on top of what the netmap already distributes.

**Consequences** — The controller cannot recover node private keys. Endpoint key storage, rotation, expiry, and re-authentication become explicit implementation and test obligations. The distinct keys add lifecycle complexity.

## ADR-007 — NAT traversal: STUN + candidate exchange through the controller + UDP hole punching

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Member nodes can be behind NAT, CGNAT, home routers, or mobile hotspots and must not require inbound port forwarding.

**Decision** — Agents learn reflexive addresses using STUN on relays, publish local, reflexive, and relay candidates to the controller, and receive permitted peers' candidates in netmaps. They probe candidate pairs concurrently with authenticated, encrypted disco ping/pong messages and select the best working pair. Relay is the fallback from the first packet. Attempt UPnP-IGD, NAT-PMP, and PCP port mapping when offered by the local router. Hard NAT with endpoint-dependent mapping at both ends falls back to relay.

**Alternatives considered** — Birthday-paradox port spraying is excluded from the baseline. Router port mapping supplements traversal and is not a membership prerequisite.

**Consequences** — Direct paths can avoid relay bandwidth, but success depends on network behavior and must be demonstrated in the NAT lab. Traversal adds candidate-validation, reflection, spoofing, and roaming risks; relay capacity remains necessary.

## ADR-008 — Self-hosted relay forwarding ciphertext

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Some node pairs cannot establish a direct UDP path and still need encrypted connectivity.

**Decision** — `zedhub-relay` forwards already encrypted WireGuard packets addressed by destination node key over TLS on TCP port 443 and over UDP. It cannot decrypt user traffic. The controller distributes a relay map; agents choose a home relay using measured latency. Relays verify controller-signed relay tokens so only controller-authenticated nodes can use them.

**Alternatives considered** — TURN adds a heavier media-oriented protocol. Routing through the controller couples the control and data planes.

**Consequences** — The fallback remains self-hosted and preserves payload encryption. Operators must provide reachable relay hosts, bandwidth, and token-key custody. Relays still observe connection and traffic metadata. TCP/TLS addresses restrictive egress, but specific HTTP-only environments require verification; Q-01 and Q-03 remain open.

## ADR-009 — Addressing: per-network IPv4 from 100.64.0.0/10 and IPv6 ULA

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Each network needs stable overlay addresses with configurable ranges.

**Decision** — Allocate a configurable IPv4 prefix per network, carved by default from 100.64.0.0/10, and an IPv6 /48 ULA prefix. Keep node addresses stable within their network. For each peer, WireGuard `AllowedIPs` must contain exactly its assigned addresses plus admin-approved routes.

**Alternatives considered** — *RFC 1918 ranges (10/8, 172.16/12, 192.168/16)*: these collide with the LANs that devices sit on, which breaks local access or overlay routing far more often than 100.64.0.0/10 does. *IPv6 only*: avoids collisions completely, but many applications and some host networks still need IPv4. *Addresses chosen by the device*: no central allocation, but collisions and spoofing become the controller's problem anyway. The per-network configurable prefix is the response to the remaining collision risk with ISPs that use shared address space.

**Consequences** — Stable addresses support policy and DNS. The IPv4 default can conflict with an ISP or another VPN; operators need a configurable prefix. Route approval and address assignment must prevent broad peer routes and source-IP spoofing.

## ADR-010 — Networks are the tenancy unit

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — A controller installation can serve multiple administrative networks without exposing one network's resources to another.

**Decision** — Use networks as the tenancy unit. A node joins exactly one network in the baseline. Administrative roles are global or network-scoped.

**Alternatives considered** — Multi-network membership on a single device is deferred under Q-06; no answer is selected here.

**Consequences** — Network ownership is an explicit authorization boundary. Every management request needs scope enforcement, and cross-network IDOR requires tests. A device requiring simultaneous network membership is outside the baseline.

## ADR-011 — Enrollment: pre-auth keys and interactive login, optional manual approval

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Nodes need both unattended enrollment and a user-driven joining flow.

**Decision** — Support pre-auth keys with single-use or reusable behavior, expiry, and optional tags, plus interactive login through the controller's login page. A network may require administrator approval, leaving a joining node `pending` until approved.

**Alternatives considered** — *Pre-auth keys only*: good for servers and automation, but every user device needs a key handed out by an administrator. *Interactive login only*: good for user devices, but headless servers cannot complete a browser login unattended. *Manual approval always required*: strongest control, but blocks automated server enrollment; it is therefore a per-network setting. *Device certificates issued out of band*: needs a PKI the self-hoster must run.

**Consequences** — Operators can enroll unattended and interactive nodes. Reusable or leaked keys create enrollment risk; expiry, usage checks, approval, and audit behavior need explicit tests. Pending membership must not imply active access.

## ADR-012 — Identity: local accounts, optional OIDC

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Self-hosted administration needs identity without a mandatory external SaaS dependency.

**Decision** — Support local accounts using Argon2id password hashing and require TOTP for global administrators. Optionally integrate an external OIDC provider. Whether an existing in-house provider is used remains Q-05.

**Alternatives considered** — Q-05 leaves local-only initial deployment versus in-house OIDC integration open. No identity-provider product or library is selected in this ADR.

**Consequences** — Local sign-in keeps the installation independent of an external identity service. Password, TOTP, session, brute-force, and optional OIDC handling expand the authentication test surface. No external provider is assumed available.

## ADR-013 — ACL policy: default deny, tag/group based, enforced on the receiving node

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Network membership must not imply unrestricted lateral access or visibility into every peer.

**Decision** — Use a versioned, validated per-network JSON policy with test assertions. Sources may be users, groups, tags, or node IPs; destinations and ports define reachability. The controller compiles per-node peer visibility and inbound packet filters. Default deny applies; a node learns only peers it may communicate with. The receiving agent enforces ACL on every packet. The controller authorizes every API request.

**Alternatives considered** — *Enforcement on the sending node*: a compromised sender simply skips it. *Enforcement at the controller or a central gateway*: would require traffic to pass through infrastructure, contradicting direct paths and the rule that infrastructure never sees plaintext. *Distribute the full peer list and filter locally*: simpler compilation, but every node learns the whole network topology, which a compromised node can then use. *A general-purpose policy language (Rego, Cedar)*: more expressive, but harder to compile into per-node packet filters and harder for administrators to test. UI hiding is not an authorization control.

**Consequences** — Policy decisions and packet enforcement have explicit locations. Compiler defects or stale enforcement can violate isolation; compile assertions, visibility tests, and ACL abuse cases are required. Policy compilation does not make a malicious endpoint trustworthy.

## ADR-014 — Internal DNS on the agent

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Nodes need names within their network while retaining normal host DNS behavior.

**Decision** — The agent runs a local resolver for `<node>.<network>.<base-domain>`. The base domain is configurable, with `zh.internal` as an initial value. Forward other queries to the host's previous resolver. Network administrators may configure split DNS routes.

**Alternatives considered** — *Write entries into the hosts file*: no resolver needed, but every netmap change rewrites a system file, and split DNS is impossible. *A DNS server on the controller*: one place to manage, but name resolution then depends on the controller being reachable and the controller learns every lookup. *A public domain under the operator's control*: works without agent integration, but publishes internal names and addresses. The default `zh.internal` follows the `.internal` name reserved for private use; it is an initial value and configurable.

**Consequences** — Overlay names can be resolved locally from coordinated state. Host resolver integration and restoration vary by platform. Forwarding and split DNS introduce hijack and routing risks that require the specified DNS abuse tests.

## ADR-015 — Subnet routers and exit nodes (Phase 4)

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Later-phase use cases include access to a node's LAN and routing internet traffic through a chosen node.

**Decision** — In Phase 4, allow nodes to advertise LAN prefixes as subnet routers or `0.0.0.0/0` and `::/0` as exit nodes. Advertisements take effect only after administrator approval and remain subject to ACL.

**Alternatives considered** — Automatic activation of an advertised prefix is excluded by the approval requirement. No other routing mode is selected in the baseline.

**Consequences** — Approved routing extends connectivity beyond overlay addresses. A router or exit node is an endpoint for forwarded traffic and can expose traffic after tunnel decryption. Route approval, precise `AllowedIPs`, and abuse tests are required; the controller and relay still never receive plaintext user traffic.

## ADR-016 — Platforms

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Platform scope must bound implementation, packaging, and testing.

**Decision** — Specify agents for Linux amd64, arm64, and armv7; Windows 10/11 using Wintun; and macOS using utun. Controller and relay target Linux amd64 and arm64 only. Mobile clients are outside the baseline. Q-09 determines which agent platforms are required at first release without changing the stated target scope.

**Alternatives considered** — iOS and Android applications are explicitly out of scope. The first-release subset remains unresolved under Q-09.

**Consequences** — Agent networking, privileges, DNS, packaging, and end-to-end tests span different operating systems. Phase 1 starts with Linux and Phase 4 covers Windows and macOS; this ADR does not bypass phase gates.

## ADR-017 — Deployment: single static binaries, Docker Compose or systemd, no Kubernetes

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Self-hosters need a deployment that they can operate without an orchestration platform.

**Decision** — Ship controller and relay as static binaries and container images. Support Docker Compose or systemd. The reference deployment uses a VPS with controller and relay together, with automatic ACME TLS or operator-supplied certificates. Member nodes need no public IP, but the controller and at least one relay must be reachable by every node. Q-01 selects the host, domain, and certificate source; an existing port-forward or reverse tunnel is an alternative reachability arrangement.

**Alternatives considered** — Kubernetes operators are outside baseline scope. A future Kubernetes scope change requires a Product owner-approved ADR.

**Consequences** — The reference installation limits deployment dependencies. Reachability, TLS, upgrades, bandwidth, and host security remain operator responsibilities. This is a specified topology, not an already deployed service or a guarantee for every reverse tunnel.

## ADR-018 — Web console embedded in the controller

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (2026-12-02, owner answer to Q-07) |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Administrators need a web console that follows the same management contract as other clients.

**Decision** — Propose a SvelteKit static SPA using the static adapter and TypeScript strict mode, embedded with `go:embed` in the controller binary. Use same-origin cookie sessions with CSRF protection. Every console capability must exist in the REST API regardless of the stack decision. Q-07 confirms the console stack.

**Alternatives considered** — *React*, used in a sibling project, has a larger library ecosystem and shared team experience, at the cost of a larger runtime. *Server-rendered HTML from Go templates*: no JavaScript build step, but interactive screens such as policy editing and live node status are harder to build. *A separately deployed console*: independent release cadence, but cross-origin sessions and a second deployment for self-hosters. Q-07 settles the framework.

**Consequences** — Embedding can simplify deployment and align console and controller releases. It couples frontend assets to binary releases and adds a frontend build toolchain. Stack-specific implementation must await the owner decision; API parity and session security are already baseline requirements.

## ADR-019 — Network lock deferred to Phase 5

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Proposed |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — A compromised controller can authorize a rogue node. End-to-end WireGuard encryption does not independently verify that the controller's membership decision is legitimate.

**Decision** — Propose an optional Phase 5 network lock: node keys additionally require signatures from offline admin signing keys held on trusted nodes, and agents reject unsigned peers. This is not a baseline guarantee. Until an approved mechanism is implemented and enabled, the controller is fully trusted for membership.

**Alternatives considered** — *Build network lock in Phase 1*: closes AB-24 early, but adds offline key ceremony, quorum, and recovery design before the basic overlay works. *Never build it*: simplest, but leaves a compromised controller able to add members indefinitely. *Out-of-band fingerprint verification by users*: no protocol work, but does not scale and is skipped in practice. Until network lock exists, the controller is fully trusted for membership, and the threat model says so.

**Consequences** — An enabled lock could reduce the controller's unilateral membership authority. It adds signing-key custody, availability, enrollment, and recovery complexity. AB-24 must state the present limitation explicitly; recording this proposal does not claim that rogue membership is prevented.

## ADR-020 — No code from other VPN projects; license open

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted (specification); the license question is decided by ADR-022 |
| Task | (baseline) |
| Decision maker | Product owner |

**Context** — Zedhub needs a clear implementation provenance and dependency-license record without inheriting another VPN's protocol or source design.

**Decision** — Use other VPN projects as prior art only. Do not copy their source code. Zedhub is wire-incompatible with them. Third-party libraries such as `wireguard-go`, Wintun, `grpc-go`, and `pion/stun` are allowed under their licenses and must be tracked in an SBOM. Zedhub's own license remains Q-08.

**Alternatives considered** — Copying code from other VPN projects is outside the baseline; changing that scope requires a Product owner-approved ADR. No license for Zedhub is selected here.

**Consequences** — Library provenance and licensing need explicit tracking. The team owns its control, disco, and relay protocol implementation and validation. No distribution permission or chosen project license may be inferred from the specification.

## ADR-021 — Reference deployment: controller behind Cloudflare Tunnel, relay on its own VPS

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | Q-01 |
| Decision maker | Product owner |

**Context** — Member nodes need no public IP, but the controller and at least one relay must be reachable from every node. The owner prefers not to expose the controller host directly. The relay also answers STUN, and STUN must see each node's real UDP source address; most reverse tunnels hide it and do not carry UDP.

**Decision** — The reference deployment runs `zedhub-controller` behind a Cloudflare Tunnel, reachable only over HTTPS and gRPC on 443. `zedhub-relay` with STUN runs alone on a small VPS with a public IP, with its own TLS certificate. Zedhub itself does not depend on Cloudflare: a controller with a public address remains a supported topology, and nothing in the product calls a Cloudflare API.

**Alternatives considered** — *Controller and relay both on one public VPS*: the simplest topology and the original reference, but exposes the controller host directly. *Relay behind the tunnel as well*: no public host at all, but STUN fails, so nearly every connection falls back to relay over TCP. *A self-hosted tunnel (frp, rathole, SSH -R) to an own VPS*: no third party, but more to operate. *A tunnel that forwards UDP with source addresses intact*: would also allow the relay behind it, but is less common and harder to verify.

**Consequences** — Hole punching works because the relay sees real addresses. The controller host has no open inbound port. But Cloudflare becomes a third party in the control path: it terminates TLS and can read control-plane traffic, including pre-auth keys at enrollment and console passwords at login (SG-17). The machine-key challenge cannot use TLS channel binding. gRPC streaming through Cloudflare must be enabled and tested for long-lived netmap streams. Two hosts to operate instead of one. Hard rule 17 is respected because the product stays usable without Cloudflare; this ADR records the operator's deployment choice.

## ADR-022 — License: Apache-2.0

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | Q-08 |
| Decision maker | Product owner |

**Context** — Zedhub's own license was open (ADR-020). It decides who may use, modify and ship Zedhub, and it constrains which dependencies are acceptable.

**Decision** — Zedhub is licensed under Apache-2.0. Every source file carries the license header chosen in P0, and the repository gets a `LICENSE` file before the first public release.

**Alternatives considered** — *Proprietary, internal only*: keeps full control, but rules out outside use and contribution. *MPL-2.0*: file-level copyleft keeps changes to Zedhub's files open, at the cost of a less familiar license for adopters. *AGPL-3.0*: forces anyone running a modified controller as a service to publish changes, which deters some adopters.

**Consequences** — Anyone may use and ship Zedhub, including inside closed products, with an explicit patent grant. Modifications need not be shared. Dependencies must be compatible with distribution under Apache-2.0; GPL-only dependencies cannot be linked into the binaries. The SBOM and dependency check enforce this.

## ADR-023 — Release signing: Sigstore cosign keyless

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | Q-13 |
| Decision maker | Product owner |

**Context** — Hard rule 18 requires signed releases and an updater that verifies signatures. The custody of the signing key was open. There is no CI for now (ADR-025).

**Decision** — Release artifacts are signed with Sigstore cosign in keyless mode: a short-lived certificate bound to an OIDC identity, recorded in the public transparency log. While there is no CI, the release manager signs by hand with their own OIDC identity; when CI exists, signing moves to the CI workflow identity. Verifiers pin the expected identity and issuer.

**Alternatives considered** — *An offline long-lived key*: no external service, but the key must be guarded, backed up and rotated by hand. *A hardware token*: strong custody, but every release needs the token present, and loss of the token needs a recovery plan.

**Consequences** — No long-lived signing key to protect. Verification depends on the Sigstore trust root and, for online checks, on the transparency log being reachable; offline verification needs the bundle shipped with the artifact. Compromise of the signer's OIDC account allows valid-looking signatures until the pinned identity is changed (SG-09). Changing the signer identity later (person to CI workflow) is a planned updater-trust change, not an incident.

## ADR-024 — Single controller with backup and restore; no HA for 1.0

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | Q-11 |
| Decision maker | Product owner |

**Context** — The target scale is small (Q-02). While the controller is down, established tunnels keep working on the last netmap; only joins, policy changes, approvals and key rotation wait.

**Decision** — 1.0 ships a single controller with tested backup and restore. No HA controller is built. Cards P5-01 (PostgreSQL backend) and P5-02 (HA controller) are DROPPED, because ADR-004 reserves PostgreSQL for HA. PG-20 is closed.

**Alternatives considered** — *An HA controller pair on PostgreSQL*: removes the controller as a single point of failure for control operations, but adds a database server, failover design and split-brain testing that the target scale does not need.

**Consequences** — Less to build and operate. A controller outage blocks control operations until restore; restore time and data loss limits (PG-21) and restore consistency (PG-22) become the important numbers. Revisit when the scale or availability requirement grows; the repository interface keeps PostgreSQL possible later.

## ADR-025 — No CI for now

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | Q-12 |
| Decision maker | Product owner |

**Context** — The repository is on GitHub. The plan assumed CI from Phase 0 (P0-08), and the P0 exit criterion includes "CI green".

**Decision** — No CI pipeline for now. P0-08 is deferred (BLOCKED on this decision). Until CI exists, the evidence for a card or phase exit is a recorded local run of `make check`, `make test` and, where required, `make test-lab`, with host, toolchain and commit named in the MEMORY record. The P0 exit is evaluated on that evidence. Revisit before P5-08 (release), because reproducible releases need an automated, repeatable build.

**Alternatives considered** — *GitHub Actions now*: automatic checks on every push, but the NAT lab needs root and network namespaces that hosted runners may not provide. *A self-hosted runner*: runs the lab, but is another host to maintain.

**Consequences** — Nothing stops a commit that breaks the build or tests; the discipline sits with each contributor and each record. "CI green" must not be claimed anywhere. Local evidence depends on the contributor's environment, so records must name it. Release reproducibility is not proven until a repeatable build exists.

## ADR-026 — RBAC default grants and REST conventions accepted

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | PG-02 |
| Decision maker | Product owner |

**Context** — The baseline review proposed a permission table and REST conventions where the drafts had left everything open.

**Decision** — The permission table and rules in [Admin RBAC](../docs/AUTHORIZATION/01-ADMIN-RBAC.md) (owner global; network-admin, network-auditor and member per network; no escalation through grants or tokens; last-owner protection; bootstrap and break-glass) and the conventions in [API Standards](../docs/API/00-API-STANDARDS.md) (cursor pagination, `Idempotency-Key`, `ETag`/`If-Match`, `camelCase`, `Cache-Control: no-store`, unauthenticated `/healthz` for liveness only) are accepted. PG-02 is closed.

**Alternatives considered** — *Leave the grants open until Phase 3*: delays nothing in P0 to P2, but leaves the API route catalog without permissions to test. *Finer-grained custom roles*: more flexible, but more to test and explain at the target scale.

**Consequences** — P3-04 builds and tests exactly this table. Any later change needs a new ADR and updates the table, the route catalog and the tests together.

## ADR-027 — NAT lab: explicit nftables profiles on a dedicated Linux VM

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | PG-24 (P0-06, P0-07) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — Plain Linux masquerade does not produce endpoint-dependent (symmetric) mapping, and this Windows host's WSL has no passwordless root, so the lab had neither a method nor a host.

**Decision** — Explicit nftables profiles (endpoint-independent SNAT plus per-profile inbound filtering for the three cone types; destination-keyed SNAT map for symmetric; two chained routers for CGNAT), calibrated by probing from one fixed socket to several remote tuples, run on a dedicated Linux VM with a pinned image and kernel. The image is a candidate Ubuntu 24.04 LTS; the exact kernel build is recorded and approved before acceptance. Cone fixtures must keep one mapping across destinations; the symmetric fixture must change it; filtering is probed from the contacted source, an uncontacted address and an uncontacted port.

**Alternatives considered** — *Kernel-observed profiles*: no synthetic rules, but the symmetric fixture may never appear and P0-06 would stay blocked. *Router appliance per member*: tests a real router implementation at the cost of heavier setup and less control over port allocation. Hosts: *WSL2 with sudo* (kernel harder to pin), *cloud VM* (cost and remote evidence retrieval).

**Consequences** — Results hold only for the calibrated fixture profiles and destination set; no claim about arbitrary real-world NATs. Someone must provision the VM. Remaining PG-24 items are listed in the backlog. **Amendment 2026-12-02 (product owner):** for now the lab runs on an owner-provided shared VM (Ubuntu 26.04.1 LTS, kernel 7.0.0-38-generic) that also hosts unrelated Docker services. Lab code therefore touches only `zhlab-` network namespaces, links and nftables tables and never the root namespace. Whether evidence from this shared VM is accepted for the P0 exit is decided at the P0-10 review.

## ADR-028 — Release signer identity: one dedicated identity, offline bundle verification

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | SG-09 (P0-09, P5-08) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — ADR-023 chose cosign keyless but left open which identities verifiers trust, what happens when the transparency log is unreachable, and how to respond to signer-account compromise.

**Decision** — One dedicated release OIDC identity, issuer and subject pinned exactly; a CI identity is added later with a bounded migration window, then the manual identity is removed; the Sigstore bundle ships with each artifact and verification works offline; a missing or invalid bundle fails closed. The agent embeds a versioned Sigstore trust-root snapshot and the identity policy, updated only through a trusted signed release or a separate emergency policy authority that cannot sign binaries. On suspected compromise: stop publishing, deny the identity, treat artifacts from the exposure window as suspect, rebuild from reviewed tagged source under a new identity.

**Alternatives considered** — *Allowlist of several maintainers with online-first verification*: more available, larger blast radius, cached-result semantics complicate revocation. *Organization or domain policy*: least administration, but any member account can produce valid signatures, which conflicts with AB-23.

**Consequences** — One person or account is a single point of availability for releases until CI exists. The literal issuer and subject must be recorded before P5 acceptance.

## ADR-029 — Early policy, reciprocal visibility and consistent installation

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | PG-04, SG-14, SG-16 (P1-08, P1-09, P1-10) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — Default deny applies from the first connection in P1, but the ACL compiler arrives in P3. Directional permissions must coexist with WireGuard's need for both peers' keys, and an agent must never run a new path with an old, wider filter.

**Decision** — (1) PG-04: Until the P3 compiler exists, traffic is allowed only by audited admin grants between two named nodes for ICMP/ICMPv6 echo, each direction explicit. Membership or tags never create a grant. (2) SG-14: Minimal reciprocal view: for an A-to-B permission both ends learn only the other's identity, node public key and tunnel addresses; B still may not initiate; unrelated nodes stay invisible. (3) SG-16: Deny barrier: validate the complete view, close the packet gate, clear flows no longer allowed, install filter/peer/route state, verify, then reopen; a failed install keeps the gate closed; rollback is a new higher revision, never a replayed old view.

**Alternatives considered** — PG-04 *literal service grants* (pairs plus TCP/UDP ports) would run real applications earlier at the cost of flow tracking and more abuse tests in P1. SG-14 *mandatory two-way grants* is simpler but cannot express one-way policy. SG-16 *staged generations* keeps unaffected traffic flowing during changes but needs per-platform staging.

**Consequences** — Only ping crosses the overlay in P1 and P2; application traffic waits for P3. A policy change briefly pauses overlay traffic on the affected agent. Tests must show B cannot initiate toward A and C sees neither.

## ADR-030 — Netmap delivery: snapshots plus deltas

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | PG-09 (P1-06, P1-08) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — The netmap documents give safety requirements but no wire representation, sequence scope or resynchronization contract.

**Decision** — Versioned protobuf envelope bound to network and recipient with history epoch and 64-bit per-view sequence; full snapshot on subscribe and reconnect, then consecutive deltas against the installed base; no resumable replay in P1; publication from a transactional outbox. A delta that does not apply to the installed base causes a resubscribe and a fresh snapshot.

**Alternatives considered** — *Full snapshots only*: simpler and probably enough at the Q-02 scale, but changes the scope of card P1-08.

**Consequences** — P1-08 builds delta encoding but not replay storage. The outbox is written in the same transaction as the state change and its audit event.

## ADR-031 — P1 address allocation without reuse

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | PG-16, P1 part (P1-04) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — Addresses must be stable, and reusing an address too early could let a stale netmap send traffic to a new node.

**Decision** — P1 addressing: explicit per-network IPv4 prefix chosen by the admin (from 100.64.0.0/10 by default), random ULA /48, transactional lowest-free allocation, and no reuse of removed nodes' addresses in P1.

**Alternatives considered** — *Reuse after a quarantine interval*: uses address space better, but the quarantine length depends on stale-map and offline-key windows that are not yet defined.

**Consequences** — Address space is consumed by removed nodes until a later reuse rule exists; at the Q-02 scale this is not a constraint. Subnet routes and exit nodes (P4) remain open in PG-16.

## ADR-032 — Enrollment: identity-bound retry and opaque scoped pre-auth keys

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | PG-18, SG-15 (P1-05) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — Enrollment must redeem a pre-auth key atomically and behave correctly when the agent retries after an ambiguous failure.

**Decision** — (1) PG-18: Identity-bound retry: one transaction checks the key, binds machine key and node key, allocates addresses and consumes the key; a retry with the same identity and tuple gets the same result, any other identity is rejected. (2) SG-15: Opaque scoped pre-auth keys: at least 256 random bits (initial value), shown once, only a verifier stored, network-scoped, mandatory expiry (proposed maximum 24 hours, initial value), single use by default, revocable, issued by admins only (ADR-026). Revoking a key prevents future enrollment only; enrolled nodes need a separate disable or remove. P1 rejects tag requests.

**Alternatives considered** — PG-18 *consume and reconcile*: never replays results, but needs an operator to issue a new key after an ambiguous timeout. SG-15 *signed claims*: adds a signing key, parser and rotation without removing the database check.

**Consequences** — The redemption record must store the bound identity tuple to answer retries. The numeric parameters are initial values to confirm in the P1-05 specification.

## ADR-033 — Windows and macOS agent architectures: amd64 and arm64, separate binaries

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | PG-30 (P0-05) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — Q-09 requires Linux, Windows and macOS agents at 1.0; ADR-016 names the platforms but not their CPU architectures, so P0-05 had no complete build matrix.

**Decision** — Windows amd64 and arm64, macOS amd64 and arm64, built as separate per-architecture binaries; no Windows 386, no macOS universal binary. `scripts/build-all.sh` uses WINDOWS_ARCHES="amd64 arm64" and MACOS_ARCHES="amd64 arm64".

**Alternatives considered** — *Add Windows 386*: more reach, but Wintun and wireguard-go support for 386 is unproven and adds test burden. *macOS universal binary*: one artifact, but needs a macOS-native merge and signature validation step that the build script does not have.

**Consequences** — Four Windows/macOS agent artifacts per release. Windows arm64 is accepted for compilation only until Wintun support is verified. Cross-compilation proves nothing about runtime behavior on those platforms.

## ADR-034 — Cloudflare accepted as a trusted edge for the control plane and console

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | SG-17, PG-08 (P1-05, P1-06, P1-07) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — ADR-021 places the controller behind Cloudflare Tunnel, which terminates TLS and can read and alter control-plane traffic, pre-auth keys at enrollment, and console passwords, TOTP codes and session cookies.

**Decision** — Cloudflare is an accepted trusted party for the control plane and the console (trusted edge, trusted web origin). No inner encrypted channel. The origin path from cloudflared to the controller must be authenticated and encrypted. The machine-key challenge signs a canonical, domain-separated transcript bound to a controller-created attempt/session identifier instead of TLS channel binding. Machine signatures still prove possession of the machine key, but do not make a malicious edge harmless. HttpOnly cookies, TOTP, CSRF tokens and redaction are not described as protection against the TLS terminator.

**Alternatives considered** — *Untrusted edge for agents*: an inner encrypted channel (for example a Noise pattern) with the controller key pinned in each agent; console still trusted to Cloudflare; large P1 protocol scope. *Untrusted edge for everything*: inner channel plus a signed local console bundle with a loopback gateway; the largest scope and a new component.

**Consequences** — Smallest P1 scope. Anyone controlling the Cloudflare account or edge can read pre-auth keys and console credentials and could tamper with netmaps; the threat model must state this, and operators who cannot accept it must run the controller on its own public address (still supported). Private keys and user traffic are unaffected. Revisit if the deployment or threat model changes.

## ADR-035 — P1 bootstrap and interim administration restricted to the host OS administrator

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | PG-01 (P1-03) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — P1 needs bootstrap and management operations before local accounts, sessions and RBAC exist in P3. The admin CLI had no interim authentication contract.

**Decision** — Until P3 authorization exists, bootstrap and interim admin CLI actions are permitted only to the local root/Administrator on the controller host. Bootstrap is one-time. Remote management is denied until requests can be authorized. Every state change commits with its audit event in one transaction (hard rule 8), recording the host command as the actor.

**Alternatives considered** — *Host administrator plus a one-time bootstrap credential* consumed when the first owner is created; adds secret provisioning and recovery.

**Consequences** — Fits the existing host trust boundary; does not protect against compromise of the controller host's administrator. Still open: exact CLI command authorization checks, local-only exposure mechanism and failure behavior, to be written in the P1-03 specification.

## ADR-036 — Embedded Goose migrations for the SQLite schema

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | PG-12 (P1-01) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — The physical schema and migration tooling were unspecified.

**Decision** — Versioned, reviewed SQL migrations are embedded in the controller binary and applied with the Goose library before serving, under a migration lock and recorded schema version. SQLite writes use short transactions with serialized read-modify-write. Adoption is conditional on verifying Goose's locking and transaction behavior with the pinned SQLite driver.

**Alternatives considered** — *Repository-owned runner*: no dependency, but locking and partial-migration recovery become project code. *External migration step*: an extra operator step and version-mismatch risk.

**Consequences** — Adds one dependency. Still open: DDL, keys, indexes, deletion and retention, protected columns, driver transaction mode, busy timeout and migration recovery. PostgreSQL isolation stays outside 1.0.

## ADR-037 — Controller data at rest: encrypted host volume and separately encrypted backups

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | SG-05 (P1-01, P5) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — Encryption at rest for the controller database and backups and its key custody were undecided.

**Decision** — Operators must run the live database on an operator-managed full-volume-encrypted filesystem. Every backup is encrypted with a separate, offline, operator-held key.

**Alternatives considered** — *Application-level field and backup encryption* with an external master key; more key-rotation and recovery complexity. *Backups only*; the live database file relies on filesystem permissions.

**Consequences** — Protects stolen disks and backup media without an always-available key service. Unlock, key custody and restore drills are operator responsibilities. Still open: supported volume mechanisms, key loss and recovery behavior, tested restore evidence (AB-22). Field-level encryption is not adopted unless separately decided.

## ADR-038 — Linux node private keys in owner-only persistent files

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | SG-10, Linux part (P1-02) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — Per-platform private-key storage was undecided.

**Decision** — On Linux the agent stores its keys in its persistent state directory, readable only by the agent's service identity: owner-only directory and key-file permissions, restrictive creation mode, atomic replacement, safe symlink handling, and fail closed at startup if those permissions cannot be established or verified.

**Alternatives considered** — *Linux kernel keyring*: narrower filesystem exposure, unsolved persistence across reboot. *TPM-sealed keys*: needs TPM hardware and harder recovery.

**Consequences** — Works across distributions and unattended restarts; host root can still read the keys. Still open: machine-key recovery and rotation, disco-key lifecycle, Windows and macOS storage (P4), AB-06/AB-20 evidence.

## ADR-039 — Shared controller endpoint and relay port plan

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | PG-07 (P1 controller listener, P2 relay, deployment docs) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — Listener and port allocation for gRPC control, REST/console, the relay and STUN were not specified.

**Decision** — One controller hostname and HTTPS endpoint serves gRPC by its service routes and the REST API and console by distinct paths over HTTP/2. Agents are configured only with the controller URL; relay addresses arrive in the netmap. In the reference deployment (ADR-021) the public endpoint is Cloudflare TCP 443 and cloudflared connects to a private HTTPS origin on TCP 8443 (`initial value`), never plaintext. The relay owns TCP 443 on its own VPS, with UDP STUN 3478 and authenticated relay UDP 3479 (`initial value`), independently configurable and advertised explicitly; STUN never authorizes forwarding. Single-host installs bind controller and relay TCP 443 to separate IP addresses.

**Alternatives considered** — *Statically configured relay endpoints in each agent*; relay rotation would require reconfiguring every node.

**Consequences** — Smallest controller configuration; no relay protocol multiplexing. Certificates on origins and relay are operator-provisioned (externally managed ACME DNS-01 or supplied). Still open: origin authentication (SG-17), explicit proxy and TLS-inspection support (PG-11), verification of gRPC through Cloudflare Tunnel.

## ADR-040 — Volatile machine-key challenge attempt ledger

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | SG-02 (P1-05, P1-06, P1-07) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — Challenge nonce lifetime, binding, one-time use and replay-cache behavior were undecided.

**Decision** — The single controller (ADR-024) keeps pending challenge attempts in bounded memory. Each attempt has a CSPRNG nonce of 32 bytes and an independent 128-bit random attempt identifier, and is accepted for less than 60 seconds of controller monotonic time. The signed transcript (ADR-034) binds the protocol/domain identifier, controller identity, boot epoch, attempt identifier, nonce, machine public key, intended operation and enrollment/network context. The first well-formed submission atomically consumes the attempt even when its signature fails. Limits: 4 outstanding attempts per machine identity, 32 per trustworthy source address, 4096 globally; issuance at capacity is rejected without evicting live records. A controller restart discards pending attempts and agents retry. All numbers are `initial value`.

**Alternatives considered** — *Database-backed ledger*: survives restart, but adds a write per login and periodic cleanup.

**Consequences** — No database write per challenge. Source address is only an admission heuristic; with Cloudflare in front, trusted source metadata depends on SG-17, otherwise only machine and global caps apply. Still open: exact transcript fields and canonical bytes (PG-08), CPU and timeout budgets (SG-03), AB-02 evidence.

## ADR-041 — Project renamed from Zerohub to Zedhub

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | Repository-wide |
| Decision maker | Product owner |

**Context** — The product owner changed the project name.

**Decision** — The project is named **Zedhub**. Binaries become `zedhubd`, `zedhub-controller`, `zedhub-relay` and `zedhub`. The Go module path becomes `github.com/zed378/zedhub` and the GitHub repository is renamed to `zed378/zedhub`. The lab namespace prefix `zhlab-` is unchanged.

**Consequences** — A mechanical rename across code, documents and scripts, including the protobuf package (`zerohub.control.v1` becomes `zedhub.control.v1`, file `proto/zedhub/control/v1/control.proto`). `buf breaking` against the pre-rename schema reports that change; it is accepted once because no protocol version has been released (hard rule 16 applies from the first release), and the compatibility baseline restarts at the rename commit. Git history, `MEMORY/records/` and `MEMORY/CHANGELOG.md` entries dated before the rename keep the old name as historical evidence. Identifiers that embed the name (binaries, scanner rule IDs, temporary-directory prefixes) change with it. The local working-directory name is outside the repository and is changed by the owner.

## ADR-042 — Linux receiving packet filter in an agent-owned nftables table

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | PG-14 (P1-09, P1-10) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — Hard rule 5 requires the receiving agent to enforce ACL on every packet; the Linux enforcement point was undecided.

**Decision** — The agent filters decrypted traffic after it leaves the WireGuard tunnel interface, in an agent-owned `inet` nftables table on the input and forward paths, limited to the managed tunnel interface. The same policy semantics apply to wireguard-go TUN and kernel WireGuard, and direct and relayed traffic converge on the same filter. Policy updates are applied atomically, and a drop gate stays closed until the ADR-029 deny-barrier installation sequence verifies.

**Alternatives considered** — *Backend-specific filters* (userspace hook for wireguard-go, nftables for kernel WireGuard): duplicated enforcement and parity tests. *wireguard-go only in P1*: defers kernel WireGuard support.

**Consequences** — One enforcement path for both backends. The agent needs nftables and the privileges to manage its own table, and must never touch other tables. Still open: exact rule layout, behavior when nftables is unavailable (fail closed), and the AB-10/AB-11/AB-12 evidence.

## ADR-043 — P1 ping grants: echo request only, with matched replies

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | SG-13 (P1-09, P1-10) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — ADR-029 limits P1 grants to ping; which ICMP classes pass and how replies are matched was open.

**Decision** — A directional grant permits only Echo Request initiation (ICMPv4 type 8 code 0; ICMPv6 type 128 code 0). An Echo Reply (ICMPv4 type 0 code 0; ICMPv6 type 129 code 0) is permitted only when it reverses a live request recorded by the initiating agent, matching network and policy revision, node identities, tunnel source and destination, address family, identifier and sequence. A reply is not reverse initiation. No ICMP error classes pass in P1.

**Alternatives considered** — *Echo plus related errors* that quote a live authorized flow; needs bounded nested-header parsing. *Reciprocal grants for replies*; a one-way grant would not allow a normal exchange.

**Consequences** — Path-MTU and unreachable diagnostics do not cross the overlay in P1. Still open: live-request state bounds and timeout (SG-03 values apply where relevant), fragment handling (drop).

## ADR-044 — Linux local control socket on the filesystem with group access

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | SG-06 (P1-11) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — Hard rule 10 restricts the local socket to root and an explicitly configured operator group; location and ownership were open.

**Decision** — The socket is `/run/zedhub/agent.sock`. `/run/zedhub` is root-owned and not writable by non-root users. The socket is `root:<operator-group>` mode `0660` when a group is explicitly configured, otherwise `root:root` mode `0600`. The daemon additionally checks Linux peer credentials and group membership, accepts root, and exposes only documented control operations.

**Alternatives considered** — *Abstract Unix socket* relying only on peer credentials. *Root-only socket* with elevation required for every CLI call.

**Consequences** — Two independent gates: filesystem mode and peer-credential check. Still open: stale-socket and symlink-safe creation details, the AB evidence for unauthorized local callers.

## ADR-045 — 24-hour offline netmap lease and conservative key expiry under clock skew

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | SG-01 (P1-08, P1-10) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — How long an agent may use its last netmap while the controller is unreachable, and how node-key expiry is judged with an unreliable clock, were open.

**Decision** — Each authenticated full snapshot grants at most 24 hours (`initial value`) of offline use, further bounded by node-key expiry; when the lease ends the agent closes the overlay gate. The cache is persisted for restart only when its remaining lifetime can be checked safely. Node-key expiry uses the controller-issued UTC `not_after` as authoritative and stops use at `not_after` minus 5 minutes (`initial value`). Within one process lifetime the agent measures with monotonic time; after a restart, a wall clock earlier than the last persisted observation by more than the margin keeps the agent fail-closed until it obtains authenticated time or state.

**Alternatives considered** — Leases of 1 hour or 7 days; exact local UTC expiry without margin; requiring fresh controller validation after any disconnect.

**Consequences** — A revoked node can keep its last policy for up to one day while disconnected from the controller. A fast clock can expire a key early but cannot extend it. Still open: the persisted-cache format and integrity protection, and revocation-convergence evidence.

## ADR-046 — Initial numeric budgets for the control protocol

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | SG-03 (P1-06 to P1-08) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — Hard rule 9 requires size limits on every parser; the numbers were open.

**Decision** — All values are `initial value`, sized for the Q-02 small deployment: serialized control message at most 1 MiB; at most 49 peers in one recipient view; serialized delta at most 256 KiB (oversize means resubscribe for a snapshot); per-subscriber pending delta queue 8 entries or 512 KiB, whichever comes first, with the slow stream closed on overflow; 1 subscription per authenticated node and 250 controller streams in total; unary RPC deadline 10 s; authentication handshake 15 s in total; stream write deadline 5 s per send; client reconnect backoff 1 s initial, 60 s maximum, full jitter.

**Alternatives considered** — A four-times larger envelope; a smaller envelope that does not cover 50 nodes per network.

**Consequences** — Installations beyond the small-deployment envelope are rejected or resynchronized until values are tuned from measurements. Still open: CPU budgets for unauthenticated work, P2 candidate, probe and relay budgets.

## ADR-047 — NAT lab port ranges and the P2 model-pair list

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | PG-24 remaining details (P0-06, P0-07, P2 exit) |
| Decision maker | Product owner (proposal prepared by Claude Code from the P0-06 specification and lab runs) |

**Context** — ADR-027 left the run-scoped UDP port range and the P2 model-pair list open.

**Decision** — Run-scoped UDP ports, used only inside `zhlab-` namespaces: member and public mapping ports 40000–41999 and service ports 7001–7099 (`initial value`). The P2 model catalog is all five lab profiles: full-cone, restricted-cone, port-restricted, symmetric and CGNAT. P2 covers all 25 ordered pairs with secure connectivity; a direct path is required for every pair except where both sides are symmetric. A profile counts as symmetric by its calibrated mapping behavior.

**Consequences** — P0-06 and P0-07 have no remaining PG-24 blocker. Probe counts and timeouts stay `initial value`. Whether shared-VM evidence is accepted is still decided at P0-10 (ADR-027 amendment).

## ADR-048 — Challenge transcript encoding, enrollment operation, session lifecycle and version negotiation

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | PG-08 (P1-05, P1-06, P1-07) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — ADR-034 and ADR-040 fixed what the challenge binds; the byte encoding, the enrollment case, the session lifecycle and version negotiation were open.

**Decision** —
- *Transcript encoding:* a versioned fixed binary layout: domain prefix `zedhub.control.v1/machine-challenge/v1`, then fields in fixed order, fixed-width fields (nonce, attempt identifier, machine public key, boot epoch) and length-prefixed variable fields (controller instance identity, canonical network/enrollment context), plus an operation enum. Invalid lengths and unknown operations are rejected. Golden test vectors are part of the contract.
- *Unknown-machine enrollment:* the challenge request names the operation `ENROLL` and the requested network, both bound into the transcript. The challenge response does not disclose whether the machine is already known. After a valid proof, the enrollment RPC redeems the pre-auth key in the ADR-032 atomic identity-bound transaction.
- *Session lifecycle:* connection-scoped. After proof and membership checks, the attempt identifier becomes the session identifier, bound server-side to the TLS/gRPC connection, machine identity, node and network, and valid only while that connection lives. Reconnect means a fresh challenge; there is no portable bearer session. Disabling or removing the node ends its streams immediately.
- *Version negotiation:* an explicit hello before authentication exchanges supported major and minor ranges; the highest common minor within a common major is selected, and no common major fails explicitly. The selected version is bound into the transcript and the session. Within a major only additive compatible changes are allowed (hard rule 16).

**Alternatives considered** — Deterministic protobuf or a canonical text form for the transcript; authenticate-then-handoff or combined challenge-and-redemption for enrollment; leased or persisted sessions; version only by gRPC route or per message.

**Consequences** — No session state survives a connection or a controller restart, which matches ADR-040's volatile ledger. Still open: the exact byte table and golden vectors (written in the P1-07 specification and reviewed), the operation enum values, and key-rotation messages.

## ADR-049 — Mutual TLS between cloudflared and the controller origin

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | SG-17 still-open part (P1-06) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — ADR-034 required the cloudflared-to-origin hop to be authenticated and encrypted and left the mechanism and trusted source metadata open.

**Decision** — cloudflared validates the controller's origin certificate, and the controller requires a dedicated cloudflared client certificate. The origin listener (TCP 8443, ADR-039) accepts connections only from the tunnel host or network. The controller trusts Cloudflare's client-address header for per-source admission limits (ADR-040) only when the tunnel path is mandatory and Cloudflare overwrites any client-supplied copy; otherwise it applies only machine-identity and global limits.

**Alternatives considered** — mTLS ignoring forwarded addresses; same-host loopback mTLS; TLS plus a shared origin credential.

**Consequences** — Two certificates to provision and rotate. Still open: certificate issuance and rotation procedure, the exact header name and its verification test, and the deployment checks that make the tunnel path mandatory.

## ADR-050 — Restrictive egress in 1.0: direct TLS and explicit HTTP CONNECT

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | PG-11 egress part (P1-06, P2 relay) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — Which restrictive-egress networks the agent supports was open.

**Decision** — The agent supports direct outbound TLS 1.3 and an explicitly configured HTTP CONNECT proxy, for control and relay TCP connections. Through the proxy, the configured server identity and end-to-end TLS 1.3 are still validated; TLS-inspection certificates are never accepted as controller or relay identities. Proxy authentication, if used, is explicit and securely supplied. A proxy failure closes the connection; there is no fallback to another path that skips validation (hard rule 3).

**Alternatives considered** — Direct TLS only; an additional operator-enabled TLS-inspection mode trusting an inspection CA.

**Consequences** — Networks that require TLS inspection need a bypass for the controller and relay. Still open: proxy configuration format, proxy authentication methods, and the rest of PG-11 (relay framing, UDP transport security, keepalive and queue limits, failover).

## ADR-051 — P1 netmap wire contract: typed messages, network policy revision, per-view sequencer, explicit lease

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | PG-09 (P1-08, P1-09, P1-10) |
| Decision maker | Product owner (options prepared by a Codex decision pack, reviewed by Claude Code) |

**Context** — ADR-030 chose snapshots plus deltas; the message fields, the policy revision on the wire, the outbox cutover and the lease data for ADR-045 were open.

**Decision** —
- *Messages:* a typed family (envelope, snapshot, delta, peer view) as drafted in section 09 of `MEMORY/specs/P1-08-netmap-delivery.md` and refined in `.codex-runs/R8/U42-decision.md` (PG-09a). Field additions stay compatible within `zedhub.control.v1`.
- *Policy revision:* every envelope carries `uint64 policy_revision` from a durable per-network counter that never decreases or repeats and increments on any committed change that can affect a compiled view. A delta must be at or above the installed revision; a snapshot may establish a higher revision after an epoch change. The same revision with different effective policy is an integrity error: resynchronize and fail closed.
- *Outbox cutover:* every committed outbox event has a monotonic commit position. A subscription takes a consistent committed database snapshot and its high-water position under the recipient's sequencer, then queues every later relevant commit as consecutive deltas before releasing the cutover. The dispatcher reads committed state only.
- *Lease data:* full snapshots carry `lease_issued_unix_s` and `lease_expires_unix_s` (expiry no later than issue plus 24 h and node-key `not_after` minus 5 min). The agent stores the authenticated snapshot, both timestamps, `history_epoch`, `seq`, `policy_revision` and the last observed wall-clock time in its protected cache. Deltas cannot extend the lease.
- *Bounds:* ADR-046 applies unchanged.

**Alternatives considered** — Snapshot-only or opaque view bytes; per-recipient revisions or sequence only; a global dispatcher barrier or subscribe-then-reconcile; issue time with a fixed duration, or no lease fields.

**Consequences** — The proposed field numbers in the decision pack become the P1 schema once written to `proto/` and reviewed with `buf breaking`. Still open: the persisted-cache format and its integrity protection.

## ADR-052 — Release signature verification uses the sigstore-go library

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | SG-09, P0-09, P5-08 |
| Decision maker | Product owner (question raised by Claude Code after reviewing agent output) |

**Context** — ADR-023 and ADR-028 require offline verification of a shipped Sigstore bundle against one pinned signer identity. The documents did not say which implementation verifies it. An agent wrote a custom verifier (certificate chain, transparency-log entry and Merkle inclusion parsing) tested only against locally generated bundles.

**Decision** — The updater and release tooling verify Sigstore bundles with the maintained sigstore-go library and an embedded, versioned trust root, offline. The custom verifier is not committed. Until sigstore-go is integrated and tested against real Fulcio/Rekor bundles, P0-09 remains a skeleton: Ed25519 test signatures, manifests, checksums, SBOM and reproducible-build comparison.

**Alternatives considered** — Keep the custom verifier for production (no dependency, but hand-written cryptographic parsing on the updater path needs deep security review); keep it only as a test harness and decide at P5-08.

**Consequences** — Adds a sizeable dependency tree that govulncheck, the SBOM and the provenance review must cover. Still open: pinned sigstore-go version, trust-root snapshot format and rotation, the literal issuer and subject (SG-09), and evidence from a real bundle.

## ADR-053 — Go toolchain 1.27.4 and analyzer pins for it

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | P0-01, P0-02, P0-09 (ADR-052) |
| Decision maker | Product owner |

**Context** — sigstore-go v1.4.0 and later (ADR-052) require Go 1.27. The project was pinned to go1.26.9. The newest sigstore-go for Go 1.26 was v1.3.0.

**Decision** — Pin `go 1.27.4` in `go.mod` and install Go 1.27.4 on the Windows development host and the lab VM (`/usr/local/go`). Use sigstore-go v1.4.1. The analyzers pinned in `scripts/setup.sh` that cannot read Go 1.27 export data move to golangci-lint v2.15.0, staticcheck v0.8.2 and gosec v2.30.0. govulncheck moves from v1.1.4 to v1.8.0: v1.1.4 is built with golang.org/x/tools v0.29.0, whose SSA builder panics (`unexpected expr: *ast.KeyValueExpr`) on this module under Go 1.27.4. buf v1.47.2 and gitleaks v8.28.0 are unchanged.

**Alternatives considered** — Stay on Go 1.26 with sigstore-go v1.3.0.

**Consequences** — Reproducible-build comparisons before and after this change are not comparable. The lab VM keeps Ubuntu's packaged Go at `/usr/bin/go`; lab runs put `/usr/local/go/bin` first on `PATH`.

## ADR-054 — Machine-challenge transcript bytes, operation values and signature input

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | P1-05, P1-06, P1-07 (PG-08) |
| Decision maker | Product owner |

**Context**: ADR-048 chose a fixed binary transcript but left the byte table, the operation enum values and the signature input open.

**Decision**: The transcript is the following fields in order, with no padding, no terminator and no trailing bytes:
1. the 38-byte ASCII domain `zedhub.control.v1/machine-challenge/v1`;
2. nonce, 32 B;
3. attempt id, 16 B;
4. raw Ed25519 machine public key, 32 B;
5. controller boot epoch, 16 B, fresh random bytes at every process start;
6. `u16be` length plus the controller id;
7. `u16be` length plus a context made of `u16be` length plus network id, then `u16be` length plus node id;
8. `u32be` operation;
9. `u32be` selected major;
10. `u32be` selected minor.

Other rules:
- Lengths are unsigned 16-bit big-endian. The controller id and network id are 1 to 255 bytes, and the node id is 1 to 255 bytes for AUTHENTICATE and empty for ENROLL (`initial value` maxima). IDs are opaque UTF-8 strings with no control characters, compared byte for byte.
- No TLS channel-binding bytes enter the transcript; ADR-034 binding is server-side to the attempt and connection.
- Operation enum `MachineChallengeOperation`: `UNSPECIFIED = 0` (always rejected), `AUTHENTICATE = 1`, `ENROLL = 2`. No other values are allocated.
- The signature is ordinary RFC 8032 Ed25519 over the raw transcript, not over a hash of it, with no Ed25519ph or Ed25519ctx and no fallback algorithm.

The golden vectors are ENROLL at 177 bytes and AUTHENTICATE at 186 bytes, from synthetic public inputs. They were checked by an independent encoding and are recorded in the P1-07 specification.

**Alternatives considered**:
- `u32be` length prefixes.
- ENROLL = 1.
- Ed25519 over SHA-256 of the transcript.

**Consequences**: The rest of PG-08 stays open: the hello message fields, the support windows and the P3 key-rotation messages. How a connection-scoped session is identified through Cloudflare Tunnel must be shown in P1-06 (SG-17).

## ADR-055 — Linux nftables layout, outbound echo permission and filter failure

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | P1-08, P1-09, P1-10 (PG-14, ADR-042, ADR-043) |
| Decision maker | Product owner |

**Context**: ADR-042 fixed an agent-owned `inet` table but left the layout and failure behavior open. The netmap carries only inbound grants. Peer visibility is reciprocal, so a visible peer is not necessarily one the node may ping.

**Decision**:

The agent owns one table, `inet zedhub_filter`, with these base chains, all scoped to the managed tunnel interface:

| Chain | Hook | Priority |
|---|---|---|
| `pre_frag` | prerouting | −450 |
| `out_frag` | output | −450 |
| `in_filter` | input | −10 |
| `fwd_filter` | forward | −10 |
| `out_filter` | output | −10 |

The two −450 chains drop inner fragments before defragmentation. `fwd_filter` drops everything in P1. The table also has the regular chains `gate`, `echo_in` and `echo_out`. It has these named sets (maxima are `initial value`):

| Set | Maximum |
|---|---|
| `gate_open` | 1 element; its timeout is no longer than the lease |
| `self4`, `self6` | 1 each |
| `peer4`, `peer6` | 49 each |
| `grant_in4`, `grant_in6` | 49 each |
| `grant_out4`, `grant_out6` | 49 each |
| `live4`, `live6` | see ADR-056 |

A policy update follows the deny barrier:
1. Flush `gate_open` and verify that it is empty.
2. Repopulate every set, and flush the live sets, in one `nft -f` transaction.
3. Install the WireGuard peers and routes.
4. Read everything back and verify it.
5. Open the gate.

The agent generates rules only from typed, validated data.

`PeerView` gains the additive field `7: bool may_initiate_echo`, default false. The `grant_out` sets are built only from true values. An older sender, or a missing field, means no outbound permission.

If nftables is missing, a hook or expression is unsupported, permission is denied, or a transaction fails or has an unknown outcome, the agent detaches. It brings the owned interface down, removes its peers and owned routes, and `up` returns `filter_unavailable`.

**Alternatives considered**:
- A per-interface table `zedhub_filter_<ifindex>`.
- Keeping a down interface for retry.

**Consequences**: The field must be added to `proto/` in P1-08 and reviewed with `buf breaking`, which amends the ADR-051 field table. MTU and packet-queue sizing stay open under PG-14. Ordering before defragmentation must be shown on the supported kernels for both WireGuard backends.

## ADR-056 — Echo live-request state bounds

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | P1-09, P1-10 (SG-13, ADR-043) |
| Decision maker | Product owner |

**Context**: ADR-043 allows a reply only when it matches a live recorded request. The bounds of that state were open.

**Decision**: `live4` and `live6` are kernel nftables dynamic sets with timeouts. They are keyed by initiator address, responder address, echo identifier and sequence. Each family holds at most 2,048 entries, 4,096 per agent, with a 5-second timeout from insertion and a 1-second garbage-collection interval (all `initial value`). Requests that do not fit are dropped. There is no userspace packet queue and no conntrack-based authorization. Inner fragments are dropped before defragmentation (ADR-055).

**Alternatives considered**: 4,096 entries per family with a 10-second timeout.

**Consequences**: P1-13 measures the loss of legitimate delayed replies before these values are tuned.

## ADR-057 — Agent restart always waits for a fresh authenticated snapshot in P1

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | P1-08, P1-10 (SG-16, SG-01, ADR-045) |
| Decision maker | Product owner |

**Context**: ADR-045 allows conditional restart from a protected cache. Two proposals differed. One always refreshes on restart. The other restores a cleanly written cache within the same boot.

**Decision**: On every daemon restart the agent takes exclusive ownership, closes the gate and reads it back, clears both live sets, and reopens traffic only from a new authenticated full snapshot. It never reopens from disk in P1. While the controller is unreachable, the gate stays closed after a restart. A running daemon keeps its tunnels through a controller outage within ADR-045 bounds. The persisted state holds the revision floor and diagnostics. A restart that interrupted a barrier recovers the same way.

**Alternatives considered**: Restore a READY cache written at orderly shutdown, with the same Linux boot ID and a valid `CLOCK_BOOTTIME` deadline.

**Consequences**: An orderly daemon restart during a controller outage loses overlay connectivity until the controller returns. Restore from cache may be proposed again in P3 with its own evidence.

## ADR-058 — Persisted netmap state is HMAC-protected with a node-local key

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | P1-08, P1-10 (PG-09, SG-01, ADR-038, ADR-051) |
| Decision maker | Product owner |

**Context**: ADR-051 lists what the agent persists. The format and integrity protection were open.

**Decision**: The agent persists the ADR-051 state in a versioned record under root-owned `0700`/`0600` storage (ADR-038). The record is protected with HMAC-SHA-256 under a separate random 32-byte node-local key. That key is neither the machine key nor the WireGuard key. Writes are atomic: temporary file, `fsync`, rename, directory `fsync`. A record that is corrupt, fails the MAC, belongs to another node or network, or is from an unknown future version is rejected, and the agent waits for a fresh snapshot. Under ADR-057 the record supplies the revision floor and diagnostics; it never reopens traffic in P1.

**Alternatives considered**: A SHA-256 checksum relying on file permissions only.

**Consequences**: The exact byte layout is written in the P1-08 specification. SG-01 revocation-convergence evidence stays open.

## ADR-059 — Safe creation of the agent's local control socket on Linux

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | P1-11 (SG-06, ADR-044) |
| Decision maker | Product owner |

**Context**: ADR-044 fixed the socket path and modes. Creation that is safe against stale sockets and symlinks was open.

**Decision**: Socket creation proceeds in this order:
1. Open `/run` and then `zedhub` as directory file descriptors with `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`. Require root ownership and no group or other write permission.
2. Hold a nonblocking exclusive `flock` on `agent.sock.lock`, a root-owned `0600` regular file, for the listener's lifetime. If the lock is held, exit without touching the socket.
3. With the lock held, unlink an existing `agent.sock` only if it is a root-owned socket. Refuse symlinks, non-sockets and foreign ownership.
4. Set umask `0077`, bind, then `fchownat` followed by `fchmodat` (`0660` with an operator group, else `0600`), using no-follow flags.
5. Recheck the device, inode, owner and mode.

On orderly shutdown, unlink only the inode the daemon bound.

**Alternatives considered**:
- A connect probe before unlinking.
- A temporary socket and rename.

**Consequences**: Go and Linux support for no-follow `fchmodat`, and the systemd `RuntimeDirectory` cleanup, are verified during implementation. AB-20 evidence stays open.

## ADR-060 — Controller admission budgets before authentication

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | P1-06, P1-07, P1-08 (SG-03, ADR-040, ADR-046, ADR-049) |
| Decision maker | Product owner |

**Context**: ADR-040 caps outstanding attempts but not the CPU spent on verification. SG-03 left unauthenticated CPU and rate budgets open.

**Decision**: All values are `initial value`.

| Budget | Per source | Global | Per machine identity |
|---|---|---|---|
| Concurrent TLS handshakes | 20 | 200 | none |
| TLS handshake rate | 10/s, burst 20 | 100/s, burst 200 | none |
| Hello and challenge requests, checked before parsing | 20/s, burst 40 | 200/s, burst 400 | 5/s, burst 10 |
| Hello and challenge handlers in flight | none | 64 | none |
| Ed25519 proof verifications | none | 100/s, burst 200, on 32 workers | 5/s, burst 10 |

Per-source buckets apply only when the trusted client-address condition of ADR-049 is verified; otherwise only the global and identity buckets apply. An attempt is consumed on its first well-formed proof, before verification. When a budget is exhausted, the controller rejects the work with resource-exhausted or closes the connection. It does not queue the work and does not evict ledger entries. The ADR-046 15-second handshake deadline still applies.

**Alternatives considered**:
- Lower conservative values.
- Global-only limits.

**Consequences**: P1-13 measures CPU, goroutines, rejection counts and latency under over-budget load, with and without source attribution. Any capacity target is set after measurement.

## ADR-061 — P1 physical SQLite schema and pre-auth key verifier

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | P1-01, P1-04, P1-05, P1-08, P1-09 (PG-12, ADR-036, ADR-037, ADR-051) |
| Decision maker | Product owner |

**Context**: ADR-036 chose embedded Goose migrations but left the physical schema, the credential column formats and the SQLite settings open.

**Decision**:

The P1 schema has eight normalized tables with 16-byte random UUID primary keys stored as `BLOB`. It includes the durable per-network `policy_revision` and a `netmap_outbox` keyed by an `AUTOINCREMENT` `commit_pos`. It also includes enrollment retry bindings and audit events. The exact DDL is recorded in the P1-01 specification.

A pre-auth key is stored as two values:
- `lookup_tag = HMAC-SHA-256(pepper, token)`, indexed;
- `verifier = SHA-256(salt || token)`, with a random 32-byte per-credential salt and a format version, compared in constant time.

The 32-byte pepper lives in a root-owned controller secret file outside SQLite. Plaintext tokens and the pepper never enter the database.

Each connection sets and verifies:
- `foreign_keys=ON`;
- `busy_timeout=5000` (`initial value`);
- `journal_mode=WAL`;
- `synchronous=FULL`.

Outbox rows are kept for 30 days (`initial value`) and are never pruned while a live sequencer may refer to them. A dirty Goose migration stops start-up until it is recovered from backup.

**Alternatives considered**:
- An Argon2id verifier per credential.
- A salted SHA-256 verifier only.

**Consequences**: Pepper provisioning, backup, rotation and loss response must be documented before deployment (SG-05). P2 and later tables are out of scope.

## ADR-062 — P1 echo grants table and canonical identifier text

| Field | Value |
|---|---|
| Date | 2026-12-02 |
| Status | Accepted |
| Task | P1-01, P1-05, P1-07, P1-09 (PG-12, PG-08, ADR-029, ADR-054, ADR-055, ADR-061) |
| Decision maker | Product owner |

**Context**: Two gaps remained after ADR-054 and ADR-061:
- The eight-table P1 schema of ADR-061 had no place for the directed echo grants that P1-01 and P1-09 require.
- ADR-054 signs network and node IDs as UTF-8 strings, but ADR-061 stores them as 16-byte UUID BLOBs, and no rule said how the two forms map.

**Decision**: The P1 schema adds a ninth table, `echo_grants`:

| Column | Type and rule |
|---|---|
| `grant_id` | 16-byte BLOB primary key |
| `network_id` | 16-byte BLOB |
| `source_node_id` | 16-byte BLOB |
| `dest_node_id` | 16-byte BLOB |
| `created_at` | |
| `created_by` | |

Constraints on the table:
- composite foreign keys `(network_id, source_node_id)` and `(network_id, dest_node_id)` to the nodes table;
- `UNIQUE(network_id, source_node_id, dest_node_id)`;
- `CHECK(source_node_id <> dest_node_id)`.

Creating or deleting a grant writes the audit event, increments the network's `policy_revision` and appends the outbox row in the same transaction. `PeerView.may_initiate_echo` (ADR-055) is true exactly when a grant from the recipient to that peer exists.

Every network and node ID has one canonical text form, the lowercase hyphenated RFC 9562 UUID string of 36 characters. That form is used in the challenge transcript, the REST API, the CLI and the netmap. Input in any other form, including uppercase, is rejected, not normalized. Lookup tags of pre-auth keys are unique per network (`UNIQUE(network_id, lookup_tag)`), because an ENROLL request names its network explicitly.

**Alternatives considered**:
- A list of destination nodes stored in the nodes row.
- 32 lowercase hex characters without hyphens.

**Consequences**: The P1-01 DDL and `docs/DATABASE/00` gain the table. The ADR-054 golden vectors use synthetic short IDs and stay valid as encoding tests. Implementation tests add a vector with canonical 36-character UUIDs.

## ADR-063 — Phase 0 exit gate decisions

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P0-08, P0-09, P0-10 (ADR-025, ADR-027, ADR-028) |
| Decision maker | Product owner |

**Context**: The P0-10 exit review found three items that only the owner can decide:
- whether evidence from the shared owner VM counts for the exit;
- the status of the deferred CI card;
- whether the release-integrity skeleton can close while the production signer literals and trust-root distribution remain open.

**Decision**:
- Lab evidence recorded on the shared owner VM is accepted for the Phase 0 exit. That evidence was taken at 8b35bb5, d74a0be and d2e7027. It used only `zhlab-` objects and showed the root namespace unchanged. A dedicated lab VM is not required before P2.
- P0-08 stays deferred under ADR-025. Phase 0 exits without CI, and every change keeps recorded local `make` evidence.
- P0-09 may be DONE as the release-integrity skeleton. Two items move to the release work:
  - SG-09 (signer literals) must be resolved before the first signed release;
  - PG-06 (trust-root snapshot format, distribution and rollback protection) must be resolved before the updater (P5).

**Alternatives considered**:
- Repeat all lab evidence on a dedicated VM.
- Build CI before the exit.
- Keep P0-09 open until SG-09 is resolved.

**Consequences**: P0-10 can become DONE once the remaining not-met lab items are closed or dispositioned, the shared task and memory files are reconciled, and the Phase 0 summary record is filed.

## ADR-064 — Release signer is a dedicated GitHub account

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P0-09, P5 release work (SG-09, ADR-023, ADR-028) |
| Decision maker | Product owner |

**Context**: ADR-028 requires one dedicated release OIDC identity, with the issuer and subject pinned exactly. The identity type was open.

**Decision**: Releases are signed with cosign keyless by a dedicated GitHub account used only for releases. The issuer is `https://github.com/login/oauth`. The subject is that account's e-mail address, matched exactly and never by regular expression. The owner supplies the address before the first signed release; until then SG-09 stays open for that value only. When CI is introduced, its workflow identity is added for a bounded migration window under ADR-028, and the account identity is then removed.

**Alternatives considered**:
- A dedicated Google account.
- A GitHub Actions workflow identity, which needs CI and so conflicts with ADR-025.

**Consequences**: No identity value is written into the repository until the owner provides it. The verifier tests keep using the public sigstore-go fixtures.

## ADR-065 — Issue tracker is GitHub Issues

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | Q-12 |
| Decision maker | Product owner |

**Context**: Q-12 left the issue tracker open after choosing GitHub for the repository and no CI for now.

**Decision**: Zedhub uses GitHub Issues on `zed378/zedhub`. Task IDs in `TASKS/` (for example P1-07) remain the authoritative work identifiers. An issue that tracks a card names its task ID in the title.

**Alternatives considered**:
- The in-house YouTrack.
- No tracker beyond `TASKS/`.

**Consequences**: Q-12 is fully answered. `TASKS/` stays authoritative for status; issues do not replace the progress file.

## ADR-066 — SQLite driver: modernc.org/sqlite

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-01 (PG-12, ADR-004, ADR-036, ADR-061) |
| Decision maker | Product owner |

**Context**: PG-12 left the pinned SQLite driver open. Release binaries are built with `CGO_ENABLED=0` and must be static and reproducible: `build-all.sh` rejects a Linux controller binary with `PT_INTERP` or `DT_NEEDED`.

**Decision**: The controller uses `modernc.org/sqlite`, a pure-Go driver with no cgo, pinned in `go.mod`. Before P1-01 is done, implementation tests show that every connection's ADR-061 settings take effect: `foreign_keys`, `busy_timeout`, `journal_mode=WAL` and `synchronous=FULL`. They also show that writes serialize correctly as immediate transactions and that Goose's locking works with this driver.

**Alternatives considered**:
- `mattn/go-sqlite3`, which needs cgo and so breaks the static build.
- `ncruces/go-sqlite3`, which runs SQLite compiled to WASM.

**Consequences**: The build stays static for every target. Throughput relative to C SQLite is not measured; no performance claim is made until P1-13 measures it.

## ADR-067 — One bidirectional control stream carries hello, challenge, proof and netmap

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-05, P1-06, P1-07, P1-08 (PG-08, SG-17, ADR-034, ADR-048) |
| Decision maker | Product owner |

**Context**: ADR-048 binds a session to the connection. Behind Cloudflare Tunnel, separate unary RPCs can travel on different HTTP/2 connections, so no per-agent connection handle survives the forwarding path without becoming a portable bearer token.

**Decision**: The P1 control service has one bidirectional streaming RPC, `ControlService.Connect(stream AgentMessage) returns (stream ControllerMessage)`. The version hello, the challenge request and the challenge, the machine-key proof or ENROLL, and the netmap envelopes all travel on this stream. The session is the stream: authority gained by the proof exists only on that stream and ends when it closes. No session identifier is accepted on any other call. `SubscribeNetmap` is replaced by this stream. The ADR-046 message, deadline and backoff bounds apply to it, with the 15-second authentication handshake deadline measured from stream start to accepted proof.

**Alternatives considered**: Separate unary hello and challenge RPCs with a separate server-streaming subscription, binding through the attempt id in metadata.

**Consequences**: The P1-06, P1-07 and P1-08 specifications and the draft proto change. Rotating a netmap means opening a new stream with a new hello and proof. Long-lived stream behavior through Cloudflare Tunnel still needs evidence (SG-17, PG-07). Exact hello field validation and multi-major selection stay open (PG-08).

## ADR-068 — Node lifecycle state wire numbers

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-08 (PG-09, ADR-051) |
| Decision maker | Product owner |

**Context**: ADR-051 fixed the netmap field table but gave no numbers for `NodeLifecycleState`.

**Decision**: `0` unspecified (always rejected), `1` pending, `2` active, `3` expired, `4` disabled, `5` removed. In P1 a netmap carries only active peers; the other values serve P3.

**Alternatives considered**: Active as `1`.

**Consequences**: Numbers are fixed; they are never reused or renumbered.

## ADR-069 — SQLite pool of four connections, no automatic busy retry

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-01 (PG-12, ADR-061, ADR-066) |
| Decision maker | Product owner |

**Context**: ADR-061 left the connection pool size and the busy-retry policy open.

**Decision**: The repository uses a maximum of 4 open and 4 idle connections (`initial value`). Writes use immediate transactions with the ADR-061 `busy_timeout`. There is no automatic retry: a database that stays busy returns a distinct error and the caller decides.

**Alternatives considered**: A single writer plus a separate read pool; a bounded automatic retry with backoff.

**Consequences**: P1-13 measures contention before these values change. The multi-version upgrade matrix stays open (PG-12).

## ADR-070 — Offline admin CLI writes the database directly; the daemon polls the outbox

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-03, P1-08 (PG-01, ADR-035, ADR-051) |
| Decision maker | Product owner |

**Context**: ADR-035 restricts P1 administration to the host OS administrator. How `zedhub-controller admin` commands reach a running daemon was open.

**Decision**: The admin CLI opens the controller database itself with immediate transactions and writes the audit event in the same transaction. A running daemon detects changes by reading the netmap outbox for new `commit_pos` values every 1 second (`initial value`). There is no admin socket and no new network surface. Access is limited by root-only file permissions on the database and its directory.

**Alternatives considered**: A root-only Unix socket to the daemon.

**Consequences**: Netmap propagation of an admin change may lag by up to the poll interval plus delivery. The CLI refuses to run for a non-root caller and on a dirty or newer schema.

## ADR-071 — One-time bootstrap state is an `installation` table added by migration 2

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-03 (PG-01, ADR-035, ADR-061) |
| Decision maker | Product owner |

**Context**: Bootstrap is one-time, but the nine-table P1 schema of ADR-061 has no place to record it.

**Decision**: Migration 2 adds a single-row `installation` table (installation id, bootstrap time), constrained to at most one row. `admin bootstrap` writes it and its audit event in one immediate transaction. The first migration is not changed.

**Alternatives considered**: Deriving the state from a bootstrap audit event; deriving it from the existence of a network. Both can reopen bootstrap after pruning or deletion.

**Consequences**: The P1 schema has ten tables. Repository conformance and migration tests cover the upgrade from version 1.

## ADR-072 — Pre-auth key wire form is `zhpa_` plus base64url of 32 random bytes, at most 128 bytes

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-05, P1-06 (PG-08, ADR-061) |
| Decision maker | Product owner |

**Context**: The encoding and byte cap of the pre-auth key in the ENROLL message were open.

**Decision**: A pre-auth key is the ASCII text `zhpa_` followed by the unpadded base64url encoding of 32 random bytes (48 bytes in total). `EnrollRequest.preauth_key` carries those bytes. A value longer than 128 bytes is rejected before any verifier work; a value that does not match the exact form is rejected without normalization.

**Alternatives considered**: 32 raw bytes on the wire; the same text form with a 256-byte cap.

**Consequences**: Secret scanners can match the prefix. A longer format needs a new decision.

## ADR-073 — Linux agent state lives in `/var/lib/zedhub/agent`, owned by root; `zedhubd` runs as root in P1

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-02, P1-10 (SG-06, ADR-038) |
| Decision maker | Product owner |

**Context**: The default state directory and the service identity were open.

**Decision**: The default directory is `/var/lib/zedhub/agent`, mode `0700`, owned by root, with `0600` key files. `zedhubd` runs as root in P1 because it manages WireGuard and nftables. The path stays configurable by flag.

**Alternatives considered**: A dedicated `zedhub` user with `CAP_NET_ADMIN`; `/etc/zedhub`.

**Consequences**: Privilege reduction of the daemon is not provided in P1.

## ADR-074 — WAL initialization may retry on a busy database (amends ADR-069)

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-01 (PG-12, ADR-069) |
| Decision maker | Product owner |

**Context**: SQLite returns busy at once, without waiting for `busy_timeout`, when connections race to switch a new database to WAL mode.

**Decision**: Only the switch to WAL mode at connection setup may retry on busy, in 15 ms steps, bounded by the `busy_timeout` value. No business transaction is retried; ADR-069 otherwise stands.

**Alternatives considered**: Removing the retry; running the switch under the migration file lock.

**Consequences**: Concurrent first open succeeds. The retry runs before any application statement.

## ADR-075 — Admin CLI requires effective UID 0 and records only the host command

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-03 (PG-01) |
| Decision maker | Product owner |

**Context**: OS check mechanics and audit attribution of the interim admin CLI were open.

**Decision**: `zedhub-controller admin` requires effective UID 0. The audit actor is `host command` with the subcommand; no caller-controlled value such as `SUDO_USER` is recorded or trusted. The first owner account is created entirely by the P3 flow.

**Alternatives considered**: Adding the kernel login UID; recording `SUDO_USER` as unverified.

**Consequences**: P1 audit does not name the person who ran the command. Numeric exit categories are set in the P1-03 specification.

## ADR-076 — The pre-auth verifier pepper is a root-only file

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-01, P1-03 (SG-05, ADR-061) |
| Decision maker | Product owner |

**Context**: Where the controller gets the pepper was open.

**Decision**: The pepper is a 32-byte file, owned by root with mode `0600`, outside the database directory, with its path set by configuration. The controller refuses to start when it is missing, has the wrong size or has unsafe ownership or permissions. Volume encryption stays an operator duty (ADR-037); the full restore test (AB-22) is P5.

**Alternatives considered**: A service environment variable; systemd credentials.

**Consequences**: Backups of the database do not contain the pepper. Losing it invalidates outstanding pre-auth keys.

## ADR-077 — P1 IPv4 prefixes are `/16` to `/26`, with network and broadcast reserved

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-04 (PG-16, ADR-031) |
| Decision maker | Product owner |

**Context**: Eligible prefix lengths and reserved addresses were open.

**Decision**: A network prefix length is `/16` to `/26` inclusive. The network and broadcast addresses are never allocated. No gateway address is reserved.

**Alternatives considered**: `/10` to `/28`; `/16` to `/24` with a reserved gateway.

**Consequences**: A `/26` network holds 62 nodes over its lifetime in P1, because addresses are not reused.

## ADR-078 — A network with node history is frozen; local route overlap is a warning

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-03, P1-04 (PG-16) |
| Decision maker | Product owner |

**Context**: Prefix change, network deletion and host overlap behavior were open.

**Decision**: The prefix cannot change and the network cannot be deleted once any node record exists, including removed nodes. An overlap between the overlay prefix and a local host route is reported as a warning; unrelated host routes are not changed.

**Alternatives considered**: The same rules with an agent that fails closed on overlap; allowing change when only removed nodes remain.

**Consequences**: Address history is preserved. An overlapping LAN may shadow overlay addresses; the warning must say so.

## ADR-079 — IPv6 node addresses are the lowest free `/128` from host offset `0x10000` of the ULA `/48`

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-04 (PG-16, ADR-031) |
| Decision maker | Product owner |

**Context**: The host layout inside the ULA `/48` was open.

**Decision**: Each node gets the lowest free `/128` starting at host offset `0x10000` of the network `/48` (`<prefix>::1:0`). `::` and `::1` are never allocated. Addresses are not reused in P1.

**Alternatives considered**: An IPv6 suffix derived from the IPv4 host offset; a `/64` per node.

**Consequences**: `AllowedIPs` stays a single `/128` per node.

## ADR-080 — The daemon migrates older schemas; the admin CLI refuses them

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-01, P1-03 (PG-12, ADR-070) |
| Decision maker | Product owner |

**Context**: Support for older schema versions was open.

**Decision**: The controller daemon migrates every earlier schema version forward in order at start, with a test for each step. The admin CLI never migrates: it refuses an older, dirty or newer schema with a distinct message.

**Alternatives considered**: Letting the CLI migrate; supporting only the previous version.

**Consequences**: The daemon must have started once after an upgrade, including the first install, before admin commands work.

## ADR-081 — P1 proxy support is HTTP CONNECT from a root-owned configuration, none or Basic

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-06, P1-10 (PG-11, ADR-050) |
| Decision maker | Product owner |

**Context**: Proxy configuration and authentication were open.

**Decision**: The proxy URL is set in a root-owned agent configuration file. Basic credentials, if used, are read from a separate root-owned `0600` file and never logged. Other schemes are rejected. There is no fallback to a direct connection when a proxy is configured.

**Alternatives considered**: Unauthenticated proxies only; proxy environment variables.

**Consequences**: Other authentication schemes need a new decision.

## ADR-082 — P1 fuzz bar is corpus replay plus 60 seconds per target

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-06, P1-13 (PG-19) |
| Decision maker | Product owner |

**Context**: The P1 fuzz acceptance bar was open.

**Decision**: Each parser fuzz target replays its committed corpus and runs 60 seconds (`initial value`) without a failure. Longer duration and coverage gates are set for P5.

**Alternatives considered**: 10 minutes per target; corpus replay only.

**Consequences**: Evidence is recorded local runs (ADR-025). Severity classification for release stays under PG-19.

## ADR-083 — The P1 controller supports protocol version 1.0 only

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-06, P1-07 (PG-08, ADR-048) |
| Decision maker | Product owner |

**Context**: The supported version window and hello validation were open.

**Decision**: The agent sends its minimum and maximum major and minor versions. The P1 controller supports exactly 1.0. An empty, zero-major or inverted range, or a range without 1.0, is rejected before any challenge is issued. Golden vectors cover the selection.

**Alternatives considered**: Any minor within major 1; a configurable window.

**Consequences**: A later minor version needs an explicit widening of the window.

## ADR-084 — Origin mTLS uses an operator private CA; `CF-Connecting-IP` is trusted only from cloudflared

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-06 (SG-17, ADR-034, ADR-049) |
| Decision maker | Product owner |

**Context**: Origin certificate issuance and the client-address header were open.

**Decision**: The operator runs a private CA that issues the controller origin certificate and the cloudflared client certificate, with a documented rotation procedure. `CF-Connecting-IP` is used only on a connection authenticated with that client certificate; the origin listener is not publicly exposed. On any other path the header is ignored.

**Alternatives considered**: Cloudflare-issued origin certificates; no source header in P1.

**Consequences**: Certificate lifetimes and rotation steps are written in the deployment documents.

## ADR-085 — The real Cloudflare Tunnel stream test is a P1 exit requirement, not a P1-06 requirement

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-06, P1-14 (PG-07) |
| Decision maker | Product owner |

**Context**: Long-lived gRPC through a real tunnel needs a tunnel that does not exist yet.

**Decision**: P1-06 is implemented and tested over direct TLS. The long-lived stream test through a real Cloudflare Tunnel is required before the P1 exit (P1-14), on a test tunnel that the owner provides then. No tunnel token enters the repository.

**Alternatives considered**: Providing a tunnel now; verifying direct TLS only in P1.

**Consequences**: Until that test passes, no document claims that the tunnel deployment works.

## ADR-086 — Generated protobuf and gRPC Go code is committed and built with pinned local generators

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-06 (PG-08) |
| Decision maker | Product owner |

**Context**: Runtime code needs generated messages and gRPC stubs; generation used a remote plugin and nothing was committed.

**Decision**: Generated code is committed under `proto/gen/go`, produced with `protoc-gen-go` and `protoc-gen-go-grpc` at versions pinned in `.tools`. `make check` fails on drift. It is never edited by hand.

**Alternatives considered**: Generating at build time; committing output of remote plugins.

**Consequences**: Builds work offline from a tag. A generator version change regenerates the code in the same commit.

## ADR-087 — Audit events keep the id of a deleted network (amends ADR-061)

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-03, P1-04 (PG-12, PG-16, ADR-078) |
| Decision maker | Product owner |

**Context**: ADR-061 made `audit_events.network_id` a foreign key to `networks` with delete restriction. Every network has at least its creation audit event, so an empty network could never be deleted.

**Decision**: Migration 3 rebuilds `audit_events` without that foreign key. Columns, checks, rows and indexes are unchanged. An audit event keeps the `network_id` of a network that no longer exists.

**Alternatives considered**: Keeping the foreign key and removing network deletion from P1; soft deletion of networks.

**Consequences**: Readers of the audit log must not assume that the network still exists. ADR-078 still forbids deleting a network with node history.

## ADR-088 — Netmap digests are typed binary canonical forms with SHA-256

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-08, P1-09, P1-10 (PG-09, SG-16) |
| Decision maker | Product owner |

**Context**: The canonical bytes for duplicate detection and equal-revision comparison were open.

**Decision**: Digests use a versioned, domain-separated binary form with sorted, length-prefixed typed fields and SHA-256, with golden vectors. The envelope digest covers all fields. The authorization digest covers identity, keys, addresses, grants and expiry; a change of endpoints alone is not an authorization conflict.

**Alternatives considered**: Including endpoints in the authorization digest; canonical JSON.

**Consequences**: The P1-08 specification fixes the exact byte tables before the code that depends on them.

## ADR-089 — The agent keeps one versioned protected record with floor, pending and committed state (amends ADR-058)

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-08, P1-09, P1-10 (PG-09, SG-16) |
| Decision maker | Product owner |

**Context**: The ADR-058 record had no place for the pending candidate and the committed installation.

**Decision**: The record version is raised. One record holds the revision floor, the pending candidate and the last committed installation with their digests, replaced atomically under one HMAC. A missing or corrupt record never silently resets the floor.

**Alternatives considered**: Keeping the version 1 record and adding a separate journal.

**Consequences**: ADR-057 (fresh snapshot after restart) and the ADR-058 key separation still apply.

## ADR-090 — P1 netmap content is a strict subset

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-08, P1-09 (PG-09, SG-03) |
| Decision maker | Product owner |

**Context**: Per-field netmap bounds were open.

**Decision**: Each node has one IPv4 and one IPv6 address, at most one numeric UDP endpoint per peer, and no routes. A view carries at most 49 unique inbound grants and 49 peer upserts or removals. Unknown or repeated fields are rejected. These are `initial values`.

**Alternatives considered**: Up to four endpoints per peer.

**Consequences**: The P1-08 specification fixes the byte caps of each text field.

## ADR-091 — A node's P1 WireGuard endpoint is set by the host administrator

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-08, P1-09, P1-10 (PG-09, PG-14) |
| Decision maker | Product owner |

**Context**: No document said how a node's endpoint reaches the netmap in P1.

**Decision**: `zedhub-controller admin` sets a numeric UDP endpoint per node, matched by an explicit UDP bind setting on the agent. A change commits with its audit event, revision and outbox entry. An endpoint is disclosed only under existing grants, is never inferred from a control connection address and adds no authorization.

**Alternatives considered**: A new agent self-report message on the control stream.

**Consequences**: A schema migration is needed. Dynamic discovery is P2.

## ADR-092 — P1 tunnel MTU is 1280

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-09, P1-10 (PG-14) |
| Decision maker | Product owner |

**Context**: MTU and queue bounds were open.

**Decision**: The tunnel MTU is 1280 and the supported underlay MTU is at least 1360 bytes. TUN and UDP queues keep the documented backend defaults; excess packets are dropped without fallback. These are `initial values`.

**Alternatives considered**: MTU 1420; deriving the MTU from the path.

**Consequences**: The documents record the backend defaults that apply, and the lab verifies the MTU.

## ADR-093 — The agent proxy configuration is strict JSON

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-10 (PG-11, ADR-081) |
| Decision maker | Product owner |

**Context**: The proxy file format was open.

**Decision**: The file is JSON with `url` and `credentialsFile`, at most 4 KiB; unknown or repeated fields are rejected. The credentials file holds one `user:password` line and is at most 1 KiB. Ownership and permission rules of ADR-081 apply.

**Alternatives considered**: A restricted key and value format.

**Consequences**: Only the standard library parses it; repeated keys need an explicit check.

## ADR-094 — WireGuard control uses wireguard-go, wgctrl and netlink from x/sys

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-09, P1-10 (ADR-002, ADR-055) |
| Decision maker | Product owner |

**Context**: Helper libraries for device, link and route control were not selected.

**Decision**: The userspace backend uses wireguard-go. Peer configuration of both backends uses wgctrl. Links, addresses and routes use netlink through `golang.org/x/sys`. nftables stays one `nft -f` transaction.

**Alternatives considered**: Adding a third-party netlink library; calling the `ip` and `wg` commands.

**Consequences**: The new modules are pinned in `go.mod`, with licence and vulnerability checks.

## ADR-095 — P1 nodes get a controller-assigned name

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-05 (PG-08, ADR-032) |
| Decision maker | Product owner |

**Context**: `EnrollRequest` has no node name, while the repository requires one.

**Decision**: At enrollment the controller assigns `node-` followed by the first 6 bytes of the machine public key in hex. An administrator can rename the node. The protocol is unchanged and no agent-supplied name is accepted in P1.

**Alternatives considered**: An optional validated `node_name` field; a required field.

**Consequences**: Names are not descriptive until renamed. The P1-05 specification defines the behavior on a name collision.


## ADR-096 — Node names are unique within a network

| Field | Value |
|---|---|
| Date | 2026-12-03 |
| Status | Accepted |
| Task | P1-05, P1-08 (PG-08, amends ADR-095) |
| Decision maker | Product owner |

**Context**: ADR-095 assigns node names and lets an administrator rename them, but nothing prevented two nodes of one network from carrying the same name.

**Decision**: A node name is unique within its network. A rename to a name already in use is rejected. When an automatically assigned name collides at enrollment, the controller appends `-2`, `-3` and so on, so a collision does not fail enrollment. A new migration enforces the uniqueness.

**Alternatives considered**: Unique names with enrollment failing on collision; allowing duplicates.

**Consequences**: One migration. If an existing database holds duplicate names, the migration fails and the daemon refuses to start; no automatic renaming of stored rows is decided.

## ADR-097 — Agent configuration and enrollment identity

| Field | Value |
|---|---|
| Date | 2026-12-04 |
| Status | Accepted |
| Task | P1-10 (PG-32) |
| Decision maker | Product owner |

**Context**: The configuration had no controller, network, node or UDP bind field, so the daemon could not be composed.

**Decision**: The configuration file holds `controllerURL`, `controllerID`, `caFile`, `proxyFile`, `stateDir`, `operatorGroup` and `listenPort` (default 51820). It is strict JSON of at most 4 KiB. The network ID and node ID are written to the state directory at enrollment and are not configured by hand.

**Alternatives considered**: All values in the configuration file, filled in by the operator after enrollment.

**Consequences**: The agent needs a writer and loader for protected enrollment identity state.

## ADR-098 — Agent lease check interval and shutdown deadline

| Field | Value |
|---|---|
| Date | 2026-12-04 |
| Status | Accepted |
| Task | P1-10 (PG-34) |
| Decision maker | Product owner |

**Context**: The runtime had no decided timing values.

**Decision**: The agent checks the netmap lease every 1 s and allows 10 s for shutdown. Both are initial values until measured.

**Alternatives considered**: 5 s and 30 s.

**Consequences**: Expiry closes the gate within about one check interval.

## ADR-099 — Status and ping responses

| Field | Value |
|---|---|
| Date | 2026-12-04 |
| Status | Accepted |
| Task | P1-11, P1-12 (PG-33) |
| Decision maker | Product owner |

**Context**: The local socket and CLI response fields were provisional.

**Decision**: `status` returns the state, controller connection, node ID, network ID, own addresses, gate state, lease expiry and the peer list (node ID, addresses, last handshake). `ping` returns transmitted, received and minimum, average and maximum round-trip time. The request carries `family` with `ipv4` or `ipv6`; the default is `ipv4`.

**Alternatives considered**: Only the state and own addresses, and only packet counts.

**Consequences**: The server and CLI types gain these fields. The hidden pre-auth key prompt is not decided by this entry.

## ADR-100 — Phase 1 supports nftables 1.1.6 only

| Field | Value |
|---|---|
| Date | 2026-12-04 |
| Status | Accepted |
| Task | P1-09, P1-10 (PG-31) |
| Decision maker | Product owner |

**Context**: Read-back verification compares against the `nft -j` output of one version.

**Decision**: Phase 1 supports nftables 1.1.6. Any other version is refused and the gate stays closed. Further versions are added one at a time with captured fixtures.

**Alternatives considered**: Also supporting 1.0.x now.

**Consequences**: Older distributions cannot run the agent in Phase 1.

## ADR-101 — Enrollment identity state is strict JSON

| Field | Value |
|---|---|
| Date | 2026-12-04 |
| Status | Accepted |
| Task | P1-10 (PG-32, completes ADR-097) |
| Decision maker | Product owner |

**Context**: The format of the enrollment identity state was open.

**Decision**: The state directory holds `identity.json`: versioned strict JSON of at most 4 KiB with the controller ID, network ID, node ID and enrollment client operation ID. Unknown and repeated fields are rejected. The file is root-only with mode 0600, written atomically, and a different identity never overwrites it silently.

**Alternatives considered**: Adding the fields to the HMAC-protected record of ADR-089.

**Consequences**: The file has no integrity protection beyond ownership and permissions.

## ADR-102 — The agent CA file is a PEM bundle

| Field | Value |
|---|---|
| Date | 2026-12-04 |
| Status | Accepted |
| Task | P1-10 (PG-32) |
| Decision maker | Product owner |

**Context**: The form of `caFile` was open.

**Decision**: `caFile` is a bundle of one or more PEM CA certificates of at most 64 KiB, owned by root and not writable by group or others. Any other content is rejected.

**Alternatives considered**: Exactly one certificate of at most 16 KiB.

**Consequences**: A CA rotation can publish both certificates in one file.

## ADR-103 — A failed netmap outbox poll closes streams and retries

| Field | Value |
|---|---|
| Date | 2026-12-04 |
| Status | Accepted |
| Task | P1-08 |
| Decision maker | Product owner |

**Context**: The behavior after a failed outbox poll was open.

**Decision**: The controller closes all netmap streams, refuses new subscriptions until a poll succeeds, and retries with a backoff from 1 s to 30 s (initial values). Agents keep the last netmap until its lease expires.

**Alternatives considered**: Exiting the controller process and relying on a service restart.

**Consequences**: The API and enrollment stay available during an outbox failure.

## ADR-104 — The tunnel interface name is an agent configuration field

| Field | Value |
|---|---|
| Date | 2026-12-04 |
| Status | Accepted |
| Task | P1-10 (PG-32) |
| Decision maker | Product owner |

**Context**: The ADR-097 configuration has no interface name, and the lab must use `zhlab-` names.

**Decision**: The agent configuration gains the optional field `interfaceName`, default `zedhub0`, validated as a Linux interface name of at most 15 bytes. This extends the ADR-097 field list.

**Alternatives considered**: A fixed `zedhub0`, and a `zedhubd` command-line flag.

**Consequences**: Unknown fields stay rejected. Two agents on one host need different names, sockets and state directories.

## ADR-105 — A pending enrollment is stored in its own file

| Field | Value |
|---|---|
| Date | 2026-12-04 |
| Status | Accepted |
| Task | P1-05, P1-10 (ADR-032, ADR-101) |
| Decision maker | Product owner |

**Context**: ADR-101 persists identity only after a node ID exists, so the client operation ID of an unanswered enrollment would be lost on restart.

**Decision**: Before sending ENROLL the agent writes `enrollment-pending.json` in the state directory: versioned strict JSON, root-only mode 0600, written atomically, holding the client operation ID and the controller and network binding. It never holds the pre-auth key. It is removed after `identity.json` is saved.

**Alternatives considered**: A status field inside a new `identity.json` version, and keeping the operation only in memory.

**Consequences**: A retry after restart needs the operator to supply the pre-auth key again. A pending file for a different binding is not silently overwritten.

## ADR-106 — An unsupported nftables version permits only closing the agent gate

| Field | Value |
|---|---|
| Date | 2026-12-04 |
| Status | Accepted |
| Task | P1-09, P1-10 (PG-37) |
| Decision maker | Product owner |

**Context**: With a refused nftables version (ADR-100) the agent wrote nothing, so a gate left open by an earlier run stayed open until its timeout.

**Decision**: On a refused version the agent may run exactly one command that closes its own gate. It never opens the gate and never creates or changes any other object.

**Alternatives considered**: Relying on the gate timeout, and bringing the owned WireGuard interface down instead.

**Consequences**: Failure of the close command is reported and the agent stays not ready.

## ADR-107 — The network ID is given to `up` at first enrollment

| Field | Value |
|---|---|
| Date | 2026-12-04 |
| Status | Accepted |
| Task | P1-05, P1-11, P1-12 (PG-32) |
| Decision maker | Product owner |

**Context**: ENROLL signs the requested network ID before the pre-auth key is sent, but the ADR-097 configuration has no network ID and the key is opaque.

**Decision**: The first enrollment takes the network ID from `zedhub up --network <uuid>`, carried in the local socket `up` request. After enrollment the identity state is the source, and a different `--network` is refused.

**Alternatives considered**: A configuration field, and a pre-auth key format that carries the network ID.

**Consequences**: The local socket `up` request and the CLI gain one field. The key format of ADR-072 is unchanged.

## ADR-108 — The protected installation record is created at enrollment

| Field | Value |
|---|---|
| Date | 2026-12-04 |
| Status | Accepted |
| Task | P1-09, P1-10 (ADR-089, ADR-105) |
| Decision maker | Product owner |

**Context**: The daemon refuses to start without the protected installation record, and nothing created it for a first installation.

**Decision**: After a successful ENROLL the agent writes the initial protected record, then `identity.json`, then removes the pending file. Once `identity.json` exists, a missing or corrupt record is always an error.

**Alternatives considered**: A separate operator initialization command.

**Consequences**: A crash before `identity.json` is saved is recovered through the pending enrollment, which may recreate the initial record. The revision floor is never reset for an enrolled node.

## ADR-109 — `down` keeps the daemon running and an enrolled daemon connects at start

| Field | Value |
|---|---|
| Date | 2026-12-04 |
| Status | Accepted |
| Task | P1-10, P1-11 |
| Decision maker | Product owner |

**Context**: The documents did not say whether local `down` ends the daemon or whether an enrolled daemon connects on its own.

**Decision**: `down` removes only the overlay; the process and the local socket stay. An enrolled daemon connects at start. The `down` state is not persisted.

**Alternatives considered**: Persisting the `down` state, and waiting for `up` after every start.

**Consequences**: After a restart an enrolled node reconnects even if it was `down` before.

## ADR-110 — `up` succeeds when the gate is open

| Field | Value |
|---|---|
| Date | 2026-12-04 |
| Status | Accepted |
| Task | P1-11, P1-12 |
| Decision maker | Product owner |

**Context**: The acknowledgement point of `up` was open.

**Decision**: `up` reports success only after the first netmap is installed and the gate is open, bounded by the 60 s operation deadline (initial value). After the deadline it returns a not-connected error and the agent keeps trying.

**Alternatives considered**: Returning success as soon as connecting starts.

**Consequences**: The runtime needs a readiness signal and typed local errors.

## ADR-111 — A lock file in the state directory owns the agent for the process lifetime

| Field | Value |
|---|---|
| Date | 2026-12-06 |
| Status | Accepted |
| Task | P1-10, P1-11 (PG-38) |
| Decision maker | Product owner |

**Context**: The only lifetime lock was taken when the local socket was bound, after recovery of stale data plane state, and released before overlay teardown finished. Two daemons with different sockets (ADR-104) could share state, interface or table names.

**Decision**: The agent takes an exclusive `flock` on `agent.lock` in the state directory before any recovery or mutation and releases it last, after teardown and after the socket is closed. A second daemon on the same state directory fails closed without changing anything. The lock file is root-owned, mode 0600, and holds no data.

**Alternatives considered**: Splitting the socket lock into acquire and release steps, and relying on one systemd unit.

**Consequences**: Two agents on one host need different state directories as well as different sockets and interface names. A daemon that cannot take the lock reports a sanitized error and does not touch the interface or the filter.

## ADR-112 — The agent reads its configuration from /etc/zedhub/agent.json by default

| Field | Value |
|---|---|
| Date | 2026-12-06 |
| Status | Accepted |
| Task | P1-10 |
| Decision maker | Product owner |

**Context**: The P1-10 specification names the state directory and the socket but not a default configuration file, so `zedhubd` without `--config` had no defined behavior.

**Decision**: `zedhubd` reads `/etc/zedhub/agent.json` when `--config` is omitted. An explicit empty `--config` is a usage error (exit 2). The path is root-owned and subject to the same permission checks as an explicit path.

**Alternatives considered**: A file inside the state directory, and making `--config` mandatory.

**Consequences**: The systemd unit may omit the flag; it passes it explicitly today. Documents that list the default paths must include this one.

## ADR-113 — `zedhub up --controller <domain>` names the controller for a node

| Field | Value |
|---|---|
| Date | 2026-12-06 |
| Status | Accepted |
| Task | P1-15 (P1-05, P1-12) |
| Decision maker | Product owner |

**Context**: The CLI already has `up --controller <https-url>`, but the agent only compares it with `controllerURL` in `agent.json` (ADR-097) and refuses a different origin. Operators think of the controller as a domain behind Cloudflare Tunnel (ADR-021) that they pass when joining a peer.

**Decision**: `zedhub up --controller` accepts a bare domain (`controller.example.com`, optionally `:port`) or an `https` URL. A bare domain is normalized to `https://<domain>`; any other scheme, credentials, query, fragment or path is refused. At first enrollment the flag supplies the controller address; after enrollment `identity.json` supplies it and a different value is refused, as for `--network` (ADR-107). `zedhub up` never sends the pre-auth key to an address other than the one the node ends up bound to.

**Alternatives considered**: Keeping the flag as a check against `agent.json` only, and a separate `zedhub join <domain>` command.

**Owner answers of 2026-12-06 (PG-40)**: (1) `controllerID` and the CA bundle (ADR-102) stay in `agent.json`; the domain is only an address, there is no trust on first use and no pin flag. (2) The flag fills the address when `agent.json` has no `controllerURL`; when both exist and differ, `up` is refused. (3) The address used at enrollment is stored in `enrollment-pending.json` and `identity.json` (strict JSON, root 0600, ADR-105), so a different address after enrollment is refused like `--network`.

**Consequences**: The controller address is no longer required in `agent.json` for a first enrollment, but `controllerID` and `caFile` still are, and the security properties of ADR-022 do not change. Subnet routes remain an admin-approved controller setting, not a peer flag.

## ADR-114 — The controller takes history_epoch from a durable counter

| Field | Value |
|---|---|
| Date | 2026-12-06 |
| Status | Accepted |
| Task | P1-08, P1-13 (SG-16) |
| Decision maker | Product owner |

**Context**: The agent refuses a snapshot from a lower `history_epoch` than the one it installed (ADR-030, AB-10). The lab run showed the controller builds its netmap hub with epoch 0, so after a controller restart the epoch cannot be told apart from the previous history by order, and a real restart would either be refused or force the agent to accept any epoch.

**Decision**: The controller keeps a durable counter in its database and increments it in one transaction every time `serve` starts. The new value is the `history_epoch` of every netmap the hub sends until the next start. The counter never decreases or repeats, independent of the clock. The agent keeps refusing a lower epoch.

**Alternatives considered**: Unix nanoseconds at start (breaks when the server clock moves back) and letting the agent accept any different epoch (weakens AB-10).

**Refinement (coordinator, round 31, owner may revert)**: A resubscribe restarts `seq` at 1 and the agent refuses an older `seq` inside one epoch, so each subscription needs its own epoch. The counter value read once at start is therefore the high 32 bits of every `history_epoch` (`base << 32`) and the hub adds a per-subscription counter in the low 32 bits. Epochs still increase strictly across restarts and subscriptions and the agent rule is unchanged.

**Consequences**: A small migration and a data model entry are needed. Restoring an old database backup can lower the counter, so the backup runbook must say to start the controller once before agents reconnect, or the restore must raise the counter (note for the DevOps documents). Agents that already installed a higher epoch refuse the restored controller until it is raised.

## ADR-115 — Lab scenario S7 is covered in process, not on the shared lab VM

| Field | Value |
|---|---|
| Date | 2026-12-06 |
| Status | Accepted |
| Task | P1-13 (S7) |
| Decision maker | Product owner |

**Context**: The shared lab VM clock must not change and a static Go agent cannot be wrapped by faketime, so lease expiry, backward clock skew and the 24 h offline lease cannot be driven in the overlay lab.

**Decision**: S7 stays `pending` in `test/lab/overlay` with this reason. Its behavior is covered by in-process tests with an injected clock (receiver, runtime, installer) and the abuse suite. No clock hook is added to the agent binary.

**Alternatives considered**: A dedicated disposable host with a changeable clock, and a clock hook in the agent.

**Consequences**: P1-13 cannot claim S7 as a lab pass. The P1-14 review must name the in-process evidence for AB-13 and ADR-045. A later phase may add a disposable host.

## ADR-116 — P1 `ping` takes a node ID or an overlay address; peer names wait for DNS

| Field | Value |
|---|---|
| Date | 2026-12-06 |
| Status | Accepted |
| Task | P1-12 (PG-39) |
| Decision maker | Product owner |

**Context**: The installed peer view carries no peer name, so `zedhub ping <name>` has no source of names.

**Decision**: In Phase 1 `zedhub ping` accepts a canonical node ID or an overlay address of a visible peer. Peer names are a Phase 3 feature with DNS (docs/ARCHITECTURE/08). No protocol change.

**Alternatives considered**: Names in the netmap, and local aliases in the agent configuration.

**Consequences**: Usage text and documents say node ID or address. A name argument is refused with a fixed message.

## ADR-117 — `zedhub up --abandon-pending` discards a failed pending enrollment

| Field | Value |
|---|---|
| Date | 2026-12-06 |
| Status | Accepted |
| Task | P1-05, P1-12 (PG-39) |
| Decision maker | Product owner |

**Context**: A failed enrollment leaves `enrollment-pending.json` (ADR-105) and the operator had no supported way to start over with a new pre-auth key.

**Decision**: `zedhub up --abandon-pending` asks the daemon to remove the pending file when no enrollment operation is running, then continues with the supplied pre-auth key as a new enrollment with a new client operation ID. It refuses on an enrolled node. The flag needs a protected pre-auth key input like any first enrollment.

**Alternatives considered**: Manual deletion and automatic expiry.

**Consequences**: The local socket `up` payload gains a boolean field; AB-01 and AB-21 cases cover replay and a stolen pending file. The pending file never contains the key.

## ADR-118 — Phase 1 uses the userspace WireGuard backend only

| Field | Value |
|---|---|
| Date | 2026-12-06 |
| Status | Accepted |
| Task | P1-09, P1-10, P1-13 |
| Decision maker | Product owner |

**Context**: The agent configuration has no backend selector and the bootstrap builds wireguard-go. The lab specification named two backends.

**Decision**: Phase 1 ships and tests the userspace backend only. Kernel WireGuard and automatic detection are out of scope until a later ADR. The P1-13 lab specification is read as one backend.

**Alternatives considered**: A `wireguardBackend` configuration field with both backends, and automatic detection.

**Consequences**: Documents and the lab README state one backend. The existing kernel manager code is not wired into `zedhubd`.

## ADR-119 — The first Cloudflare Tunnel stream test may run without origin mTLS

| Field | Value |
|---|---|
| Date | 2026-12-06 |
| Status | Accepted |
| Task | P1-14 (SG-17, PG-07) |
| Decision maker | Product owner |

**Context**: ADR-084 requires cloudflared to present a client certificate to the controller origin. The tunnel preparation (round 30) could not verify that the installed cloudflared supports an origin client certificate; its documented origin options are `caPool`, `originServerName` and `noTLSVerify`.

**Decision**: The first real tunnel stream test runs the test controller on `127.0.0.1:9999` only (not exposed), with TLS 1.3 from an operator private CA that cloudflared verifies through `caPool` and `originServerName`, without origin mTLS and without trusting `CF-Connecting-IP`. `noTLSVerify` is not used. The result is evidence about a long-lived stream through the tunnel only. It is not evidence for ADR-084, and SG-17 stays open until the client certificate mechanism is verified or replaced by an ADR.

**Alternatives considered**: Waiting for verification of origin mTLS support, and `noTLSVerify`.

**Consequences**: No document may say the tunnel deployment satisfies ADR-084. The controller must refuse source attribution in this test (`cloudflare-overwrites-ip` stays refused).

## ADR-120 — Netlink dump ceiling is 256 KiB and 16,384 headers (PG-35)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P1-09, P1-10 |
| Decision maker | Product owner |

**Context**: The agent reads host netlink dumps with a 64 KiB and 4,096 header ceiling (PG-35) and fails closed on larger dumps. Hosts that run containers can exceed it.

**Decision**: The total budget of one netlink dump is 256 KiB and 16,384 headers, labelled `initial value` until measured. A larger dump still fails closed (AB-05).

**Alternatives considered**: Keeping 64 KiB / 4,096 headers, and 1 MiB / 65,536 headers.

**Consequences**: The constants in the host adapters change in a later round, with tests for the new ceiling and for the refusal just above it. PG-35 is resolved.

## ADR-121 — Controller serve limits and the cloudflared identity check (PG-36)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P1-06, P1-08, P1-14 |
| Decision maker | Product owner |

**Context**: PG-36 left open the controller shutdown timeout, the size bounds of certificate and CA files, and whether a dedicated cloudflared client certificate identity is checked beyond the private CA (ADR-084).

**Decision**: The shutdown timeout stays 5 s. Certificate and CA files are limited to 64 KiB each. Both are `initial value`. In Phase 1 a client certificate, when presented, must chain to the private CA; a dedicated identity check (a configured SAN) is decided after the real tunnel test shows that cloudflared can present a client certificate. Client address headers stay untrusted.

**Alternatives considered**: A 10 s shutdown timeout, 16 KiB files, a mandatory SAN check now, and no origin mTLS at all.

**Consequences**: ADR-084 and SG-17 stay open for the identity check. PG-36 is resolved for the limits and deferred for the identity check to P1-14.

## ADR-122 — Backup targets for 1.0 are RPO 24 h and RTO 4 h (PG-21)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P1 backup, P5 acceptance |
| Decision maker | Product owner |

**Context**: PG-21 had no recovery-point or recovery-time number. Version 1.0 has one controller and no high availability (ADR-024).

**Decision**: Targets for 1.0 are a recovery point objective of 24 hours (a daily database backup) and a recovery time objective of 4 hours. They are `target` values, not measured results.

**Alternatives considered**: RPO 1 hour with RTO 1 hour, and procedures without numbers.

**Consequences**: The backup and restore runbooks use these labels. The restore drill (PG-22) measures the real values.

## ADR-123 — Restore contract: epoch raised, sessions and tokens revoked (PG-22)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P1 backup/restore, P5 drill |
| Decision maker | Product owner |

**Context**: PG-22 left open how a restored controller stops agents and streams from accepting stale state.

**Decision**: A restore raises the history epoch (ADR-114) above any value the lost database may have issued, revokes all admin sessions and API tokens, and rejects netmaps from before the restore. Revocations made after the snapshot are reconciled from the admin audit record kept outside the database. A restore drill is required before P5 and measures the real RPO and RTO of ADR-122.

**Alternatives considered**: Epoch only with sessions kept, and re-enrolling every node.

**Consequences**: A restore runbook and a drill test are added in the backup card. The drill labels measured values as measured.

## ADR-124 — First metrics catalog: Prometheus text, `zedhub_*` (PG-27)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P1 first metrics, P4-08 |
| Decision maker | Product owner |

**Context**: PG-27 left open metric names, labels and export format.

**Decision**: Prometheus text exposition, names prefixed `zedhub_`, labels limited to bounded categories (outcome, reason, component) and never an ID, address, key or user value, scrape interval 15 s, histogram buckets `initial value`. The agent exposes metrics only through a root-protected local path; the controller on an internal listener, never the public tunnel.

**Alternatives considered**: OpenTelemetry push, and no metrics before P4.

**Consequences**: Each metric needs an entry in the catalog document and a test that labels stay bounded (AB-21).

## ADR-125 — Logging contract: stderr or journald, fixed categories (PG-29)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P1 logging, P3 audit API, P4 operations |
| Decision maker | Product owner |

**Context**: PG-29 left open log storage, rotation, format and diagnostics.

**Decision**: Agent and controller log to stderr as slog text with the fixed category fields already used by the event log; rotation and retention belong to journald or the service manager; timestamps are UTC from the host clock; there is no sensitive diagnostic mode. The audit export format is decided in P3.

**Alternatives considered**: Own log files with rotation, and JSON output.

**Consequences**: No change to the current event fields. Documents state that retention is the operator's.

## ADR-126 — Initial performance targets for the small scale (PG-05)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | Performance acceptance, P5 |
| Decision maker | Product owner |

**Context**: PG-05 had no numeric targets for the Q-02 scale (5 networks, 50 nodes per network, 20 relayed sessions).

**Decision**: `target` values: direct path setup p95 at most 10 s, netmap fan-out to all nodes of a network at most 5 s, controller resident memory at most 256 MiB at that scale. They are not results and are measured in the lab before any claim (hard rule 14).

**Alternatives considered**: Tighter targets (5 s, 2 s, 128 MiB) and no numbers until P2 measurement.

**Consequences**: `docs/PERFORMANCE/00` lists these as `target`. Roaming and relay overhead targets are still to be added with the P2 lab.

## ADR-127 — Initial NAT traversal parameters (PG-13)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P2 |
| Decision maker | Product owner |

**Context**: PG-13 left open the traversal timing and limits.

**Decision**: `initial value` set, proved in the NAT lab before ratification: at most 8 published candidates, 4 concurrent probes, probe backoff from 250 ms to 4 s, keepalive 25 s, a direct path wins when its RTT is better by 20% for 5 s, roaming detected within 10 s.

**Alternatives considered**: 16 candidates with 8 probes and 15 s keepalive, and deciding after the lab.

**Consequences**: The values are constants labelled `initial value` in the P2 specification; lab results may change them through a recorded decision.

## ADR-128 — API rate limits and version policy (PG-25)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P3 login, P4 tokens, before 1.0 |
| Decision maker | Product owner |

**Context**: PG-25 left open rate limits and API version retirement.

**Decision**: `initial value`: login 5 per minute per source address and account, API token 600 per minute, a deprecated API version stays supported at least 6 months after the announcement.

**Alternatives considered**: Stricter limits with a 12 month period, and deciding in P3/P4.

**Consequences**: Limits are configurable and covered by AB-14 and AB-16 tests in P3.

## ADR-129 — Console browser matrix and languages (PG-26)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P4 console |
| Decision maker | Product owner |

**Context**: PG-26 left open browsers, localization and the design system.

**Decision**: The last two releases of Chrome, Firefox, Safari and Edge; widths from 360 px; WCAG 2.2 AA; English and Indonesian from 1.0; an own small design system without a heavy UI framework.

**Alternatives considered**: English only, and Chrome and Firefox only.

**Consequences**: The console document gets a localization requirement; string catalogs are tested for missing keys.

## ADR-130 — Alerting uses an operator-run Alertmanager (PG-28)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P4-08 |
| Decision maker | Product owner |

**Context**: PG-28 left open thresholds and notification channels.

**Decision**: Zedhub ships metrics and alert rule examples; the operator runs Prometheus and Alertmanager. The controller has no built-in notifier. Thresholds are `initial value` set from lab and deployment measurements.

**Alternatives considered**: A built-in webhook notifier, and no alerts in 1.0.

**Consequences**: No outbound notification code in the controller, which avoids a server-side request surface.

## ADR-131 — ACL grammar: versioned JSON, explicit allow rules (PG-03)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P3 |
| Decision maker | Product owner |

**Context**: PG-03 left open the ACL grammar.

**Decision**: A versioned JSON document. Rules are explicit allows: source and destination selectors (node, tag, group, CIDR) with protocol and port. Default deny, no deny rules. At most 1,000 rules and 64 KiB per policy, `initial value`. The version is a `version` field; invalid input is rejected as a whole. Assertions are checked at compile time.

**Alternatives considered**: HuJSON or HCL syntax, and deciding at the start of P3.

**Consequences**: Compile and assertion tests are written first in P3; the parser is fuzzed (hard rule 9).

## ADR-132 — Updater path: signed manifest, verify, roll back (PG-06)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P5 |
| Decision maker | Product owner |

**Context**: PG-06 left open the update protocol.

**Decision**: The agent fetches a manifest and binary, verifies the cosign keyless signature (ADR-023, ADR-064) and the hash before installing, refuses a lower version, installs atomically and returns to the previous version if the new one fails to start.

**Alternatives considered**: Updates only through OS packages, and a manual `zedhub update`.

**Consequences**: Tamper, unsigned and downgrade rejection tests are required (hard rule 18). Signer identity values are still not committed (ADR-064).

## ADR-133 — Platform order and packaging (PG-15)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P4, P5 |
| Decision maker | Product owner |

**Context**: PG-15 left open platform support and packaging.

**Decision**: Linux first (deb, rpm, tarball); Windows MSI with a signed Wintun; macOS pkg, signed and notarized. Windows arm64 waits for Wintun verification (PG-30). Upgrade is through the package; rollback installs the previous package.

**Alternatives considered**: Linux only, and Linux with Windows first.

**Consequences**: The release plan lists the order; no platform is described as supported before it ships and is tested (hard rule 19).

## ADR-134 — DNS contract: local resolver, `<name>.<network>.zedhub.internal` (PG-17)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P3 |
| Decision maker | Product owner |

**Context**: PG-17 left open the DNS contract.

**Decision**: A resolver in the agent bound to overlay or loopback addresses only, names under `<name>.<network>.zedhub.internal`, answers only for peers the node may see, split routing, bounded cache with short TTL, and restoration of the previous resolver configuration on down (SG-06).

**Alternatives considered**: No DNS in 1.0, and a single global name space.

**Consequences**: `ping` keeps node ID or address until P3 (ADR-116).

## ADR-135 — Disco messages are sealed and bound to the peer pair (PG-10, SG-11)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P2 |
| Decision maker | Product owner |

**Context**: PG-10 and SG-11 left open the disco construction and replay rules.

**Decision**: Messages are sealed with Curve25519 boxes between the disco keys, with a random nonce, bound to the node pair and a transaction ID that the reply must repeat. A replay inside a 30 s window is rejected, `initial value`. Candidate hints travel through the controller; probes over UDP.

**Alternatives considered**: Signed but unencrypted messages, and deciding at the start of P2.

**Consequences**: AB-06 and AB-07 tests are mandatory; the parser is fuzzed and size limited.

## ADR-136 — Relay token contract (SG-04)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P2 |
| Decision maker | Product owner |

**Context**: SG-04 left open relay token scope and lifetime.

**Decision**: Tokens live 5 minutes, name the relay audience and the node pair, are used once per session and are revoked through lease and key cutoff (ADR-045) plus a small revocation list. Active sessions end at lease or key expiry. TCP and UDP behave the same (AB-08).

**Alternatives considered**: A 24 hour per-node token, and deciding in P2.

**Consequences**: The relay protocol document is updated with the token fields in P2.

## ADR-137 — Local account and admin session policy (SG-07)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P3, P4 |
| Decision maker | Product owner |

**Context**: SG-07 left open account and session rules.

**Decision**: Argon2id with 64 MiB, 3 passes and 1 lane; TOTP is required for admins and has no bypass; sessions expire after 30 minutes idle or 12 hours absolute; throttling with growing delay and lockout; recovery with one-time codes stored by the admin; logout and token revocation take effect at once. All values are `initial value`.

**Alternatives considered**: Optional TOTP, and OIDC only.

**Consequences**: AB-14, AB-16, AB-21 and AB-25 tests cover it in P3.

## ADR-138 — Network lock and optional OIDC are in scope, designed in their phases (SG-08, SG-12)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P5 (lock), P3 (OIDC) |
| Decision maker | Product owner |

**Context**: SG-08 and SG-12 left open whether these features exist.

**Decision**: The owner approves the direction of both: a network lock signed with offline admin keys, and optional OIDC with strict account binding. Their detailed designs are written and approved in their own phases. ADR-019 stays Proposed until its design is accepted.

**Alternatives considered**: Neither in 1.0, and deciding later.

**Consequences**: No Phase 1 work depends on either. Documents do not describe them as working (hard rule 19).

## ADR-139 — Application keepalive for idle netmap streams (PG-07, SG-17)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted |
| Task | P1-16 |
| Decision maker | Product owner |

**Context**: In the owner's Cloudflare Tunnel run on 2026-12-07, an idle netmap stream was cut about 120 seconds after its last data (about 150 seconds after stream start). Netmap updates about every 42 seconds kept it open for five minutes, and a direct run without the tunnel stayed open. Raising edge settings had no effect. This leaves idle stream continuity through the reference tunnel unresolved under PG-07 and SG-17.

**Decision**: Add an opt-in, empty application-level `Keepalive` on the authenticated netmap stream without a protocol version bump; ADR-083 remains 1.0 because 1.1 negotiation would change transcript binding and golden vectors. The agent advertises `accepts_keepalive=true` in its post-proof `SubscribeNetmapRequest`; the controller sends keepalives only to such subscribers. Older agents leave the proto3 field false and receive none; older controllers ignore the unknown field and send none. The controller's 30 s send-idle interval and agent's six-message-per-rolling-60-second limit are `initial values`. Any netmap or keepalive send resets the idle interval. Keepalives share the bounded subscriber queue and existing write deadline; a full queue skips the keepalive without evicting a netmap or closing the stream by itself, while a stalled write retains existing stream-close behavior. The timer is owned by the stream goroutine and stops with it. A keepalive carries no authority or user data, and never changes view, sequence, history epoch, policy revision, lease, gate, installation state, or status. The agent closes on a pre-subscription-response keepalive, other unexpected payloads, or a rate-cap violation; it does not log each keepalive. Agent-to-controller keepalives are not added, and unknown `AgentMessage` payloads continue to close the stream.

**Alternatives considered**: (1) Application-level opt-in keepalive (chosen); (2) negotiate protocol 1.1, rejected because it changes transcript binding and golden vectors; (3) document reconnect after roughly two idle minutes, leaving the observed tunnel interruption; (4) raise Cloudflare edge settings, tested without effect.

**Consequences**: `P1-16` implements the message and bounds with parser size-limit/fuzz coverage and abuse tests. Tunnel acceptance remains pending: report status as “implemented in P1-16, awaiting tunnel re-run” until a five-minute idle tunnel run passes. This does not establish ADR-084 origin mTLS compliance or close SG-17.

## ADR-140 — S6 reconnect loss budget: one probe, never two in a row (S6, ADR-055)

| Field | Value |
|---|---|
| Date | 2026-12-07 |
| Status | Accepted; the budget is replaced by ADR-200 |
| Task | P1-13 (S6) |
| Decision maker | Product owner (option A of the S6 gate-window analysis) |

**Context**: ADR-055 closes the gate during every non-duplicate apply, including a fresh snapshot after a controller restart whose content equals the installed plan. Measured on the lab VM (54 applies, three runs, `MEMORY/specs/P1-13-s6-gate-window-analysis.md`) the closed interval is tens of milliseconds (equal re-apply roughly 9 to 56 ms, ordinary apply 24 to 73 ms). Both agents re-apply together after a restart, so an established ping can lose one probe. S6 asserted zero loss and failed in about one run in three to one in six. P1-13 section 05 said "uninterrupted" without a budget.

**Decision**: Keep the fail-closed barrier unchanged. S6 accepts at most **one** lost probe in the `reconnecting` phase and never two consecutive lost probes. The `pre_restart`, `controller_down` and `post_restart` phases stay at zero loss. The budget of one probe is an `initial value` (hard rule 14): it comes from the measurement above, not from a service level, and is revisited if the barrier changes (for example if the window is shortened, option C, or an identical plan may stay open, option B, each of which needs its own decision).

**Alternatives considered**: B, keep the gate open for a provably identical plan (only way to reach zero, highest proof cost, touches hard rules 3 to 6); C, shorten the window by removing redundant `nft` calls (cannot reach zero with `nft` subprocesses, kept as a later optimization); a looser budget of two probes (rejected: could hide a small regression).

**Consequences**: The S6 assertion in `test/lab/overlay/s6.sh` and the S6 wording in P1-13 section 05 follow this budget. It is not a packet-layer guarantee: a lost CLI probe is not matched to a gate timestamp. The measurements remain observations (hard rule 14). ADR-055 is unchanged.

## ADR-141 — Bounds for maintenance, file reads, scanning, UAPI and flock waits

| Field | Value |
|---|---|
| Date | 2026-12-08 |
| Status | Accepted |
| Task | P1-13 (rounds 45–46 findings) |
| Decision maker | Product owner |

**Context**: Rounds 45 and 46 found unbounded work without a documented limit: the maintenance prune batch (ADR-061 only says short bounded transactions), the cross-network ULA prefix collection, regular-file reads of TLS material, the diagnostic secret scanner reader, concurrent UAPI connections, and blocking `flock` waits on agent state and key files (hard rule 9).

**Decision**: Initial values (hard rule 14), all changeable by a later ADR after measurement: (1) prune at most 1000 rows per batch, repeated in separate short transactions; (2) `collectAllULAPrefixes` fails with a clear error above 4096 networks; (3) `serve.ReadTLSFile` reads in a goroutine with a 10 s deadline and fails closed at start; (4) `diag.ScanForSecretPatterns` takes a `context.Context` and the caller sets the deadline (5 s initial value); (5) the agent UAPI socket accepts at most 8 concurrent connections and refuses the rest; (6) agent state and key `flock` waits are bounded to 5 s with non-blocking retries, then fail closed with a fixed error.

**Alternatives considered**: Larger or smaller batches, paged queries without a cap, documentation-only contracts, fail-fast flock, and unbounded UAPI (the socket is root-only, but hard rule 9 still asks for limits).

**Consequences**: Each limit needs a test at the boundary and one above it. The numbers are `initial value`, not measurements.

## ADR-142 — Age-based retention for removed-node tombstones, address reservations kept

| Field | Value |
|---|---|
| Date | 2026-12-08 |
| Status | Accepted |
| Task | P1-01 (data model) |
| Decision maker | Product owner |

**Context**: P1 removal keeps the node tombstone and its address rows for the installation lifetime (data model, ADR-031), so enrollment work grows with lifetime rows.

**Decision**: Tombstone detail (machine key reference, name and other non-address columns) older than 90 days (`initial value`) is pruned by maintenance. The address reservation row (node id, network, IPv4 and IPv6 address) is kept indefinitely so ADR-031 and ADR-050 still hold: addresses of removed nodes are not reused in P1. Audit events are not pruned by this ADR.

**Alternatives considered**: A per-network count cap that blocks enrollment, deferral to Phase 5, and releasing the address after 90 days (rejected: it contradicts ADR-031 and AB-03 until a reuse rule exists).

**Consequences**: Needs an update of `docs/DATABASE/00-DATA-MODEL.md` and the P1-01 specification, with a repository test that prune keeps the reservation and removes only old detail. Until that lands, the lifetime retention rule stays in force.

## ADR-143 — Separate abandonment status instead of Starting during AbandonPending

| Field | Value |
|---|---|
| Date | 2026-12-08 |
| Status | Accepted |
| Task | P1-10, P1-12 (ADR-099, ADR-117) |
| Decision maker | Product owner |

**Context**: While `--abandon-pending` is processed the runtime reports `Starting=true`, so an operator sees a start in progress while the agent is being released.

**Decision**: The runtime and the local socket `status` response report a distinct `abandoning` state during AbandonPending, and `Starting` is false in that state. The state is part of the ADR-099 response contract and is added as an optional field, so the local API stays backward compatible within its version.

**Alternatives considered**: Keep `Starting=true`, or defer to Phase 2.

**Consequences**: P1-12 section 05 and the P1-10 status mapping are amended, and the CLI renders the new state. Tests cover status during AbandonPending and the transition out of it.

## ADR-144 — Stream join through RPC context cancellation; stream-scoped and node-scoped revoke

| Field | Value |
|---|---|
| Date | 2026-12-08 |
| Status | Accepted |
| Task | P1-06, P1-08 |
| Decision maker | Product owner |

**Context**: Forcing a join of `sendWithDeadline` and `startStreamReader` can deadlock because gRPC `ServerStream` has no per-call cancel. The hub also has both node-id revoke and `RevokeStream(nodeID, streamID)` (rounds 45 and 46).

**Decision**: The stream handler cancels the RPC context so `Send` and `Recv` return, then joins its goroutines with a bounded wait. A goroutine that does not return in time is reported as a failure and counted, never waited on forever. Revoking a node closes every stream of that node, and `RevokeStream` closes exactly one stream. Both stay.

**Alternatives considered**: Orphaned goroutines (breaks the rule that every goroutine has an owner), a stream adapter with per-call cancel (larger change), node-id-only revoke, and stream-only revoke.

**Consequences**: Tests cover a stuck `Send`, a stuck `Recv`, and revoke of a replaced stream not closing the new one. The join timing is amended by ADR-148.

## ADR-145 — Shutdown uses two bounded budgets: control join, then containment

| Field | Value |
|---|---|
| Date | 2026-12-08 |
| Status | Accepted |
| Task | P1-10 (ADR-098) |
| Decision maker | Product owner |

**Context**: ADR-098 and P1-10 section 10 describe one shared initial shutdown budget. The runtime starts a second full `ShutdownTimeout` for teardown after the control join exhausted the first, and reusing the expired context can stop `Installer.Down` from taking its lock and closing the gate.

**Decision**: Keep the second budget as deliberate containment. Shutdown has two budgets: the control join (`ShutdownTimeout`, 10 s initial value) and the teardown containment (one more `ShutdownTimeout`). The total is bounded by twice the value and no third wait exists. The gate is closed before either wait starts.

**Alternatives considered**: One shared budget with a reserved share for `Down`, and a pure single budget (rejected: it can leave the gate open).

**Consequences**: ADR-098 is read as superseded for the total duration only; P1-10 section 10 and the runtime comment are amended, and a test pins the two-budget total.

## ADR-146 — Register `transport_error` log event and AB-26

| Field | Value |
|---|---|
| Date | 2026-12-08 |
| Status | Accepted |
| Task | P1-06, P1-13, P1-16 |
| Decision maker | Product owner |

**Context**: The controller emits `event=transport_error` (HTTP server error log) that is not in the observability catalog, and `TestAB26_*` exist while AB-26 is not in the abuse-case catalog or in `scripts/test-abuse.sh`.

**Decision**: Add `transport_error` with the fixed fields `outcome=failure reason=failure` to the controller event catalog in `docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md`; the event never carries the raw error (AB-21, ADR-125). Register AB-26 (opt-in keepalive, idle queue and deadline, ADR-139) in `docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md` and widen the `scripts/test-abuse.sh` pattern to AB-20 to AB-26. The owner approves this deliberate edit of `docs/SECURITY/` (hard rule 15).

**Alternatives considered**: Remapping the tests to existing AB numbers, or routing the event through `auth_rejected`.

**Consequences**: `MEMORY/specs/P1-16-netmap-keepalive.md` cites the real test names.

## ADR-147 — Phase 1 exit scoping: tunnel run by the operator, origin mTLS and TTY prompt deferred

| Field | Value |
|---|---|
| Date | 2026-12-08 |
| Status | Accepted |
| Task | P1-14 |
| Decision maker | Product owner |

**Context**: Phase 1 exit needs the ADR-085 real tunnel stream run, while ADR-084 origin mTLS (SG-17) and the hidden pre-auth key prompt (PG-33) are open.

**Decision**: (1) The real Cloudflare Tunnel stream run (ADR-119, `test/lab/tunnel/run-p1-14.sh`) is executed by the operator in their own session; the hostname stays in the environment and never enters the repository, logs or evidence, and the coordinator records only the fixed sanitized result. (2) ADR-084 origin client-certificate verification and SG-17 are deferred to Phase 5 release acceptance; Phase 1 evidence makes no origin-authentication or `CF-Connecting-IP` claim. (3) The hidden TTY pre-auth key prompt (PG-33) is deferred to Phase 4; Phase 1 supports `--preauth-key-file` and `--preauth-key-stdin` only. S7 stays in-process only (ADR-115).

**Alternatives considered**: The coordinator runs the tunnel script, a replacement origin design, an immediate TTY prompt, and removing the prompt from scope.

**Consequences**: P1-14 cannot be accepted until the operator run is recorded. P1-12 and the BACKLOG entries for PG-33 and SG-17 are updated to match. The deferral is not a claim that either works.

## ADR-148 — ADR-144 amendment: bounded stream join runs after the handler returns

| Field | Value |
|---|---|
| Date | 2026-12-08 |
| Status | Accepted |
| Task | P1-06, P1-08 |
| Decision maker | Product owner |

**Context**: ADR-144 says the stream handler cancels the RPC context and then joins its goroutines. With grpc-go, blocked `Send` and `Recv` are released only when the RPC context is cancelled, which happens after `Connect` returns. Cancelling the parent HTTP request context inside the handler (tried in round 53) aborts the stream before the handler's status is written, so clients received `Canceled` or missing trailers instead of the handler's status code.

**Decision**: The bounded join of the send workers and the stream reader runs right after `Connect` returns, when gRPC cancels the RPC context. The bound stays `5 s` (`initial value`); a worker still running at the bound increments `AdmissionSnapshot.StreamJoinTimeout` and logs the fixed `transport_error` failure line (ADR-146), and is never waited on forever. Node revoke closes every stream of the node and `RevokeStream` closes exactly one stream, as in ADR-144.

**Alternatives considered**: Cancelling the parent request context inside the handler (loses the status code), and a stream adapter with per-call cancel (larger change, rejected in ADR-144).

**Consequences**: ADR-144 is superseded for the join timing only. The P1-06 and P1-08 specifications and the observability document cite this ADR. Tests cover a stuck `Send`, a stuck `Recv`, and a normally ending stream that keeps its status code and counts no join timeout.

## ADR-149 — Go toolchain 1.27.5 and golang.org/x/net v0.64.0 for standard library advisories

| Field | Value |
|---|---|
| Date | 2026-12-14 |
| Status | Accepted |
| Task | P1-13 (maintenance) |
| Decision maker | Product owner |

**Context**: On 2026-12-14 `govulncheck ./...` exited 3 with GO-2026-7037, 7038, 7039, 7049, 7051 and 7052, reachable from the code (some from the controller HTTPS server), so `make check` failed. They are fixed in Go 1.27.5; two also name `golang.org/x/net` before v0.64.0.

**Decision**: Pin `go 1.27.5` in `go.mod` and `golang.org/x/net` v0.64.0 (`golang.org/x/crypto` moves to v0.60.0 with it). Install Go 1.27.5 on the development hosts and the lab VM. This supersedes the version pin of ADR-053; its analyzer pins stay.

**Alternatives considered**: Staying on 1.27.4 and recording the advisories as accepted (leaves reachable vulnerabilities and a failing `make check`).

**Consequences**: Specifications and records that name go1.27.4 describe the evidence of their time and are not rewritten.

## ADR-150 — Client half-close during the handshake returns `Canceled`

| Field | Value |
|---|---|
| Date | 2026-12-14 |
| Status | Accepted |
| Task | P1-06, P1-13 |
| Decision maker | Product owner |

**Context**: When an agent closed its side before the netmap subscription, the controller returned the raw receive error. Clients saw status `Unknown` with message `EOF`. `docs/PROTOCOL/00-CONTROL-PROTOCOL.md` named no status for this case, so a deliberate close looked like a fault (found in round 63).

**Decision**: The controller ends the stream with gRPC status `Canceled` and the fixed message `stream closed by client`. This covers a close at any point before the netmap subscription is accepted. The stream observer keeps the `eof` category of ADR-125.

**Alternatives considered**: Keeping `Unknown` (mixes deliberate closes with faults), and `Unavailable` (suggests that the controller failed).

**Consequences**: No message or field changes, so protocol 1.0 is unchanged. A close after the subscription keeps its current behavior. Tests cover a close before and after the hello exchange, over plain gRPC and the controller HTTP/2 listener.

## ADR-151 — `zedhub down` waits 25 s by default

| Field | Value |
|---|---|
| Date | 2026-12-14 |
| Status | Accepted |
| Task | P1-12 |
| Decision maker | Product owner |

**Context**: ADR-145 lets the agent use two 10 s budgets to stop, 20 s in total. `zedhub down` gave up after 10 s by default, so it could report a timeout while the agent was still stopping within its budget.

**Decision**: The default `--timeout` of `zedhub down` is `25 s` (`initial value`): the 20 s total plus a 5 s margin. `status` stays at `10 s`, `up` and `ping` at `60 s`, and the maximum at `60 s`. An explicit `--timeout` still wins.

**Alternatives considered**: Keeping 10 s and documenting that the user must pass a longer value.

**Consequences**: The agent already allows local operations up to 60 s, so only the CLI default changes. The P1-11 and P1-12 specifications and the development guide cite this ADR.

## ADR-152 — CLI exit code `8` for `BUSY`

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P1-12 (PG-41) |
| Decision maker | Product owner |

**Context**: When the daemon refuses a request because another operation is running, `zedhub` exited `1`, the code for an unexpected failure. A script could not tell a refusal worth retrying from a fault.

**Decision**: The remote error `BUSY` exits `8` with the message `daemon is busy with another operation; try again`. Codes `0` to `7` keep their meaning. The CLI does not retry by itself.

**Alternatives considered**: Keeping `1` with a clearer message (scripts still cannot tell), and `4` (mixes a busy daemon with an unavailable one).

**Consequences**: The P1-12 exit code table has a row for `BUSY`. The local protocol does not change. A script that treats every nonzero code as failure behaves as before.

## ADR-153 — Failed removed-node maintenance retries with backoff

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P1-01, P1-08 (PG-42) |
| Decision maker | Product owner |

**Context**: One failed pruning pass of ADR-142 stopped the whole controller, also when the database only stayed busy longer than its 5 s timeout. Late pruning harms nothing, but a stopped controller refuses enrollment and closes every stream. ADR-103 already retries a failed outbox poll.

**Decision**: A failed pass is logged as event `maintenance` with its error category and retried after a delay that doubles from 1 s to 30 s (initial values). The first success after a failure is logged and restores the normal interval. A maintenance failure never stops the controller. A stop request or a publisher failure ends the wait at once.

**Alternatives considered**: Stopping after a fixed number of failures (needs a limit that nothing yet justifies), and keeping the stop (a short disturbance ends service).

**Consequences**: Lasting storage damage no longer shows as a stopped controller. The operator sees repeated `maintenance` failures in the log, and the outbox poll closes streams when it fails too (ADR-103). No metric or alert exists until PG-27 is settled.

## ADR-154 — Netmap state record and combined deltas (amends ADR-051)

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P1-08 (PG-43) |
| Decision maker | Product owner |

**Context**: The code differs from ADR-051 in two points. The ADR-089 agent record does not store the source snapshot or its lease timestamps. The hub compares each view with current committed state, so several commits can arrive as one delta and a commit that leaves a view unchanged sends none.

**Decision**: Both are accepted. (a) The agent record holds the ADR-089 fields only; the lease timestamps live in memory and a restart always needs a fresh authenticated snapshot (ADR-057). (b) The hub must deliver the effect of every relevant commit, in commit order and with consecutive sequence numbers, but it may combine commits into one delta and send nothing when the view is unchanged. The other parts of ADR-051 stay in force.

**Alternatives considered**: Storing the snapshot and lease again (a new record version for data that is never used after a restart), and one delta per commit (intermediate views that are already out of date).

**Consequences**: No code changes. The number of deltas an agent receives says nothing about the number of commits. A revocation still reaches the agent, because the current state it is compiled from already contains it.

## ADR-155 — P1 overlap warning covers interface prefixes only (narrows ADR-078)

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P1-04 (PG-45) |
| Decision maker | Product owner |

**Context**: ADR-078 asks for a warning when the overlay prefix overlaps a local host route. `zedhub-controller admin network` compares the prefixes of local interfaces only, so a static route or a route through a gateway is not reported.

**Decision**: For Phase 1 the warning covers interface prefixes. Reading the host route table is not part of Phase 1. The rest of ADR-078 stays in force.

**Alternatives considered**: Reading the Linux route table now (new netlink code and a rule for default routes, for an advisory message).

**Consequences**: The absence of a warning does not mean that no route overlaps, and documents must not claim it does. The warning is advice, not a security control. Route inspection stays with PG-16.

## ADR-156 — The coordinator runs the Phase 1 tunnel test (amends ADR-147)

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P1-14 |
| Decision maker | Product owner |

**Context**: ADR-147 (1) leaves the real tunnel stream run to the operator in their own session. On 2026-12-22 the owner supplied the lab hostname, stated that the tunnel route is unchanged since 2026-12-07, and asked the coordinator to run the tests on the lab VM independently.

**Decision**: The coordinator may run `test/lab/tunnel/run-p1-14.sh` on the lab VM with the hostname the owner supplied. The other parts of ADR-147 stay in force: the hostname never enters the repository, logs, evidence or process arguments, only the fixed sanitized result is recorded, and the run makes no claim about origin authentication or `CF-Connecting-IP`.

**Alternatives considered**: Waiting for an operator run (ADR-147).

**Consequences**: A passing coordinator run meets the tunnel requirement of P1-14. The owner still decides Phase 1 exit.

## ADR-157 — A failed dial reports its own control state

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P1-06 (PG-46) |
| Decision maker | Product owner |

**Context**: The agent reported `control_state` `tls-error` for every failed dial, also for a DNS failure or a refused connection. The `control_attempt` log line already separates `tls_error` from `dial_failed`.

**Decision**: `tls-error` is reported only when TLS refuses the controller. Any other failed dial reports the new state `dial-failed`. A dial that ends because of a stop request reports `disconnected`. The state uses the same classifier as the log line.

**Alternatives considered**: Keeping `tls-error` for every failure (points the operator at certificates when the network is down).

**Consequences**: `control_state` has one more value, and the planned metric (PG-27) gets it too. Log readers that treat `tls-error` as "controller unreachable" must also accept `dial-failed`. Refusal behavior does not change.

## ADR-158 — Bounded final write for a client that stops reading (amends ADR-148)

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P1-06 (PG-47) |
| Decision maker | Product owner |

**Context**: ADR-148 assumes that gRPC cancels the RPC context when `Connect` returns. gRPC first writes the remaining data and the status, so a client that stopped reading kept both stream workers after the 5 s join (AB-05, round 68).

**Decision**: After `Connect` returns, the rest of the response gets the shorter of the write deadline and 2 s (initial value); then the stream is reset. A connection that accepts no bytes for the write deadline is closed. The join and its 5 s bound from ADR-148 stay.

**Alternatives considered**: Another value for the limit, and leaving the workers until the client disconnects (an enrolled node can accumulate them).

**Consequences**: A client that reads nothing for that time sees a stream reset instead of the status code. When the whole connection is stalled, `crypto/tls` can add up to 5 s before it closes, so a `StreamJoinTimeout` can still be counted.

## ADR-159 — Backup and restore are built in Phase 5 (amends ADR-123)

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P1-01b, P5-03 (PG-22) |
| Decision maker | Product owner |

**Context**: The roadmap, FR-44 and AC-24 place backup and restore in Phase 5, while the `P1-01b` specification and ADR-123 suggested earlier work and a drill before Phase 5. Admin sessions, API tokens and accounts, which a restore must invalidate, arrive in Phases 3 and 4.

**Decision**: Backup and restore are implemented in P5-03. `P1-01b` is not a separate Phase 1 card; its specification becomes the P5-03 specification. The restore drill of ADR-123 is required before release 1.0 acceptance instead of before Phase 5.

**Alternatives considered**: The backup command now and restore in Phase 5 (a backup nobody can restore yet), and both now (delays Phase 1, and restore must be extended again later).

**Consequences**: Phase 1 exit does not depend on backup. Until P5-03 ships there is no supported recovery from the loss of the controller database, so an installation must not hold data its operator cannot afford to lose.

## ADR-160 — Backups are encrypted with age and kept for 14 days (refines ADR-037)

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P5-03 (SG-05) |
| Decision maker | Product owner |

**Context**: ADR-037 requires a separate, offline, operator-held key for every backup, but names no format, tool or retention.

**Decision**: `zedhub-controller admin backup` writes one file, encrypted in the `age` format (Go module `filippo.io/age`) to one or more X25519 recipients that the operator configures. The controller host holds public recipients only; the identity stays offline. The command refuses to run without a recipient, and it has no unencrypted mode. Backups are daily (ADR-122), go to a local root-only directory, and the newest 14 are kept (initial value). The operator copies them off the host.

**Alternatives considered**: GPG (an external program and more key handling), encryption left to the operator (a backup can stay unencrypted), and 30 daily copies or operator-managed retention.

**Consequences**: One new dependency. The host cannot decrypt its own backups, so the command can check the snapshot before encryption but only a drill shows that a backup restores. A lost identity makes every backup made for it useless; a second recipient guards against that. The pepper stays outside backups (ADR-076).

## ADR-161 — A restore raises epoch and revisions and starts with every node disabled (amends ADR-123)

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P5-03 (PG-22, SG-16) |
| Decision maker | Product owner |

**Context**: ADR-123 asks for an epoch above any value the lost database issued, and for reconciliation from an audit record outside the database. No such record exists. Agents also refuse a `policy_revision` below their stored floor, even in a higher epoch, so raising the epoch alone would make them refuse the restored controller.

**Decision**: (1) A restore adds 1,048,576 (2^20, initial value) to the stored `history_epoch` base and refuses when the result would reach the 32-bit maximum, because the next `serve` start still has to add one. (2) It raises the `policy_revision` of every network by 4,294,967,296 (2^32, initial value) and refuses when that would exceed a signed 64-bit integer. (3) It sets every active node to `disabled` and revokes every pre-auth key, admin session and API token. (4) The administrator reviews nodes and grants and enables each node with the existing command. (5) All of this commits with its audit events in one transaction before the controller can serve. An audit record outside the database is not required.

**Alternatives considered**: An epoch record outside the host (stronger evidence, but the controller then depends on other storage), replaying an external audit record (needs a format, delivery and proof of completeness), and a combination of both.

**Consequences**: The epoch margin is a bound, not a proof: it fails only if the controller started more than 2^20 times after the backup. It allows about 4,000 restores. Recovery needs manual work for each node. A node removed after the backup returns as disabled and must not be enabled. A grant revoked after the backup returns and takes effect once its nodes are enabled, so the review must cover grants. A node enrolled after the backup is unknown and must enroll again, and its old address can be assigned to another node; this is an accepted exception to the no-reuse rule of ADR-031. A node whose key has expired cannot be enabled and must be removed and enrolled again. The agent has no command yet to drop its old identity and enroll again (PG-48). Every agent, online or offline, keeps its last netmap until its lease or key cutoff ends (at most 24 h, ADR-045), so tunnels survive the recovery, but access revoked shortly before the loss can last that long.

## ADR-162 — `zedhubd --reset-identity` lets a stopped agent enroll again as a new node

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P1-05, P1-10 (PG-48) |
| Decision maker | Product owner (a reset command in Phase 1); the form of the command was delegated to the orchestrator |

**Context**: An enrolled agent has no supported way to enroll again. `zedhub up` reuses `identity.json`, `--abandon-pending` refuses an enrolled node (ADR-117), and a leftover `install.state` fails the identity check for a new node ID. The controller keeps a removed node as a tombstone and refuses its machine and WireGuard keys, so a reset that keeps the keys would not help a removed node.

**Decision**: (1) `zedhubd --reset-identity [--config path]` removes `identity.json`, `enrollment-pending.json`, `install.state`, its HMAC key, `machine.key`, `node.key`, `disco.key` and leftovers of interrupted writes of these files, then exits without starting the daemon. The next start creates new keys, and `zedhub up` enrolls a new node with a new pre-auth key. (2) It takes `agent.lock` (ADR-111), so it refuses while the daemon runs, and it needs root. The local socket and the operator group get no reset operation. (3) It checks every entry first. A link, a directory, a file with a second hard link or a foreign owner stops the reset before any change. (4) It creates `identity-reset.pending` and syncs it before the first removal and deletes it after the removals are synced. The daemon refuses to start while that entry exists, and repeating the command completes the reset. (5) The command changes only the local host. The administrator removes the old node on the controller.

**Alternatives considered**: A `zedhub up --reset-enrollment` option (one command, but the running daemon would have to replace the keys held by its session, installer and authenticator, and the operator group could destroy a node identity), keeping the keys (refused by the controller for a removed node), and a documented manual deletion of files (no protection against a running daemon or an interrupted deletion).

**Consequences**: The reset cannot be undone, and there is no copy of the old keys. The new node gets a new node ID and new addresses (ADR-031), so grants and the endpoint must be set again. Until the administrator removes it, the old node stays listed and its grants stay in force for a key that no longer exists on this host. Removing a file does not erase the storage blocks under it; a host whose keys may have leaked still needs the old node removed on the controller. A killed daemon can leave its filter table behind, possibly with an open gate. The userspace tunnel interface ends with the process (ADR-118), the reset does not touch the table, and the next `up` closes and replaces it before it opens the gate. An unenrolled start does not do this earlier. If `interfaceName` was changed after the crash, that `up` refuses the old table after the enrollment has succeeded, and the administrator must remove the table by hand; the same limit already applies to a restart without a reset.

## ADR-163 — Phase 1 exit accepted; Phase 2 starts

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P1-14 (ADR-115, ADR-147, ADR-156, ADR-162) |
| Decision maker | Product owner |

**Context**: The Phase 1 gates, the overlay lab and the tunnel run have passed, and PG-48 is settled. S7 (lease expiry and clock skew) has evidence in process only, because the shared lab VM's clock must not change (ADR-115).

**Decision**: The product owner accepts the Phase 1 exit. All Phase 1 cards close as DONE. The items that were still open go to PG-49 and are not Phase 1 exit conditions any more. Deferrals made earlier keep their phase: origin mTLS and SG-17 in Phase 5 and the hidden key prompt in Phase 4 (ADR-147), backup and restore in P5-03 (ADR-159). Phase 2 is the active phase.

**Alternatives considered**: Hold the exit until S7 runs in a lab with its own clock, or until every PG-49 item is fixed.

**Consequences**: A card marked DONE here can still have an entry in PG-49; the entry, not the card, tracks the rest. The acceptance covers the limited Linux overlay of Phase 1. It is no release or production acceptance, and no claim about origin authentication.

## ADR-164 — Relay tokens name one node pair and share one relay connection

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P2-04, P2-05 (SG-04, PG-11) |
| Decision maker | Product owner |

**Context**: ADR-136 binds a relay token to a node pair, while ADR-008 gives a node one relay connection for all its peers (at most 49 in P1 views). No document said how the two fit together.

**Decision**: A node keeps one connection per relay. For each peer it wants to reach through that relay, it presents a token for the directed pair (itself, that peer) inside the connection. The relay forwards only between pairs admitted this way. The agent requests a token from the controller when it needs one, over the authenticated control stream; tokens are not part of the netmap. ADR-136 stays as written.

**Alternatives considered**: One token per node (fewer tokens, but the relay would carry packets between nodes that have no grant, and ADR-136 would change), and one relay connection per pair (up to 49 connections per node).

**Consequences**: The relay protocol needs a frame that admits a pair (P2-05). Reaching a new peer through a relay needs a reachable controller. The receiving agent still filters every packet.

## ADR-165 — A new relay session needs a reachable controller

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P2-04, P2-06, P2-09 (SG-04) |
| Decision maker | Product owner |

**Context**: ADR-045 lets an installed netmap work for up to 24 hours without the controller, but a relay token lives 5 minutes (ADR-136). A node that loses its relay connection during a longer outage has no valid token.

**Decision**: ADR-136 stays strict. A relay session that is already open continues until its lease or key cutoff. A new or repeated session after the token has expired fails closed until the controller answers again. Direct paths are not affected. The relay keeps its record of used tokens in memory only.

**Alternatives considered**: A reserve token that lives as long as the 24 hour lease (reconnection during an outage, but a stolen token would be useful for much longer).

**Consequences**: The operator documentation must say that relayed peers can lose their connection during a controller outage longer than 5 minutes. After a relay restart, an unexpired token can be used once more.

## ADR-166 — The relay fetches keys and the block list from the controller

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P2-04, P2-05 (SG-04, PG-11) |
| Decision maker | Product owner (a relay-initiated connection every 30 s); limits below set by the orchestrator |

**Context**: ADR-136 requires a small revocation list, but the relay had no link to the controller. ADR-021 puts the controller behind Cloudflare Tunnel and the relay on its own VPS.

**Decision**: The relay opens an outbound TLS 1.3 connection to the controller endpoint and authenticates with its own Ed25519 identity key, which it generates locally. The administrator registers the public half on the controller. Every 30 s (`initial value`) the relay fetches the public token verification keys and the block list. Block entries name a node and a cutoff time, not single tokens. A relay that has not yet fetched this state, or whose last successful fetch is more than 5 minutes old (`initial value`), refuses new admissions. Open sessions continue until their cutoff.

**Alternatives considered**: Files copied by the operator (no new connection, but a block takes effect only after the copy), and no block list (a disabled node could use the relay until its session ends, at most 24 hours).

**Consequences**: There is one more credential, one more controller service and one more parser to bound and fuzz. The relay identity gives no access to nodes, netmaps or administration. In the reference deployment the tunnel provider can read and change this traffic, as it can for all control traffic (ADR-034); it could therefore admit traffic to the relay, but not decrypt it. A disabled node loses relay use within about 30 s while the link works.

## ADR-167 — Protocol 1.1 carries the Phase 2 additions; 1.0 stays supported

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted; widens the version window of ADR-083 |
| Task | P2-02, P2-03, P2-04 (PG-08) |
| Decision maker | Product owner |

**Context**: Phase 1 agents and controllers reject unknown protocol fields, and both accept version 1.0 only (ADR-083). Phase 2 adds fields and messages.

**Decision**: Phase 2 agents and controllers support 1.0 and 1.1 and select the highest version both sides support. Phase 2 fields and messages are used only when 1.1 was selected. A 1.0 stream looks exactly as in Phase 1, including digests and golden vectors. Unknown fields stay refused in both versions.

**Alternatives considered**: One coordinated upgrade of the controller and all nodes (simpler code, but against hard rule 16).

**Consequences**: Nodes can be upgraded one by one. Tests cover every mix of Phase 1 and Phase 2 agents and controllers. A 1.0 node has no relay and no discovered addresses.

## ADR-168 — Phase 2 ships the TCP/TLS relay; the UDP relay comes later

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted; amends the delivery scope of ADR-008 and ADR-039 for Phase 2 |
| Task | P2-05, P2-11 (PG-11, PG-50) |
| Decision maker | Product owner |

**Context**: ADR-008 and ADR-039 plan a relay over TCP/TLS on port 443 and over UDP on port 3479. The UDP transport has no security design: it needs its own session setup, encryption and replay protection.

**Decision**: Phase 2 builds the relay over TCP/TLS only. STUN on UDP 3478 is not affected. The UDP relay moves to PG-50 and is decided with measurements of the TCP/TLS relay.

**Alternatives considered**: Both transports in Phase 2, with QUIC or DTLS for UDP (better on networks that lose many packets, but a new library and a larger security review).

**Consequences**: A relayed path can be slow on a network that loses packets, because TCP repeats data that WireGuard users may repeat as well. No listener opens on UDP 3479, and tokens for UDP are neither issued nor accepted. The P2-05 and P2-11 criteria and the Phase 2 gate name TCP/TLS only.

## ADR-169 — The administrator's endpoint stays as an extra candidate

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted; extends ADR-091 to Phase 2 |
| Task | P2-03, P2-07 (PG-09, PG-13) |
| Decision maker | Product owner |

**Context**: In Phase 1 the administrator sets one UDP endpoint per node (ADR-091). In Phase 2 agents discover addresses themselves, and the two can disagree.

**Decision**: The administrator's endpoint stays a separate, audited value that only the administrator changes. Agents try it together with the discovered addresses. The path that is confirmed by an authenticated reply is used. Discovered addresses are never written into the administrator's field.

**Alternatives considered**: The administrator's endpoint always wins (a stale value would block direct paths), and removing it in Phase 2 (no manual way when discovery fails).

**Consequences**: The endpoint counts toward the limit of 8 candidates (ADR-127). In Phase 2 the agent no longer pins it as the only WireGuard endpoint of a peer on a 1.1 stream; a 1.0 stream keeps the Phase 1 behavior.

## ADR-170 — A stable direct path replaces the relay without a speed test

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted; amends the switch rule of ADR-127 |
| Task | P2-07, P2-11 (PG-13) |
| Decision maker | Product owner |

**Context**: Under ADR-127 a direct path wins only when its round-trip time is better by 20% for 5 s. A healthy direct path that is only a little faster would never replace the relay, and the Phase 2 gate asks for direct paths in all lab combinations except symmetric-to-symmetric.

**Decision**: A direct path that stays confirmed for 5 s (`initial value`) replaces the relay, whatever its round-trip time. The 20% for 5 s rule applies only between two direct paths. The other values of ADR-127 stay.

**Alternatives considered**: Keep the 20% rule for the relay as well.

**Consequences**: Less traffic and less metadata pass through the relay. A direct path can sometimes be slower than the relay it replaced. The NAT lab checks that the switch does not alternate.

## ADR-171 — The authorization digest leaves out the relay map

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Status | Accepted |
| Task | P2-04 (PG-51) |
| Decision maker | Product owner |

**Context**: The agent stores the authorization digest of its last netmap. It refuses a netmap that has the same `policy_revision` and a different digest (ADR-051, ADR-088). Section 9.3 of the P2-04 specification puts the relay map of a 1.1 stream into this digest. The same policy then has one digest on a 1.0 stream and another on a 1.1 stream. An agent that moves between the two versions while a relay is configured refuses every netmap until the policy changes, and it stays without a tunnel. An agent upgrade, an agent downgrade and a controller downgrade all cause this.

**Decision**: The authorization digest never covers the relay map, as it never covers endpoints (ADR-088). It is the same on both versions. The envelope digest still covers the whole message. The agent checks the relay map separately in memory: within one history epoch, a lower relay-map revision, or the same revision with other content, is refused like a policy conflict.

**Alternatives considered**: Storing the protocol version in the protected record and skipping the comparison after a version change (a new record format, and no conflict check exactly at the change). Raising the policy revision by hand after each upgrade (every upgraded node loses its tunnel until then).

**Consequences**: The protected record and the Phase 1 golden vectors do not change. The authorization digest vector with a relay map is removed. After an agent restart, the agent accepts whatever relay map its authenticated controller sends first. A relay map grants no access between nodes, and a relay sees ciphertext only.

## ADR-172 — Disco probes use directional XChaCha20-Poly1305 keys

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted; refines ADR-135 |
| Task | P2-02 (PG-10, SG-11; OD-P202-1) |
| Decision maker | Product owner |

**Context**: ADR-135 seals disco messages with Curve25519 boxes and a random nonce. The NaCl box has no associated data and uses one key for both directions, so a message can be reflected to its sender unless the plaintext prevents it.

**Decision**: X25519 between the two disco keys feeds HKDF-SHA256, which derives one key per direction. Messages are sealed with XChaCha20-Poly1305 and a random 24-byte nonce; the header and the network and node context are bound as the P2-02 specification defines. `golang.org/x/crypto` becomes a direct dependency.

**Alternatives considered**: NaCl box (closest to the text of ADR-135, no associated data, one key for both directions). AES-GCM from the standard library (no XChaCha20, but its short nonce needs stricter handling).

**Consequences**: `golang.org/x/crypto` was already an indirect dependency, so no new module enters the build. The other rules of ADR-135 stay.

## ADR-173 — Existing nodes register a disco key once; unusable keys are refused

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted |
| Task | P2-02 (PG-10, SG-10; OD-P202-2, OD-P202-6, OD-P202-7) |
| Decision maker | Product owner |

**Context**: Agents create a disco key but never sent it at enrollment, so every enrolled node has none stored in the controller. No RPC rotates node keys yet (PG-18).

**Decision**: New enrollments send the disco public key. A node without a stored key registers it once with an authenticated `SetDiscoKeyRequest` on a protocol 1.1 stream. The same key again changes nothing; a different key is refused. The change, its audit event and the policy revision are written in one transaction. All-zero and low-order keys are refused wherever a key is received. Online rotation waits for Phase 3 and then happens together with the node key.

**Alternatives considered**: Enrolling every existing node again. A separate disco-key rotation RPC in Phase 2. Checking only the key length and failing later at key agreement.

**Consequences**: No database migration is needed. Until Phase 3, a node changes its disco key only with `zedhubd --reset-identity` (ADR-162) and a new enrollment.

## ADR-174 — The authorization digest leaves out disco keys

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted; follows ADR-171 |
| Task | P2-02 (OD-P202-4) |
| Decision maker | Product owner |

**Context**: A disco key in the authorization digest would give one policy different digests on 1.0 and 1.1 streams. That is the failure of PG-51. A disco key still identifies a peer, so an unexplained change must not pass unnoticed.

**Decision**: The authorization digest does not cover disco keys. The envelope digest does. The agent keeps the disco key of each peer in memory with the history epoch and policy revision, and refuses a netmap that changes a key without a higher policy revision.

**Alternatives considered**: Including disco keys in the digest on 1.1 only, with a new digest domain and a new protected record.

**Consequences**: The protected record and the Phase 1 golden vectors do not change. After a restart the agent accepts the keys its authenticated controller sends first. A disco key grants no access; WireGuard keys and the packet filter still decide.

## ADR-175 — Disco hints travel on the 1.1 stream and probes have one size

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted; refines ADR-135 |
| Task | P2-02 (PG-10; OD-P202-3, OD-P202-5) |
| Decision maker | Product owner |

**Context**: ADR-135 sends hints through the controller but left the message open. A reply that is larger than its request could be used for amplification.

**Decision**: `call-me-maybe` is a rate-limited message on the existing protocol 1.1 stream, forwarded only between active peers that may see each other. It carries no addresses from third parties. `Ping` and `Pong` are both exactly 126 bytes, and `Pong` returns the source address it saw. That address is an untrusted hint and never confirms a path.

**Alternatives considered**: Hints over UDP to known candidates (cannot wake a peer behind NAT). A `Pong` without the observed address, 107 bytes.

**Consequences**: Hints need a reachable controller; probes between peers that already know each other do not.

## ADR-176 — Relay tokens carry the machine key, and the node proves it in the TLS session

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted; amends the token contract of ADR-164 |
| Task | P2-04, P2-05 (SG-04; OD-P205-02) |
| Decision maker | Product owner |

**Context**: The P2-04 token names the WireGuard key of the source node only and defines no proof of possession. A stolen unused token would be enough to open a relay connection. No relay accepts tokens yet, so the format can still change at low cost.

**Decision**: The token payload adds the Ed25519 machine public key of the source node. To open a relay connection, the node signs a transcript that includes the TLS 1.3 exporter value, a relay nonce and the token hash. The relay checks the signature before it marks the token as used.

**Alternatives considered**: Proof with the WireGuard key and an unchanged token (uses the data key for authentication, against the key separation of ADR-006). A temporary proof key inside each token request.

**Consequences**: Tokens grow by 32 bytes. Development builds before this change issue tokens that the relay refuses, so controller, relay and agents are updated together. The relay learns the machine public key of connected nodes and neither stores nor logs it.

## ADR-177 — Relay TLS uses operator files, and agents can set a relay CA

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted; narrows ADR-017 for the relay |
| Task | P2-05 (PG-11; OD-P205-01, OD-P205-06, OD-P205-07) |
| Decision maker | Product owner |

**Context**: The relay runs on its own VPS (ADR-021) and needs a certificate. The agent's `caFile` belongs to the controller, which may use a different CA.

**Decision**: The operator supplies PEM certificate and key files, and `SIGHUP` reloads them. The agent gets an optional `relayCAFile` with the file rules of ADR-102; without it, the system CA roots are used. Relay connections use the existing `proxyFile`, with no fallback to a direct connection.

**Alternatives considered**: A built-in ACME client (needs port 80 or DNS credentials on the relay). Reusing the controller `caFile`. A separate relay proxy file.

**Consequences**: Certificate renewal stays with the operator's own tools. ACME and a separate relay proxy can be added later without a change of protocol.

## ADR-178 — Relay connection, pair and drop rules

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted; extends ADR-164 |
| Task | P2-05 (PG-11; OD-P205-03, -04, -05, -09, -10, -11, -12) |
| Decision maker | Product owner |

**Context**: ADR-164 gives a node one connection per relay. The relay still needs rules for duplicate connections, peers on other relays, full queues and absent peers.

**Decision**: A new connection replaces the old one of the same node only after token and proof are valid. Relays do not talk to each other: an agent connects to the relay of its peer. Queues are bounded, drop the newest packet and are served round-robin between pairs. Before authentication only the handshake frames are accepted. A packet is forwarded when the sender's pair is admitted and the receiver is connected. Packets for an absent peer are dropped and counted, without a reply. Inside WireGuard a relayed peer has a synthetic numeric endpoint that is never shown as its address.

**Alternatives considered**: A relay-to-relay mesh. Refusing the new connection until the old one times out. Dropping the oldest packet. Admission from both sides. An offline notice to the sender (would reveal who is online).

**Consequences**: An agent can hold connections to several relays. The receiving agent's WireGuard and packet filter still check every packet.

## ADR-179 — Initial relay limits

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted (all values are `initial value`) |
| Task | P2-05, P2-11 (SG-03; OD-P205-08) |
| Decision maker | Product owner |

**Context**: The relay needs limits for connections, pairs, queues, rates and timers before it accepts traffic. Nothing has been measured yet.

**Decision**: The table in section 13.7 of the [P2-05 specification](specs/P2-05-relay-forwarding-tcp-tls.md) applies. Among others: 512 connections, 49 pairs per connection, 4096 pairs in total, 10 MiB/s per node, 50 MiB/s in total and 64 MiB for all queues.

**Alternatives considered**: No bandwidth limit in Phase 2 (one node could use the whole relay).

**Consequences**: P2-11 measures the values, and they change with that evidence. They are not capacity claims.

## ADR-180 — Candidates and home relays live in controller memory

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted; extends ADR-088, ADR-169 and ADR-174 |
| Task | P2-03, P2-06 (PG-13; OD-P203-1, -3, -4, -7, -9, -10; OD-P206-2) |
| Decision maker | Product owner |

**Context**: Agents publish their candidate addresses and their home relay, and the controller shows both to authorized peers. Both change with the network and are not decisions of an administrator.

**Decision**: The controller keeps both values in memory, bound to the stream that published them, and writes neither a table nor an audit event. Agents publish again on every new stream. A changed value reaches peers as a normal delta: the policy revision and the authorization digest stay the same, and one new envelope digest domain, `v4`, covers both fields. The controller refuses candidates inside the exact overlay prefixes of the network; the agent refuses its own address, the addresses of its peers and its own IPv6 `/48`. The administrator's endpoint counts toward the 8 candidates of a peer, so the controller sends at most 7 others with it. Candidates are sent before the disco key of a peer is known. The address that a peer reports back in a pong is never published.

**Alternatives considered**: Storing the values in SQLite, with or without audit events (a write for every roaming step). A new field with the network prefixes for the agent. Separate digest versions for the two cards.

**Consequences**: No migration is needed. After a controller restart the candidates of a node are unknown until it connects again. Peers keep the last known home relay while the relay stays in the map.

## ADR-181 — Relay first, with a home relay chosen by measured time

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted; implements the order of ADR-169 and ADR-170 |
| Task | P2-06 (OD-P206-1, -3, -4) |
| Decision maker | Product owner |

**Context**: The relay accepts no ping before authentication (ADR-178), so an agent needs another way to measure it. The time between P2-06 and P2-07 also needs a rule for peers that have both a relay and an endpoint set by the administrator.

**Decision**: An agent measures a relay by the round-trip time of its STUN answer. It measures a TCP connect only for a relay that gives no STUN answer. With a configured proxy it measures the time until `CONNECT` succeeds, for every relay, and never dials a relay directly. It opens the relay pairs of all visible peers that have a home relay at once. Until P2-07 exists, such a peer uses the relay, and the administrator's endpoint is used while the relay pair is not usable.

**Alternatives considered**: TCP connect only, or STUN only. Opening a pair with the first packet (the first handshake is lost and repeated after about 5 s). Keeping the administrator's endpoint fixed as in Phase 1 (a stale endpoint blocks the peer).

**Consequences**: Development builds between P2-06 and P2-07 relay traffic that could go directly. Networks without a relay keep the Phase 1 behavior.

## ADR-182 — Agents publish LAN addresses, and probes have limits per peer and per host

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted; extends ADR-127 |
| Task | P2-03 (SG-03; OD-P203-2, -5, -8) |
| Decision maker | Product owner |

**Context**: Two nodes in one LAN can connect directly only when they know their LAN addresses. A hostile member can publish the address of a third party and try to direct probes there (AB-07).

**Decision**: Agents publish global unicast addresses, RFC 1918 addresses, IPv6 ULA and `100.64.0.0/10`, except overlay addresses and the ranges that section 12.2 of the [P2-03 specification](specs/P2-03-candidate-exchange-and-hole-punching.md) refuses. Per peer an agent handles at most 8 candidates and 4 probes at a time. Per host it sends at most 32 probes per second, and at most 2 per second to one destination address. The lab runs the real controller and agent, with a separate namespace that counts what an injected candidate causes.

**Alternatives considered**: Publishing LAN addresses only after a configuration option is set. Leaving out `100.64.0.0/10`. Limits per peer only (many peers could be directed at one address).

**Consequences**: Authorized peers see the LAN addresses of a node. A third party can still receive up to 2 small probes per second from each agent that sees the hostile member.

## ADR-183 — Initial values for candidate exchange and relay choice

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted (all values are `initial value`) |
| Task | P2-03, P2-06, P2-11 (PG-13, SG-03; OD-P203-6, OD-P206-5) |
| Decision maker | Product owner |

**Context**: Both cards need intervals, limits and thresholds before anything has been measured.

**Decision**: The values in section 07 of the [P2-03](specs/P2-03-candidate-exchange-and-hole-punching.md) and [P2-06](specs/P2-06-home-relay-and-relay-first.md) specifications apply. Among others: one candidate update per 2 s, a new home relay when it is faster by 20% and 10 ms in three rounds in a row or when the old one is lost for 15 s, and at least 5 min between two changes for speed.

**Alternatives considered**: Tighter limits, with one candidate update per 5 s (slower recovery after a network change).

**Consequences**: Each value is a named constant. P2-11 measures them, and they change with that evidence. They are not performance claims.

## ADR-184 — The relay carries symmetric NAT with port-restricted NAT and CGNAT

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted; changes the Phase 2 exit criterion |
| Task | P2-03, P2-11 (PG-52) |
| Decision maker | Product owner |

**Context**: The Phase 2 exit criterion asked for a direct path for every lab NAT combination except symmetric-to-symmetric. The candidate lab showed that symmetric with port-restricted, and symmetric with CGNAT (port-restricted inside), do not open either. The restricted side accepts only the exact port it sent to, and the symmetric side uses a new port for each destination.

**Decision**: These two combinations use the relay, as symmetric-to-symmetric already does. All other lab combinations still need a direct path. Agents do not guess ports.

**Alternatives considered**: A bounded port guessing design. It sends many probes to one host, works only some of the time, and is excluded by the P2-03 card.

**Consequences**: Traffic between such nodes always depends on a relay. The lab expects 36 of its 45 member pairs to open directly and 9 to stay closed.

## ADR-185 — Path selection between relay and direct paths

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted (all values are `initial value`); ends the interim rule of ADR-181 |
| Task | P2-07, P2-11 (PG-13, SG-03; OD-P207-1 to OD-P207-8) |
| Decision maker | Product owner |

**Context**: ADR-170 replaces the relay with a stable direct path. Still open were how to prove stability, how to notice a dead path, and what happens to the relay pair and to an administrator's endpoint. The prober drops a silent path only after 75 s, and ADR-127 asks for 10 s.

**Decision**: The relay pair of a peer stays open while the peer uses a direct path. Every direct path needs an authenticated confirmation, also the administrator's endpoint and also when the relay is down. An agent checks its active direct path when it has sent traffic for 5 s and received none; without an answer in 2 s it returns to the relay. A direct path must answer a second probe near the end of its 5 s trial. Another direct path wins only when it is 20% and 5 ms faster for 5 s. A lost path waits 30 s before its next trial, and two changes between direct paths are at least 15 s apart. The path manager checks each address again before use. Networks without a relay keep the Phase 1 behavior.

**Alternatives considered**: Closing idle relay pairs (slower fallback, more token requests). Using the unconfirmed administrator's endpoint while the relay is down (a stale address could be used). A probe every 5 s for every peer (constant extra traffic). Shorter waiting times (more risk of flapping).

**Consequences**: Each relay holds a pair for every peer, also when unused. A peer whose path died while idle is noticed only when traffic starts, or by the 75 s limit. When the relay is down and no direct path is confirmed, the peer is not reachable. P2-11 measures the values.

## ADR-186 — A relayed packet of a peer starts a check of its direct path

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted (`initial value`); extends ADR-185 |
| Task | P2-07, P2-11 (PG-13) |
| Decision maker | Product owner |

**Context**: ADR-185 checks an active direct path when an agent has sent for 5 s and received nothing. When the peer leaves a dead path first, it answers through the relay. This side then receives traffic, sees no stall, and could send into the dead path until the 75 s limit.

**Decision**: While an agent uses a direct path to a peer, a packet of that peer that arrives through a relay also starts a check of the path, at most once per 5 s for each peer. A path without an answer in 2 s is left, as in ADR-185.

**Alternatives considered**: Waiting for the 75 s limit (a long one-way outage). Moving to the relay at once without a check (a dishonest relay could move traffic to itself). A check on every relayed packet (no limit on probes).

**Consequences**: The second agent leaves a dead path about 2 s after the first. A dishonest relay can cause one probe per 5 s and peer, and nothing else. In the lab, traffic returned to the relay after 9.2 to 10.6 s; P2-11 measures this against the 10 s of ADR-127.

## ADR-187 — Router port mappings with PCP, NAT-PMP and UPnP-IGD

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted (all values are `initial value`) |
| Task | P2-08 (PG-10, PG-13; OD-P208-1 to OD-P208-4) |
| Decision maker | Product owner |

**Context**: FR-18 asks the agent to use router port mappings when the router offers them. PG-10 left open the consent, the order of the protocols, the lease and the cleanup. A mapping makes the WireGuard port reachable from the internet, and the answers of a router are not authenticated.

**Decision**: Mapping is on by default; `"portMapping": false` in the agent configuration turns it off. An agent maps only its own WireGuard UDP port. It tries PCP, then NAT-PMP, then UPnP-IGD, one at a time, and stops at the first success. UPnP is tried only when the other two do not answer. Answers count only when they come from the default gateway. A lease is 1 hour, is renewed at half its time, and is deleted when the agent stops or the network changes. A router that offers only permanent mappings is not used. The mapped address is published as a reflexive candidate, so the control protocol does not change. Private and CGNAT external addresses are not published, and peers still confirm the address with an authenticated probe before use.

**Alternatives considered**: Off by default (fewer direct paths, most users would never turn it on). All protocols at once (several mappings in one router). Permanent mappings (they stay after the agent is gone). A new candidate class (a protocol change without a benefit for peers).

**Consequences**: The WireGuard port of a node behind such a router receives packets from the internet; WireGuard and disco authentication protect it, as on a host with a public address. After a crash a mapping stays for at most 1 hour. When a router loses its mappings, the agent notices at the next renewal and uses its other paths until then.

## ADR-188 — The source of an authenticated ping is an address to probe

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted (all values are `initial value`) |
| Task | P2-08 (extends ADR-175, ADR-180 and SC-P202-6) |
| Decision maker | Product owner |

**Context**: Agents probed only addresses that the controller distributed. In the port mapping lab the direct path then worked in one direction only. The first probe of the mapped node left its router before the mapping existed. The router kept that flow on its old port, the retry every 25 s kept it alive, and packets of the peer arrived with a rewritten source port. Nobody can publish such an address, so the mapped node stayed on the relay.

**Decision**: When a ping of an authorized peer passes authentication, the replay check and the rate limits, its source address becomes a temporary candidate of that peer. The agent probes it under the existing limits. The path counts only after a pong to the agent's own ping, so a received ping still never confirms or changes a path. A peer has at most 2 such candidates on top of its 8 published ones. They pass the same address checks as published candidates, are never published, and are removed 75 s after the last ping unless confirmed. A new address replaces the oldest unconfirmed one and never a confirmed one. A ping from an address that is already a candidate, but not confirmed, starts its next probe at once.

**Alternatives considered**: Hold back the first probes until the router has answered (delays every start and does not help with old flows or with routers that only forward inbound packets). Accept one direction over the relay (loads the relay for as long as the pair talks).

**Consequences**: Someone who captures a ping and delivers it first from another address can cause a few 126-byte probes to that address, within the limit per destination. If they also forward the probes both ways, they can become the path of the pair. They then see ciphertext and can drop it, as anyone on the path can, and the existing path checks return the traffic to the relay.

## ADR-189 — Recovery after a network change

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted (all values are `initial value`, the recovery times are `target`) |
| Task | P2-09 (PG-13, NFR-06; extends ADR-127, ADR-139 and ADR-185) |
| Decision maker | Product owner |

**Context**: The documents ask for recovery after a network change but set no time. The agent reads its addresses every 30 s, treats a silent relay connection as dead after 60 s, and does not notice a controller stream that went silent.

**Decision**: (1) After a network change, peer traffic works again within 15 s over any path, and within 45 s directly when the NATs allow it. (2) On Linux the agent listens to kernel notifications about addresses and routes, and compares every 5 s as a fallback. Notifications that come together count as one change. (3) The agent closes at once the controller and relay connections whose local address is gone or whose route changed, and reconnects after a random delay. Other connections stay. A control stream that is silent for 90 s, 3 keepalives of ADR-139, is closed too, once it has carried a keepalive. (4) Reflexive and mapped addresses of the old network are dropped and found again. Direct paths are checked at once, and one without an answer in 2 s gives its traffic to the relay. Identity, grants and WireGuard sessions stay.

**Alternatives considered**: Recovery in 10 s and 30 s (the measured fallback already takes about 10 s) or 30 s and 60 s (users would notice). Only a check every 5 s (adds up to 5 s to each change). Closing all connections on every change (a new container interface would cut healthy ones). Keeping old addresses until they expire (peers try dead addresses for up to 120 s).

**Consequences**: A mapping in the old router stays until its lease ends, at most 1 h. Windows and macOS have only the 5 s check. The lab measures the targets; until then they are not a promise.

## ADR-190 — A new control stream replaces the old one, and moves during a controller outage

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Status | Accepted |
| Task | P2-09 (changes ADR-046 and corrects the specification of ADR-189) |
| Decision maker | Product owner |

**Context**: The controller refused a second stream of a node (ADR-046). A node that changes network cannot close its old stream, so the controller kept it and refused the node for more than 100 s in the lab, and without new relay tokens all its traffic stopped. The P2-09 specification also said that a moved node can use the relay while its token is valid. A token works for one session only (ADR-136), so that needs the controller.

**Decision**: (1) A node still has one stream. When a new stream has passed the machine-key proof, the controller ends the old one, as the relay does with connections (OD-P205-03). An unproven stream changes nothing. (2) A node that changes network while the controller is down may lose its traffic until the controller is back, unless a direct path still works. Nodes that did not move are not affected.

**Alternatives considered**: Refusing the new stream and looking for dead ones more often (recovery then depends on that interval). Keeping the refusal (15 s of ADR-189 cannot be met). A spare relay token for each pair (helps only in the first 5 minutes and costs steady requests). Using a token twice (weakens ADR-136 and AB-08).

**Consequences**: Whoever holds a stolen machine key can end the stream of the real node, within the authentication limits of ADR-060. The counter `StreamReplaced` shows replacements. The abuse test of the refusal now checks that only a proven stream replaces another.

## ADR-191 — What the local diagnostic commands show

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Status | Accepted |
| Task | P2-10 (FR-21, extends ADR-099) |
| Decision maker | Product owner |

**Context**: The documents ask for `zedhub netcheck` but do not say what it measures or shows. `zedhub ping` always prints "via direct WireGuard", which is wrong since traffic can use a relay (round 76).

**Decision**: (1) `netcheck` starts one new STUN round to the relays of the installed view and waits for its end. It sends nothing to other targets. (2) It shows the public address of this node and the mapped address, because only root and the operator group can call it. They are never logged. (3) `status` and `ping` name the kind of path to a peer: `direct`, `relay` or `none`, and `ping` also `mixed` when the path changed. They show neither the address of the peer nor the relay.

**Alternatives considered**: Hiding the own address (makes NAT problems hard to diagnose). Showing the last periodic result (can be out of date). Showing the relay ID or the address of the peer (the address reveals where the peer is).

**Consequences**: Someone who shares the output of `netcheck` shares the public address of the node. A result describes one round to the own relays and proves nothing about other destinations.

## ADR-192 — A direct path that works survives a peer without published addresses

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Status | Accepted |
| Task | P2-11 (changes the P2-07 specification; follows ADR-165 and ADR-190) |
| Decision maker | Product owner |

**Context**: ADR-165 says that direct paths do not depend on the controller, and ADR-190 that nodes which did not move are not affected by its outage. The controller keeps published addresses in memory only (ADR-180). After its restart the first netmap lists peers without addresses until each of them has published again. The P2-07 specification treats a path that is no longer listed as lost: the agent moves to the relay and waits 30 s before the next trial. In the roaming lab a working direct path was left for 35 s after every restart of the controller. With the relay down, the peer would be unreachable for that time.

**Decision**: When a confirmed path of an authorized peer is no longer published, the agent checks it at once. With an answer in 2 s the path stays, as an address learned under the limits of ADR-188: at most 2 for each peer, fastest first, and never published. Without an answer it is left, as before. A peer that leaves the netmap loses all its paths at once, as before.

**Alternatives considered**: Leaving it as it is (each controller restart moves all direct traffic to the relay). Skipping only the 30 s wait (traffic still moves twice). Storing published addresses in the database (address history of the nodes on disk, against ADR-180).

**Consequences**: An address that a peer or the administrator withdrew stays in use while the peer answers there. The answer is authenticated, and only an authorized peer can give it.

## ADR-193 — Phase 2 performance targets (adds to ADR-126, amends ADR-127)

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Status | Accepted |
| Task | P2-11 (PG-05) |
| Decision maker | Product owner |

**Context**: ADR-126 left the relay and path-change targets for the P2 lab. The lab has now measured them on one Linux VM. A lost direct path took 10.3 s to 10.5 s to reach the relay, slightly above the 10 s initial value of ADR-127.

**Decision**: These are `target` values, measured in the NAT lab. First secure traffic of a new peer: at most 1 s at p95. Extra round-trip time through a relay, compared with the direct path of the same lab: at most 5 ms at p95. Bytes on the uplink of a member: at most 1.25 for each payload byte with 1200-byte packets. Move from the relay to a usable direct path: at most 10 s at p95. Return to the relay after the direct path is lost: at most 12 s. The last one replaces 10 s in ADR-127 for this case.

**Alternatives considered**: Tighter relay targets (250 ms, 2 ms, 1.20), 8 s for the move to a direct path, faster loss detection to keep 10 s (more probes on one-way traffic), and no targets before Phase 5.

**Consequences**: The behavior of the agent does not change. The targets say nothing about real networks. Relay processor and memory use are recorded without a target.

## ADR-194 — Phase 2 exit accepted; Phase 3 starts

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Status | Accepted |
| Task | P2-12 (ADR-184, ADR-189, ADR-193) |
| Decision maker | Coordinator, by delegation. On 2026-12-27 the product owner asked to continue without them and to answer open questions with the recommended option. The owner did not review this decision before it was recorded and can reopen it. |

**Context**: The Phase 2 gate asks that every lab NAT pair connects, that roaming meets its target and that the Phase 2 abuse tests pass. All three passed on `be7d487` (round 81), with every lab and the full gate on the same commit.

**Decision**: The Phase 2 exit is accepted and all Phase 2 cards close as DONE. Work that is left goes to PG-53 and is no Phase 2 exit condition any more. Phase 3 is the active phase.

**Alternatives considered**: Wait for the owner, or for a run through an HTTP proxy and on a real router.

**Consequences**: The acceptance covers Linux agents and relays over TCP/TLS in the NAT lab. It is no release or production acceptance, and it says nothing about real networks or routers.

## ADR-195 — Local accounts, TOTP and login limits

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Status | Accepted |
| Task | P3-01 (adds to ADR-137 and ADR-128, SG-07, PG-01) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner did not review it before it was recorded and can reopen it. |

**Context**: ADR-137 sets the password cost, the session times and TOTP for administrators. It leaves open which roles count as administrators, how the first owner is made, how TOTP secrets are stored and how login limits work while the source address is not trusted behind the tunnel (ADR-147).

**Decision**: (1) `owner` and `network-admin` need TOTP. (2) The first owner is made on the controller host by root with `zedhub-controller admin user create-owner`, only while no owner exists. No remote setup route exists. (3) TOTP secrets are encrypted with XChaCha20-Poly1305 and a separate 32-byte file `totp.key`, with the rules of the pepper file (ADR-076). (4) At most 2 password checks run at once. Up to 8 more wait at most 2 s, then the answer is 429. (5) 5 attempts per minute for each account and, when the source address is trusted, for each source. Delay grows after 3 failures, and 10 failures lock the account for 15 minutes. (6) There is no installation-wide login limit. (7) `admin user reset-totp` on the host removes a lost second factor. The next login must enroll again. (8) User names are lowercase ASCII, 3 to 64 bytes. (9) A restore keeps TOTP secrets and recovery codes, clears the login limits and ends all sessions (ADR-161). All numbers are `initial value`.

**Alternatives considered**: TOTP for owners only or for every account. A remote setup token. Plain TOTP secrets in the database. An installation-wide limit of 60 logins per minute: one outsider could use it up and keep every administrator out with one request per second.

**Consequences**: Losing `totp.key` forces everyone to enroll again. Someone who knows a user name can lock that account for 15 minutes at a time; root can unlock it on the host. Someone who sends many logins can still keep both password slots busy until source addresses are trusted in Phase 5.

## ADR-196 — Browser sessions and CSRF

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Status | Accepted |
| Task | P3-02 (adds to ADR-137, SG-07) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner did not review it before it was recorded and can reopen it. |

**Context**: ADR-137 sets 30 minutes idle and 12 hours absolute. The cookie, the CSRF proof, the storage and what ends a session were open.

**Decision**: (1) The cookie is `__Host-zedhub_session`, `Secure`, `HttpOnly`, `SameSite=Strict`, with 256 random bits. The database holds its SHA-256 only. (2) The CSRF token is HMAC-SHA-256 of a fixed label under the raw session token. The server computes it from the cookie, so it is not stored, and `GET /api/v1/me` can return it after a page reload. It is sent in `X-CSRF-Token`. (3) A state-changing request with a cookie also needs an `Origin` equal to the configured `--public-origin`. A missing `Origin` is refused. (4) A password or TOTP change, a lost role, and a disabled or deleted account end all sessions of the user in the same transaction. (5) A user has at most 10 sessions; a new login ends the oldest. (6) The step between password and TOTP lives in memory for at most 5 minutes and 5 tries, grants nothing, and is lost on a restart. (7) The last use is written at most once a minute. (8) Login, logout and revocation write audit events. Failed logins go to the operational log only. (9) The listener stays HTTP/2 only.

**Alternatives considered**: A stored random CSRF token (lost on every page reload, or different for each tab). A separate CSRF key file. Trusting `CF-Connecting-IP` before Phase 5. A step time of 60 s, too short for a first TOTP enrollment.

**Consequences**: The idle limit can be up to one minute longer than 30 minutes. A stolen session stays usable until it ends or is revoked. `cloudflared` must use HTTP/2 to the origin.

## ADR-197 — ACL policy version 1

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Status | Accepted |
| Task | P3-05 (adds to ADR-013 and ADR-131, PG-03) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner did not review it before it was recorded and can reopen it. |

**Context**: ADR-131 sets versioned JSON with allow rules only. Selector spelling, groups, tests, edit guards and changes of membership were open.

**Decision**: (1) Sources and destinations are `node:`, `tag:`, `group:` and CIDR. `user:` is allowed as a source and means a group of one. `ip:` is allowed on both sides and means a host CIDR. (2) Groups are flat lists of users inside the policy. (3) TCP and UDP take single ports and ranges; echo is one explicit form for both address families. There is no general ICMP. (4) A policy that names something unknown is refused on submission. (5) When a named user, node or tag disappears later, its selector matches nothing and the rest of the policy stays in force. A test that then fails is reported as a warning in status and audit. It never cuts traffic and never delays a removal. (6) A name that is used again later does not match, because the policy stores IDs. (7) A test covers every matching pair in both families; a test without pairs is refused on submission. (8) The fixed limits of the specification apply. (9) Edits need `If-Match` with the network revision. Validation is a read. (10) Accepted policies are kept until the network is deleted. (11) A network moves from echo grants to a policy when an administrator publishes the shown preview.

**Alternatives considered**: Suspending the whole policy of a network when a test breaks or a name disappears: removing one node would cut all other nodes. Binding rules to the nodes present at publication: new devices would not get the intended access.

**Consequences**: A rule can silently stop matching after a removal, so status must show it. Because rules only allow, a selector without a match can only reduce access.

## ADR-198 — How the admin roles are enforced

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Status | Accepted |
| Task | P3-04 (adds to ADR-026 and ADR-196, PG-44, SG-07) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner did not review it before it was recorded and can reopen it. |

**Context**: ADR-026 accepted the permission table. It leaves open which answer hides an object, what "nobody can grant a role they do not hold" means for an owner, and what a new role does to open sessions.

**Decision**: (1) An object that is missing, in another network or not visible to the caller gives 404. An action that the caller may not do on a visible object gives 403. (2) The grant rows of the table are the limit: an owner grants every role, a network-admin grants network-auditor and member in the own network. The same limit applies to a removal. (3) The first role of a user in a network is granted by an owner. (4) A new role ends all sessions of the user, like a lost one. (5) Only the user and an owner see whether a second factor is set and how many recovery codes are left. (6) Audit events name a person as `user:<UUID>`. (7) Permissions are read again inside the write transaction of a change.

**Alternatives considered**: 404 for every refusal (a read-only user cannot see why an edit fails). Owners hold each network role themselves (redundant bindings). Letting a network-admin add any user ID (it shows who has an account).

**Consequences**: Someone who gets a new role must log in again. A network-admin asks an owner to add a new person to a network.

## ADR-199 — Contract details of the management routes

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Status | Accepted |
| Task | P3-04 (adds to ADR-026, ADR-128, ADR-196 and ADR-198, PG-25) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner did not review it before it was recorded and can reopen it. |

**Context**: The P3-04 specification proposes an edit counter for every editable row, stored responses for `Idempotency-Key` and new problem names. Round 82 already serves other problem names. Some smaller points were open.

**Decision**: (1) An `ETag` is a digest of the content of the object. No edit counter is stored. The tag of a network leaves out the policy revision, so a change of a node does not make an open edit of the network settings stale. (2) An `Idempotency-Key` record holds digests of the route, the key and the body and the ID of the object, never a response or the key. A repeat is checked against the current rights of the caller and answers with the current state of the object. A key secret is never sent again. (3) `POST /users` and the routes under `/auth` and `/me` refuse the header: a fast digest of a body with a password would be a cheap way to test passwords. (4) Users change their own password only under `/me/password`, which asks for the current one. (5) List cursors are signed with a key that is new in every process. (6) A malformed ID in a path gives `404`, like an unknown one. (7) An account without a role gets `403` on lists. (8) The problem names of round 82 stay. (9) A signed-in user has 120 reads and 30 writes per minute over all sessions. At most 32 such requests run at once, and a request has 10 s including its wait for the database. Logout is exempt. All numbers are `initial value`. (10) Lists of users and role bindings can be filtered by network. Filters by node state, tag, user and role follow with P3-08 or the console, when something needs them.

**Alternatives considered**: An edit counter: it needs three more columns and an increment in every write, also those of the host commands. Stored responses: they would keep old content that the caller may no longer see. A slow salted digest for `POST /users`: two password computations for each request.

**Consequences**: If an object is changed and then changed back, an old tag fits again; nothing is lost, because the content is the same. A restart of the controller ends open listings with `400`, and the client starts again. A repeated `POST /users` after a lost answer gives `409`, and the client then looks up the name.

## ADR-200 — S6 loss budget: one probe at each agent for one restart

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Status | Accepted; the budget is replaced by ADR-231 |
| Task | P1-13 (S6), PG-54 (replaces the budget of ADR-140) |
| Decision maker | Product owner (option (a) of PG-54) |

**Context**: ADR-140 allows one lost probe while the agents reconnect after a controller restart. It assumes that both agents install the new snapshot together. They do it apart, and each install closes the gate of that agent for a moment (ADR-055). A changed address of a peer arrives later as its own update (ADR-180), 0.55 to 1.57 s after the first install in the runs of 2026-12-27. S6 failed in 6 of 42 comparison runs, on old and new code alike. In the 79 complete ping logs on the lab VM no agent lost more than one probe.

**Decision**: In the `reconnecting` phase S6 accepts at most one lost probe at each agent. A probe that agent A did not transmit counts for A. A transmitted probe without an answer counts for B. Any other failed probe fails the scenario. The phase ends when neither agent has installed an update for 3 s, with a limit of 30 s. The phases `pre_restart`, `controller_down` and `post_restart` keep zero loss. All three numbers are `initial value`s.

**Alternatives considered**: Option (b) of PG-54, an open gate for an identical plan: it needs a proof that touches hard rules 3 to 6. Two probes without a look at the agent: this would hide an agent that closes its gate twice.

**Consequences**: The gate and the agent do not change. S6 takes at least 3 s longer. A probe lost on the way for another reason also counts for B, because S6 cannot see the difference.

## ADR-201 — How a published policy is stored and switched on

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Status | Accepted |
| Task | P3-05 (adds to ADR-029, ADR-196, ADR-197 and ADR-199, PG-03) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner did not review it before it was recorded and can reopen it. |

**Context**: The P3-05 specification leaves room in some places, and in others it did not fit the code. Agents can still enforce only one permission for each pair: ping in both address families.

**Decision**: (1) The network row names the policy in force. There is no separate table and no "empty" state. A network stays with its echo grants until the first publication, also a new one, because the host commands cannot publish a policy. (2) After that the policy alone decides, and the grant commands are refused. A network with a history but without a current policy is damaged and serves nobody; it never returns to the grants. (3) The first policy of a network with grants must equal the shown preview, with the rules in the same order. A network without grants may start with any valid policy. (4) TCP rules, UDP rules and echo rules for one address family are refused with `notEnforceable` until the agents can enforce them (P3-06, P3-07). (5) A network with a policy has at most 50 active nodes. The 51st is refused, because a larger network could not be compiled. (6) The check runs inside the write transaction. (7) The `ETag` is a digest of the network and its revision, so any change of the network, also of a node, makes an open edit stale. (8) The work limit applies to a submitted policy, not to one in force, so that more nodes never switch off a policy. (9) At most two policies are checked at once in the controller. The rate limit is that of all changes (ADR-199); there is no separate one for policies. (10) The parser refuses the character U+FFFD, because Go puts it in place of broken text, and checks the syntax of the whole document before anything else. (11) The history is sorted by revision. (12) A network can be deleted only after the event of its last publication has left the outbox.

**Alternatives considered**: An "empty" state for new networks: root on the controller host could no longer allow a ping before accounts are set up. Accepting TCP rules and ignoring them: the administrator would believe that they work. Checking outside the write transaction and comparing afterwards: more code, while the largest policy of our test took about 10 ms.

**Consequences**: A policy cannot allow application traffic yet. An editor may get `412` after an unrelated change of a node and must read again.

## ADR-202 — Protocol 1.2 carries the compiled policy

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Status | Accepted |
| Task | P3-06 (adds to ADR-029, ADR-051, ADR-088, ADR-167, ADR-171 and ADR-201, SG-14, SG-16). Closes `OD-P3-06-1` to `OD-P3-06-6`. |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner did not review it before it was recorded and can reopen it. |

**Context**: On protocol 1.0 and 1.1 an agent knows one permission for a pair of nodes: ping in both address families. TCP, UDP and single families need rules on the wire. The P3-06 specification left six points open.

**Decision**: (1) Protocol 1.2 adds `PolicyFilter` with inbound and outbound rules for each peer, address family and protocol. A present filter alone decides about packets, also when it is empty. It is absent while echo grants decide. (2) An agent on 1.0 or 1.1 whose view needs more than ping in both families gets an empty view at the new revision. It is never given a part of its rules. (3) `AuthorizationDigest` uses a new domain v2, and the envelope digest a new domain v5, exactly when a filter is present. All other digests stay as they are. (4) Grant IDs for old agents are derived from the network and the two nodes (already built with ADR-201). (5) A view has at most 256 rules in each direction and 64 port ranges in each rule (`initial value`). A policy that needs more is refused on submission. (6) One change is one delta with the whole new filter. (7) Agents keep asking for at most 1.1, and the controller keeps refusing TCP and UDP rules, until the agents enforce the filter (P3-07).

**Alternatives considered**: Closing the stream of an old agent: it would keep its wider view until the lease ends. Inbound rules only: the sender could not tell its own new connections from replies (SG-13). A flag for "has a policy" next to the filter: two ways to say the same.

**Consequences**: One TCP rule for a node cuts the ping of that node while its agent is old. A policy may become too large for a view when more nodes join; the affected node then gets an empty view and the policy status shows a warning.

## ADR-203 — A changed protocol version of a node moves the policy revision

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Status | Accepted |
| Task | P3-06 (adds to ADR-051, ADR-171 and ADR-202) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner did not review it before it was recorded and can reopen it. |

**Context**: An agent refuses a netmap with the `policy_revision` it knows and another authorization digest (ADR-051). It stores both, also across restarts. With a published policy a node gets other content on 1.2 than on 1.0 or 1.1 (ADR-202). An agent that is upgraded to 1.2, or downgraded, would refuse every netmap until somebody changes the network. ADR-171 removed the same trap for the relay map by leaving it out of the digest. The rules of a policy cannot be left out.

**Decision**: The controller stores for each node whether its last netmap was on protocol 1.2 or later (`nodes.netmap_filter`, migration 13). When a node subscribes with the other kind, the controller stores that in one transaction. If a policy is in force, the same transaction raises the policy revision and writes an outbox event. The node then gets its snapshot at the new revision. A node counts as older than 1.2 until its first subscription.

**Alternatives considered**: Storing the version in the protected record of the agent and skipping the comparison after a change: a new record format, and no check exactly at the change (rejected in ADR-171 too). A digest that does not depend on the version: impossible, because an old agent gets an empty view when it cannot be told all rules.

**Consequences**: The rule of the agent stays as strict as before. A node that keeps changing its version causes one small write for each connection, and an administrator who edits the policy at that moment must reload it (`412`). The write has no audit event, because no administrator acts.

## ADR-204 — TCP and UDP rules in the Linux packet filter

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Status | Accepted |
| Task | P3-07 (extends ADR-042, ADR-043, ADR-055, ADR-056 and ADR-202; closes OD-P3-07-1 to OD-P3-07-7 and the open part of SG-13) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner did not review it before it was recorded and can reopen it. |

**Context**: The controller can compile rules for TCP and UDP ports (ADR-202), but agents enforce ping only. The receiving agent must decide on every packet, whatever the sender runs. It also has to let the answers of an allowed connection back in without giving the other side a way to open one.

**Decision**:

1. All rules stay in the agent-owned nftables table. There is no second filter in Go.
2. IPv4 packets with options, all fragments, and IPv6 packets with any extension header are dropped in both directions. A TCP header shorter than 20 bytes and a UDP header shorter than 8 bytes are dropped too.
3. The filter does not use the connection tracking of the kernel. Only the node that opens a connection keeps state, in its own sets. A packet of the other side never adds or refreshes an entry, so a peer cannot fill the sets or keep a connection open.
4. An answer is accepted when three things hold: the rule for the opening direction is still in force, the entry exists, and for TCP the packet is not a `SYN` without `ACK`. A removed rule therefore stops its connections with the next packet. Connections under rules that stay survive a policy update. Starting and stopping the agent clears all entries.
5. The node that accepts a connection lets its answers out without state: from an allowed port, to a node that may use that port, and for TCP never a `SYN` without `ACK`.
6. Initial values: 32,768 entries for each protocol and address family, 7,440 s for a silent TCP connection (RFC 5382), and 120 s for UDP (RFC 4787), for a `SYN` without further packets and for a closed connection. Expired entries are removed every 10 s. A full set refuses new connections and keeps the existing ones.
7. All ICMP errors stay dropped. Both ends of a tunnel have the same MTU and agents forward nothing yet. Subnet routers and exit nodes must look at this again.
8. Each protocol, direction and family has one set of address pairs with port ranges, for at most 3,136 permissions (49 peers with 64 ranges).
9. The agent verifies the structure of the table and each permission set separately. It does not read the entries of the connection sets, because listing full sets takes more than a second while the gate is closed. Right after emptying the gate it reads back only the gate set, because it read the structure just before. A replacement of the permissions right after a close does not repeat that read. The full check before the gate opens and the check after it always run.
10. Agents offer protocol 1.2 from now on, and the controller publishes TCP and UDP rules.

**Alternatives considered**: Kernel connection tracking with `ct state established`: less to write, but the state is shared with every other firewall on the host, others can change or exhaust it, and a removed rule would leave its connections open unless the agent also deletes them there. State on the accepting node: symmetric, but a peer could fill the sets. Clearing all entries at each new revision, as the draft specification proposed: every policy change in the network would cut every connection, although the rule check on each packet already stops the removed ones. A separate filter in Go: two filters to keep equal (against ADR-042 and ADR-055).

**Consequences**:

- A node that accepts connections and is taken over can send packets from its allowed ports without having been asked. The receiving node drops them because it has no entry.
- When the set that remembers closed connections is full, a closed connection keeps its long timeout. A late packet of the opening node after 120 s can give a closed connection the long timeout again. Both only keep an entry on the node's own side.
- Entries of a removed rule stay until they expire. If the rule comes back first, a connection that this node had opened itself goes on.
- The listings of one check are separate reads, not one snapshot. Another process with root rights could change the table between them, as it could right after any check.
- The first `ACK` or data packet of the opening node creates its entry again after the entries were cleared, so a running TCP connection survives a restart of the agent. The other side still needs its own rule for that packet.
- An agent before this change cannot enforce such rules. It gets an empty view when a rule for TCP or UDP concerns it (ADR-202), so it also loses ping until it is updated.
- The table has a new layout. If an older agent was killed and left its table behind, the new agent refuses to take it over and does not start. Deleting the table or restarting the host removes it.

## ADR-205 — Node owners, tags, approval, expiry and re-authentication

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Status | Accepted |
| Task | P3-08 (adds to ADR-026, ADR-032, ADR-045, ADR-054, ADR-161 and ADR-197; closes OD-P3-08-1 to OD-P3-08-9, PG-18 and the enrollment part of SG-15) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner did not review it before it was recorded and can reopen it. |

**Context**: Nodes join only with a pre-auth key, have no owner and no tags, and lose their addresses when their key expires. The draft specification of P3-08 listed nine open decisions. It also planned the new messages for protocol 1.2, which P3-06 has used since.

**Decision**:

1. A device that waits for a login or an approval is not a node. It is a join request in its own table, with the ID that the node will get. It has no addresses and appears in no netmap, policy or relay token. The API shows it in the state `pending`. The state check of the table `nodes` does not change.
2. In a network that requires approval every new device waits, also one with a pre-auth key. The request uses up a single-use key. An `owner` or `network-admin` who confirms a login approves the device with it. The device of a `member` waits.
3. A login without a pre-auth key uses a code that the device shows. The user signs in, enters the code, compares the fingerprint of the machine key and confirms. No link and no `GET` request confirms anything. The user who confirms owns the node.
4. A node with a tag has no owner. Setting a tag removes the owner, and removing the last tag does not bring the owner back. The database refuses a node with both. A tagged node therefore never matches `user:` or `group:`; this replaces the opposite sentence in the P3-05 specification.
5. A tag that a node or a usable pre-auth key carries cannot be deleted. A pre-auth key with tags needs the right to set tags, and its tags never change.
6. Existing nodes stay without an owner. Only a command on the controller host sets one. Deleting an account disables its nodes and removes the owner. Disabling an account or taking away its role changes no node, but `user:` and `group:` stop matching.
7. The controller moves a node to `expired` when its key has 5 minutes left (ADR-045). All checks use the same margin.
8. An expired node can log in again and keeps its ID and addresses. It needs a login or a pre-auth key. The machine key alone is not enough. Changing the node key before expiry does not extend the expiry.
9. From the new protocol version on, an expired peer is removed alone. Older agents close the whole gate at the earliest expiry of a peer, as before.
10. The new messages are protocol 1.3.
11. After a restore of the database all open login codes are void. Requests that wait for approval stay.

**Alternatives considered**: A state `pending` in the table `nodes`: every query would have to exclude it, a forgotten one would give access, and SQLite needs a rebuild of the table. Pre-auth keys that skip the approval: a leaked key would then bypass the setting. Owner and tag at the same time: a tagged server would stay reachable for the devices of the person who set it up. A new node after expiry: it loses its addresses and with them the rules that name them.

**Consequences**:

- Lists of nodes in the state `pending` come from another table and have their own order.
- An administrator who tags a personal device takes it away from its user.
- A user can still be talked into confirming the device of an attacker. The fingerprint and the warning reduce this and do not prevent it.
- P3-08 takes several rounds: owners, tags and expiry in the controller; join requests and approval; key change and login again in the agent.

## ADR-206 — Login again, approval and codes: rules that ADR-205 left open

| Field | Value |
|---|---|
| Date | 2026-12-28 |
| Status | Accepted |
| Task | P3-08 (completes ADR-205) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner did not review it before it was recorded and can reopen it. |

**Context**: The revision of the P3-08 specification found points that ADR-205 does not settle. Two of them would give access to the wrong person: who may confirm a new login of a node that belongs to someone else, and what becomes of a disabled node whose key ends.

**Decision**:

1. Time never changes a disabled node. Only an active node becomes `expired` by itself. An administrator can expire a disabled node, and allows a new login with that.
2. A new login belongs to the existing node with the same machine key. It is the only request that may use the machine key of a node. The machine key of a removed node stays blocked until its record is deleted (ADR-142).
3. The owner of the node, or an `owner` or `network-admin`, may confirm its new login. For everyone else the code does not exist. A node without an owner needs an administrator. A new login changes neither the owner nor the tags.
4. A pre-auth key renews a node only if both carry the same tags.
5. A new login needs no second approval, because the approval was for the device.
6. A request with a single-use key uses the key up, also when the request is rejected or runs out. A retry with the same operation ID finds the request.
7. A code has 8 characters from an alphabet of 32 and is valid for 10 minutes. A request that waits for approval ends after 24 hours. An account may look up 5 codes in a minute. A count of wrong attempts for each code is not possible, because a wrong code names no request. All values are initial values.
8. A code works only for accounts with a role in the network of the request. A request ends when the account that confirmed it is deleted. Approval fails if that account is no longer active or has no role in the network.
9. A global `owner` who confirms a login owns the node. `user:` still matches only with a role in that network (ADR-197).
10. A restored request that waits for approval can still be approved, because an administrator looks at it.

**Alternatives considered**: Let time expire disabled nodes: a stolen device could log in again with a pre-auth key after an administrator had disabled it. Let any member confirm a new login: a member could take over a node with its address. Give the single-use key back after a rejection: a rejected device could try again.

**Consequences**:

- A disabled node whose key ended can only be removed or expired by an administrator, not enabled.
- An administrator cannot renew a tagged node with an untagged key.

## ADR-207 — A waiting device asks again every 20 seconds

| Field | Value |
|---|---|
| Date | 2026-12-28 |
| Status | Accepted |
| Task | P3-08 (completes ADR-206) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner did not review it before it was recorded and can reopen it. |

**Context**: The first run of `test/lab/join.sh` showed that a device could be approved and then not connect. A waiting device asked again every 5 seconds. ADR-040 keeps each attempt for 60 seconds and allows four for each machine key, so the controller refused the fifth request with `ResourceExhausted`, and also the first `AUTHENTICATE` after the approval.

**Decision**: A device that waits for a login or an approval asks again every 20 seconds (initial value). That uses three of the four attempts and leaves one for `AUTHENTICATE`. The limits of ADR-040 do not change.

**Alternatives considered**: Allow more attempts for each machine key: this also raises the load on the limits for each source and for the whole controller, and weakens a bound against abuse. Forget a used attempt at once: ADR-040 keeps it to refuse replays. Hold the stream open while the device waits: waiting devices would then occupy streams (AB-05).

**Consequences**:

- After an approval a device connects within about 20 seconds, not 5.
- A device that is started again several times within a minute can still meet the limit. It then waits and tries again.
- A test ties the two values together, so a later change of one of them fails without the other.

## ADR-208 — Key change and login again without a new node

| Field | Value |
|---|---|
| Date | 2026-12-28 |
| Status | Accepted |
| Task | P3-08 (completes ADR-205 and ADR-206; replaces the planned messages in section 9.3 of the P3-08 specification) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner did not review it before it was recorded and can reopen it. |

**Context**: A node needs two operations that keep its ID, addresses, tags and owner: replace its keys while they are valid, and log in again when they expire. The specification planned a `ReauthRequest` message, an operation ID for the key change, and a second state file. Round 88 already lets a known machine enroll again on protocol 1.3 and renews its node. The agent must survive a stop between the answer of the controller and the write of its new keys.

**Decision**:

1. Login again has no message of its own. The device sends `EnrollRequest` on the `ENROLL` path with new node and disco keys, by pre-auth key or by login code. The rules of ADR-206 points 4 and 5 apply.
2. `RotateNodeKeyRequest` (protocol 1.3) takes the place of the netmap subscription on an authenticated stream. The controller answers and ends the stream, because every later map of that session would name the old key. The agent then connects with the new key.
3. The node key and the disco key always change together. The machine key never changes.
4. A key change keeps the expiry. An expired, disabled or removed node cannot change its key. Only a login again gives a new expiry (AB-13).
5. The request has no operation ID. The same two keys sent again get the same answer and make no second change.
6. The agent writes the new keys to `keys.next` before it sends them, and moves them into use through `keys.commit`. It keeps staged keys while the controller could still accept them, and discards them only when a login again is refused for good.
7. A current network map that names the staged key also moves it into use. This covers a lost answer and an approval that comes after the command ended. A map that names any other key changes nothing.
8. The agent rebuilds its runtime under the same process lock after a key change. The tunnel is interrupted for a moment. The protected record takes the new node key only, and keeps its revision floor, so an old map stays refused.
9. Keys change only by command: `zedhub up --rotate-key`, or `zedhub up --reauth` with a pre-auth key or `--login`. There is no automatic key change in this phase.
10. The operation ID of a login again is derived from the staged node key, so a repeated command continues the same request and needs no extra file.
11. A removed node cannot log in again. It uses `zedhubd --reset-identity` (ADR-162) and enrolls as a new node.

**Alternatives considered**: A `ReauthRequest` message: a second path to the same transaction, with its own checks to keep equal. Changing the key inside a running session: every component that holds the old key would need an update in one step, and a partial update could leave the packet gate open for the wrong key. Automatic key change at an interval: it interrupts the tunnel without a request from the operator, and needs a measured cadence first.

**Consequences**:

- A key change needs a controller and agent on protocol 1.3. An older controller is reported as unsupported.
- Peers learn the new keys from their next map. Traffic to the node stops until then.
- An operator who wants regular key changes must schedule the command.
- An expired node keeps asking for its session and can use all four attempts that ADR-040 allows a machine in 60 seconds. The two commands therefore wait up to 80 seconds (initial value) while the controller answers that it is busy. The limits of ADR-040 do not change.

## ADR-209 — Internal DNS: domain, distribution, resolver and host integration

| Field | Value |
|---|---|
| Date | 2026-12-28 |
| Status | Accepted |
| Task | P3-09 (closes PG-17 and the DNS part of SG-06 for Linux; closes `OD-P3-09-1` to `OD-P3-09-10`) |
| Decision maker | Product owner for point 1 (2026-12-28). Coordinator for points 2 to 13, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner can reopen them. |

**Context**: ADR-014 named `zh.internal` and ADR-134 named `zedhub.internal`. ADR-134 left the wire format, the listener, the cache, the upstream transport and the change of the host resolver open.

**Decision**:

1. The base domain is `zedhub.internal` (initial value). This replaces `zh.internal` of ADR-014. It is one setting for the installation, and only an `owner` changes it.
2. DNS is off for every network until an administrator turns it on. A controller update must not change the resolver of every host.
3. The resolver listens on loopback only, `127.0.0.55:53` for UDP and TCP (initial value, configurable to another loopback address). It never listens on the overlay address, which ADR-134 also allowed.
4. Protocol 1.4 carries `DnsConfig` and the names of the node and its peers. They are part of the envelope digest (domain v6) and not of the authorization digest. A name gives no access: the packet filter and `AllowedIPs` decide as before.
5. A name that is not a DNS label (lower-case letters, digits and hyphens, 63 bytes) gets no DNS name. Nothing rewrites it, because two names could become equal. The rules for node and network names do not change. DNS cannot be turned on for a network whose own name is not a label.
6. A hidden, expired, removed or foreign name and a name that does not exist get the same `NXDOMAIN`. Queries under the base domain and in the reverse zones of the overlay never leave the host.
7. Split routes: at most 32 for a network, 1 to 4 numeric servers each, the longest suffix wins. If the servers of a route fail, the answer is `SERVFAIL`. The query never goes to the previous resolver instead. A route may not cover the base domain or a reverse zone.
8. The upstream transport is plain DNS over UDP and TCP. The documents say that this traffic is not encrypted outside the overlay.
9. The existing permissions `network:read` and `network:update` cover the DNS settings of a network. The settings and all routes are one document with one `ETag`, so there is no route for a single split route.
10. The parser is `golang.org/x/net/dns/dnsmessage`, with our limits before it. The module is already in the build, and a parser of our own would be new code to defend.
11. On Linux the agent supports `systemd-resolved` through `resolvectl` with fixed arguments, and a regular `/etc/resolv.conf`. Other setups, such as the `resolvconf` tool, report `unavailable` and stay untouched. The overlay keeps running.
12. The agent uses `resolvectl` only in the network namespace of process 1, because an interface number from another namespace could name a wrong interface of the host. In another network namespace it changes `/etc/resolv.conf` only if that is not the file of the host. The mount namespace says nothing: the service unit has its own, and `ip netns exec` gives one that still shows the file of the host. The agent compares `/proc/1/net/dev` and not `/proc/1/ns/net`, which the service may not read without `CAP_SYS_PTRACE`. (Corrected on the same day. The first text compared both namespaces and would have refused every host that runs our service unit.)
13. No search domain is set. `zedhub ping` accepts a peer name and looks it up only in the installed view.

**Alternatives considered**: DNS on by default: it changes hosts that nobody asked to change. Names in the authorization digest: a version change would then look like a changed policy (PG-51). A stricter rule for all names: it would refuse names that exist. The D-Bus interface of `systemd-resolved`: a new dependency for two calls. A search domain: a mistyped short name could reach another domain.

**Consequences**:

- An agent on 1.3 or older gets no names and works as before.
- With `systemd-resolved` only queries for the base domain, the split routes and the reverse zones reach the agent. With a plain `/etc/resolv.conf` every query passes through it.
- The service unit gets `CAP_NET_BIND_SERVICE`. It does not get write access to `/etc`: an operator of a host with a plain `/etc/resolv.conf` adds a drop-in with `ReadWritePaths=/etc`, or DNS is `unavailable` there.
- If another program replaces the managed `/etc/resolv.conf`, such as a DHCP client, the agent leaves the new file alone and reports `unavailable` until DNS starts again.
- FR-34, C-19 and AC-17 in `docs/PLAN/` still name `zh.internal`. They are design intent (hard rule 15) and get a separate change.

## ADR-210 — Audit API: query, export, visibility and retention

| Field | Value |
|---|---|
| Date | 2026-12-28 |
| Status | Accepted |
| Task | P3-10 (closes `OD-P3-10-1` to `OD-P3-10-7`) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner can reopen every point. |

**Context**: Every administrative change writes an audit event since Phase 1, but only the database file could show them. The draft specification of P3-10 left seven choices open.

**Decision**:

1. `GET /audit-events` serves pages of JSON. With `format=ndjson` it serves one export as a download, one event on each line. There is no CSV: spreadsheet programs run formulas in it, and the metadata does not fit into columns.
2. An export ends after 50,000 events or 8 seconds (initial values). Its last line is `{"end":true,"truncated":…}`, with a cursor when more events are left. A file without that line is not complete. The line is in the body because a browser cannot read HTTP trailers. Two exports run at once, one for each user, and an export costs as much as 20 reads.
3. The newest event comes first, and `order=asc` turns that around. The position is the pair of time and event ID, so events of the same second are neither skipped nor repeated.
4. Metadata is shown through a list of keys for each action. A stored key that is not on the list stays hidden. An action that is not in the catalog cannot be written at all. The name in `node.rename` is on the list, because the name of a node is no secret from someone who may read the events of its network.
5. An administrator or auditor sees the events of the live networks where they hold that role. Only an owner sees global events and the events of a deleted network; everyone else gets the answer of an unknown network. Every page reads the roles again, so a role that is lost ends a listing or an export.
6. Audit events stay for 365 days (initial value, Q-10). The controller removes older ones every hour, in batches, and each batch writes `audit.prune` with the number of events and the limit in the same transaction. A run that finds nothing writes nothing.
7. The filters are network, scope, actor, action, target type, target ID and time. All compare exactly.
8. When an account is deleted, each role that it loses writes a `role.revoke` in the network of that role, so the administrators of that network can see it.
9. No new index. The slowest query, a filter without a match over 100,000 events, took 116 ms on the development laptop (one machine, no target). A normal page took less than 1 ms.

**Alternatives considered**: HTTP trailers for the end of an export: `curl` and browsers hide them. A cursor that fails when any role changes: the check on every page already gives the right answer, and an unrelated new role would break a listing. A longest time range for a query: the row, time and rate limits already bound the work. Indexes for actor, action and target: each write would pay for queries that are fast enough today.

**Consequences**:

- An export of more than 50,000 events needs several requests with the cursor of the last line. A restart of the controller ends open cursors.
- Reading the audit log writes no audit event. The operational log has `audit_events_export` with its outcome.
- An installation with millions of events may need the indexes later. The benchmark `BenchmarkQueryAuditEvents` is there to measure it.
- The retention follows the clock of the controller. A clock that is a year ahead deletes events too early, as it would for every other retention.
- A person who can write to the database file can still change events. The log is not tamper-evident.

## ADR-211 — The policy routes name nodes without a port filter

| Field | Value |
|---|---|
| Date | 2026-12-28 |
| Status | Accepted |
| Task | P3-10 (closes PG-55) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner can reopen it. |

**Context**: An agent on protocol 1.1 or older cannot enforce ports. If one of its own rules is for TCP or UDP, it gets no peer at all (ADR-202), also not for ping. Nothing told the administrator why (PG-55).

**Decision**: Reading, publishing and validating a policy returns `nodesWithoutPortFilter` with the number and the IDs of the active nodes that get no peer for this reason: their last session was older than 1.2 and their own rules need the filter. An older node whose rules are only for ping keeps its peers and is not on the list. It is a notice. It does not refuse the policy, and it does not change what a node gets.

**Alternatives considered**: Refusing the policy: one old node would block a change for the whole network. Allowing all ports for old nodes: that would be wider access than the policy says (hard rule 4).

**Consequences**: The console can show the notice in Phase 4. A node leaves the list with its first connection on protocol 1.2 or later. A node that never connected is on the list too, because its version is not known yet (ADR-203).

## ADR-212 — Phase 3 exit accepted; Phase 4 starts

| Field | Value |
|---|---|
| Date | 2026-12-28 |
| Status | Accepted |
| Task | P3-10 |
| Decision maker | Product owner |

**Context**: The [evidence map](records/2026-12-28-phase-3-exit-evidence.md) holds 72 requirements of AC-13 to AC-18: 53 covered, 18 partly covered, and one without evidence, which is OIDC. The owner saw these numbers and the main gaps before the decision.

**Decision**: The Phase 3 exit is accepted. The cards P3-01, P3-02 and P3-04 to P3-10 are DONE. The gaps go to PG-57 and are no Phase 3 exit condition any more. P3-03 (OIDC) stays optional and TODO (Q-05). Phase 4 is the active phase.

**Alternatives considered**: Close the partly covered requirements first.

**Consequences**: The acceptance covers Linux agents and the controller in tests and in the lab on one VM. It is no release or production acceptance.

## ADR-213 — API tokens: form, limits, scopes and lifecycle

| Field | Value |
|---|---|
| Date | 2026-12-28 |
| Status | Accepted |
| Task | P4-01 (closes the API token part of SG-07 and SG-15, and the token limit of PG-25) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner can reopen it. |

**Context**: Scripts need the management API without a browser. ADR-026 says that a token never has more rights than its maker, at creation and on every request. Form, scope names, lifetime, limits and revocation were open (SG-15). A stolen token must not give its holder a way to stay (AB-16).

**Decision** (all numbers are initial values):

1. **Form.** A token is `zhat_` and 43 base64url characters that hold 256 random bits. The controller stores only a SHA-256 hash of a fixed label and the token. The answer to the creation shows the token once.
2. **Scopes.** A scope is a permission name of the RBAC table, for example `node:read`. A token names each scope; there is no wildcard. `token:manage`, `user:manage` and `role:grant` are never given to a token.
3. **Network limit.** A token can be limited to one network. It then cannot have `network:create`, `relay:read`, `relay:manage` or `system:read`, because these belong to no network.
4. **Rights.** The maker must hold every scope at creation. The token can use only the role bindings that its user had at that time. A later role never widens it. A lost role leaves it at once. Every request checks the scope, the network limit and the remaining roles, also inside the database transaction.
5. **Lifetime.** 1 hour to 365 days, 90 days if nothing is given. Every token ends. A user has at most 20 tokens that have not ended.
6. **Creation.** Only in a browser session, with the password again and a code if a second factor is enabled. The routes for tokens, the own account, login and the code of a new device (`/enrollments`) do not accept a token.
7. **Revocation.** The user revokes own tokens, an `owner` revokes any. All tokens of a user end in the same transaction as a password change or reset, a second-factor change or reset, disabling or deleting the account, or an administrator ending its sessions. Deleting a network ends the tokens limited to it. A role change ends sessions but not tokens, because of point 4.
8. **Use.** `Authorization: Bearer`. No `Origin` or CSRF check, because a browser never adds this header by itself. A request with both the session cookie and this header is refused with `400`. An ended, unknown or malformed token gets the same `401`.
9. **Load.** 600 requests a minute for each token, reads and changes together. Tokens use at most 24 of the 32 parallel places, so that scripts cannot lock out browsers.
10. **Traces.** Audit events of a token request hold `apiTokenId`; the actor stays the user. The time of the last use is written at most once an hour. An ended token stays for 30 days and is then deleted.

**Alternatives considered**:

- Tokens without an end: a forgotten one would work for years.
- Comparing the time of a role binding with the time of the token: two changes in one second are ambiguous. The stored list of bindings is exact.
- Ending tokens on every role change: a harmless new role would break running scripts.
- Tokens that can make tokens: a thief could replace a revoked token with one nobody knows.
- Service accounts without a person: more than the task needs. A separate user account does the same.

**Consequences**:

- A role that is removed and granted again does not come back to an old token. A new token is needed.
- Changing the own password breaks the scripts of that person. This is intended: a password change is the usual answer to a theft.
- A new permission in a later version is not in any old token.
- Restoring a backup must revoke all tokens (P5-03, ADR-161). The database already accepts that reason.
- Migration 17 adds two tables. An older controller refuses the new database.

## ADR-214 — Subnet routes: approval, conflicts, policy and packet filter

| Field | Value |
|---|---|
| Date | 2026-12-28 |
| Status | Accepted |
| Task | P4-04 (closes the subnet route part of PG-16; adds to ADR-202, ADR-203 and ADR-204) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner can reopen it. |

**Context**: A subnet router lets devices of a network reach a LAN behind one node. The documents require approval by an administrator, an ACL rule and enforcement on the router (AB-18, hard rules 4 to 6). They leave open what happens with conflicts, changes, old agents, return traffic and ICMP errors (PG-16). The [specification](specs/P4-04-approved-subnet-routes.md) lists 16 open decisions with alternatives, `OD-P4-04-1` to `OD-P4-04-16`.

**Decision** (numbers are initial values):

1. **One router for each address (OD-1).** Approving a prefix that equals or overlaps an approved prefix of another node is refused with `409`. There is no failover.
2. **Local network first (OD-2).** A client that is itself in a LAN overlapping the route does not install that route. It keeps its LAN and reports the conflict in `zedhub status`. The WireGuard `AllowedIPs` stay complete, so only the kernel route is missing. Installed routes have the metric 32000 (initial value), so every other route of the host to the same prefix wins, also before the agent notices a new network.
3. **No address translation (OD-3).** The router forwards with the overlay address as the source. The LAN needs a route back to the overlay prefix through the router. Translation can follow with its own ADR.
4. **Forwarding is set by the operator (OD-4).** The agent reads the kernel setting and reports when it is off. It never changes it.
5. **An approval is for one node and one exact prefix (OD-5, OD-10).** Any change needs a new approval, also a narrower prefix or one that comes back after it was withdrawn. `disabled` and `expired` keep the approval without effect; `removed` ends it.
6. **Policy (OD-6).** `cidr:` and `ip:` can select approved routes. Approval alone permits no packet, and a rule alone creates no route. The echo grants from before the first policy never cover routes.
7. **Direction (OD-7).** Devices of the network open connections to the LAN, and replies come back. The LAN cannot open connections into the network. The client keeps the state of its connections as in ADR-204. The router checks the permission on every packet and keeps no state, so a TCP packet that opens a connection from the LAN is dropped, but a UDP packet from a permitted port or an echo reply reaches the client, and the client drops it. No ICMP error passes the tunnel, so ADR-204 point 7 stays: when a packet from the LAN is too big for the tunnel, the kernel of the router answers into the LAN itself. A packet from the LAN without "do not fragment" that is larger than the tunnel MTU is lost, because the client drops fragments.
8. **Older agents (OD-8).** An agent below protocol 1.5 gets its view without routes and without the rules for them. All its other rules stay. The API names these nodes in `nodesWithoutSubnetRoutes`.
9. **Limits (OD-9).** 16 advertised prefixes for a node, 64 approved for a network, 18 `AllowedIPs` for a peer, 256 route rules and 2,048 compiled filter entries for each direction. A policy that needs more is refused.
10. **Allowed prefixes (OD-11).** Any canonical unicast prefix, except default routes, and prefixes that overlap the overlay, loopback, link-local, multicast, unspecified, IPv4-in-IPv6 or broadcast addresses.
11. **API (OD-12).** A route has a UUID. `approve` and `revoke` are actions with `Idempotency-Key`. `revoke` also rejects a route that was never approved.
12. **Order of removal (OD-13).** Close the gate, replace the filter sets, narrow `AllowedIPs`, delete the kernel route, verify, open the gate.
13. **Protocol (OD-14, OD-15).** Minor 1.5. The agent sends its complete list; the stored list stays when the stream ends. `PeerView.routes` is a field of its own, so that `allowed_ips` keeps its strict check. New digest domains are used only when a view holds routes. An advertisement that nobody approved changes no revision.
14. **Kernel routes (OD-16).** They stay in the main table with the protocol number 99.

**Alternatives considered**: The specification lists them for each decision. The draft recommended an empty view for older agents, as ADR-202 does for ports. There the reason is that an old agent would allow more than the policy says. Leaving out a route only takes access away, so the empty view would cut off old agents without a gain.

**Consequences**:

- Without a route back in the LAN, a subnet route does not work. The documentation must say this first.
- A packet from the tunnel never goes back into it, and the addresses of the router itself are not reachable through its route. Both use overlay addresses instead.
- A route that covers the address of the controller or of a relay can send the traffic of the agent into its own tunnel (PG-58).
- A second router for the same LAN needs the first approval to be revoked. There is a gap in between.
- An upgrade of an agent to 1.5 moves the policy revision once if the network has approved routes (as ADR-203).
- The filter table changes. An agent refuses a table that a killed older version left behind (as ADR-204).

## ADR-215 — Console foundation: routes, session handling, build and delivery

| Field | Value |
|---|---|
| Date | 2026-12-28 |
| Status | Accepted |
| Task | P4-02 (adds to ADR-018, ADR-195, ADR-196 and ADR-206) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner can reopen it. |

**Context**: ADR-018 settles SvelteKit, TypeScript and static files inside the controller binary. The [specification](specs/P4-02-console-foundation.md) lists what was still open.

**Decision** (numbers are initial values):

1. **Auditors.** A person whose only role in a network is `network-auditor` cannot confirm a device there. The role table says that an auditor changes nothing, but the controller accepted any role. The controller enforces this, not the page.
2. **Reset of the second factor.** Who must enroll again stays as built: accounts whose role needs a second factor. The text of ADR-195 point 7, which names every account, is corrected by this point.
3. **Pages.** `/`, `/login` and `/device`. Secrets, codes and the steps of a login never appear in the address or the history.
4. **Idle.** The page hides its content after 29 minutes without use and asks the controller before it shows anything again. It never polls, because that would extend the session.
5. **Tabs.** A tab tells the others only that something changed. Each asks the controller itself.
6. **Second factor.** The key is shown as text, with no QR code at first. Recovery codes need an explicit confirmation that they were saved.
7. **Device.** The full fingerprint is shown. The person confirms the match, then confirms the device in a second step.
8. **Language.** Indonesian and English after the browser setting, English otherwise. The choice is not stored.
9. **Build.** The generated files are not committed. A placeholder is, so that Go builds without Node. A release build fails when it finds the placeholder or files that do not belong together.
10. **Delivery.** Files with a hash in the name are cached for a year, everything else is not stored. The content security policy allows only own files and the one start script by its hash. Unknown paths below `/api` and the asset folder give `404`, not the page. A broken console never stops the control service.
11. **Checks.** Unit and browser tests run on a developer machine with `make console-check`. The lab VM has no Node.
12. **Lost answers.** If the answer to a change is lost, the page says that the result is unknown. It never repeats the change by itself.

**Alternatives considered**: The specification lists them for each point.

**Consequences**:

- An auditor who wants to use a device needs the `member` role too.
- Someone who reads a page for 29 minutes without touching it must wait for one check.
- Building a release needs Node. Working on the Go code does not.

## ADR-216 — Exit nodes: offer, choice, fail-closed routing and DNS

| Field | Value |
|---|---|
| Date | 2026-12-28 |
| Status | Accepted |
| Task | P4-05 (adds to ADR-010, ADR-057, ADR-204, ADR-209 and ADR-214; decides the rest of PG-16 and PG-58) |
| Decision maker | Coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner can reopen it. |

**Context**: Hard rule 6 and AB-19 ask for an approval, a policy rule and a choice on the client before a device sends its internet traffic through another. The [specification](specs/P4-05-approved-exit-nodes.md) compares the options.

**Decision** (numbers are initial values):

1. **Offer and approval.** A Linux agent offers itself with `advertiseExit` in `agent.json`, apart from subnet routes. An administrator approves each address family. A network can have several approved exits, at most 16. They are stored in their own table and managed under `/networks/{net}/exits`.
2. **Policy.** A new selector `exit:<node-id>` in policy version 2 allows the internet through one exit, by protocol and port. It is a destination only, also in policy tests, and never matches devices or subnet routes. The exit itself refuses private addresses (point 9). Version 1 stays valid. The netmap carries the rules in the form of the other rules, apart from them, so a default route never appears among the routes of a peer.
3. **Choice.** `zedhub exit set <node>` selects one exit on the client. The choice is stored on the client and never reaches the controller. Nothing selects or changes an exit by itself.
4. **Separation of the own traffic.** The sockets of the agent carry a mark, and policy routing sends them past the tunnel. Overlay and subnet routes move from the main table to an own table below that rule. This also closes PG-58.
5. **Fail closed.** While an exit is selected, a last route that drops everything backs the default route. It stays when the exit is gone, when the agent stops or crashes, and after `zedhub down`. Only `zedhub exit clear`, or `zedhubd --clear-exit` with a stopped agent, ends it. `zedhub down` says so. After a revocation the user must select the exit again; after an outage traffic resumes by itself.
6. **Families.** A family that the exit does not offer, or that the policy does not allow, is blocked and shown in the status.
7. **LAN.** The local network is blocked too, unless the user chooses `--allow-lan`. This opens only directly attached networks.
8. **DNS.** Queries go through the exit or fail. If the resolver of the host is not a public address, `zedhub exit set` needs `--dns` with a public resolver. The names of the controller, the relays and the proxy are resolved outside the tunnel by the agent itself, and only those.
9. **Exit side.** The exit translates addresses in an own nftables table, only for the clients that the policy allows. Before that it drops everything to private, link-local, metadata, multicast and overlay addresses and to its own networks. The operator turns on IP forwarding.
10. **Local control.** The operator group may use `exit set` and `exit clear`, as it may use `down`.
11. **Older agents** keep everything else and see no exits. The policy routes list them.

**Alternatives considered**: Host routes for the addresses of the controller and relays instead of a mark: they fail when an address changes. Direct traffic after `zedhub down`: easier for the user, but a silent change to unprotected traffic. `cidr:0.0.0.0/0` as the selector: it looks like it covers private networks.

**Consequences**:

- The exit sees all traffic that the application does not encrypt. The documentation and the command must say so.
- Between the boot and the start of the agent, traffic is not blocked. An early unit can close this later.
- Someone who works on a remote host over its public address can lock themselves out with `exit set`.
- A host with strict reverse path filtering needs a sysctl that the agent does not set.
- Linux only. Windows and macOS follow with P4-06 and P4-07.

## ADR-217 — Console administration

| Field | Value |
|---|---|
| Date | 2026-12-29 |
| Status | Accepted |
| Task | P4-03 (adds to ADR-078, ADR-087 and ADR-215; closes PG-26) |
| Decision maker | Point 1: product owner. The rest: coordinator, by delegation of the product owner on 2026-12-27 (as ADR-194). The owner can reopen it. |

**Context**: P4-03 brings every management capability into the console. The documents set the safety rules but not the interaction. The [specification](specs/P4-03-console-administration.md) has the full matrix.

**Decision**:

1. **Design.** The owner approved the [console design](../console/DESIGN.md) of P4-02 as the basis for all pages.
2. **Confirmation.** Every change opens a step on the same page that names the target and the effect. There are no dialogs, and nobody has to type a name.
3. **Results.** A page reports a success only after the controller confirmed it. After a lost answer it says that the result is unknown and loads the state again. A repeated creation uses the same idempotency key.
4. **Rights.** The console holds a copy of the RBAC table to leave out controls and requests that would be refused. A test compares it with the Go source. The controller still decides.
5. **Passwords for others.** The console makes the first password and every reset password, and shows it once. An administrator cannot choose one.
6. **Policy.** The editor is a text field with the JSON document. Every publication is checked first and names the version that the person started from. The text of the person survives a conflict.
7. **No polling.** Lists load on request. Polling would keep sessions alive (ADR-215).
8. **Deleting a network.** A network that no device ever joined can be deleted together with its pre-auth keys and outbox rows. Roles in it must be revoked first. ADR-078 still protects every network with node history.
9. **Online state.** The API does not say whether a device is connected, so the console does not show it (PG-60).

**Alternatives considered**: Modal dialogs: they need focus traps and cover what the person has to compare. A graphical policy editor: large, and it would need its own rules for documents that it cannot show. For point 8, waiting for the outbox to be pruned: nothing prunes it today (PG-61), and no agent of such a network exists that could read it.

**Consequences**:

- Editing a policy needs knowledge of its format. The page lists the IDs and marks the line of an error.
- A change by somebody else shows only after loading again.
- A new API route, right, token scope or audit action breaks a console test until the console knows it.

## ADR-218 — Windows agent: filter in the process, protected files, named pipe

| Field | Value |
|---|---|
| Date | 2026-12-29 |
| Status | Accepted |
| Task | P4-06 (SG-06, SG-10, PG-15, PG-30) |
| Decision maker | Orchestrator, by delegation of the product owner; the owner can reopen every point |

**Context**: ADR-016 and ADR-133 require a Windows agent with Wintun. The storage of keys (SG-10), the local transport and the restoration of the host (SG-06), and the receiving filter on a system without nftables were open.

**Decision**:

1. **Filter.** The agent filters in its own process, between Wintun and wireguard-go, with the rules, limits and lifetimes of the nftables table (ADR-055, ADR-204). It drops everything until a verified policy opens the gate, and it does not forward packets.
2. **Files.** Keys and state are files in `%ProgramData%\Zedhub\agent` that only SYSTEM and Administrators can open, with inheritance off. The agent checks owner, access list, type and links on the open handle and fails closed. It does not use DPAPI.
3. **Local control.** A named pipe under `\\.\pipe\ProtectedPrefix\Administrators\` admits SYSTEM, elevated administrators and the configured operator group, and rejects remote clients. The client checks the owner of the pipe. An operator can use the pipe but cannot serve it.
4. **Service.** `zedhubd` runs as a service under LocalSystem and installs or removes itself on an explicit command.
5. **Driver.** `wintun.dll` is loaded only from the folder of the program and only if its SHA-256 is the one built into the program. The repository does not contain it.
6. **DNS.** One rule in the Name Resolution Policy Table sends the internal and split zones to `127.0.0.55:53`. No adapter's DNS server changes.
7. **Limits.** A Windows agent uses approved subnet routes, but it offers no routes or exits and does not use an exit (PG-62). The tested versions are Windows 10 22H2 and Windows 11 on amd64.

**Alternatives considered**: Windows Filtering Platform for the policy (enforced outside the process, but it needs a second translation of every rule and leaves persistent objects); Windows Defender Firewall rules (other software changes them); DPAPI with the machine key (every administrator can use it, so it adds nothing to the access list); a loopback TCP port for local control (reachable by every local user).

**Consequences**: The filter ends with the process, and so does the adapter, so no open path is left behind. The Windows firewall still applies on top. The agent cannot be called working before the platform runs of the specification pass on a Windows test machine.

## ADR-219 — Windows agent: sockets outside the tunnel, driver release, no control pipe for WireGuard

| Field | Value |
|---|---|
| Date | 2026-12-29 |
| Status | Accepted |
| Task | P4-06 |
| Decision maker | Orchestrator, by delegation of the product owner; the owner can reopen every point |

**Context**: On Linux a socket mark keeps the agent's own connections out of the tunnel (ADR-216), also when an approved subnet route covers the address of the controller or a relay. Windows routes know no mark. WireGuard on Windows usually offers a named pipe for its configuration, and the release of Wintun was not chosen yet.

**Decision**:

1. **Connections of the agent.** While the adapter exists, the agent ties each new socket for the controller, proxy, relays, name lookups, reachability checks and port mappings to one interface: the one that Windows would use for that address if the tunnel did not exist. Without such an interface the connection fails.
2. **WireGuard port.** The packet filter drops UDP packets that come from the agent's own port and would enter the tunnel. The WireGuard socket itself is not tied to an interface, because a peer may be reachable through any network of the computer. If an approved subnet route covers the address of a peer, the direct path to it does not come up and traffic stays on the relay.
3. **Driver.** The agent accepts Wintun 0.14.1 only, by the SHA-256 of the signed files for amd64 and arm64. It keeps the file open while it loads it, so that nobody can exchange it after the check.
4. **Configuration.** WireGuard is configured inside the process. The agent opens no configuration pipe.
5. **Own adapter.** An adapter that already has the configured name belongs to another program, and the agent refuses to start its own.

**Alternatives considered**: a host route to each controller and relay outside the tunnel (it changes the routes of the computer and stays behind after a crash); tying the WireGuard socket to the interface of the default route (peers on a second network could no longer be reached directly); refusing subnet routes that cover such an address (the owner of a route cannot know the addresses of every node's network).

**Consequences**: A new Wintun release needs a change of the program. After the process ends, only the DNS rule of ADR-218 and the installed Wintun driver stay in Windows. The driver stays also after an uninstall, because other programs may use it.

## ADR-220 — Windows service: installation, recovery, messages and removal

| Field | Value |
|---|---|
| Date | 2026-12-30 |
| Status | Accepted |
| Task | P4-06 |
| Decision maker | Orchestrator, by delegation of the product owner; the owner can reopen every point |

**Context**: ADR-218 says that `zedhubd` installs and removes itself as a service under LocalSystem. It leaves open which program may become a service, what happens after a failure, where the messages go, and what a removal leaves behind.

**Decision**:

1. **Safe program only.** `--install-service` refuses if anybody except SYSTEM, Administrators or the Windows installer can change the program, its folder or a folder above it. It also refuses without the expected `wintun.dll` and without a configuration that loads. Otherwise a normal user could run code as SYSTEM.
2. **Command line.** The configuration path is part of the installed command line. The service ignores arguments of a start request.
3. **Start and recovery.** The service starts with Windows. After a failure, which includes a stop with an error, Windows starts it again after 2 s, 10 s and then every 60 s (initial values).
4. **Messages.** The agent writes its fixed event lines to the event log "Application" under the source `zedhubd`. Every local user may read that log, and the lines hold no secret, name or address (AB-21). A failing event log does not stop the agent.
5. **Removal.** `--uninstall-service` stops the service, waits, removes it and then its DNS rule. If the service does not stop, nothing is removed. The configuration, the state with the identity, and the Wintun driver stay.
6. **Selected exit.** `--clear-exit` and `zedhub exit` answer on Windows that they are not supported (PG-62).
7. **Driver file.** `make wintun` downloads and checks the driver for a release. `make build-all` stays without network access.

**Alternatives considered**: a separate installer program (a second program with administrator rights to maintain; the package follows in P4-09); copying the program to a safe folder during installation (it hides where the program is and makes updates unclear); a log file (it needs rotation and an access list of its own); removing the identity with the service (a repair would then need a new enrollment).

**Consequences**: The agent starts on Windows from this change on. It has never run with a real adapter or as an installed service, so it is not ready for use before W-01 to W-08 pass.


## ADR-221 — Metrics on loopback, agent metrics through the local API, connection state in the API

| Field | Value |
|---|---|
| Date | 2026-12-30 |
| Status | Accepted |
| Task | P4-08 (PG-27, PG-28, PG-60) |
| Decision maker | Orchestrator, by delegation of the product owner; the owner can reopen every point |

**Context**: ADR-124 fixes the text format, the bounded labels and an internal listener. It leaves open the address and protection of the listener, the way out of the agent, and the limits. PG-60 asks what the management API says about connected devices and relays.

**Decision**:

1. **Listener.** The controller (`--metrics-listen`) and the relay (`metricsListen`) serve `GET /metrics` on a loopback address only, off by default and without a login. Any other address stops the start. A collector on another host needs something of the operator in between, such as a local Prometheus or an authenticated proxy.
2. **Agent.** `zedhub metrics` returns the text through the existing local control API, with the same access as `zedhub status`. The agent opens no listener. Members of the operator group may read it, because `status` already tells them more.
3. **Limits.** 512 series for each process, 4 connections, 5 s for a request, 8 KiB of headers (initial values). Labels are `outcome` and `reason` with constant values.
4. **Connection state.** Node objects get `connected` and `lastSeenAt`, relay objects `lastFetchedAt`, with the existing read permissions. The values live in the memory of the controller and are unknown after its restart.
5. **Alerts.** Zedhub ships rule examples for Prometheus and tests for them. Thresholds are initial values. There is no notifier (ADR-130).

**Alternatives considered**: a listener on private addresses with a token (one more secret to store and rotate, sent without TLS or with one more certificate); a metrics socket or file of the agent (a second protected path for the same data); the last contact in the database (a write for each reconnect of each device).

**Consequences**: Metrics never leave a host by themselves. An operator with several hosts needs a collector on each one. The time of the last contact is a help for diagnosis and no audit evidence.

## ADR-222 — Linux packages, images and service units

| Field | Value |
|---|---|
| Date | 2026-12-30 |
| Status | Accepted |
| Task | P4-09 (Linux part of PG-15) |
| Decision maker | Orchestrator, by delegation of the product owner; the owner can reopen every point |

**Context**: ADR-133 orders deb, rpm and a tarball for Linux first, and the card asks for controller and relay images with Compose. The tool, the package split, the user of the services and the behavior on removal were open. The controller and the relay refuse key files unless they run as root.

**Decision**:

1. **Tool.** `nfpm` builds deb and rpm. It is pinned and built from source like the other tools, needs no root, and runs on every development system.
2. **Split.** `zedhub` holds the agent and its command, `zedhub-controller` and `zedhub-relay` one program each. Programs are in `/usr/bin`.
3. **Services.** No package enables or starts a service. An upgrade restarts a service only if it runs. The controller and the relay run as root, but only with `CAP_NET_BIND_SERVICE` and with a read-only system.
4. **Removal.** Keys, databases and certificates always stay, also after a purge. The package names their folder.
5. **Images.** Controller and relay images hold the static program and license files only. There is no image of the agent.
6. **Signing.** Until SG-09 is closed, artifacts have checksums and test signatures only and are not called releases.

**Alternatives considered**: `dpkg-deb` and `rpmbuild` (two descriptions of the same content, and `rpmbuild` is missing on most systems); separate system accounts for the controller and the relay (better isolation, but the ownership checks of the key files would have to change first); deleting the state on purge (an operator would lose the network by one command).

**Consequences**: The order of the card changes: the Linux part starts before P4-06 and P4-07 are done, because it does not depend on them. Separate accounts remain a possible hardening step in Phase 5.

## ADR-223 — macOS agent

| Field | Value |
|---|---|
| Date | 2026-12-30 |
| Status | Accepted |
| Task | P4-07 (macOS parts of SG-06, SG-10, PG-30 and PG-62) |
| Decision maker | Orchestrator, by delegation of the product owner; the owner can reopen every point |

**Context**: ADR-016 and ADR-133 require a macOS agent with utun. No Mac is available yet, so the design uses what the repository, the Go standard library and the pinned modules prove, and marks the rest for a check on a Mac.

**Decision**:

1. **Tunnel and filter.** The agent uses the utun device of `wireguard-go` with a number from the kernel, and the filter in the process, as on Windows (ADR-218). It does not use `pf`.
2. **Host network.** Addresses and routes are set and read through system calls, not through `ifconfig` and `route`. The sockets of the agent are bound to the outgoing interface.
3. **Files and socket.** Key and state files follow the rules of Linux, with `F_FULLFSYNC`. The local socket checks the account of the caller with `LOCAL_PEERCRED`. The Keychain is not used.
4. **DNS.** One marked file for each zone in `/etc/resolver` points to the resolver on `127.0.0.1:5553` (initial value). The agent never changes the default resolver.
5. **Service.** A LaunchDaemon that `zedhubd` installs and removes on an explicit command.
6. **Limits.** No subnet routes, no exits and no use of an exit, as on Windows (PG-62).

**Alternatives considered**: a NetworkExtension (needs a paid developer account, an app and an approval by Apple); `pf` (a second translation of every rule, and rules that stay after a crash); an alias for `127.0.0.55` (one more change of the host to clean up); the Keychain (root can read it anyway).

**Consequences**: Four of five rounds can be written and cross-compiled without a Mac. The agent refuses to start on macOS until the fourth round, and it cannot be called working before the checks M-01 to M-10 pass.

## ADR-224 — Landing page

| Field | Value |
|---|---|
| Date | 2026-12-30 |
| Status | Accepted |
| Task | P4-11 |
| Decision maker | Product owner |

**Context**: The repository is public, but no page explains the project to a visitor. No phase plans one. A page is the first public statement of the project, so hard rule 19 applies to every sentence.

**Decision**:

1. **Time.** The page is built now. It goes public as the page of an unreleased project, after its checks passed and the owner approved copy, domain and host.
2. **Host.** A small static web server with a name of its own. It is neither the host name of the controller, where the console cookies live, nor the address of the relay, which needs TCP 443.
3. **Form.** Plain HTML and CSS in `site/`, without scripts, cookies, analytics or requests to other sites. The theme follows the system.
4. **Claims.** Every statement has an entry with evidence in `site/CLAIMS.md`. A change that makes one false updates the page too.
5. **Action.** The main button opens the source code until a release exists.
6. **Security contact.** The private vulnerability reporting of GitHub, described in `SECURITY.md`.
7. **Pictures.** The name as plain text, a social image from the diagram, and one real picture of the console with invented data.
8. **Languages.** English at `/`, Indonesian at `/id/`.

**Alternatives considered**: a page served by the controller (every operator would publish it, on the origin of the console); a second SvelteKit project (a build for one page); GitHub Pages (from general knowledge, no control of the response headers); waiting for the first release (the repository is public already).

**Consequences**: The status list on the page needs upkeep with each phase. SvelteKit stays the choice for the console (ADR-018). A form, analytics or a download section needs a new decision.

## ADR-225 — Mark of Zedhub

| Field | Value |
|---|---|
| Date | 2026-12-30 |
| Status | Accepted |
| Task | P4-11, P4-02 |
| Decision maker | Product owner, who supplied the files and chose B; the places of use were chosen by delegation |

**Context**: ADR-224 shows the name as plain text, because no logo existed. The owner then supplied one.

**Decision**:

1. The mark is concept B, "Hub". Its files and rules are in [`icon/`](../icon/README.md). This replaces the plain name of ADR-224 point 7.
2. The landing page, the console, the social image and `README.md` show the lockup. The browser tab shows the green tile.
3. The console and the page draw the lockup inline with the colors of their own stylesheet. The `-auto` files hold a style element, which the content policy refuses inside a page.

**Alternatives considered**: concept A, "Tunnel" (the first choice of the supplied set); the `-auto` favicon (its ink can disappear on the tab bar of a browser whose theme differs from the system); the app icons for Windows, macOS and phones (no graphical client or package needs them yet).

**Consequences**: A test compares the copies with `icon/`. Concepts A and C stay as references only.

## ADR-226 — Domain and server of the landing page

| Field | Value |
|---|---|
| Date | 2026-12-30 |
| Status | Accepted |
| Task | P4-11 (first part of PG-63) |
| Decision maker | Product owner for the domain and the port; orchestrator, by delegation, for the program, the unit and point 3. The owner can reopen every point |

**Context**: ADR-224 left the domain and the server open. The owner named `zedhub.zedth.my.id` and port 11111 on the loopback address, where a Cloudflare Tunnel picks it up.

**Decision**:

1. The page is served at `https://zedhub.zedth.my.id` from the lab VM, until the owner names a permanent host.
2. A small Go program in `site/` holds the pages and the headers and answers on loopback only. It has its own unit without privileges, writes no access log and never shares a name or a process with the controller.
3. `noindex` and `robots.txt` stay until the owner approves the texts and the pictures and the checks by hand are done, because a search engine keeps a page longer than we do.

**Alternatives considered**: a container with nginx (one more image to update for a handful of files); files served by the controller (refused in ADR-224); removing `noindex` at once (the list of ADR-224 is not complete).

**Consequences**: The lab VM is not built for a public service. If it is off, the page is off.

## ADR-227 — nftables 1.1.3 is supported, 1.0.9 is not

| Field | Value |
|---|---|
| Date | 2026-12-30 |
| Status | Accepted |
| Task | P4-09 (PG-31, PG-56, PG-65) |
| Decision maker | Orchestrator, by delegation, within the procedure of ADR-100. The owner can reopen it |

**Context**: ADR-100 accepts nftables 1.1.6 only and lets further versions in one at a time with captured fixtures. The first run of the packaged agent in containers showed what that means: Debian 13 and Fedora 43 have 1.1.3 and Ubuntu 24.04 has 1.0.9, so the agent refused to work on all three. Round 110 had missed it, because it checked only that the service was running.

**Decision**:

1. nftables 1.1.3 is supported. Its listings equal those of 1.1.6 apart from the version, and all packet tests of the filter pass with the `nft` of Debian 13.
2. nftables 1.0.9 stays refused. It writes three expressions differently, which could be modelled, but `nft -t` of that version still reads the elements of every set. With two of the four flow sets full, one listing of the table took 879 ms instead of 23 ms on the lab VM. A peer with permission could fill the sets and delay policy updates (ADR-204).
3. The list stays closed. The agent refuses 1.1.4, 1.1.5 and every version after 1.1.6 until they have their own captures.
4. The packages require `nftables` 1.1.3 or later, so that Ubuntu 24.04 refuses the agent at installation instead of at run time. The deb also requires `netbase`: without `/etc/protocols`, `nft` does not know the name `ipv6-icmp`.
5. A refused version is reported as `nft_version`, also when the close command of ADR-106 fails after it.

**Alternatives considered**: accept every version from 1.1.3 on (a listing that changes would close the gate after an ordinary system update, without a test that warns us); support 1.0.9 with the slower listing (point 2); ship our own `nft` (one more program to update for security faults).

**Consequences**: The agent runs on Debian 13, Fedora 43 and Ubuntu 26.04. An update of nftables to an unlisted version closes the gate at the next start. PG-65 follows both limits.

## ADR-228 — Documentation pages on the site

| Field | Value |
|---|---|
| Date | 2026-12-30 |
| Status | Accepted |
| Task | P4-11 |
| Decision maker | Product owner for the pages and their place in `site/`; orchestrator, by delegation, for points 1 to 5. The owner can reopen every point |

**Context**: `docs/` is the specification for people who build Zedhub. It states targets next to finished work, so it does not answer how to run the program today. The owner asked for documentation pages as part of the site.

**Decision**:

1. The pages are at `/docs/` and `/id/docs/`, in the same program and with the same headers as the landing page. They stay at `noindex` as long as it does.
2. They describe only what the code does now (hard rule 19). `docs/` stays the specification, and the pages link to it.
3. The Go program builds the frame, the sidebar and the search index at start, with the standard library. There is no site generator and no build step.
4. Scripts are allowed if they come from the site itself. This replaces the point of ADR-224 that the page has none. The theme choice is kept in the storage of the browser. There are no cookies.
5. Tests compare both languages and look up options, settings and routes in the source. The commands of the quickstart are those of a test with packages in containers.

**Alternatives considered**: publish `docs/` as it is (states plans as facts); a site generator (one more set of packages to review); pages written by hand with a copied frame (28 copies that drift apart).

**Consequences**: A change to a command, an option, a setting or a route updates the page in both languages in the same change.

## ADR-229 — New design of the site, with one source for the state of the product

| Field | Value |
|---|---|
| Date | 2026-12-30 |
| Status | Accepted; replaces the design points of ADR-224 |
| Task | P4-11 |
| Decision maker | Product owner for the direction, palette, page order and fonts, through a design brief; orchestrator, by delegation, for points 1 to 5. The owner can reopen every point |

**Context**: The owner asked for a site that shows the engineering evidence and the trust boundaries without the look of a template. The state of each platform stood in several texts, which can drift apart.

**Decision**:

1. The site has its own colors in `site/public/tokens.css`. They no longer have to equal those of the console. The mark stays as in ADR-225. Some values of the brief are darker or lighter here, so that text reaches a contrast of 4.5 and controls 3.
2. The fonts are Geist and IBM Plex Mono, served from the site. `site/THIRD_PARTY_ASSETS.md` lists every asset of other people with its license.
3. `site/content/status.json` and `site/content/nat.json` are the only source for the state and the lab result. The states are verified, lab tested, built but unverified, in progress, planned and out of scope. A build is no evidence for the first two.
4. The site stays plain HTML from one Go program. It does not move into the SvelteKit console.
5. `noindex` stays, so there is no sitemap yet.

**Alternatives considered**: Share the tokens with the console (the console would change its look without a request). SvelteKit for the site (a build step and more packages, for a page with one small script). An icon library and a 3D scene (nothing on the page needs them).

**Consequences**: The console and the site look different until somebody aligns them. A change of a platform state edits one file, and both languages follow.

## ADR-230 — Phase 5 work starts while the Phase 4 exit waits for hardware

| Field | Value |
|---|---|
| Date | 2026-12-31 |
| Status | Accepted |
| Task | P4-06, P4-07, P4-09, P4-10, P5-03 to P5-10 |
| Decision maker | Product owner for the instruction to work until all phases are done; orchestrator, by delegation, for points 1 to 3. The owner can reopen every point |

**Context**: Hard rule 13 forbids phase N+1 before phase N exits. What is left of Phase 4 needs a Windows machine (W-01 to W-08), a Mac (M-01 to M-10), ARM hosts and checks by people. None of them is available. On 2026-12-31 the owner asked to go on until all phases are done.

**Decision**:

1. Phase 5 cards whose work does not depend on that hardware may start now. This is an exception to hard rule 13 for this one transition.
2. Phase 4 stays open. No exit of Phase 4 or 5 is recorded without its evidence, and the missing runs are not replaced by cross-compilation or by tests with fakes.
3. Work that turns out to depend on a missing run stops and is listed as such.

**Alternatives considered**: Wait for the hardware (nothing moves, although most of Phase 5 concerns the controller and the release process). Close Phase 4 with the gaps as rest work (claims platforms that nobody has run).

**Consequences**: Two phases are open at once. A defect found on Windows or macOS later can change code that Phase 5 already measured, so P5-06, P5-07 and P5-10 must name the commit they looked at.

## ADR-231 — S6 allows one lost probe for each installed update (replaces the budget of ADR-200)

| Field | Value |
|---|---|
| Date | 2026-12-31 |
| Status | Accepted |
| Task | P1-13 (S6), PG-66 |
| Decision maker | Orchestrator, by delegation of the owner. The owner can reopen it |

**Context**: ADR-200 allows one lost probe at each agent for one restart. In a run of round 116 agent B installed its snapshot and, 0.72 s later, a second update. Each install closes the gate for a moment (ADR-055, ADR-180), and two probes in a row met it. Three repeats passed.

**Decision**: In the `reconnecting` phase, S6 accepts at each agent at most as many lost probes as the log of that agent shows successful installs in that phase, and never more than 2 (`initial value`). A lost probe without an install in the log still fails. The other phases keep zero loss.

**Alternatives considered**: Repeat a failed run (hides a real regression). A fixed budget of 2 (rejected in ADR-200, because it does not look at the agent). An open gate during an identical install (touches hard rules 3 to 6).

**Consequences**: The agent does not change. An agent that installs more than twice after one restart fails S6 if it loses a third probe.

## ADR-232 — Details of backup and restore (closes section 22 of the P5-03 specification)

| Field | Value |
|---|---|
| Date | 2026-12-31 |
| Status | Accepted; adds to ADR-122, ADR-123, ADR-160 and ADR-161 |
| Task | P5-03 (PG-12, PG-22, SG-05) |
| Decision maker | Orchestrator, by delegation of the owner. The owner can reopen every point |

**Context**: Section 22 of [the specification](specs/P1-01b-backup-restore.md) left the lock, the replacement of the database, the command surface, limits and relay state open. The code also shows a gap in ADR-161: a relay refuses a feed state with a lower `feed_revision` than it holds, so a restored controller would lose its running relays after 5 minutes.

**Decision**:

1. **Lock.** `<db>.lock` is a file with mode `0600` beside the database. Every process that opens the database holds a shared advisory lock on it until it closes the database. `admin restore` takes the exclusive lock without waiting and refuses with the busy exit code. The kernel releases the lock after a crash. The file is never deleted.
2. **Backup.** The online backup of the SQLite driver writes a snapshot into the protected database directory. The command checks integrity, foreign keys and schema, encrypts the snapshot and removes it. The result gets its final name only after `fsync`. An existing file is never overwritten. Files are named `zedhub-<UTC time>.db.age`. The newest 14 are kept (`--keep`, 1 to 365), and only files with exactly this name pattern are ever deleted. Nothing else accompanies the file.
3. **Recipients.** `--recipients-file`, default `/etc/zedhub/backup-recipients.txt`: one X25519 recipient for each line, comments with `#`, 1 to 16 recipients, at most 64 KiB, owned by root and not writable by others. SSH keys and plugins are refused. `--backup-dir` defaults to `/var/lib/zedhub/backups`, mode `0700`.
4. **Restore.** `admin restore --from FILE --identity-file FILE` with exactly one of `--check` and `--yes`. `--check` decrypts, checks and prints a summary, and changes nothing. The identity comes from a file with mode `0600` owned by root, or from standard input with `-`. It is never an argument or an environment variable.
5. **Replacement.** The candidate is `<db>.restore`. It becomes a single file without WAL, committed and synced, before anything else moves. Then a marker `<db>.restoring` is written and synced. The old database and its sidecars are renamed to `<db>.before-restore-<UTC time>`, the candidate gets the name of the database, the directory is synced and the marker is removed. While the marker exists, every open of the database is refused. `admin restore --resume` finishes the remaining steps; each step can be repeated. The old database is kept until the operator deletes it. A failure before the marker leaves the old database in use.
6. **Added to the transaction of ADR-161.** The relay map revision and the relay feed revision rise by 2^32, and the installation-wide relay cutoff becomes the time of the restore, so relays accept the restored controller and drop tokens issued before. Open join requests are voided. Idempotency records, login limits and rows of the outbox are deleted. There is one audit event for the installation and one for each network, with counts only.
7. **Schemas.** A backup from the same or an older schema that this program can migrate is accepted, and is migrated as a candidate. A newer or dirty schema is refused.
8. **Limits (`initial value`).** 8 GiB of decrypted database, 10 minutes for a backup, 30 minutes for a restore. No JSON output.
9. **Other secrets.** The pepper, `totp.key`, TLS keys and relay signing keys are not in the backup. The operator keeps a protected copy of them. Relay signing keys are not rotated by a restore, but a key that was retired as compromised after the backup is trusted again, so the runbook requires a look at the relay keys before the start.
10. **Schedule.** The package brings a systemd timer for a daily backup. It is off until the operator writes a recipients file and enables it.

**Alternatives considered**: A PID file or a probe of the listener as lock (both race with a start). Copying over the live file (a crash leaves half a database). Resuming silently at the next start of `serve` (a restore needs a person who reviews nodes). Raising only the values of ADR-161 (relays then refuse the controller).

**Consequences**: A restore needs free space for a second copy of the database. The old database stays on the host with everything it contains, until the operator deletes it. Relayed connections stop at the restore and return when the administrator enables the nodes.

## ADR-233 — The network lock is not part of 1.0

| Field | Value |
|---|---|
| Date | 2026-12-31 |
| Status | Accepted; ADR-019 stays Proposed for a later version |
| Task | P5-04 (SG-08, AB-24) |
| Decision maker | Orchestrator, by delegation of the owner. The owner can reopen it |

**Context**: ADR-138 approves the direction of a lock signed with offline admin keys, and P5-04 is optional. A lock needs a key ceremony, rotation, a quorum, recovery after a lost key, a new protocol version and new durable state in every agent.

**Decision**: 1.0 ships without the network lock. AB-24 is recorded as an explicit limit of trust: a compromised controller can add a node and change policy. The documents, the site and the release notes say so. The lock gets its own specification and review after 1.0.

**Alternatives considered**: Build it now (a security feature of this size would enter the release without an external review, and a mistake in recovery locks an operator out of their own network). Drop it for good (ADR-138 approves the direction).

**Consequences**: The controller stays fully trusted for membership. Access to its host and to its backups is what protects the network.

## ADR-234 — How the updater works (closes the open part of PG-06)

| Field | Value |
|---|---|
| Date | 2026-12-31 |
| Status | Accepted; adds to ADR-028, ADR-064, ADR-132 and ADR-133 |
| Task | P5-08 (PG-06, SG-09) |
| Decision maker | Orchestrator, by delegation of the owner. The owner can reopen every point |

**Context**: ADR-132 sets the path: signed manifest, verification, no lower version, atomic installation, return to the previous version. ADR-133 sends upgrades of packages through the package manager. The wire format, the trust root and the emergency authority were open.

**Decision**:

1. The updater serves the Linux agent from the tarball only. If the program belongs to a deb or rpm package it refuses and names the package manager. Windows and macOS follow when their packages exist.
2. An administrator starts it as root: `zedhubd --update SOURCE`, where SOURCE is a local directory or an `https` URL. Nothing polls or updates in the background.
3. `manifest.json` lists the version and, for each target, the name, size and SHA-256 of the program files. Its Sigstore bundle covers the exact bytes of the manifest. The signature is checked before the manifest is parsed. Then the version, target, size and digest of each file are checked, all before anything is installed.
4. The issuer, the signer and the snapshot of the trust root are compiled in. Until the owner supplies the signer (SG-09) the signer is empty, and the updater refuses every source.
5. Only a higher version is installed. There is no option to force a lower one; an operator who needs it installs by hand.
6. New files are staged and synced in the target directory, the current ones are kept as `.previous`, and the names are exchanged by rename. The service is restarted and must answer on the local socket with the new version within 60 s (`initial value`). If not, the previous files return and the service is restarted again.
7. A new trust root or signer arrives only inside a signed release. After a compromise of the signer, the operator installs a new release by hand with the published instructions. There is no separate emergency authority in 1.0.

**Alternatives considered**: Automatic updates (an update can cut the only connection to a host). A second signing key for emergencies (one more key to guard, without a person who holds it). A signature for each file instead of the manifest (does not bind the files to one version).

**Consequences**: No real update can run until the owner has a signer and publishes a signed release. Until then the updater is tested with synthetic trust roots only.

## ADR-235 — What the first runs on Windows change (amends ADR-219)

| Field | Value |
|---|---|
| Date | 2026-12-31 |
| Status | Accepted |
| Task | P4-06 |
| Decision maker | Orchestrator, by delegation of the owner. The owner can reopen it |

**Context**: The agent ran with a real adapter for the first time, on Windows 11 build 26200. Windows refused the adapter settings of ADR-219, because it does not accept `LinkLocalAddressBehavior = 0` for either address family. After a stop or a crash Windows can keep the row of the removed adapter in its interface table for a long time. The agent took this row for the adapter of another program and did not start again.

**Decision**:

1. The agent leaves the link-local setting alone. `Apply` removes every address that the netmap does not name, and the readback refuses any other address, as before.
2. A row counts as absent only if it has the adapter identity that the agent derives from the name, and Windows reports for both IPv4 and IPv6 that it has no IP interface. Such an adapter has no address and no route. Every other row with the name still stops the start.
3. `TestRealAdapter` creates a real adapter, crashes a process that holds one, and checks both points. It runs only with `ZEDHUB_REAL_ADAPTER=1`, because it changes the network of the computer.

**Alternatives considered**: Wait longer for the row to go (it stayed for minutes, and through several restarts). Accept every row with our identity (a second running agent has the same identity). A new random identity for each start (Windows collects one network profile for each).

**Consequences**: The packet filter in the process is unchanged and still drops traffic from link-local addresses. Results on Windows 10 can differ, and are open.

## ADR-236 — Target for the memory of the agent (closes the open part of PG-05)

| Field | Value |
|---|---|
| Date | 2026-12-31 |
| Status | Accepted; adds to ADR-126 |
| Task | P5-06 (PG-05) |
| Decision maker | Orchestrator, by delegation of the owner. The owner can reopen it |

**Context**: ADR-126 and ADR-193 left the memory of the agent without a target, because nothing had been measured. `test/lab/memory.sh` now measures it on Linux: 43 MB resident without a peer, 55 MB with one peer and traffic, 64 MB with 49 visible peers.

**Decision**: The agent on Linux uses at most 128 MiB of resident memory with 49 visible peers (`target`). Windows and macOS get no target until they are measured. A scale above Q-02 stays without a target.

**Alternatives considered**: 64 MiB (the measurement is already there, so noise would fail it). No target (a leak would go unnoticed).

**Consequences**: The lab script reports the value, and a run above the target needs an explanation.

## ADR-237 — Commands for an incident, and a restart after a crash loop

| Field | Value |
|---|---|
| Date | 2026-12-31 |
| Status | Accepted; adds to ADR-210, ADR-213 and ADR-234 |
| Task | P5-09, P5-08 |
| Decision maker | Orchestrator, by delegation of the owner. The owner can reopen every point |

**Context**: The runbooks for a stolen database and a leaked key needed steps that no command could do: end every session, revoke every API token, and find the nodes that joined with one key. The first run of the updater with a real systemd service showed that the way back can fail. A new version that crashes at once uses up the start limit of systemd (5 starts in 10 s), and systemd then refuses to start the previous version too.

**Decision**:

1. The controller host gets `admin session revoke-all`, `admin api-token list`, `admin api-token revoke` and `admin api-token revoke-all`. The two commands for everything ask for confirmation, or need `--yes`. Each change writes its audit event in the same transaction.
2. The audit events of an enrollment, a new sign-in and a join request carry the ID of the pre-auth key (`preAuthKeyId`), never the key. Older events do not have it.
3. The updater runs `systemctl reset-failed zedhubd.service` before each restart.

**Alternatives considered**: Revoking per user only (slow in an incident, and easy to miss one). A new column for the key on each node (a migration for something the audit log can answer). A higher start limit in the unit (it would weaken the protection against a crash loop in normal operation).

**Consequences**: Nodes that joined before this version cannot be linked to their key. The audit log keeps events for 365 days (ADR-210), so the link ends with them.

## ADR-238 — A zip archive for Windows before an MSI, and npm packages in the SBOM

| Field | Value |
|---|---|
| Date | 2026-12-31 |
| Status | Accepted; adds to ADR-133, ADR-215 and ADR-222 |
| Task | P4-09, P5-08 (PG-59 (f)) |
| Decision maker | Orchestrator, by delegation of the owner. The owner can reopen every point |

**Context**: ADR-133 plans an MSI for Windows. An MSI without a code signing certificate shows the same warnings as plain files, and nobody has bought a certificate. The controller embeds the web console, but its SBOM listed Go modules only, and its packages held no license text for the JavaScript code.

**Decision**:

1. `scripts/package.sh` also writes `zedhub_<version>_windows_amd64.zip` with both programs, `wintun.dll`, the licenses and `INSTALL.txt`. It needs the DLL from `scripts/wintun.sh`, compares its digest with the value in the agent, and skips the archive if the DLL is missing. There is no archive for arm64 (PG-30).
2. The MSI waits for a code signing certificate. It is not dropped.
3. The SBOM of a controller with a built console lists the npm packages whose code is in the browser bundle: `svelte`, `@sveltejs/kit`, `devalue`, `vite` and `rolldown`. The list comes from the modules of a real build, not from the dependencies in `package.json`. Its packages hold their license texts, taken from the installed packages of the locked versions.
4. A controller with only the placeholder page gets none of this, because it holds no npm code. Packaging a real console without the lock file or the installed packages fails.

**Alternatives considered**: An unsigned MSI (more work, no gain). Listing every package of the lock file (most are build tools whose code is not shipped). Copying the license texts into the repository (they go out of date without notice).

**Consequences**: The list of npm packages needs a review when a dependency of the console changes. A test fails when the console imports an unknown package, but it cannot see what the build tools add.

## ADR-239 — A start replaces the filter table of an interface that is gone

| Field | Value |
|---|---|
| Date | 2026-12-31 |
| Status | Accepted; changes one consequence of ADR-162 |
| Task | P1-09, P1-10 (PG-49 (g)) |
| Decision maker | Orchestrator, by delegation of the owner. The owner can reopen it |

**Context**: A killed Linux agent leaves its nftables table. The next start adopts that table and closes its gate, but only if every rule matches the configuration. After a change of `interfaceName` the rules name the old interface, so the start failed until the administrator removed the table by hand.

**Decision**: The start replaces such a table if all of these hold: (1) the agent has its protected installation record, as for every adopted table; (2) the listing is exactly the table that this agent makes, for one other interface name; (3) no interface of that name exists. Deleting the old table and creating the new closed one is one nftables transaction. In every other case the start fails as before and changes nothing.

**Alternatives considered**: Removing the table without looking for the interface (it could belong to a second agent that runs). Naming the table after the interface (every existing table would be left behind once). Keeping the manual step (the message does not say what to do).

**Consequences**: With the kernel WireGuard backend the old interface survives a killed agent, so the start still refuses and the administrator removes the interface first. The default backend ends its interface with the process (ADR-118).

## ADR-240 — A superseded relay key never signs again; the token request limit stays

| Field | Value |
|---|---|
| Date | 2026-12-31 |
| Status | Accepted; adds to ADR-136 and ADR-164 |
| Task | P2-04, P2-06 (PG-53 (d) and (f)) |
| Decision maker | Orchestrator, by delegation of the owner. The owner can reopen each point |

**Context**: A rotation leaves the old signing key valid for 10 more minutes, so that relays accept the tokens that it signed. The controller signed with the newest key that was still valid. If an administrator retired the new key in these minutes with `--force-no-signing`, the old key signed again, although the command promises that nothing signs. It also blocked `relay-key generate`. Separately, a peer whose grant changes 10 times in a minute can wait up to 65 s for a relay, because an agent may ask for tokens 10 times in that time.

**Decision**:

1. A key signs only until its successor becomes active. After that it only verifies, even if the successor was retired since. Its end of validity already contains this moment, so nothing new is stored.
2. After a forced retirement no key signs until `relay-key generate` or a pending key. Tokens from before stay valid until they expire or the overlap ends. To end them too, retire the old key as well, or use `--compromised`.
3. The limit of 10 token requests stays (`initial value`). Only an administrator who changes the same grant many times in a minute meets it, and direct paths do not need tokens. A higher limit would give every node more signing work to cause (AB-05).

**Alternatives considered**: Retiring all older keys together with the new one (ends valid tokens that the administrator did not ask to end). Refusing the forced retirement during an overlap (the administrator could not stop signing for 10 minutes).

**Consequences**: Agents get no relay tokens after a forced retirement, as the option says. Direct connections continue.

## ADR-241 — The lab ends a real lease early through the end of the node key

| Field | Value |
|---|---|
| Date | 2026-12-31 |
| Status | Accepted; adds to ADR-115 |
| Task | P1-13 (S7), PG-49 (a), PG-57 (a) |
| Decision maker | Orchestrator, by delegation of the owner. The owner can reopen it |

**Context**: ADR-115 left lease expiry to tests in the process, because the clock of the lab VM must not change and the agent gets no clock hook. A lease lasts 24 hours, but it also ends 5 minutes before the node key (ADR-045).

**Decision**: `test/lab/lease.sh` stops the controller, moves the end of one node key in the lab database, raises the policy revision with it, and starts the controller again. The unchanged controller signs a lease of about 45 s, and the unchanged agent enforces it. The scenario stays outside `test/lab/overlay/run.sh`, which still reports S7 as `pending`, because the restart with a clock that was set back is not part of it.

**Alternatives considered**: A setting for the length of the lease (every installation would carry a setting that weakens it or cuts it off). A lab build of the controller with a shorter lease (tests another program). A separate host with its own clock (still needed for the backward clock).

**Consequences**: The run shows the end of a lease that the key limits. The 24-hour limit uses the same deadline in the agent, and its own value is tested in the process only.

## ADR-242 — `make test-lab` runs every lab with a pass or a fail

| Field | Value |
|---|---|
| Date | 2026-12-31 |
| Status | Accepted |
| Task | P5-10 |
| Decision maker | Orchestrator, by delegation of the owner. The owner can reopen it |

**Context**: The project rules ask for `make test-lab` after every change to keys, the protocol, the packet filter, enrollment or the relay. The command ran `test/lab/run.sh` only, which checks the simulated NATs and starts no Zedhub program. A change could satisfy the rule without any lab that covers it.

**Decision**: `make test-lab` runs `scripts/test-lab.sh`. It runs the NAT profiles, the packet tests of the filter in namespaces, the overlay lab and all agent labs, one after another, and fails if one fails. `LABS` selects some by name. Labs that only measure, and the alert lab, which needs a Prometheus binary, run only by name.

**Alternatives considered**: Changing the rule to name single labs (easy to forget one). Running labs at the same time (their time limits would fail for the wrong reason).

**Consequences**: A complete run takes much longer than before. A record names the labs that ran, and a selection is no complete run.
