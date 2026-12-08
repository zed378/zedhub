# 04 — Stable IP Allocation per Network

**Status:** Specified — ADR-077/078/079 settle P1 allocation bounds, address reservations, populated-network immutability, and warning-only local-overlap behavior. Exact host-route inspection/reporting and PG-12 physical-schema/concurrency evidence remain open; no implementation or test completion is claimed.

This specification defines the Phase 1 target contract for [P1-04 — Stable IP allocation per network](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-04--stable-ip-allocation-per-network): controller-authoritative IPAM that assigns stable, unique IPv4 and IPv6 addresses per node within a single network, persists them across restarts, and feeds exact peer address ownership into netmaps and WireGuard `AllowedIPs`. It describes target design only; no P1 IPAM implementation or test execution is claimed here, and P1 implementation remains gated on P0 exit acceptance, preceding card dependencies, and resolution of blocking open items.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P1-04 — Stable IP allocation per network](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-04--stable-ip-allocation-per-network); Phase 1, Core Overlay; surfaces: `controller`, `db`. |
| Baseline and authoring date | Zedhub specification baseline 2026-12-02; authored 2026-12-02. |
| Preceding gate evidence | Requires P0 exit acceptance ([Phase 0](../../TASKS/PHASE-0-FOUNDATION.md)), plus P1-01 (repository, SQLite WAL, atomic audit) and P1-03 (controller bootstrap administration and network lifecycle) completion before WIP. |
| Decision status | Accepted [ADR-009](../DECISIONS.md#adr-009--addressing-per-network-ipv4-from-100640010-and-ipv6-ula), [ADR-010](../DECISIONS.md#adr-010--networks-are-the-tenancy-unit), and [ADR-031](../DECISIONS.md#adr-031--p1-address-allocation-without-reuse) govern addressing, single-network tenancy, and P1 allocation without reuse. Accepted [ADR-004](../DECISIONS.md#adr-004--storage-sqlite-by-default-postgresql-for-ha), [ADR-024](../DECISIONS.md#adr-024--single-controller-with-backup-and-restore-no-ha-for-10), [ADR-026](../DECISIONS.md#adr-026--rbac-default-grants-and-rest-conventions-accepted), [ADR-029](../DECISIONS.md#adr-029--early-policy-reciprocal-visibility-and-consistent-installation), [ADR-030](../DECISIONS.md#adr-030--netmap-delivery-snapshots-plus-deltas), and [ADR-032](../DECISIONS.md#adr-032--enrollment-identity-bound-retry-and-opaque-scoped-pre-auth-keys) govern storage, RBAC/API conventions, peer visibility, netmap outbox, and atomic enrollment. [ADR-019](../DECISIONS.md#adr-019--network-lock-deferred-to-phase-5) remains Proposed. Open gaps `PG-16`, `PG-12`, `PG-01`, `PG-08`, `PG-09`, `SG-01`, `SG-03`, `SG-05`, and `Q-06` apply as detailed in Section 22. |
| Traceability | [FR-01, FR-06, FR-10, FR-13, FR-36, FR-37](../../docs/PLAN/02-REQUIREMENTS.md); [NFR-08, NFR-11, NFR-12, NFR-18, NFR-24](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md); [C-02, C-04, C-14, C-15, C-26, C-27, C-30, C-31, C-32, C-37](../../docs/PLAN/04-CONSTRAINTS-AND-ASSUMPTIONS.md); [R-06, R-10](../../docs/PLAN/07-RISK-REGISTER.md); [AC-04, AC-06, AC-18](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md); [AB-03, AB-21](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) (with P1-03 early AB-15 context and P5 AB-22/AB-24 limits). |
| Review roles | Controller/database implementer, security reviewer (source-ownership, tenancy, and secret-redaction checks), and operator reviewer (prefix configuration and overlap reporting). No named assignees are assigned here. |

Authoritative references: [Addressing and routing](../../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md), [Data model](../../docs/DATABASE/00-DATA-MODEL.md), [WireGuard data plane](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [Management API](../../docs/API/01-MANAGEMENT-API.md), [Decision log](../DECISIONS.md), and [Backlog](../../TASKS/BACKLOG.md). No new FR, NFR, C, R, AC, AB, SC, or DET identifiers are allocated by this document.

## 02 — Problem and intended outcome

Each enrolled node in a Zedhub L3 overlay needs stable, unique IPv4 and IPv6 addresses scoped to its network so that WireGuard peer configuration (`AllowedIPs`), receiving-agent packet filtering, and future internal DNS can bind traffic to an authenticated node identity without collisions, client-selected IP spoofing, or overlap-induced silent routing failures.

At the 2026-12-02 baseline, `internal/controller` and `cmd/zedhub-controller` contain only P0 package/command skeletons (`doc.go`, `main.go`, `main_test.go`), with no implemented IPAM, repository tables, or enrollment handlers. Under this specification, the observable target outcomes for P1-04 are:

- Creating a network validates an operator-supplied IPv4 prefix (carved from `100.64.0.0/10` by default, or an alternative non-overlapping operator prefix) and generates a random IPv6 ULA `/48` prefix for that network.
- Node enrollment atomically allocates the lowest free IPv4 and IPv6 addresses from the target network's pools within the same database transaction as membership binding, returning identical addresses on identity-bound enrollment retries (ADR-032) and leaving no partial state on exhaustion or error.
- Concurrent joins in the same network never receive duplicate addresses; controller restarts preserve all active and removed-node retained allocations; removed nodes' addresses are never reassigned in P1 (ADR-031).
- Invalid prefixes, conflicting assignments, and out-of-range addresses fail deterministically with safe diagnostics free of secrets, and known overlap risks with ISP or local/VPN routing are surfaced to operators without silently rewriting host routes.

This belongs in Phase 1 because P1-05 (enrollment), P1-08 (netmap delivery), P1-09 (narrow WireGuard peer configuration), and P1-10 (Linux overlay connectivity) all depend on committed, authoritative per-node IP ownership.

## 03 — Scope, exclusions and dependencies

**Included:**

- Per-network IPv4 prefix validation and storage (admin-selected prefix; default range carved from `100.64.0.0/10`, configurable for conflict avoidance per ADR-009 and ADR-031).
- Per-network random IPv6 ULA `/48` prefix generation, collision checking within the controller installation, and storage (ADR-031).
- Deterministic, transactional lowest-free IPv4 and IPv6 host-address allocation bound to node membership (ADR-031).
- Retention of removed nodes' allocated addresses without reuse in P1 (ADR-031).
- Rejection of invalid prefixes, exhausted pools, duplicate in-network allocations, and client-supplied IP overrides.
- Reporting of known prefix-overlap risk (such as ISP `100.64.0.0/10` use or host interface overlap) without silently mutating host routing.
- Exposing assigned node addresses through the repository contract for enrollment responses, netmap snapshots/deltas, and `AllowedIPs` generation.

**Excluded:**

- **Address reuse / quarantine reclamation** after node removal (prohibited in P1 by ADR-031; deferred to a post-P1 contract under `PG-16` and `SG-01`).
- **Multi-network membership** for a single node (`ADR-010`, `Q-06` deferred until after 1.0; data model must not preclude later multi-network support).
- **Automatic renumbering** of existing nodes when a prefix conflicts (`07-ADDRESSING-AND-ROUTING.md` explicitly excludes automatic renumbering).
- **Subnet routers (`LAN` prefixes) and exit nodes (`0.0.0.0/0`, `::/0`)** (Phase 4 under ADR-015 and `PG-16`).
- **Internal DNS name resolution** (`<node>.<network>.<base-domain>`) and split DNS (Phase 3 under ADR-014 and `PG-17`).
- **Pending-node pre-approval address reservation** for networks requiring manual approval (manual approval is Phase 3; P1 fails closed on approval-required networks per ADR-032).
- **L2 bridging, broadcast/multicast emulation, mobile clients, third-party VPN protocol compatibility, SaaS dependencies, and Kubernetes operators** ([Product scope](../../docs/PLAN/01-PRODUCT-SCOPE.md)).

**Dependencies:**

- **Preceding cards:** P0 exit gate ([Phase 0](../../TASKS/PHASE-0-FOUNDATION.md)), [P1-01](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-01--repository-interface-sqlite-schema-and-atomic-audit) (SQLite WAL repository and atomic audit), and [P1-03](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-03--controller-bootstrap-administration-and-network-lifecycle) (bootstrap admin and network lifecycle).
- **Downstream consumers:** [P1-05](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-05--pre-auth-keys-and-enrollment) (transactional enrollment), [P1-08](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-08--netmap-snapshots-deltas-and-reconnect-control) (netmap local and peer addresses), [P1-09](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-09--authorized-peer-admission-and-narrow-wireguard-configuration) (exact `AllowedIPs` and source validation), [P1-10](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-10--linux-agent-lifecycle-and-direct-connectivity) (interface addressing and host-overlap diagnostics).

## 04 — Actors, ownership and permissions

| Actor / principal | Scope | Permitted IPAM-related actions | Authority boundary and restrictions |
|---|---|---|---|
| Controller bootstrap / break-glass host admin (`zedhub-controller admin ...`) | Global (controller host) | Create networks with explicit IPv4 prefix; trigger random ULA `/48` generation; remove nodes (retaining address allocation in P1) | Acts with global `owner` authority per [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md); P1 interim CLI auth boundary remains open under `PG-01`. Writes atomic audit event for every mutation. |
| `owner` (REST API when exposed) | Global (all networks) | `network:create`, `network:read`, `network:update`, `network:delete`, `node:read`, `node:delete` | Must authorize per request per ADR-026; cross-network scope enforced against resource's true network. |
| `network-admin` (REST API when exposed) | Single bound network | `network:read`, `network:update`, `node:read`, `node:delete` within bound network | Cannot create or delete networks; cannot read or mutate allocations in other networks. |
| `network-auditor` (REST API when exposed) | Single bound network | `network:read`, `node:read` (inspect assigned addresses) | Read-only; cannot mutate network prefixes or node allocations. |
| `member` (REST API when exposed) | Own nodes within bound network | `network:read`, `node:read` (Own), `node:delete` (Own) | Sees only own nodes in API and only policy-permitted peers in netmap; cannot choose or override IPs. |
| Joining / enrolled `zedhubd` node | Own node identity in one network | Submit enrollment or reconnect; receive assigned addresses in enrollment result and netmap | Cannot select, claim, or request specific IPv4/IPv6 addresses; cannot join a second network in 1.0 (ADR-010, `Q-06`). |
| Unauthenticated / cross-network caller | None | None | Rejected before IPAM state read or mutation; no address inventory disclosed. |

UI or CLI presentation never constitutes authorization; every controller mutation and lookup enforces scope at the controller boundary ([Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md)).

## 05 — User flows and state transitions

IPAM state is governed by two coupled lifecycles: network prefix lifecycle and per-node address allocation lifecycle (mapped to the canonical [enrollment and node lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) states: `pending`, `active`, `expired`, `disabled`, `removed`).

| Initiating actor | Prior state | Authorization | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| Operator (`owner` / bootstrap CLI) | Network absent | `network:create` / host admin (`PG-01`) | Create network with explicit valid IPv4 prefix | Network created with IPv4 prefix + generated random ULA `/48`; 0 node allocations | Network ID, configured prefixes, overlap advisory if within `100.64.0.0/10` or flagged; audit event committed |
| Operator (`owner` / bootstrap CLI) | Network absent | `network:create` / host admin | Create network with malformed, reserved, non-eligible (`PG-16`), or missing IPv4 prefix | Network absent (no partial write) | Safe validation error (`400`/`422` in REST, nonzero exit in CLI); no audit mutation |
| Operator (`owner` / `network-admin`) | Network exists | `network:update` + `If-Match` | Update network IPv4 prefix (`PATCH /networks/{net}`) | Unpopulated network: prefix updated if valid; populated network: governed by open `PG-16` rule (no automatic renumbering) | Updated network or conflict rejection; atomic audit event on success |
| Enrolling node (`zedhubd`) | Absent in network | Valid pre-auth key (P1-05, ADR-032) | Atomic enrollment request with machine + node public keys | Node enters `active`; lowest-free IPv4 + IPv6 bound to node ID in same transaction | Assigned IPv4 and IPv6 returned; outbox record written for netmap publication |
| Enrolling node (`zedhubd`) | `active` (ambiguous retry) | Fresh machine proof + identical operation ID & enrollment tuple (ADR-032) | Retry enrollment after lost response | Node remains `active` with identical existing IPv4 and IPv6; no second allocation | Same nonsecret enrollment result and assigned addresses returned |
| Enrolling node (`zedhubd`) | Network IP pool full | Valid pre-auth key | Atomic enrollment when no free IPv4 (or IPv6) exists in pool | Transaction rolled back; node absent; pre-auth key unconsumed | Explicit pool-exhaustion error; no partial node or address row |
| Enrolling node (`zedhubd`) | Absent | Valid or invalid pre-auth key | Two concurrent single-node joins or one node attempting second network | One join gets lowest free, second gets next lowest free (if single-use/reusable permits); second network for same machine identity rejected (`C-15`) | Distinct unique addresses per node, or single-network rejection |
| Operator / node owner | `active` / `disabled` / `expired` | `node:delete` (self or admin) | Remove node | Node transitions to `removed`; IPv4 and IPv6 remain reserved indefinitely in `node_address_reservations`, including after removed-node detail older than `90 days` (`initial value`) is pruned (ADR-031/142) | Node removed from active netmaps/AllowedIPs; addresses remain reserved (never reassigned in P1); atomic audit event |
| Agent (`zedhubd`) | `active` | Authenticated control/local state | Receive netmap / configure WireGuard interface | Local interface gets assigned IPs; overlap check (`PG-16`) warns/rejects per contract without altering unrelated host routes | Interface configured or safe failure/overlap warning reported |

Note: `pending` state (manual approval) and `expired` re-authentication belong to Phase 3 (`PG-18`); in P1, networks configured to require manual approval fail closed at enrollment without allocating addresses (ADR-032). Disabling (`active -> disabled`) or enabling (`disabled -> active`) preserves the node's assigned IPv4 and IPv6 addresses without reallocation.

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| [FR-01](../../docs/PLAN/02-REQUIREMENTS.md) | Scope every address pool and allocation strictly to one network; reject joining a second baseline network (`Q-06`). | Same IPv4 prefix or ULA cannot cross-bind nodes between networks; duplicate machine enrollment across networks fails. | P1-04 unit and repository tenancy tests (`AC-04`). |
| [FR-06](../../docs/PLAN/02-REQUIREMENTS.md) | Store configurable admin-selected IPv4 prefix (from `100.64.0.0/10` by default) and generated random IPv6 ULA `/48`; allocate stable, lowest-free unique IPv4 and IPv6 per node transactionally. | Deterministic lowest-free assignment; addresses persist across controller restart and `disabled`/`enabled` cycles; removed addresses are not reused in P1 (`ADR-031`). | P1-04 IPAM unit tests, concurrency tests, restart persistence tests (`AC-04`). |
| [FR-10](../../docs/PLAN/02-REQUIREMENTS.md) | Persist network prefixes and node address allocations in the controller repository without storing private keys. | SQLite WAL persistence survives restart; allocation failures roll back completely. | P1-01/P1-04 SQLite WAL persistence and rollback tests (`AC-04`). |
| [FR-13](../../docs/PLAN/02-REQUIREMENTS.md) | Provide exact per-node assigned IPv4 and IPv6 addresses as the sole peer address inputs for P1 netmap and WireGuard `AllowedIPs` (no subnet/exit routes in P1). | Peer `AllowedIPs` equals exact assigned host addresses; spoofed source IPs fail (`AB-03`). | P1-04/P1-09 integration and `AB-03` tests (`AC-06`). |
| [FR-36](../../docs/PLAN/02-REQUIREMENTS.md) | Record an audit event in the same transaction as prefix creation, prefix update, or node removal affecting address ownership. | Rollback of audit write rolls back prefix/allocation mutation and vice versa. | P1-01/P1-04 transaction fault-injection tests (`AC-18`). |
| [FR-37](../../docs/PLAN/02-REQUIREMENTS.md) | Expose network prefix fields and node assigned addresses on `/api/v1/networks` and `/api/v1/networks/{net}/nodes` when those P1 routes are active, respecting RBAC scope. | Authorized callers see scoped prefixes/addresses; unauthorized or cross-network callers fail closed. | P1-03/P1-04 API contract tests (`AC-04`, early `AB-15`). |

No functional requirement in `docs/PLAN/02-REQUIREMENTS.md` is weakened or redefined.

## 07 — Quality targets and measurement

Applicable quality requirements are [NFR-08, NFR-11, NFR-12, NFR-18, and NFR-24](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md) (see also [NFR-05](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md) for overall controller population).

- **Scale context (Q-02):** The owner-answered deployment scale is small: up to `5` networks and `50` nodes per network (`initial targets`).
- **Performance targets (`PG-05`):** No numeric IPAM allocation latency or throughput threshold is approved in the baseline (`NFR-05` and `PG-05` remain pending). Any latency or lock-contention timing recorded during P1 SQLite concurrency tests must be labelled `target`, `estimate`, or `initial value` (until measured) and report controller hardware, Go version, SQLite configuration, concurrent worker count, and network pool size per [performance method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md).
- **Correctness invariants (non-numeric):** Zero duplicate address allocations under concurrent joins; zero partial enrollments on pool exhaustion; zero secret leakage in IPAM/prefix error messages (`NFR-12`, `AB-21`).
- **Storage conformance (`NFR-24` / ADR-004 / ADR-024):** Behavioral conformance tests run against SQLite WAL (the sole 1.0 backend per ADR-024) behind the repository interface so future conditional backend parity remains testable if revisited.

## 08 — Architecture and trust boundaries

```text
  Operator (CLI / REST API)                 Agent (zedhubd)
     | network prefix create/update            | enrollment / control session
     v                                         v
  +-------------------------------------------------------------------+
  | zedhub-controller                                                |
  |   - Authorization (owner / network-admin / P1 bootstrap)          |
  |   - Prefix validation + ULA /48 generation                        |
  |   - Transactional IPAM (lowest-free, no P1 reuse)                 |
  |   - Single DB tx: state + IP allocation + outbox + audit event    |
  +-----------------------------------+-------------------------------+
                                      | SQLite WAL (P1-01 repository)
                                      v
                           Controller Database
                   (public keys + IPs + audit; NO private keys)
                                      |
                                      v (netmap stream, P1-08)
                           Permitted Peer Agents
                  (AllowedIPs = exact assigned IPs, P1-09)
```

**Trust boundaries:**

- **Controller authority:** The controller is the sole IPAM authority (`ADR-003`). Agents cannot propose, self-assign, or modify their overlay IPv4 or IPv6 addresses.
- **No private keys or traffic:** IPAM handles only network prefixes, opaque node/network IDs, and assigned overlay IP addresses; node private keys never leave the device (`C-08`) and user traffic never traverses the controller (`C-25`).
- **Controller compromise limit (`AB-24` / ADR-019):** Until optional Phase 5 network lock is approved and enabled, a compromised controller is trusted for membership and could assign addresses to a rogue peer.
- **Tenancy isolation (`ADR-010`):** IPAM checks uniqueness and pool membership within the target network boundary; a caller-supplied network ID never bypasses resource ownership checks.

## 09 — Control protocol contract

IPAM does not introduce its own network wire protocol; it supplies the address fields carried by [Control Protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) enrollment responses and [Netmap](../../docs/PROTOCOL/01-NETMAP.md) views:

- **Enrollment (`P1-05` / `PG-08`):** After TLS 1.3 verification and machine-key challenge proof (`ADR-005`, `ADR-034`), atomic pre-auth redemption allocates the node's IPv4 and IPv6 addresses and returns them in the nonsecret enrollment response. Identity-bound retries (`ADR-032`) return the existing committed addresses.
- **Netmap delivery (`P1-08` / `PG-09` / `ADR-030`):** Committed address allocations are recorded with the transactional outbox so snapshots and deltas reflect only committed allocations. Each netmap conveys:
  - `Local addresses`: the authenticated recipient node's assigned IPv4 and IPv6 addresses.
  - `Peer tunnel addresses`: for each permitted peer (`ADR-029` minimal reciprocal view), only that peer's assigned IPv4 and IPv6 addresses in P1.
- **Compatibility and open wire contracts:** Exact protobuf message fields, enrollment handoff layout, and numeric message bounds remain open in `PG-08`, `PG-09`, and `SG-03`. All schema additions under `proto/` must pass `buf lint` and `buf breaking` (`C-34`).

## 10 — Data plane and WireGuard

IPAM provides the exact source/destination address identities enforced by the [WireGuard data plane](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md):

- **Exact `AllowedIPs` (`C-26`, `AB-03`):** For every peer configured on `zedhubd` (via `wireguard-go` by default or Linux kernel WireGuard when available), `AllowedIPs` must contain **exactly** that peer's controller-assigned IPv4 host address (`/32`) and IPv6 host address (`/128`) in P1. A broad network prefix (such as the whole network IPv4 CIDR or `/48` ULA) must never be placed in a peer's `AllowedIPs` (`04-DATA-PLANE-WIREGUARD.md` line 58).
- **No P1 subnet/exit routes:** Subnet routes and `0.0.0.0/0` / `::/0` exit routes are unavailable until Phase 4 (`ADR-015`).
- **Source binding + packet filter:** WireGuard cryptographically binds each peer's Curve25519 node public key to its `AllowedIPs`, rejecting spoofed source IPs from another peer (`AB-03`). Receiving-agent inbound packet filtering (`ADR-029` P1 ping-only grants; `PG-14` enforcement hook; `SG-13` return-traffic rules) applies independently on top of WireGuard source binding.
- **No plaintext fallback:** An interface without valid committed addresses or valid peer `AllowedIPs` fails closed without transmitting unencrypted overlay packets (`FR-22`).

## 11 — Agent and local host integration

P1-04 executes on the controller (`controller`, `db` surfaces); `zedhubd` consumes its outputs through P1-05, P1-08, P1-09, and P1-10:

- **Address installation (`P1-10`):** `zedhubd` configures the local WireGuard TUN interface with the controller-assigned IPv4 and IPv6 addresses from the validated netmap and installs only exact per-network/per-peer host routes required for permitted overlay traffic.
- **Host-overlap detection and reporting (`PG-16`):** `100.64.0.0/10` may overlap an ISP's CGNAT or another VPN on the host, and an operator-configured IPv4 prefix may overlap a local subnet. Per P1-04 DoD and `07-ADDRESSING-AND-ROUTING.md`, the controller and agent must surface known overlap risks clearly to the operator **without silently altering unrelated host routes or hijacking existing host connectivity**. Exact host-overlap detection rules, interface-enumeration boundaries, and whether overlap triggers a warning vs fail-closed refusal remain open in `PG-16`.
- **Socket and privilege boundaries (`P1-11` / `SG-06`):** `zedhub status` reads assigned local addresses through the restricted local socket (root/Administrators and explicit operator group only); unprivileged local users cannot mutate interface addresses or routes (`AB-20`).

## 12 — NAT traversal, roaming and path selection

Not directly changed by P1-04: IPAM allocates static inner overlay addresses, whereas NAT traversal, STUN reflexive candidates, disco probing, and relay/direct path switching (`FR-15`..`FR-20`, `PG-10`, `PG-13`, `SG-11`) operate on outer underlay transport endpoints in Phase 2. Overlay IP addresses remain stable across endpoint roaming and path upgrades so established WireGuard sessions and peer `AllowedIPs` do not renumber when outer IP/port candidates change.

## 13 — Relay behavior and resource limits

Not directly affected by P1-04: `zedhub-relay` (`FR-23`..`FR-26`, `PG-11`, `SG-04`) forwards WireGuard ciphertext addressed by destination WireGuard node public key, not by inner overlay IP address. Relays never inspect inner IP headers or allocate overlay addresses.

## 14 — Keys, enrollment and lifecycle

Address allocation is tightly coupled to [enrollment and node lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) and [ADR-032](../DECISIONS.md#adr-032--enrollment-identity-bound-retry-and-opaque-scoped-pre-auth-keys):

- **Key separation (`ADR-006`):** IP addresses are bound to the persistent enrolled node record (identified by node ID and its Ed25519 machine public key + Curve25519 WireGuard node public key). Private keys never leave the node (`NFR-08`).
- **Atomic P1 enrollment (`ADR-032`):** Within one database transaction, the controller validates the pre-auth key, verifies that the network does not require manual approval (failing closed otherwise in P1), enforces single-network membership (`ADR-010`), binds machine and node public keys, allocates lowest-free IPv4 and IPv6 addresses, consumes the credential per its use mode, creates the `active` node, and records audit/outbox entries.
- **Identity-bound retry (`ADR-032`):** Retrying with the same operation identity and enrollment tuple after an ambiguous failure returns the already-allocated IPv4 and IPv6 addresses without consuming another address or creating a second membership. A differing identity, key tuple, or network fails closed.
- **Lifecycle effects on IP ownership:**
  - `active`: addresses active in netmaps and peer `AllowedIPs`.
  - `disabled` / `expired`: addresses remain stably bound to the node record (not reallocated); node loses active peer authorization (`AB-13`, `SG-01`).
  - `removed`: terminal state in P1 (`ADR-032`); **addresses are retained and never reused in P1 (`ADR-031`)** so stale netmaps cannot direct traffic to a newly enrolled device holding a recycled IP. `ADR-142` permits pruning removed-node detail older than `90 days` (`initial value`), while `node_address_reservations` retains the node ID, network ID, IPv4 and IPv6 indefinitely. Audit events are not pruned by this decision.
  - Future node-key rotation (`P3` / `PG-18` / `SG-10`): updates the node's WireGuard public key while preserving its stable assigned IPv4 and IPv6 addresses.

## 15 — Identity, admin authorization and network ACL

- **Management API authorization:** Creating or updating network prefixes (`network:create`, `network:update`) and deleting nodes (`node:delete`) are enforced on the controller per [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) (`ADR-026`). Every lookup and mutation checks the resource's real network scope; cross-network requests fail closed (`AB-15`).
- **ACL and visibility separation (`ADR-013`, `ADR-029`):** Having an allocated IP within a network's CIDR does **not** grant communication permission or peer visibility. In P1/P2 (`ADR-029` / `PG-04`), traffic is allowed only via explicit, audited bidirectional-or-unidirectional admin ping grants between two named nodes, with minimal reciprocal peer views (`A` and `B` learn only each other's identity, node key, and assigned IPs; `C` remains invisible). Receiving-agent inbound packet filtering (`PG-14`) enforces policy on every packet regardless of IP assignment.

## 16 — Data model, transactions and migration

Logical entities from [Data Model](../../docs/DATABASE/00-DATA-MODEL.md) involved in P1-04 (P1-01 owns physical DDL and migrations; `ADR-142` reservations are implemented by migration `00007_node_address_reservations.sql`):

| Logical entity | Required IPAM facts | Required invariants / constraints |
|---|---|---|
| **Networks** | Network identifier, name, explicit admin-configured IPv4 CIDR prefix, generated random IPv6 ULA `/48` prefix, settings (approval requirement, key expiry) | Valid non-overlapping/eligible IPv4 prefix (`PG-16`); valid unique ULA `/48` within installation; unambiguous network boundary. |
| **Nodes** | Node identifier, network reference, Ed25519 machine public key, lifecycle state (`pending`, `active`, `expired`, `disabled`, `removed`), timestamps | Exactly one network per baseline node (`ADR-010`, `Q-06`); machine public key cannot silently attach to a second network. |
| **Address allocations** | Network reference, node reference, assigned IPv4 address, assigned IPv6 address, allocation timestamp | Unique `(network, ipv4)` and `(network, ipv6)`; one IPv4 + one IPv6 per node; foreign-key integrity to network and node. These detail rows may be pruned with old removed nodes under `ADR-142`; durable reservations enforce non-reuse. |
| **`node_address_reservations` (`ADR-142`)** | Node ID, network ID, assigned IPv4 and IPv6, retained indefinitely | Unique node ID, unique `(network_id, ipv4)` and `(network_id, ipv6)`, and network foreign key; no node foreign key that would remove the reservation with node detail. Migration backfills existing allocations; an insert trigger reserves every new allocation in the same transaction. Allocation reads this table so pruned addresses stay occupied (`ADR-031`/`ADR-050`, `AB-03`). |
| **Audit events & outbox** | Actor, action, target network/node, safe non-secret summary (e.g. prefixes/assigned IPs), timestamp; transactional outbox record (`ADR-030`) | Committed in the exact same database transaction as network prefix mutation, enrollment allocation, or node removal (`NFR-18`). |

**Storage backend and transaction behavior:**

- **SQLite WAL (accepted 1.0 backend, `ADR-004`, `ADR-024`):** All IPAM allocations, network prefix writes, and audit/outbox writes run behind the single controller repository interface against SQLite in WAL mode. Foreign-key enforcement (`PRAGMA foreign_keys = ON`) must be verified active on every connection.
- **Concurrency and lowest-free allocation (`ADR-031`):** Concurrent joins in the same network must serialize or enforce transactional write locking + unique database constraints so two concurrent transactions cannot observe the same "lowest free" IP and assign duplicates. On pool exhaustion or constraint failure, the entire transaction rolls back cleanly.
- **Populated-network prefix updates (`PG-16`):** Automatic renumbering is out of scope (`07-ADDRESSING-AND-ROUTING.md`). Whether `PATCH /networks/{net}` rejects any prefix change once nodes are allocated, or allows only strict supernet expansion preserving all existing node IPs, must be settled under `PG-16` before enabling prefix updates on non-empty networks; until resolved, non-empty prefix modification should fail closed.
- **Backend compatibility (`Q-04` / `ADR-024`):** PostgreSQL and HA are dropped for 1.0, but domain logic must remain isolated behind the repository interface without SQLite-specific leakage outside the storage adapter.
- **Database security (`SG-05` / `AB-22`):** No node private keys or raw pre-auth secrets are stored; encryption-at-rest and backup custody remain `SG-05`.

## 17 — REST API, CLI and console

**Controller Bootstrap CLI (`P1-03`):**

- `zedhub-controller admin ...` creates networks with an explicit IPv4 prefix (`--ipv4-prefix` or equivalent flag defined in P1-03), generates the random ULA `/48`, surfaces overlap advisories when configured within `100.64.0.0/10`, and inspects/removes nodes. Interim CLI authorization remains `PG-01`.

**Management REST API (`/api/v1`, [Management API](../../docs/API/01-MANAGEMENT-API.md), [API Standards](../../docs/API/00-API-STANDARDS.md)):**

- `POST /api/v1/networks` (`network:create`, P1): Accepts network name and explicit IPv4 prefix (`camelCase` JSON); validates prefix eligibility (`PG-16`); generates random ULA `/48`; supports `Idempotency-Key`; writes atomic audit event; returns `ETag` and `Cache-Control: no-store`.
- `GET /api/v1/networks`, `GET /api/v1/networks/{net}` (`network:read`, P1): Returns network IPv4 prefix, IPv6 ULA `/48` prefix, and overlap status/advisory metadata; cursor-paginated list (`limit` default 50, max 200).
- `PATCH /api/v1/networks/{net}` (`network:update`, P1): Requires `If-Match` (`ETag`, returning `412` on stale value); rejects invalid prefixes or unsafe populated-network changes (`PG-16`).
- `DELETE /api/v1/networks/{net}` (`network:delete`, P1): Deletes only an empty network (must reject while active nodes exist; whether retained `removed` node tombstones block deletion or cascade is open under `PG-12`/`PG-16`).
- `GET /api/v1/networks/{net}/nodes`, `GET /api/v1/networks/{net}/nodes/{node}` (`node:read`, P1): Exposes assigned IPv4 and IPv6 addresses for authorized callers.
- `DELETE /api/v1/networks/{net}/nodes/{node}` (`node:delete`, P1): Transitions node to `removed` while retaining allocated addresses against P1 reuse (`ADR-031`).
- **Errors:** RFC 9457 Problem Details (`application/problem+json`), never exposing SQL errors, stack traces, or secrets.
- **Agent CLI (`P1-12`):** `zedhub status` displays the local node's assigned IPv4 and IPv6 addresses (and any host-overlap advisory when applicable); `zedhub ping <peer>` targets a peer's assigned IP or permitted identifier within P1 grant rules.
- **Console (`P4`):** Embedded SvelteKit console (`ADR-018` Accepted) arrives in Phase 4 (`AC-20`) and will use these exact REST endpoints without console-only shortcuts (`C-23`).

## 18 — Addressing, routing and DNS

This section defines the core P1 IPAM contract per [Addressing and routing](../../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) and [ADR-031](../DECISIONS.md#adr-031--p1-address-allocation-without-reuse):

1. **Per-network IPv4 prefix:**
   - Must be explicitly provided by the administrator at network creation (`ADR-031`); IPAM must **not** silently invent a default subnet mask or auto-pick a prefix.
   - By default, operators carve per-network prefixes from `100.64.0.0/10` (CGNAT shared space, `ADR-009`), while non-`100.64.0.0/10` private/configured prefixes are supported to avoid ISP or VPN collisions (`R-06`).
   - Invalid inputs (malformed CIDR, non-canonical host bits set if disallowed, link-local/multicast/loopback/unspecified/broadcast-only ranges, or prefixes outside approved bounds) must be rejected before persistence.
   - **P1 bounds (`ADR-077`):** Prefix lengths are `/16` through `/26` inclusive. The network and broadcast addresses are reserved; no gateway address is reserved.

2. **Per-network IPv6 ULA `/48`:**
   - Generated randomly by the controller inside `fd00::/8` with a `/48` prefix length (40 random global ID bits) using a cryptographically secure random source (`crypto/rand`).
   - Checked against existing networks in the controller database so two networks on the same controller do not receive colliding ULA `/48` prefixes. `collectAllULAPrefixes` collects at most `4096` networks (`initial value`, `ADR-141`); encountering another network fails closed with `network limit exceeded` before network creation, rather than checking an incomplete prefix collection.
   - **P1 layout (`ADR-079`):** Allocate the lowest free `/128` beginning at host offset `0x10000` of the network `/48` (`<prefix>::1:0`). Never allocate `::` or `::1`; do not reuse addresses in P1.

3. **Lowest-free deterministic allocation without reuse (`ADR-031`):**
   - For both IPv4 and IPv6, IPAM deterministically selects the lowest unallocated eligible address in the network's pool inside the membership transaction.
   - In P1, when a node transitions to `removed`, its IPv4 and IPv6 **remain occupied in `node_address_reservations`** and are never reassigned to subsequent nodes (`ADR-031`/`ADR-142`), even after maintenance prunes removed-node detail older than `90 days` (`initial value`).
   - Exhaustion of either the IPv4 pool or the IPv6 pool fails the entire enrollment transaction without creating a node or consuming a single-use pre-auth key.

4. **Host-overlap risk reporting (`R-06`, `PG-16`):**
   - Because `100.64.0.0/10` is shared with ISPs and other VPNs, creation/read of a network inside `100.64.0.0/10` (and agent startup/route checks) must report the known overlap risk clearly to operators without silently altering host routing tables.
   - **Overlap response (`ADR-078`):** A local host-route overlap is reported as a warning that it may shadow overlay addresses; unrelated host routes are not changed. Exact route inspection and diagnostic details remain open under `PG-16`.

5. **Routing and DNS boundaries:**
   - **Phase 4 routing (`PG-16`):** Subnet routes and exit nodes (`0.0.0.0/0`, `::/0`) are out of P1 scope; no peer receives routes wider than its assigned `/32` and `/128`.
   - **Phase 3 DNS (`PG-17`):** Assigned IPv4 and IPv6 addresses will later back `<node>.<network>.<base-domain>` (`zh.internal` initial value); P1-04 does not implement DNS.

## 19 — Failures, recovery and compatibility

| Failure class | Required behavior |
|---|---|
| **Controller loss or partition** | Existing nodes retain their previously assigned IPv4 and IPv6 addresses from the last valid netmap (`FR-09`, `NFR-16`); no new IPAM allocations can occur while the controller is unavailable. Cached-state lifetime and offline revocation bounds remain open under `SG-01`. |
| **Relay / direct-path loss** | Does not trigger IP reallocation; overlay addresses stay stable across transport disruptions and path switches (`NFR-17`). |
| **Host interruption / controller restart** | SQLite WAL persistence guarantees committed prefixes and node IP allocations survive controller crashes and restarts (`AC-04`). Uncommitted enrollment transactions roll back completely without leaving orphaned IPs or half-enrolled nodes. On ambiguous client failure during enrollment, identity-bound retry (`ADR-032`) returns the existing committed IPs. |
| **Pool exhaustion** | Enrollment fails deterministically with a clear non-secret error; no partial node, no consumed single-use pre-auth key, and no address reuse of removed nodes (`ADR-031`). |
| **Clock skew** | Lowest-free IP allocation and uniqueness checks do not depend on wall-clock time; audit timestamps follow `PG-29` clock expectations. Offline key expiry under clock skew remains `SG-01`. |
| **Mixed versions / future evolution** | Data model preserves `one network per node` in 1.0 (`ADR-010`) without schema choices that block post-1.0 multi-network support (`Q-06`). Netmap and control wire changes remain major-version compatible (`NFR-21`, `PG-08`, `PG-09`). |

## 20 — Threats, abuse cases, controls and detection

Canonical IDs follow [Attack Surface and Scenarios](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [Security Controls Baseline](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), and [Detection and Incident Response](../../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md).

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| **AB-03** | Peer IP ownership and tunnel traffic integrity; malicious member or controller-allocation defect attempts duplicate IP assignment, client-supplied IP override, or overly wide `AllowedIPs` to spoof another node's tunnel IP. | Controller-only transactional lowest-free IPAM with DB uniqueness per `(network, ip)`; reject client-claimed IPs; no P1 reuse of removed IPs (`ADR-031`); exact `/32` & `/128` `AllowedIPs` (`SC-06`, `SC-05`). | `DET-03` (source-validation/ACL drops without payload logging); `DET-06` (membership/netmap revision changes). | **P1 (P1-04 & P1-09):** Concurrent join race cannot yield duplicate IPs; client IP override rejected; removed node's IP not reassigned; forged source IP packet dropped (`AC-04`, `AC-06`). |
| **AB-21** | Diagnostics, logs, and errors; attacker or operator triggers invalid-prefix, pool-exhaustion, or DB-constraint errors expecting secret leakage (pre-auth keys, tokens, DB paths/internals). | Exclude all secret material and raw credentials from IPAM errors, RFC 9457 responses, audit payloads, and logs (`SC-11`, `NFR-12`). | `DET-08` (synthetic sentinel checks across logs, errors, metrics, and test output). | **P1 (P1-04):** Trigger invalid prefix, exhausted pool, and DB conflict errors with synthetic secret sentinels in request context; assert sentinels absent from all outputs (`AC-08`). |
| **AB-15** (early P1-03 check) | Network isolation; caller from network A queries or mutates network B's prefixes or node IP allocations. | Enforce network scope against resource's real network on every API/CLI lookup and mutation (`SC-10`, `SC-12`). | `DET-07` (denied cross-scope access and audit outcomes). | **P1 (if REST exposed in P1-03) / P3 full matrix:** Cross-network prefix read/update and node lookup fail closed with zero state mutation. |
| **AB-22** (residual context) | Controller DB theft; attacker reads SQLite/WAL/backups. | No private keys stored (`SC-15`); DB/backup encryption and custody remain `SG-05`. | `DET-10` (file/backup access signals). | **P5:** Verify DB dump contains no node private keys or raw secrets (`SG-05`). |
| **AB-24** (trust limit) | Compromised controller allocates IPs for a rogue node. | Controller is fully trusted for membership and IPAM in baseline (`SC-17`); `ADR-019` network lock is Proposed for P5. | `DET-06`, `DET-10`. | **P5:** Document baseline trust limit explicitly; test unsigned-peer rejection only if `ADR-019` is approved. |

## 21 — Test plan, acceptance and evidence

All tests below are **planned**; none have been executed because P1-04 implementation does not yet exist. Verification follows [Test Strategy](../../docs/TESTING/00-TEST-STRATEGY.md) and [P1-04 DoD](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-04--stable-ip-allocation-per-network):

| Layer | Planned checks | Acceptance / abuse mapping |
|---|---|---|
| **Unit / property** | Valid/invalid IPv4 CIDR parsing & canonicalization; random ULA `/48` format (`fd00::/8`, length 48) and intra-controller collision retry; lowest-free IPv4 and IPv6 selection order; boundary checks at eligible prefix limits (`PG-16`); pool exhaustion detection; overlap-risk detection/advisory generation (`PG-16`); deterministic non-reuse after node removal (`ADR-031`). | `FR-06`, `AC-04`, `R-06`. |
| **Storage integration (SQLite WAL)** | Real SQLite WAL repository tests: persist networks, prefixes, and node allocations across DB close/reopen (controller restart simulation); concurrent goroutine joins (`-race` on Linux VM) proving zero duplicate allocations; pool exhaustion rolls back entire enrollment transaction (no node, no consumed key); audit-write failure rolls back prefix create/update and node removal; uniqueness constraints reject duplicate `(network, ip)` and multi-network node joins (`ADR-010`). | `AC-04`, `AC-18`, `FR-01`, `FR-10`, `NFR-18`, `AB-03`. |
| **Component / API integration** | Network create/read/update and node read/delete routes (when exposed per P1-03) enforce scope, `If-Match` concurrency, and RFC 9457 error formatting; identity-bound enrollment retry returns exact existing IPs (`ADR-032`); attempt by client to specify/override IP fails closed. | `FR-37`, `AB-03`, early `AB-15`. |
| **Abuse & redaction (`test/abuse` + package tests)** | `AB-03`: attempted duplicate IP assignment, client-claimed IP, and cross-peer source-IP spoofing fail. `AB-21`: synthetic secret sentinels passed alongside invalid-prefix, conflict, and exhaustion paths never appear in logs, errors, metrics, or audit records. | `AB-03`, `AB-21`. |
| **Integration with P1-09 / NAT lab** | End-to-end Linux lab test (`make test-lab`): enrolled nodes receive IPv4 and IPv6 addresses, configure exact `/32` and `/128` peer `AllowedIPs`, exchange WireGuard traffic, and preserve assignments across controller restart. | `AC-04`, `AC-06`, `AC-07`. |

**Required execution commands & evidence (when implemented):** Run on the Linux build/lab host per [AGENTS.md](../../AGENTS.md) and [ADR-025](../DECISIONS.md#adr-025--no-ci-for-now) (`make check`, `make test` with `-race`, `make test-abuse`, `make test-lab`, `make build-all`), recording host, kernel, Go toolchain, git commit, exact commands, and sanitized test output in a `MEMORY/records/` entry. Note: this specification change touches no Go code or runtime behavior; no tests were run for this document.

## 22 — Delivery, operations, documentation and open decisions

| Area | Contract |
|---|---|
| **Phase work** | P1-04 depends on P0 exit acceptance, P1-01, and P1-03. Do not start P1-04 implementation (`WIP`) until P0 exits and blocking open gaps below are resolved by the product owner. |
| **Deployment / release** | No new network ports, TLS certificates, or release-signing changes. Operators configure each network's IPv4 prefix explicitly at creation (`ADR-031`). |
| **Operation** | Structured operational logs/metrics must record prefix exhaustion and overlap advisories without secrets or high-cardinality IP labels (`PG-27`, `PG-28`, `PG-29`, `Q-10`). Audit events capture network prefix mutations and node removals atomically (`NFR-18`). Backup/restore (`PG-21`, `PG-22`) must preserve both active and retained-removed allocations so restored controllers do not reassign previously used IPs (`ADR-031`). |
| **Documentation** | This specification creates no implementation claims and makes no incidental edits to `docs/PLAN/` or `docs/SECURITY/`. Any future deviation requires an ADR under [Task Conventions](../../TASKS/00-TASK-CONVENTIONS.md). |
| **Open decisions (BLOCKING for P1-04 WIP)** | 1. **`PG-16` (remaining P1 overlap details and later routing):** ADR-077 fixes IPv4 prefix lengths/reservations, ADR-078 freezes prefix/deletion after any node record and makes local overlap warning-only, and ADR-079 fixes IPv6 host layout. Exact host-route inspection/reporting details remain to be verified; Phase 4 route behavior remains outside this card. <br>2. **`PG-12` (Physical DB schema):** Exact SQLite DDL, primary/foreign key representations, uniqueness indexes covering retained `removed` allocations, migration numbering/tooling, and SQLite transaction isolation / `BEGIN IMMEDIATE` handling. <br>3. **`PG-01` (from P1-03 dependency):** Numeric CLI exit categories and P1-to-P3 bootstrap handoff remain open. |
| **Open decisions (Cross-cutting / later phases)** | `PG-08`/`PG-09` (enrollment & netmap protobuf wire fields); `SG-01` (offline cached-netmap validity & post-P1 IP reuse window); `SG-03` (numeric bounds); `SG-05` (DB encryption at rest); `PG-14` (agent packet-filter hook); `PG-16` P4 parts (subnet routes, exit nodes, conflict/precedence); `PG-27`/`PG-28`/`PG-29` (metrics, alerts, log rotation); `Q-06` (post-1.0 multi-network membership). |
| **Completion record** | After P1-04 implementation and verification pass on the Linux host, record evidence in `MEMORY/records/`, update `MEMORY/MEMORY-INDEX.md`, `MEMORY/CHANGELOG.md`, `TASKS/PROGRESS.md`, and `TASKS/PHASE-1-CORE-OVERLAY.md` in the implementation commit. |

Before implementation readiness review, confirm all relative links resolve, all unmeasured numbers remain labelled `initial targets` / `target` / `estimate`, Proposed status is preserved for `ADR-019`, and all open `PG-16` and `PG-12` items above receive explicit owner decisions rather than silent implementer assumptions.
