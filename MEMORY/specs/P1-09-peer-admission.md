# 09 — Authorized Peer Admission and Narrow WireGuard Configuration

**R20b filter read-back contract:** `ParseAndVerifyTableJSON` receives the trusted table and interface names. It compares the complete chain and set schema and every rule expression in per-chain order against a canonical representation of the ADR-055/056 plan, accounting for nftables 1.1.6 removal of redundant protocol dependencies. Handles and counter values do not affect policy equality; unknown objects/fields, duplicate JSON keys/objects, missing/extra rules, changed predicates or verdicts, and malformed set elements fail closed. Static contents are compared separately with the complete expected policy and gate state. Gate elements require the exact interface and bounded timeout/expiry (at most the ADR-045 24-hour lease ceiling); opening also verifies that the reported timeout does not exceed the requested TTL. Live tuples retain the ADR-056 family, 16-bit echo fields, cardinality and five-second lifetime bounds. Captured `closed`, `sets`, `open` and `live` listings remain immutable test evidence. Non-packet regressions map to AB-04/10/11/21; namespace manager smoke exercises create/verify/replace/verify/open/verify/close/delete. Packet behavior, both backends, crash handling and full Linux gates remain separate required evidence; parser acceptance of captured listings does not establish runtime packet enforcement.

**Status:** Specified — ADR-055/056/057/062/088/089/092/094/100 applied (fixed nftables layout, explicit outbound echo permission backed by `echo_grants`, bounded live sets, detach-on-failure, fresh-snapshot-only restart, v2 protected installation record, MTU 1280, wireguard-go/wgctrl/x/sys netlink, and nftables 1.1.6-only support in Phase 1). Remaining decisions/integration and unrun evidence are listed in section 22; no lab validation is claimed.

This specification defines the Phase 1 (`P1-09`) contract for authorized peer admission, minimal reciprocal peer visibility, narrow WireGuard configuration (`AllowedIPs`), and receiving-agent packet enforcement on Linux. It connects controller-side early grants (`ADR-029`, `ADR-043`) and netmap `policy_revision` delivery (`ADR-051`) to `zedhubd` WireGuard data-plane configuration and agent-owned `nftables` enforcement (`ADR-042`) without claiming that any code, packet filter, or lab validation is implemented.

## 01 — Metadata and traceability

| Field | Value |
|---|---|
| Task and phase | `P1-09` — Authorized peer admission and narrow WireGuard configuration, Phase 1 Core Overlay; surfaces: `controller`, `agent`. Depends on `P1-04`, `P1-05`, `P1-07`, and accepted Phase 0 exit (`P0-10`). |
| Baseline and authoring date | Zedhub baseline `2026-12-02`; authored `2026-12-02`. |
| Decision status | Accepted ADRs: `ADR-002` (L3 WireGuard, `wireguard-go` default / Linux kernel when available), `ADR-003` (controller authority), `ADR-006` (key separation), `ADR-009` and `ADR-031` (addressing, exact `AllowedIPs`), `ADR-010` (network tenancy), `ADR-013` (default deny, receiving-agent enforcement), `ADR-015` (subnet/exit deferred to P4), `ADR-024` (single controller), `ADR-029` (P1/P2 ping-only grants, minimal reciprocal view, deny barrier), `ADR-030` (snapshots/deltas, transactional outbox), `ADR-042` (agent-owned `inet` `nftables` receiving filter on tunnel `input`/`forward`, atomic updates, drop gate), `ADR-043` (echo-only initiation with live-request matched replies, no ICMP errors in P1), `ADR-044` (Linux `/run/zedhub/agent.sock` ownership/modes/peer checks), `ADR-045` (24 h offline snapshot lease bounded by `not_after - 5 min`), `ADR-046` (initial numeric budgets for control/netmap), `ADR-051` (typed netmap wire contract, durable per-network `policy_revision`, per-view outbox cutover, snapshot lease timestamps). Additional accepted decisions: `ADR-055` (fixed filter and detach), `ADR-056` (bounded live echo state), `ADR-057` (fresh-snapshot-only restart), `ADR-062` (`echo_grants` is the source of `may_initiate_echo`, with atomic grant mutation audit/revision/outbox), `ADR-100` (Phase 1 supports nftables `1.1.6` only; any other version is refused and the gate stays closed); `ADR-058` record integration delegated to P1-08. Proposed ADR: `ADR-019` (network lock, P5). Remaining decisions/integration and evidence: see section 22. |
| Traceability | Functional: `FR-01`, `FR-05`, `FR-06`, `FR-08`, `FR-09`, `FR-10`, `FR-11`, `FR-12`, `FR-13`, `FR-22`, `FR-36` (P1 audit); NFR: `NFR-08`, `NFR-09`, `NFR-10`, `NFR-11`, `NFR-12`, `NFR-13`, `NFR-16`, `NFR-18`, `NFR-21`; Constraints: `C-02`, `C-03`, `C-04`, `C-08`, `C-09`, `C-14`, `C-15`, `C-18`, `C-20`, `C-25`, `C-26`, `C-27`, `C-28`, `C-30`, `C-31`, `C-34`, `C-40`; Risks: `R-08`, `R-09`, `R-10`, `R-12`, `R-16`; Acceptance: `AC-06`, `AC-07`, `AC-18`; Security controls: `SC-01`, `SC-04`, `SC-05`, `SC-06`, `SC-08`, `SC-11`, `SC-12`, `SC-17`, `SC-18`; Abuse cases: `AB-03`, `AB-10`, `AB-11`, `AB-12`, `AB-04`, `AB-15`, `AB-21`, `AB-24`. |
| Review roles | Controller/policy implementation review, Linux agent/WireGuard data-plane review, security review, and operator/lab review. No named assignees. |

## 02 — Problem and intended outcome

In Phase 1, two enrolled Linux nodes in the same network (one behind NAT and one directly reachable) must exchange WireGuard-encrypted traffic (`AC-06`), while preserving Zedhub's hard security invariants from the very first packet: default deny, minimal peer visibility, receiving-agent enforcement on every packet, and exact `AllowedIPs`. The full JSON ACL compiler and policy engine are scheduled for Phase 3 (`P3`), and subnet routers/exit nodes are scheduled for Phase 4 (`P4`).

`P1-09` resolves how `zedhub-controller` and `zedhubd` enforce these invariants in Phase 1 before the P3 compiler exists. Specifically:
- No membership or tag automatically permits peer-to-peer traffic or discloses peer lists.
- Traffic is permitted only via explicit, audited administrator grants between two named active nodes for ICMP/ICMPv6 Echo Request initiation (`ICMPv4` type 8 code 0, `ICMPv6` type 128 code 0), with each initiation direction granted separately (`ADR-029`, `ADR-043`, `PG-04`); Echo Replies (`ICMPv4` type 0 code 0, `ICMPv6` type 129 code 0) are permitted only when reversing a live request recorded by the initiating agent, and no ICMP error classes pass in P1 (`ADR-043`).
- For a unidirectional grant `A -> B`, both endpoints receive only the minimal reciprocal peer data required for WireGuard setup (`ADR-029`, `SG-14`), while `B` remains unable to initiate toward `A`, and unrelated node `C` remains invisible to both.
- Every WireGuard peer's `AllowedIPs` equals only that peer's controller-assigned IPv4 and IPv6 tunnel addresses (never a subnet or network-wide CIDR), preventing tunnel source-IP spoofing (`AB-03`).
- Receiving-agent packet enforcement runs in an agent-owned `inet` `nftables` table on the tunnel interface `input` and `forward` paths with identical semantics for `wireguard-go` and kernel WireGuard (`ADR-042`), and view updates execute behind a fail-closed deny barrier (`ADR-029`, `ADR-042`, `SG-16`) with `policy_revision` monotonicity and integrity checks (`ADR-051`) so a new peer/route is never active under an older, wider filter.

Success is demonstrated by automated unit, storage, protocol, abuse (`AB-03`, early `AB-10`/`AB-11`/`AB-12`, `AB-04`, `AB-15`, `AB-21`), and Linux NAT-lab tests showing allowed ping succeeds in the granted direction only, reverse initiation fails, non-echo protocols fail, spoofed source IPs fail, and unrelated nodes receive zero peer disclosure. No code or test execution is claimed by this specification.

## 03 — Scope, exclusions and dependencies

**Included in `P1-09`:**
- Controller-side management and persistence of explicit P1 directed node-to-node ICMP/ICMPv6 echo grants with transactional audit events (`ADR-029`, `PG-04`).
- Compilation of per-node peer admission views using minimal reciprocal disclosure (`ADR-029`, `SG-14`) for `active` nodes within the same network.
- Agent-side Linux interface initialization (`wireguard-go` userspace by default; Linux kernel WireGuard when available per `ADR-002`), peer configuration with exact host-only `AllowedIPs` (hard rule 6), and receiving-agent packet filter enforcement in an agent-owned `inet` `nftables` table on the tunnel interface `input` and `forward` paths (`ADR-042`), enforcing `ADR-043` echo-only initiation with matched replies and zero ICMP errors.
- Deny-barrier view installation (`ADR-029`, `ADR-042`, `ADR-051`, `SG-16`): validate complete view including `policy_revision` monotonicity and consistency, close the `nftables` drop gate, clear disallowed/stale live request state, atomically replace nftables sets, then install peers/routes under the closed barrier (ADR-055) without touching unrelated tables, verify, and reopen gate (keeping gate closed on failure).
- Required P1 abuse-case test definitions for `AB-03`, early `AB-11` (subset), early `AB-12` (subset), and supporting `AB-04`, `AB-10`, `AB-15`, `AB-21` checks.

**Excluded from `P1-09` (preserving [01-PRODUCT-SCOPE.md](../../docs/PLAN/01-PRODUCT-SCOPE.md) and phase gates):**
- Full JSON ACL schema, users/groups/tags selectors, TCP/UDP port rules, and policy test assertions (`P3`, `PG-03`).
- Interactive login, `pending` node approval workflow, node-key rotation/re-authentication UI/API (`P3`, `PG-18`).
- Relay forwarding, STUN, disco probing, and hole punching (`P2`, `PG-10`, `PG-11`, `PG-13`).
- Internal DNS resolver and split DNS (`P3`, `PG-17`).
- Subnet routers (`AllowedIPs` beyond node tunnel addresses) and exit nodes (`0.0.0.0/0`, `::/0`) (`P4`, `ADR-015`, `PG-16`).
- Windows (Wintun) and macOS (`utun`) data-plane integration (`P4`, `ADR-016`).
- L2 bridging, broadcast/multicast emulation, mobile clients, SaaS dependencies, Kubernetes operators, and copied third-party VPN source (`ADR-002`, `ADR-020`, Hard rule 17).
- Network lock offline admin signatures (`ADR-019` Proposed, `P5`, `SG-08`).

**Dependencies and prerequisites:**
- `P0-10` (Phase 0 exit gate) must be accepted before any P1 implementation begins.
- `P1-04` (stable per-network IPv4/IPv6 IPAM) provides each node's exact assigned tunnel addresses.
- `P1-05` (pre-auth enrollment) provides `active` node membership and network binding.
- `P1-07` (machine-key challenge authentication) binds control sessions to authenticated node identities.
- `P1-08` (netmap snapshots and deltas) delivers the compiled peer admission and filter views; `P1-10` integrates `P1-09` into the full `zedhubd` Linux daemon lifecycle.
- Remaining decisions/integration and evidence are listed in section 22. ADR-055/056/057 settle the nftables layout, outbound permission, live-set bounds, detach-on-failure and restart behavior; `PG-14` MTU/packet queues and unresolved `PG-09` protected installation metadata remain implementation dependencies.

## 04 — Actors, ownership and permissions

| Actor | Scope | Authority and boundaries |
|---|---|---|
| Host/Bootstrap Administrator (`zedhub-controller admin ...`) | Global (controller host) | Authorizes P1 directed peer grants (`A -> B`) and revocations on the controller host. Acts with `owner` authority under [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) and writes an atomic audit event. Interim authentication/authorization contract for host CLI vs P1 routes remains `PG-01`. |
| Future RBAC Roles (`owner`, `network-admin`, `network-auditor`, `member`) | Global / single network | Defined in accepted `ADR-026` ([01-ADMIN-RBAC.md](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md)): `owner` and `network-admin` hold `policy:write` within scope; `network-auditor` holds `policy:read` only; `member` has no policy/route read or write privileges. No member or node may self-grant peer access or read network-wide peer inventories. |
| Controller (`zedhub-controller`) | Authoritative coordination service | Sole Policy Decision Point (PDP). Compiles per-node peer visibility and inbound filter rules from committed grants and node lifecycle states. Trusted for membership until `P5` optional `ADR-019` network lock (`AB-24`). |
| Member Node Agent (`zedhubd`) | Single node, single network (`ADR-010`) | Policy Enforcement Point (PEP). Holds local private keys, configures WireGuard peers/routes from verified controller views only, and enforces inbound packet filtering on every received overlay packet. |
| Sending Peer (`Node A` / `Node B`) | Untrusted on the wire | Cryptographic possession of a valid WireGuard node key proves packet origin identity only; it never grants initiation permission, reverse initiation, or source-IP ownership outside assigned `AllowedIPs`. |
| Unprivileged Host User / Untrusted Network Caller | Untrusted | Cannot read node private keys, manipulate the WireGuard interface, routes, or packet filter, or invoke privileged `zedhubd` local socket actions (`AB-20`, `SG-06`). |

UI hiding never provides authorization (Hard rule 5). A node requesting another network ID or claiming tags in enrollment/control messages cannot acquire peer visibility or packet grants (`ADR-029`, `ADR-032`).

## 05 — User flows and state transitions

Peer admission uses the canonical node lifecycle states from [09-ENROLLMENT-AND-NODE-LIFECYCLE.md](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) (`pending`, `active`, `expired`, `disabled`, `removed`) combined with administrative grant state (`absent` or `granted`) and the agent's local packet-gate state (`closed` or `open`).

| Flow | Initiating actor | Prior state | Authorization | Event | Resulting state | Observable output |
|---|---|---|---|---|---|---|
| Normal directed grant (`A -> B`) | Authorized admin | `A` and `B` `active` in same network `N`; grant `absent` | Controller admin authorization (`PG-01` / `ADR-026`) | Admin creates grant `A -> B` (ICMP/ICMPv6 Echo Request initiation); transaction commits grant + `policy_revision++` + audit + outbox (`ADR-030`, `ADR-051`) | Grant `A -> B` `granted`; `A` and `B` receive minimal reciprocal view (`ADR-029`) at new `policy_revision` | Both `A` and `B` configure WireGuard peer for each other with exact host `AllowedIPs`; `A` can send Echo Request (`8/0` v4, `128/0` v6) to `B` and accept matched Echo Reply (`0/0` v4, `129/0` v6) reversing its live recorded request (`ADR-043`); `B` cannot initiate to `A`; no ICMP errors pass; unrelated `C` sees neither |
| Denied cross-network grant | Authorized or scoped caller | `A` in network `N1`, `B` in network `N2` | Rejected by network tenancy check (`ADR-010`) | Attempt to grant `A -> B` across networks | Unchanged (no grant, no netmap change) | Error returned; audit/security failure recorded without secrets (`AB-15`) |
| Denied grant to non-active node | Admin or node | Target node `pending`, `expired`, `disabled`, or `removed` | Lifecycle guard fails closed | Attempt to admit non-active peer into active peer view | Non-active node remains excluded from peer views; if an existing active peer transitions to `disabled`/`expired`/`removed`, new view removes it | Peers drop the removed/disabled/expired WireGuard peer and close/clear flows behind the deny barrier |
| Denied reverse initiation or unsolicited reply (`B -> A`) | Node `B` | `A -> B` `granted`; `B -> A` `absent` | Receiving agent `A` `nftables` filter + live-request reply matcher (`ADR-042`, `ADR-043`) | `B` sends unsolicited ICMP Echo Request, unmatched Echo Reply, ICMP error packet, or TCP/UDP packet to `A` | No state change; gate remains in steady state | `A` drops packet at agent-owned `inet` `nftables` filter / reply matcher (`DET-03`); `B` receives no reply (`AB-11`); a prior valid Echo Reply never grants `B -> A` initiation (`ADR-043`) |
| Denied source-IP spoofing | Compromised `Node A` | `A -> B` `granted` | WireGuard `AllowedIPs` + `B` inbound filter | `A` injects packet with source IP of `C` or unassigned IP inside WireGuard tunnel to `B` | No state change | WireGuard cryptokey routing on `B` rejects packet because source IP is outside `A`'s exact `AllowedIPs` (`AB-03`, `DET-03`) |
| Interrupted / failed view install or `policy_revision` integrity error | `zedhubd` | Gate `open` on revision `R` | Authenticated netmap view `R'` | View validation fails, `policy_revision` regresses on delta or repeats `R` with different effective policy (`ADR-051`), OR `nftables`/peer/route installation or verification fails inside deny barrier (`ADR-042`) | Packet gate stays `closed` (`ADR-029`, `ADR-042`, `ADR-051`, `SG-16`); no partial permissive state | ADR-055 filter/install failures detach with `filter_unavailable`; overlay traffic fails closed; error logged without secrets (`AB-10`, `AB-21`); awaits resync / valid higher `policy_revision` (ADR-057 fresh-snapshot-only restart) |
| Revoke grant (`A -> B`) | Authorized admin | `A -> B` `granted` | Controller admin authorization | Admin revokes grant `A -> B` in transaction with `policy_revision++` + audit + outbox (`ADR-051`) | Grant `absent`; new higher-`policy_revision` view removes peer `B` from `A` and `A` from `B` (unless `B -> A` exists) | Agents run deny barrier, clear live recorded echo-request state for revoked flow/prior revision (`ADR-043`), atomically replace nftables sets and separately update WireGuard/routes behind the closed barrier (ADR-055), and reopen gate; subsequent pings and late replies fail |
| Host interruption / restart | Host / `zedhubd` | Established overlay | Exclusive local ownership | Controller-only interruption OR daemon restart | A running daemon preserves ADR-045 leased tunnels during controller loss; every daemon restart closes/readbacks the gate and clears live sets | ADR-057: wait for a new authenticated full snapshot; controller unavailable means gate closed, regardless of disk record validity |

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| `FR-01`, `FR-05`, `FR-10` | Enforce single-network tenancy and `active` lifecycle state before admitting any node into another node's peer view. `pending`, `expired`, `disabled`, and `removed` nodes are never emitted as active WireGuard peers. | Cross-network or non-active nodes never appear in compiled peer views or WireGuard peer tables. | Unit/repo visibility tests; `AB-12`, `AB-15` |
| `FR-06`, `FR-13`, `C-26` | Construct every peer's WireGuard `AllowedIPs` from exact controller-assigned node tunnel addresses only (`/32` IPv4, `/128` IPv6 ULA from `P1-04`). Prohibit subnet/network/default CIDRs in P1. | `wg` / WireGuard interface inspection shows strictly `/32` and `/128` host entries per peer; packets with forged source IPs fail cryptokey routing. | `AB-03` source-spoofing unit and Linux NAT-lab tests |
| `FR-11`, `C-02`, `C-03` | Configure L3 point-to-point WireGuard peers on Linux using `wireguard-go` by default and Linux kernel WireGuard when available, without L2 bridging or broadcast/multicast emulation. | Bidirectional encrypted IPv4 and IPv6 ICMP echo over WireGuard between permitted peers in Linux lab (`AC-06`). | Linux NAT-lab direct-connectivity tests (`P1-10`, `P1-13`) |
| `FR-12`, `NFR-08` | Transmit and configure only Curve25519 WireGuard node public keys in peer views; private keys remain exclusively on the generating host. | Controller DB, netmap payloads, and agent diagnostics contain public keys only. | Inspection + `AB-21` sentinel checks |
| `FR-22`, `NFR-10`, `NFR-11` | Enforce default deny (`ADR-013`, `ADR-029`, `ADR-042`, `ADR-043`) in an agent-owned `inet` `nftables` table on the tunnel interface `input` and `forward` paths: permit only explicit audited directed grants (`A -> B`) for Echo Request initiation (`ICMPv4` 8/0, `ICMPv6` 128/0) and Echo Replies (`ICMPv4` 0/0, `ICMPv6` 129/0) that reverse a live recorded request; drop all ICMP error classes, reverse Echo Requests, TCP/UDP, and ungranted traffic. | Unsolicited reverse `B -> A` echo requests, unmatched echo replies, all ICMP errors, TCP/UDP traffic, and ungranted `A -> C` traffic are dropped at the receiving agent's `nftables` filter without touching unrelated tables (`ADR-042`, `ADR-043`). | Early `AB-11` and `AB-10` negative packet tests |
| `ADR-029` (`SG-14`) | Compile minimal reciprocal peer view for `A -> B`: emit only `{peer_id, node_public_key, assigned_ipv4, assigned_ipv6}` (plus transport endpoint metadata needed for connectivity once direct/NAT endpoints are exchanged) to `A` and `B`. Unrelated node `C` receives neither. | Inspecting `C`'s netmap and WireGuard peer list shows zero entries for `A` or `B`. | Early `AB-12` peer-visibility isolation tests |
| `ADR-029` (`SG-16`), `ADR-042`, `ADR-051` | Apply view updates behind the deny barrier: validate full view and `policy_revision` (`delta >= installed`; `same policy_revision` with differing effective policy fails closed + resyncs) -> close `nftables` drop gate -> clear stale live echo-request/flow state -> atomically replace nftables sets, then install peer and route state under the closed barrier (ADR-055) -> verify -> reopen gate. Keep gate closed on failure; rollback uses a higher `policy_revision` only. | Fault-injected installation failure or `policy_revision` integrity error leaves the `nftables` drop gate closed (zero leaked packets) rather than running new peers with stale filters. | Fault-injection deny-barrier tests (`AB-10`, `AB-11`) |
| `FR-08`, `FR-09`, `NFR-16` | Preserve established authorized tunnels across controller restarts using the last valid authenticated snapshot within the `ADR-045` / `ADR-051` 24 h offline lease (`initial value`) bounded by `not_after - 5 min` (running daemon only; ADR-057 forbids disk reopening and SG-01 revocation evidence remains open). | Ongoing permitted ping continues across controller restart in Linux lab (`AC-07`), while unauthorized peers remain excluded and expired leases close the gate. | Lab controller-restart continuity test (`P1-10`, `P1-13`) |
| `FR-36`, `NFR-18` | Commit every P1 grant creation/revocation together with its durable `policy_revision` increment (`ADR-051`), audit event, and netmap outbox record (`ADR-030`, `ADR-051`) in a single database transaction. | Rolled-back audit or outbox write leaves no persisted grant, leaves `policy_revision` unchanged, and emits no netmap update. | Storage transaction fault-injection test (`AC-18`) |

No functional requirement in [02-REQUIREMENTS.md](../../docs/PLAN/02-REQUIREMENTS.md) is weakened or bypassed.

## 07 — Quality targets and measurement

Applicable non-functional contracts: `NFR-08` through `NFR-13`, `NFR-16`, `NFR-18`, `NFR-21`, and `NFR-27`.

In accordance with [03-NON-FUNCTIONAL-REQUIREMENTS.md](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md) and [00-TARGETS-AND-METHOD.md](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md):
- **Scale context (`Q-02`):** Small initial target deployment: up to 5 networks, 50 nodes per network, 20 concurrent relayed sessions (`target`, `Q-02`).
- **Pending numeric targets (`PG-05`):** Exact numeric thresholds for `NFR-01` (direct-path setup time), `NFR-03` (netmap/policy update fan-out and local deny-barrier apply duration), and `NFR-04` (agent memory footprint in `wireguard-go` vs kernel WireGuard modes) remain **target pending** under `PG-05` and are not invented here.
- **Numeric resource budgets (`ADR-046`, `SG-03`):** `ADR-046` sets `initial values` for control-plane transport and netmap bounds (`1 MiB` serialized control message, `49` peers per recipient view, `256 KiB` serialized delta, `8` entries or `512 KiB` per-subscriber queue, `1` subscription per node, `250` controller streams, `10 s` unary / `15 s` handshake / `5 s` stream write deadlines, `1`–`60 s` full-jitter backoff). ADR-055 fixes the chain/set layout; ADR-056 sets 2,048 live entries per family (4,096 combined), 5-second insertion timeout and 1-second garbage collection (all `initial value`), without userspace packet queues or conntrack authorization. Remaining grant/collection bounds stay open under `PG-04`/`SG-03`; MTU and packet-queue sizing stay open under `PG-14`. ADR-060 admission budgets belong to P1-06/P1-07; performance evidence is unrun.
- **Measurement boundaries:** When measured in `P1-13` and `P5`, reports must record source revision, Go toolchain, Linux kernel version, `wireguard-go` vs kernel WireGuard backend, hardware, topology, monotonic setup/barrier-pause durations, drop rates, and both IPv4 and IPv6 observations without asserting unmeasured guarantees.

## 08 — Architecture and trust boundaries

```text
+-----------------------------------------------------------------------+
| Controller (zedhub-controller) — Policy Decision Point (PDP)         |
|  - Host admin CLI / P1 grant store + atomic audit + outbox (SQLite)   |
|  - Compiles per-node minimal reciprocal views (ADR-029, SG-14)        |
|  - Trusted for membership until P5 ADR-019 network lock (AB-24)       |
|  - Holds NO node private keys; sees NO user traffic plaintext         |
+-----------------------------------+-----------------------------------+
                                    | TLS 1.3 / gRPC (outbound from agent;
                                    | ADR-021/034 Cloudflare edge or direct)
                                    v
+-----------------------------------+-----------------------------------+
| Receiving Agent (zedhubd) — Policy Enforcement Point (PEP)           |
|  - Holds local Ed25519 machine key + Curve25519 node private key      |
|  - Validates complete netmap view, bounds (ADR-046), & policy_revision   |
|  - Deny barrier (SG-16): close drop gate -> clear stale request/flow |
|                          state -> atomic nft sets; WG/routes -> verify |
|  - WireGuard peer table: AllowedIPs = peer assigned IPs ONLY (/32,/128)|
|  - Agent-owned inet nftables table on tunnel input/forward (ADR-042)   |
|  - Echo-only grants + live-request reply matcher; no ICMP errors (-043)|
+-----------------------------------+-----------------------------------+
                                    ^
                                    | Encrypted WireGuard UDP (direct in P1)
                                    | Plaintext exists ONLY inside host A / B
+-----------------------------------+-----------------------------------+
| Sending Peer (Node A / Node B) — Untrusted on data plane              |
+-----------------------------------------------------------------------+
```

Trust boundaries ([00-ASSETS-AND-TRUST-BOUNDARIES.md](../../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md)):
1. **Controller to Agent:** The controller is authoritative for membership, public keys, assigned addresses, and directed grants (until optional `P5` `ADR-019` network lock). Under `ADR-034`, if deployed behind Cloudflare Tunnel, Cloudflare is a trusted control-plane edge that terminates TLS and can observe/modify control messages; node private keys and WireGuard-encrypted user traffic are never exposed to the controller or edge.
2. **Peer to Receiving Agent:** Every inbound WireGuard packet is authenticated cryptographically to a specific peer Curve25519 node public key, checked for source-IP ownership via exact `AllowedIPs`, and then evaluated by the receiving agent's inbound packet filter before host IP delivery ([04-DATA-PLANE-WIREGUARD.md](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md)).
3. **Plaintext boundary:** Plaintext IP packets exist only inside the sending and receiving endpoint hosts after WireGuard decryption and successful filter admission.

## 09 — Control protocol contract

Peer admission state is distributed solely over the authenticated gRPC/TLS 1.3 netmap stream (`P1-06`, `P1-07`, `P1-08`) defined in [00-CONTROL-PROTOCOL.md](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) and [01-NETMAP.md](../../docs/PROTOCOL/01-NETMAP.md).

- **Netmap wire schema (`ADR-051`):** Currently `proto/zedhub/control/v1/control.proto` defines only `ControlEnvelope` (`protocol_major`, `protocol_minor`). `ADR-051` settles the typed netmap message family (`NetmapEnvelope`, `NetmapSnapshot`, `NetmapDelta`, `SelfNode`, `PeerView`, `InboundEchoGrant`, `InboundFilterUpdate`) carrying `uint64 policy_revision` and snapshot lease timestamps (`lease_issued_unix_s`, `lease_expires_unix_s` per `ADR-045`), to be written to `proto/` in `P1-08` and reviewed with `buf breaking`. Control RPC factoring and challenge/version-hello messages remain governed by `ADR-048` / `PG-08`.
- **Envelope, ordering, and `policy_revision` (`ADR-030`, `ADR-051`):** Every snapshot and delta is bound to the authenticated recipient node ID and network ID, carrying a `history_epoch`, 64-bit per-view `seq` (`base_seq`), and durable per-network monotonic `uint64 policy_revision`. Initial subscription and reconnects deliver a full snapshot; subsequent committed grant or membership changes deliver consecutive deltas against the installed base, or trigger resubscribe if a gap/conflict occurs. A delta must carry `policy_revision >= installed_policy_revision`; a snapshot may establish a higher `policy_revision` after an epoch change; the same `policy_revision` with different canonical effective policy is an integrity error requiring resynchronization and fail-closed gating (`ADR-051`).
- **Minimal peer representation (`ADR-029` / `SG-14`):** For an active grant `A -> B`, the netmap view delivered to `A` and `B` includes only the permitted peer's node ID, Curve25519 node public key, assigned IPv4/IPv6 tunnel addresses, node-key validity metadata, and (when direct connectivity requires it) permitted endpoint address. Unrelated nodes and unpermitted peers are omitted entirely.
- **Inbound filter representation (`ADR-029`, `ADR-043`, `ADR-051`, `PG-04`):** Each node's netmap carries the compiled `InboundEchoGrant` list for that node (in P1: authorized peer node IDs / source tunnel IPs allowed to initiate ICMP/ICMPv6 Echo Requests `8/0` / `128/0` toward this node; `InboundFilterUpdate` uses `replace_all = true` in P1 per `ADR-051`), while Echo Replies (`0/0` / `129/0`) are authorized at the initiating agent solely by matching a live recorded request (`ADR-043`).
- **Compatibility and parser bounds:** Every decoded message and collection must enforce `ADR-046` initial budgets (`1 MiB` control message, `49` peers per view, `256 KiB` delta, `8` entries / `512 KiB` subscriber queue) and remaining per-field/CPU limits (open in `SG-03`), with a fuzz target for every parser (`AB-04`, Hard rule 9). Protocol evolution within `v1` must pass `buf breaking` (`NFR-21`, Hard rule 16).

- **Outbound authorization amendment (ADR-055):** `PeerView` field `7: bool may_initiate_echo`, default false, controls `grant_out*`. Snapshots and upserts carry its full value; false/missing never grants initiation from reciprocal visibility. P1-08 owns the additive protobuf change and `buf breaking` review. The exact filter mapping is in section 10.

## 10 — Data plane and WireGuard

This section applies ADR-002/029/042/043/051/055/056/057 and [the WireGuard data-plane contract](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md). Linux uses `wireguard-go` by default and kernel WireGuard when available. Both require the identical filter, barrier and failure semantics below; parity is not established until both are tested.

Every P1 peer's `AllowedIPs` and owned peer routes are exactly its assigned IPv4 `/32` and IPv6 `/128` addresses (omit a family only if unallocated). Reject wider, overlapping or unassigned prefixes before installation; no network/subnet/default routes in P1 (Hard rule 6, ADR-031). WireGuard authenticates the peer key and binds the inner source address before the receiving filter. Locally originated traffic passes the output gate and request recorder before encryption; decrypted ingress passes the early fragment gate and input filter before host delivery. All overlay forwarding is denied in P1 (ADR-055).

### Fixed table, chains and sets (ADR-055)

The agent owns one `inet zedhub_filter` table per agent/network namespace, with one managed tunnel interface (ADR-010). `IF` below means the already validated, agent-owned tunnel interface name, not a wildcard, prefix, underlay interface, or arbitrary caller-supplied nft expression. All base chains use `type filter`, `policy accept`; rules jump into overlay handling only for the stated interface match. Every overlay path has an explicit terminal drop. Base-chain accept does not override a drop in another administrator-owned table.

| Chain | Hook | Priority | Scope and behavior |
|---|---|---|---|
| `pre_frag` | `prerouting` | `-450` | `iifname IF` only: reject inner fragments before the conventional defragmentation priority `-400`; apply the closed gate here as well. |
| `out_frag` | `output` | `-450` | `oifname IF` only: same early fragment and gate checks for locally generated traffic. |
| `in_filter` | `input` | `-10` | `iifname IF`: gate, source/destination binding, then `echo_in`; all other interfaces continue. |
| `fwd_filter` | `forward` | `-10` | Drop every packet with `iifname IF` OR `oifname IF` in P1. Subnet/exit/transit routing is out of P1. |
| `out_filter` | `output` | `-10` | `oifname IF`: gate, local source/known destination binding, then `echo_out`. |
| `gate` | regular chain | none | Return only when the matched managed ingress or egress interface is present in `gate_open`; otherwise drop. Callers scope the jump to `IF`. |
| `echo_in` | regular chain | none | Explicit inbound Echo Request grant OR exact live-request Echo Reply match; terminal drop. |
| `echo_out` | regular chain | none | Explicit outbound Echo Request permission plus successful live-state recording; Echo Reply only toward a current inbound-granted peer; terminal drop. |

Priority numbers are exact ordering choices (ADR-055), not latency targets. Pre-defragmentation ordering must be demonstrated on supported kernels for decrypted TUN and kernel-WireGuard reinjection; reject an unsupported host instead of assuming input-hook fragment checks suffice. Other tables may further deny traffic; the agent never adjusts their priorities or rules to make ping succeed.

| Named set | Key type / exact semantic key | Bound and source |
|---|---|---|
| `gate_open` | `ifname`, singleton value `IF`; timeout flag | Maximum 1 element (`initial value`); empty means closed. Check ingress or egress interface membership as appropriate. On reopening use a timeout no greater than remaining authenticated snapshot lease or earliest installed node-key expiry minus the accepted skew margin, rounded down to kernel timer precision. Zero/negative lifetime means remain closed. Never extend it from a delta or solely from a timer tick. |
| `self4`, `self6` | `ipv4_addr`, `ipv6_addr` | Maximum 1 each (`initial value`); assigned local address only. |
| `peer4`, `peer6` | `ipv4_addr`, `ipv6_addr` | Maximum 49 each (`initial value`, ADR-046); each address resolves uniquely to one active peer identity/key. |
| `grant_in4`, `grant_in6` | `ipv4_addr . ipv4_addr`, `ipv6_addr . ipv6_addr`; `(peer source, self destination)` | Maximum 49 each (`initial value`); deduplicated explicit inbound grants only. |
| `grant_out4`, `grant_out6` | same address-pair types; `(self source, peer destination)` | Maximum 49 each (`initial value`); explicit outbound permission only, never the reciprocal peer list. |
| `live4`, `live6` | `typeof ip saddr . ip daddr . icmp id . icmp sequence`; v6 uses `ip6` / `icmpv6` | Logical `(initiator address, responder address, identifier, sequence)`; address fields 32/128 bits and each echo field 16 bits. Separate families; timeout/dynamic sets; maximum 2,048 per family, 4,096 per agent, 5-second timeout from first insertion and 1-second garbage-collection interval (all `initial value`, ADR-056). Use nft `typeof` declarations to retain the actual echo-field datatype. |

Network ID, local node ID, active `policy_revision`, and the address-to-peer-ID/key mapping belong to the table's single verified installation context. They are **not read from unauthenticated packet bytes**. Clear both live sets whenever network, recipient, revision, peer identity/key, address ownership, or installation generation changes; flush them on every barrier for simplicity. This scopes each stored tuple to exactly one network/revision/identity mapping, including an equal-revision endpoint-only update. P1's exact, unique `/32` and `/128` AllowedIPs bind inbound source addresses to authenticated WireGuard peers; nft address sets alone cannot establish that identity (ADR-055/056).

### Explicit outbound permission (ADR-055)

`PeerView` gains `7: bool may_initiate_echo`, default false, as an ADR-055 amendment to the ADR-051 field table. True means the recipient node has an explicit current echo initiation grant to that peer; false still allows minimal reciprocal key/address disclosure and replying to inbound-granted requests. Full snapshots and peer upserts carry its complete value; revocation sends an upsert with false or removes the peer. Include the flag in effective-policy consistency checks and protected persisted state. `grant_out*` is built only from true flags. P1-08 must add the field to `proto/` and review schema/version capability checks with `buf breaking`; no schema is implemented by this specification. An older sender, missing field, or unsupported permission representation yields no outbound permission, never an inferred grant.

### Echo matching, exhaustion and fragments (ADR-055/056)

- Before recording an outbound request, require the open gate, correct local source, the peer destination in `grant_out*`, and exactly v4 type/code `8/0` or v6 `128/0`. Record its tuple using insertion that does not refresh an existing element's expiration; an inbound packet never inserts or extends a live-request entry.
- Acceptance of the outbound packet is a **separate positive membership check after insertion**, with a terminal drop if insertion failed or the key is absent. A full set must never fall through to an unconditional accept. Memory-allocation failure follows the same drop path. Existing live entries remain usable; no eviction of a live entry to admit a new request. Distinct families have separate fixed quotas; unused v4 quota is not silently borrowed by v6. No per-peer fairness guarantee is claimed.
- An inbound reply must be v4 `0/0` or v6 `129/0`, come from the uniquely bound peer address, target the local assigned address, and match `(reply destination, reply source, id, sequence)` in the current live set. Expiration is enforced by lookup even if garbage collection has not reclaimed storage. Duplicate matching replies are allowed only within that original live interval; replies do not refresh it. This does not claim one-time reply consumption, which ADR-043 does not require.
- Outbound Echo Replies may pass only from self to a current `grant_in*` source. Authorization at the remote initiating node still requires its own live tuple. Echo Reply permission does not create an outbound Echo Request grant.
- No `ct state established,related accept`, no ICMP errors (including quoted authorized packets), no TCP/UDP/non-echo protocols, no NS/NA/multicast exceptions, and no payload-based exception. Packet diagnostics expose bounded reason counters without packet contents.

At scoped `pre_frag`/`out_frag` priority `-450`, drop IPv4 whenever `(frag_off & 0x3fff) != 0`: MF or nonzero offset, including first fragments, tiny fragments, overlapping fragments and trailing fragments. DF alone is not a fragment. For P1 IPv6, require the base-header Next Header to be ICMPv6 (`58`); reject **all** extension-header chains, which includes Fragment Header (`44`), atomic fragments, and fragmentation hidden behind another extension header. Repeat basic family/type/code and complete echo-header availability checks at receiving/output filters. Drop malformed/truncated headers; never parse transport offsets before fragment/extension validation. Reject forwarded overlay packets even if previously defragmented. Do not modify host defragmentation/conntrack sysctls or flush shared conntrack state (ADR-055/056).

### Five-step deny barrier (ADR-055/057)

Before entering the barrier, validate the complete candidate view and identity mapping within ADR-046 bounds, including recipient/network, key validity, exact non-overlapping AllowedIPs, history/sequence and policy-revision checks (ADR-051). Reject malformed views before generating nft input. A policy integrity conflict closes the gate and requests resync; a mere stale/gapped delta does not speculatively alter installed policy. After this validation, serialize these five steps:

1. In a first acknowledged transaction, flush only `gate_open` in the owned table. Verify it is empty. Keep peers/routes unchanged until this succeeds. The early and input/output gates now deny both directions; P1 forward is always denied. Before modifying grants, peers or routes, durably raise the revision floor and mark the validated candidate pending as described below.
2. In **one** subsequent `nft -f` batch, flush/repopulate `self*`, `peer*`, `grant_in*`, and `grant_out*` from the complete replacement view (including empty grant lists), and flush `live4`/`live6`. Leave `gate_open` empty throughout. An error aborts this entire nft transaction; do not retry individual permissive lines. Never delete/recreate the table to replace a grant set on an active interface.
3. Install WireGuard exact peer configuration and owned host routes while the gate remains closed. There is no cross-subsystem kernel transaction spanning nftables, WireGuard, and routes: **barrier isolation plus verification**, not a claim of all-subsystem atomic commit, provides safety.
4. Read back and compare table structure/static sets, narrow AllowedIPs, peer identities, and routes with the candidate. Persist the nondecreasing revision floor and committed installation metadata and clear pending before opening (ADR-057).
5. Only after verification and durable commit, add the timed singleton `IF` to `gate_open` in a final acknowledged transaction. Serializing installs prevents an older completion from opening a newer candidate's gate.

Generate rules from typed, validated data; no shell interpolation or untrusted nft syntax. All transaction acknowledgements must be observed. Initial creation installs the full closed ruleset before link-up, peer installation, or overlay routes. Any installation/verification failure keeps the gate closed and detaches as below. Rollback requires a new higher revision, never an older view (ADR-029/051/055).

### Detach on filter failure (ADR-055)

Missing `nft`, an `nft` version other than `1.1.6` (`ADR-100`), unsupported kernel expressions/hooks, permission denial, or a failed or unknown-outcome transaction requires detachment: bring the **owned** interface down via netlink, clear its peers, remove its owned routes, and return `filter_unavailable` from `up`. Per `ADR-100`, Phase 1 supports `nftables 1.1.6` only; any other version is refused before any ruleset write and the gate stays closed (`PG-31` governs adding further versions one at a time with captured fixtures). This applies to initial creation and to grant replacement, peer/route install, readback verification, and final gate opening; an acknowledged closed gate does not permit retaining an attachment after failure. For an existing attachment first attempt to close/verify the gate; if that fails or its outcome is unknown, isolate the owned link immediately. Never reopen the previous wider view. Control/status may remain available for diagnosis and authenticated resync. This ADR-055 behavior supersedes the U51 pack's narrower `filter_apply_failed`/keep-attached behavior.

Successful `nft -c` syntax checking is not installation evidence; only acknowledged transactions and readback qualify. Detect failed/missing dynamic-set support in an isolated pre-link-up capability probe inside the agent's own table. If an nft subprocess times out, cancel and reap it, treat the outcome as unknown, and isolate the owned link before considering another transaction. Use a transaction deadline of 5 seconds (`initial value`) and measure it in P1-13; never overlap old and new writers. Do not use `iptables`, another backend's permissive mode, global route changes, or edits to someone else's firewall as recovery.

If even privileged netlink isolation fails, report `filter_isolation_failed` and stop attachment/reopening attempts. Do **not** claim containment was observed: this means loss of the required host control capability and needs host-administrator intervention. Arbitrary root deletion of the table or loss of all administrative capabilities is outside an unprivileged-peer threat guarantee. Preserve the closed table during partial teardown; delete it only after the owned interface and routes are proven absent (ADR-055).

### Restart, durable ordering and teardown (ADR-057)

On every daemon restart acquire exclusive agent ownership, close/read back the gate or isolate the owned link as above, clear both live sets, and reconstruct device/filter/routes only from a **newly authenticated full snapshot**. When the controller is unavailable stay closed. Never reopen from disk in P1, including after an orderly restart or with a valid HMAC-protected record. Uninterrupted daemon operation through controller restarts still uses the ADR-045 lease. An interrupted barrier is abandoned rather than resumed at its last step. The persisted record supplies the revision floor and diagnostics; it is not restart authorization (ADR-057/058).

Use the approved ADR-058/ADR-089 versioned protected installation record (`format_version = 2`), not an unauthenticated parallel cache. Under ADR-089, the record version is raised from v1 to hold `revision_floor`, the pending candidate, and the last committed installation with their SHA-256 digests (`ADR-088`) atomically under one HMAC-SHA-256 tag.

#### Protected installation state record byte table (`ADR-089`, `format_version = 2`)

The v2 record is one uncompressed big-endian binary sequence with no padding, terminator, optional fields, or trailing bytes. Signed integers use two's complement; fixed-width digests are 32-byte SHA-256 values (`ADR-088`).

| Byte offset | Size (bytes) | Field | Encoding / invariant |
|---|---|---|---|
| `0..8` | 8 | `magic` | Exact ASCII+NUL bytes `5a 48 4e 4d 41 50 00 00` (`ZHNMAP\x00\x00`) |
| `8..10` | 2 | `format_version` | `uint16`, exact value `2` (ADR-089; v1 and unknown future versions are rejected) |
| `10..11` | 1 | `pending` | `uint8`: `0` = false, `1` = true; any other value is invalid |
| `11..12` | 1 | `has_committed` | `uint8`: `0` = false, `1` = true; any other value is invalid |
| `12..16` | 4 | `record_len` | `uint32`, total bytes including `tag`, must equal file size (`354 + controller_origin_len`) |
| `16..32` | 16 | `boot_id` | Linux boot UUID (`/proc/sys/kernel/random/boot_id`) as 16 raw bytes |
| `32..48` | 16 | `network_id` | Enrolled network RFC 9562 UUID as 16 raw bytes |
| `48..64` | 16 | `recipient_node_id` | Local node RFC 9562 UUID as 16 raw bytes |
| `64..96` | 32 | `machine_public_key` | Local Ed25519 machine public key |
| `96..128` | 32 | `node_public_key` | Local Curve25519 WireGuard node public key |
| `128..136` | 8 | `last_observed_wall_unix_ns` | `int64`, highest retained non-negative wall-clock observation (`>= 0`) |
| `136..144` | 8 | `revision_floor` | `uint64`, monotonic nondecreasing greatest validated `policy_revision` seen |
| `144..152` | 8 | `pending_policy_revision` | `uint64`: `0` if `pending == 0`; else `1 <= pending_policy_revision <= revision_floor` |
| `152..160` | 8 | `pending_history_epoch` | `uint64`: `0` if `pending == 0`; else `>= 1` |
| `160..168` | 8 | `pending_seq` | `uint64`: `0` if `pending == 0`; else `>= 1` |
| `168..200` | 32 | `pending_envelope_digest` | SHA-256 `ADR-088` envelope digest; all zeros if `pending == 0` |
| `200..232` | 32 | `pending_auth_digest` | SHA-256 `ADR-088` authorization/effective-policy digest; all zeros if `pending == 0` |
| `232..240` | 8 | `committed_policy_revision` | `uint64`: `0` if `has_committed == 0`; else `1 <= committed_policy_revision <= revision_floor` |
| `240..248` | 8 | `committed_history_epoch` | `uint64`: `0` if `has_committed == 0`; else `>= 1` |
| `248..256` | 8 | `committed_seq` | `uint64`: `0` if `has_committed == 0`; else `>= 1` |
| `256..288` | 32 | `committed_envelope_digest` | SHA-256 `ADR-088` envelope digest; all zeros if `has_committed == 0` |
| `288..320` | 32 | `committed_auth_digest` | SHA-256 `ADR-088` authorization/effective-policy digest; all zeros if `has_committed == 0` |
| `320..322` | 2 | `controller_origin_len` | `uint16`, UTF-8 byte length `1..2048` (`initial value`) |
| `322..322+N` | `N` | `controller_origin` | Normalized configured HTTPS origin (`controller_origin_len = N`, no control characters) |
| `322+N..354+N` | 32 | `tag` | 32-byte HMAC-SHA-256 tag |

- **Total length and bounds:** Fixed bytes including `tag` equal `354`, so `record_len = 354 + controller_origin_len`, with a strict maximum of `2,402` bytes (`initial value`). Check integer overflow, `record_len == len(file)`, and all zero-field invariants after MAC verification.
- **MAC domain and key custody (`ADR-058`):** Compute `HMAC-SHA-256(key, "zedhub.agent/install-state/v2\x00" || record[0 : record_len-32])` and verify `tag` in constant time before trusting any decoded field. The 32-byte `key` (`install-state.hmac.key`) is generated from OS CSPRNG, stored under root-owned `0700`/`0600` agent state storage, kept distinct from the machine/node/disco keys, and never transmitted or logged (`AB-21`). A missing, wrong-mode, or corrupt key with an existing state file invalidates the record rather than silently generating a replacement key.
- **Atomic writes:** Write to an exclusive no-follow temporary file `.install-state-<128-bit-hex>.tmp` (mode `0600`) in the verified `0700` state directory, `fsync` the file, atomically rename over `install.state`, and `fsync` the directory. Any persistence failure keeps the packet gate closed.

- With the gate closed, durably raise `revision_floor` to the greatest fully validated candidate revision seen and store `pending=true` with its revision **before modifying grants, peers or routes**. Atomic replacement must synchronize data and the parent directory under the approved protected-state contract. Persistence failure keeps the gate closed.
- After complete apply and verification, durably store committed installation identity, retain the nondecreasing floor, and clear pending **before** the final gate-open transaction. A crash after durable commit but before gate-open still requires a fresh authenticated snapshot and complete closed reinstall on restart.
- Do not trust an open singleton, existing route, rule comment, or interface existence as proof of policy correctness. Confirm table/interface ownership using protected enrollment/state association plus expected schema; a name collision with unknown ownership is an error, never permission to delete it. Interface aliases/table comments assist diagnostics but are not authentication.
- Any pending/committed revision below `revision_floor`, regression across histories, equal-revision policy conflict, corrupt protected install metadata, or mismatched network/recipient keeps attachment closed. A fresh controller snapshot at the same candidate revision with identical effective policy may complete a previously interrupted install; rollback requires a higher revision. Missing metadata on an already enrolled identity is a recovery error requiring authenticated reconciliation, never silent floor zeroing.
- Normal down/uninstall: close gate, clear live sets, remove owned peers/routes, delete owned link, then delete owned table. Preserve a closed table if link deletion fails. Crash during any step leaves either a closed filter or a down/absent interface; restart runs the ownership and fresh-snapshot checks. Never flush the host ruleset.

For a crash during a **closed** barrier, closure persists in the kernel until explicit verified reopening. A crash during steady open operation is different: the existing filter persists, its timed singleton cannot outlive the authenticated lease/key cutoff, and the service manager should promptly invoke owned-link isolation on abnormal exit. No instantaneous kill-detection guarantee is claimed. Restart always closes before inspection/reconfiguration. A live controller connection failure alone must not trigger crash cleanup or revoke still-valid offline operation (ADR-057).

Tunnel MTU is `1280` bytes (`initial value`, `ADR-092`) with an underlay MTU of at least `1360` bytes; TUN and UDP queues retain backend defaults (`ADR-092`). WireGuard control uses `wireguard-go` (userspace) and `wgctrl` for both backends, with links, addresses, and host routes managed via `golang.org/x/sys` netlink (`ADR-094`). SG-13/SG-16 behavior is decided by ADR-055/056/057/089; supported-kernel, fault-injection, capacity and crash evidence remains unrun. SG-01 revocation-convergence evidence remains open.

## 11 — Agent and local host integration

Under [03-AGENT.md](../../docs/ARCHITECTURE/03-AGENT.md) and `P1-09` / `P1-10` / `P1-11`:
- **Interface, route, and `nftables` table ownership (`ADR-042`):** `zedhubd` creates and owns its Linux virtual WireGuard interface (`wireguard-go` TUN device by default, or kernel WireGuard netlink device when available), local assigned `/32` and `/128` interface addresses, network-scoped overlay routes, and its agent-owned `inet` `nftables` table scoped strictly to that managed tunnel interface. It must never disturb unrelated host interfaces, routes, or other `nftables` tables (`ADR-042`).
- **Privilege isolation (`ADR-044`):** Local control socket `/run/zedhub/agent.sock` resides in root-owned `/run/zedhub` (not writable by non-root), with `root:<operator-group>` mode `0660` when an operator group is explicitly configured or `root:root` mode `0600` otherwise, plus daemon-side Linux peer-credential and group checks (`AB-20`, Hard rule 10). No CLI or local client call can bypass receiving-agent `nftables` filtering, widen `AllowedIPs`, or export private keys.
- **Cleanup and shutdown (ADR-055/057):** Close the gate, clear both live sets, remove owned peers/routes, delete the owned link, then delete the owned table. Preserve the closed table if link deletion fails; do not disturb unrelated host networking.
- **Open (`SG-06`):** Stale-socket and symlink-safe creation details, crash/uninstall cleanup guarantees for interface, routes, and filter state, and `AB-20` local caller evidence remain **OPEN in `SG-06`**.

## 12 — NAT traversal, roaming and path selection

Not applicable to `P1-09` peer admission and packet filtering. In Phase 1, connectivity uses directly reachable peer endpoints configured/exchanged for the lab topology (`P1-10`, `AC-06`). STUN reflexive discovery, encrypted disco probing, concurrent candidate pairs, UPnP-IGD/NAT-PMP/PCP, and roaming belong to Phase 2 (`PG-10`, `PG-13`, `SG-11`) under [05-NAT-TRAVERSAL.md](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md). **Boundary:** `P1-09` ensures that future Phase 2 path upgrades/roaming only change the outer UDP/relay transport endpoint and can never alter peer `AllowedIPs`, peer visibility, or receiving-agent packet filter decisions (`04-DATA-PLANE-WIREGUARD.md`, `AB-10`).

## 13 — Relay behavior and resource limits

Not applicable to `P1-09`. `zedhub-relay` forwarding and controller-signed relay tokens belong to Phase 2 (`PG-11`, `SG-04`) under [03-PROTOCOL-RELAY](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md). **Boundary:** When Phase 2 relay fallback is added, the relay forwards WireGuard ciphertext only and `zedhubd` applies the exact same `P1-09` source-binding (`AllowedIPs`) and receiving-agent packet filter regardless of whether a packet arrived directly or via relay (`04-DATA-PLANE-WIREGUARD.md`, `02-NETWORK-ACL-POLICY.md`).

## 14 — Keys, enrollment and lifecycle

Governing contract: [03-KEY-MANAGEMENT.md](../../docs/SECURITY/03-KEY-MANAGEMENT.md) and [09-ENROLLMENT-AND-NODE-LIFECYCLE.md](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md).
- **Key separation (`ADR-006`):** Peer admission on the WireGuard data plane uses each node's **Curve25519 WireGuard node public key** exclusively. The Ed25519 machine key authenticates the node to the controller control plane (`P1-07`) and is never used as a WireGuard peer key; possession of a WireGuard node key alone cannot authenticate a control session or bypass lifecycle state.
- **Private key custody (Hard rule 1):** Machine and node private keys remain strictly in local protected storage (`P1-02`, `SG-10`). Netmap peer views carry node public keys only.
- **Lifecycle enforcement (`ADR-032`):**
  - Only `active` nodes with unexpired node keys (default lifetime 180 days, `initial value`) may be admitted to peer views.
  - Transitioning a node to `disabled`, `expired`, or `removed` removes it from all other nodes' peer views via a new netmap revision and causes receiving agents to drop that peer behind the deny barrier.
  - `pending` nodes do not exist in P1 (manual-approval networks fail closed in P1 per `ADR-032`), and removed nodes are terminal tombstones in P1.
- **Offline lease and expiry (`ADR-045`, `ADR-051`, `SG-01`):** Each authenticated full snapshot carries `lease_issued_unix_s` and `lease_expires_unix_s`, granting at most `24 hours` (`initial value`) of offline use bounded by `not_after` minus `5 minutes` (`initial value`), tracked with monotonic time within a process (`ADR-045`, `ADR-051`); ADR-057 prohibits disk reopening in P1; ADR-058 defines protection and P1-08 owns the record format; revocation-convergence evidence remains **OPEN in `SG-01`**.

## 15 — Identity, admin authorization and network ACL

This section defines the core authorization model of `P1-09` under [02-NETWORK-ACL-POLICY.md](../../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md) and `ADR-029`:

1. **Controller-side admin authorization (Creating/revoking P1 grants):**
   - Every grant creation or revocation must verify administrative authorization on the controller against the target network and commit an audit event in the same transaction (Hard rules 5 & 8).
   - **Open (`PG-01`):** Until P3 local accounts, sessions, and RBAC routes ship, the controller-host bootstrap/admin CLI interim authorization contract (`zedhub-controller admin ...`) and any P1 management route authorization rules are governed by `PG-01`.
2. **P1 early policy semantics (`ADR-029`, `ADR-043`, `PG-04`):**
   - **Default deny:** With zero grants, every node receives an empty peer list (`peers = []`) and drops all overlay packets.
   - **Explicit directed grants:** An administrator grants `allow(network, src_node_id, dst_node_id, protocol = ICMP/ICMPv6 Echo Request)`. Only Echo Request initiation (`ICMPv4` 8/0, `ICMPv6` 128/0) is granted.
   - **Matched Echo Replies (`ADR-043`):** An Echo Reply (`ICMPv4` 0/0, `ICMPv6` 129/0) is permitted only when it reverses a live request recorded by the initiating agent (matching network, `policy_revision`, node identities, tunnel source/destination, address family, identifier, and sequence). A reply is not reverse initiation.
   - **No ICMP error classes (`ADR-043`):** No ICMP error classes pass in P1.
   - **No implicit symmetry:** Granting `A -> B` does **not** grant `B -> A` initiation.
   - **No implicit tag/membership access:** Being enrolled in the same network or holding any tag grants zero peer visibility and zero packet admission in P1 (`ADR-029`, `ADR-032`).
   - **Remaining (`PG-04`, `SG-03`):** Grant/collection bounds remain open where not decided; ADR-055/056 settle live-set bounds, timeout and fragment rejection. SG-13 packet/capacity evidence remains unrun.
3. **Minimal reciprocal peer view compilation (`ADR-029`, `ADR-043`, `SG-14`):**
   - Given an active grant `A -> B` between two `active` nodes in the same network:
     - `A`'s compiled view includes `B` (`node_id`, `node_public_key`, `assigned_ips`), `may_initiate_echo=true` (ADR-055), outbound route/peer config for `B`, and outbound request-tracking context so `A` accepts `B`'s Echo Reply (`0/0` / `129/0`) only when matching a live recorded request at the active `policy_revision` (`ADR-043`), while denying `B`-initiated Echo Requests and all ICMP errors unless `B -> A` is also granted.
     - `B`'s compiled view includes `A` (`node_id`, `node_public_key`, `assigned_ips`), `may_initiate_echo=false` unless `B -> A` is separately granted (ADR-055), WireGuard peer config for `A` (required so WireGuard can authenticate `A` and return encrypted replies), and inbound filter rule allowing `A`-initiated Echo Requests (`8/0` / `128/0`) toward `B`.
     - Any node `C` without a grant involving `A` or `B` has neither `A` nor `B` in its peer list and is absent from both `A`'s and `B`'s peer lists (`AB-12`).
4. **Receiving-agent enforcement (Hard rule 5, `ADR-042`, `ADR-043`):**
   - `B` (and `A` for replies) enforces the compiled filter on every decrypted packet in its agent-owned `inet` `nftables` table on the tunnel interface `input` and `forward` paths (`ADR-042`), after WireGuard cryptokey source verification (`AllowedIPs`).
   - Any packet not matching an active grant or live recorded echo request (e.g., TCP, UDP, unsolicited `B -> A` Echo Request when only `A -> B` is granted, unmatched/stale Echo Reply, any ICMP error packet, fragment, or spoofed source IP) is dropped before delivery to the host IP stack.

## 16 — Data model, transactions and migration

Governing contract: [00-DATA-MODEL.md](../../docs/DATABASE/00-DATA-MODEL.md), `ADR-004` (SQLite WAL default), `ADR-024` (single controller), and `ADR-030` (transactional outbox).

Logical facts required by `P1-09`:
- **Peer admission grants (`echo_grants`, ADR-062):** `grant_id`, `network_id`, `source_node_id`, `dest_node_id`, `created_at`, `created_by`. Grant deletion revokes it; there is no `revoked_at` column. P1 grants permit only ICMP/ICMPv6 Echo Request initiation (`ADR-043`).
- **Constraints:**
  - Composite foreign keys `(network_id, source_node_id)` and `(network_id, dest_node_id)` to `nodes(network_id,node_id)` enforce that both nodes belong to the grant's network (`ADR-062`).
  - `CHECK (source_node_id <> dest_node_id)` rejects self-grants (`ADR-062`).
  - `UNIQUE (network_id, source_node_id, dest_node_id)` rejects duplicate directed grants (`ADR-062`).
  - No node private keys stored anywhere (`00-DATA-MODEL.md`).
- **Transaction boundary:** Every grant creation, grant revocation, or node lifecycle change affecting peer views MUST execute in a single SQLite WAL transaction that:
  1. Verifies network ownership and `active` node states (as applicable),
  2. Mutates the grant/membership record,
  3. Increments the network's durable monotonic `uint64 policy_revision` counter (`ADR-051`),
  4. Inserts the corresponding `AuditEvent` record (`FR-36`, Hard rule 8), and
  5. Inserts the transactional outbox entry with a monotonic commit position (`ADR-030`, `ADR-051`) so netmap streams publish only committed state.
  - If any step (including `policy_revision`, audit, or outbox insertion) fails, the entire transaction rolls back.
- **Outbound permission derivation (`ADR-055`, `ADR-062`):** `PeerView.may_initiate_echo` is true exactly when the `echo_grants` table contains a row from the recipient node to that peer in the same network. No other state or reciprocal peer visibility grants initiation; deleting the row revokes it.
- **Open (`PG-12`):** `ADR-062` settles the `echo_grants` DDL and its uniqueness, self-grant and composite-FK constraints. Pinned-driver/Goose verification, pool sizing/retry policy, detailed migration compatibility, and remaining repository transaction implementation checks remain open in `PG-12`.

## 17 — REST API, CLI and console

- **Controller Admin CLI (`P1-03` / `PG-01`):** Until P3 RBAC/sessions exist, P1 directed grants (`A -> B`) and revocations are administered via `zedhub-controller admin ...` on the controller host (acting as `owner` with host root access and atomic audit events per [01-ADMIN-RBAC.md](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md)). Exact command flags and interim auth boundaries remain **OPEN in `PG-01`**.
- **REST API (`/api/v1`):** Per [01-MANAGEMENT-API.md](../../docs/API/01-MANAGEMENT-API.md), `GET/PUT /networks/{net}/policy` are scheduled for `P3`. If any P1 management route exposes peer-grant inspection or mutation before `P3`, it MUST enforce controller-side authorization (`PG-01`), reject cross-network access (`AB-15`), use RFC 9457 Problem Details errors without secret leakage (`AB-21`), and write an atomic audit event.
- **Agent CLI (`P1-11`, `P1-12`):**
  - `zedhub status` displays only the authenticated node's own state and its **authorized visible peers** (respecting `SG-14` visibility minimization; never disclosing ungranted peers or private keys).
  - `zedhub ping <peer>` tests connectivity over the overlay to an authorized peer; it does **not** bypass receiving-agent packet filtering or grant reverse initiation (`03-AGENT.md`).
- **Web Console:** Deferred to `P4` (`Q-07` / `ADR-018`); inapplicable to `P1-09`. Boundary: no console capability may exist without REST parity (Hard rule 7).

## 18 — Addressing, routing and DNS

- **Addressing (`ADR-009`, `ADR-031`, `P1-04`):** Each node has controller-assigned stable per-network IPv4 (from the network's admin-chosen prefix, default carved from `100.64.0.0/10`) and IPv6 ULA (`/48` per network) addresses. Removed nodes' addresses are never reused in P1 (`ADR-031`), preventing stale netmap delivery to a recycled IP.
- **Routing (`ADR-002`, `ADR-015`, Hard rule 6):** Only host routes corresponding to admitted peers' assigned `/32` and `/128` addresses are configured in WireGuard `AllowedIPs` and host overlay routing. Subnet router prefixes and exit routes (`0.0.0.0/0`, `::/0`) are deferred to `P4` (`PG-16`) and MUST be rejected in P1 if present in any malformed input.
- **Host-overlap detection:** Remains open in `PG-16` for `P1-04`; `P1-09` installs only explicit `/32` and `/128` peer routes within the configured network prefixes.
- **DNS:** Internal DNS resolver (`zh.internal` initial value) and split DNS belong to `P3` (`PG-17`) and are inapplicable to `P1-09`. Boundary: in P1, nodes address peers by assigned overlay IP (or CLI peer name if resolved locally from the node's own visible peer view without running a host DNS server).

## 19 — Failures, recovery and compatibility

| Failure class | Specified behavior and open contracts |
|---|---|
| Controller loss or partition | With the daemon continuously running, retain the last authenticated full snapshot within the ADR-045/051 24 h lease and earliest key `not_after - 5 min` cutoff (both `initial value`), reconnecting with ADR-046 backoff. Lease/key expiry closes the timed gate. ADR-057: daemon restart during outage stays closed until a fresh authenticated full snapshot; the ADR-058 record supplies only the revision floor and diagnostics. SG-01 revocation-convergence evidence remains OPEN. |
| Relay / direct-path loss | In P1 (direct path only), loss of the direct UDP path stops traffic cleanly (fail closed); no plaintext or unauthenticated fallback is permitted (`FR-22`, `AB-10`). Relay fallback arrives in `P2`, converging on the same `nftables` table (`ADR-042`). |
| Host / daemon interruption | ADR-057: every restart acquires exclusive ownership, closes/readbacks the gate (or isolates the link), clears both live sets, and waits for a new authenticated full snapshot; no disk reopening in P1. Abandon interrupted barriers and run the full five-step reinstall against the persisted revision floor. On normal down, close gate, clear live sets, remove owned peers/routes, delete owned link, then delete owned table; preserve the closed table if link deletion fails. ADR-055 filter failures detach with `filter_unavailable`; see section 10 for isolation failure limits. |
| Clock skew | Node-key expiry uses controller-issued UTC `not_after` minus `5 minutes` (`initial value`); monotonic time governs within a single process lifetime, and after restart a wall clock earlier than the last persisted observation by more than the margin fails closed until authenticated state/time arrives (`ADR-045`). ADR-057 forbids reopening from disk even with a valid ADR-058 record. SG-01 revocation-convergence evidence remains OPEN. |
| Mixed versions | Protocol schema is `zedhub.control.v1` (`NFR-21`). Explicit hello version negotiation (`ADR-048`) fails closed on no common major; incompatible/unrecognized peer-filter fields or `policy_revision` integrity mismatches (`same revision with different effective policy` per `ADR-051`) keep the `nftables` drop gate closed (`AB-04`, `AB-11`). |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| `AB-03` | Peer identity and tunnel IPs; compromised `Node A` spoofs `Node C`'s IP or unassigned IP inside WireGuard, or spoofs reply fields, or defect produces wide `AllowedIPs`. | `AllowedIPs` strictly equal peer's `/32` and `/128` assigned addresses (`SC-06`, Hard rule 6); pre-install check rejects any non-host prefix; `nftables` filter + live-request reply matcher bind network, `policy_revision`, node IDs, tunnel src/dst, family, id, and seq (`SC-05`, `ADR-042`, `ADR-043`). | `DET-03`: source-validation and ACL drop counters/reasons without packet payload logging. | **P1 mandatory:** Inject forged IPv4 and IPv6 source packets over WireGuard from `Node A` claiming `Node C` or unassigned IPs; assert drop. Inject Echo Replies with forged source IP, wrong node identity, or wrong `policy_revision`; assert drop (`ADR-043`). Unit-test view validator rejecting `/24`, `/16`, `0.0.0.0/0`, `::/0` in `AllowedIPs`. |
| `AB-11` | Peer access restrictions; compromised `Node B` initiates traffic to `Node A` under an `A -> B` grant, sends unsolicited/mismatched Echo Reply or ICMP error, or `Node A` sends TCP/UDP/non-echo/fragments, or malformed view leaves wide filter. | Default deny (`SC-05`); explicit directional P1 Echo Request grants (`ADR-029`, `ADR-043`); live-request reply matching and zero ICMP error classes (`ADR-043`); receiving-agent enforcement on every packet in an agent-owned `inet` `nftables` table on `input` and `forward` paths (`ADR-042`); deny-barrier installation (`SG-16`, `ADR-051`). | `DET-03`, `DET-06`: packet-filter drop signals with `policy_revision` and bounded drop reason; no payload capture. | **P1 early regression:** (1) With grant `A -> B` only, send unsolicited ICMP/ICMPv6 Echo Request `B -> A` and assert drop at `A`. (2) Send Echo Reply `B -> A` with no live recorded request, wrong identifier, wrong sequence, wrong address family, or stale `policy_revision` and assert drop (`ADR-043`). (3) After a matched `A -> B -> A` ping succeeds, send `B -> A` Echo Request and assert drop (reply does not grant initiation, `ADR-043`). (4) Send ICMPv4/ICMPv6 error classes (Destination Unreachable, Packet Too Big / Fragmentation Needed, Time Exceeded, Parameter Problem—including errors quoting a live flow), fragments, TCP SYN, and UDP datagram and assert drop (`ADR-043`). (5) With zero grants, send Echo Request `A -> B` and assert drop. (6) Repeat across `wireguard-go` and Linux kernel WireGuard on `input` and `forward` paths, and assert unrelated host `nftables` tables remain untouched (`ADR-042`). (Full policy matrix remains `P3`.) |
| `AB-12` | Network topology and peer keys; `Node C` (or `Node A`/`B`) attempts to discover ungranted peers via netmap or WireGuard peer table, or retain stale reply state after revocation. | Minimal reciprocal view (`ADR-029`, `SG-14`): emit only granted peers; omit unrelated nodes (`SC-05`); remove peer and clear live recorded echo-request state on grant revocation, `policy_revision` advance, or non-active transition (`ADR-043`, `ADR-051`). | `DET-06`: netmap/`policy_revision` tracking and audit events on grant/membership changes. | **P1 early regression:** With grant `A -> B` and third active node `C` in same network: assert `C`'s netmap and WireGuard peer list are empty; assert `A` and `B` peer lists exclude `C`; revoke `A -> B` and assert `A` and `B` remove each other, `policy_revision` advances, and any subsequent/late Echo Reply from `B` to `A` is dropped (`ADR-043`, `ADR-051`). (Full compiler/DNS visibility remains `P3`.) |
| `AB-10` | User traffic confidentiality; induced `nftables`/WireGuard setup failure, missing `nftables`, `policy_revision` integrity error, or barrier install error attempts to leave interface forwarding unfiltered/plaintext traffic. | WireGuard endpoint encryption (`SC-01`); deny barrier keeps `nftables` drop gate closed on any install/verify failure or `policy_revision` regression/mismatch (`ADR-029`, `ADR-042`, `ADR-051`, `SG-16`); no plaintext fallback. | `DET-03`, `DET-09`: filter installation error and `policy_revision` integrity-mismatch signals without secrets. | **P1 early regression:** (1) Inject failure during `nftables` table/rule, WireGuard peer, route installation, or verification step inside deny barrier; assert drop gate stays closed and zero overlay packets pass (`ADR-042`). (2) Deliver delta with regressed `policy_revision` or same `policy_revision` with altered effective policy; assert integrity failure, drop gate stays closed, and agent resynchronizes (`ADR-051`). (3) Exercise missing/unavailable `nftables` capability; assert fail closed (`PG-14`). (Full relay/traversal downgrade suite remains `P2`.) |
| `AB-04` | Agent availability and filter integrity; controller sends or parser receives malformed, truncated, or oversized peer/filter/grant records. | Bounded reads/collections (`SC-08`, `ADR-046` initial budgets, remaining maxima in `SG-03`); complete view validation before touching dataplane (`SG-16`); fuzz tests on all netmap/filter parsers. | `DET-02`: rejected parser inputs and size-class counters. | **P1 mandatory:** Fuzz peer-admission/filter netmap decoder; feed oversized messages (`> 1 MiB` / `> 256 KiB` delta), `> 49` peers (`ADR-046`), invalid IP prefixes, duplicate keys, and truncated views; assert safe rejection without widening access or crashing. |
| `AB-15` | Tenant isolation; attempt to grant `Node A` (network 1) to `Node B` (network 2) or leak cross-network peers into view. | Network tenancy check (`ADR-010`, `SC-10`); controller refuses cross-network grants at domain and DB layers. | `DET-07`: denied cross-scope admin mutation attempts. | **P1 early regression:** Attempt to create grant between nodes in different networks via admin/repository layer; assert failure, zero DB mutation, and zero cross-network peer emission. (Full RBAC API matrix remains `P3`.) |
| `AB-21` | Node private keys, credentials, and user packet payloads; filter/admission logs, errors, or `zedhub status` leak secrets or payloads. | Redact sensitive fields (`SC-11`); never store private keys in controller/netmap; `DET-03` logs bounded metadata only, never packet payload. | `DET-08`: synthetic canary/sentinel checks across logs, errors, metrics, and test output. | **P1 mandatory:** Run admission, filter drop, barrier-failure, and `status` paths with synthetic sentinel keys/payloads; assert sentinels never appear in logs, errors, metrics, or test output. |
| `AB-24` | Membership and grant integrity; compromised controller invents a rogue grant or peer entry. | Baseline trust explicitly includes controller (`SC-17`); optional `P5` `ADR-019` network lock is not baseline protection. | `DET-06`, `DET-10`: audit/DB monitoring (noting compromised controller logs are untrusted). | **Documentation/P5 boundary:** State explicitly in operator/security docs that controller is trusted for peer admission until `P5` `ADR-019` is approved/enabled; no false claim of baseline prevention. |

### ADR-055/056/057 abuse cases — required, not run

The following are planned additions to the P1 abuse suite; this specification does not claim executable tests exist or pass:

1. **`TestAB11_EchoInitiationRequiresMayInitiateEcho`** — With a reciprocally visible peer and `may_initiate_echo=false` (including a missing/default-false field from an older sender), locally send IPv4 and IPv6 Echo Requests; assert the output filter drops them, creates no live entry and never infers permission from visibility. With true permission, the request and only its matched reply may pass. An inbound Echo Request still requires its explicit `grant_in*` entry (ADR-055).
2. **`TestAB03_AB11_EchoReplyNeedsExactLiveTuple`** — Inject unsolicited replies and replies with wrong peer/IP, identifier, sequence, family, network or revision; assert drop. Verify no inbound reply inserts or refreshes state, outbound replies require a current inbound-granted peer, and replies never grant reverse initiation (ADR-043/056).
3. **`TestAB11_LiveSetCapacityFailsClosed`** — Fill each family with exactly 2,048 distinct authorized requests; assert membership and a combined ceiling of 4,096. One-over-bound and injected memory-allocation failure drop the new request; no unconditional accept, eviction or cross-family quota borrowing occurs. Existing matching entries remain usable. Assert no userspace packet queue or conntrack authorization (ADR-056).
4. **`TestAB11_LiveSetExpiryDoesNotRefresh`** — Test replies just before, at and after the 5-second insertion timeout, including expiry before the 1-second garbage collection reclaims storage. Duplicate requests/replies never extend the original deadline; matching duplicate replies are allowed only during that interval. Revision, identity/key/address or installation-generation change and every barrier flush both families (ADR-055/056).
5. **`TestAB03_AB11_FragmentsDropBeforeDefragmentation`** — With conntrack/defragmentation loaded, inject IPv4 first/MF, noninitial, tiny, overlapping and trailing fragments and IPv6 Fragment Header, atomic fragments and extension-hidden fragments. At priority -450 verify rejection counters before reassembly for both ingress and local output. DF-only unfragmented IPv4 is not rejected as a fragment. Truncated echo headers, all IPv6 extension chains, forwarded packets, ICMP errors, TCP/UDP and NS/NA/multicast exceptions drop. Unsupported reinjection/hook ordering refuses attachment (ADR-055/056).
6. **`TestAB10_FilterFailureDetachesOwnedInterface`** — Inject missing nft/module/capability, unsupported dynamic sets/hooks, invalid or failed `nft -f`, readback mismatch, failed peer/route apply and final gate-open failure. Assert gate closed, owned link down, peers/owned routes removed, and `up` returns `filter_unavailable`. `nft -c` success alone never authorizes attachment (ADR-055).
7. **`TestAB10_FilterUnknownOutcomeAndIsolationFailure`** — Timeout an nft subprocess at the 5-second `initial value` deadline: cancel/reap before another writer, treat commit as unknown and isolate the owned link. Fail gate closure and verify detachment; then fail privileged netlink isolation and assert `filter_isolation_failed`, no further attachment/reopening attempts and no false claim of containment. Preserve a closed table during partial teardown (ADR-055).
8. **`TestAB10_AB13_RestartDuringOutageStaysClosed`** — Restart orderly and by crash while the controller is down, including a valid HMAC record, unexpired lease, same host boot and an interrupted closed barrier. Assert exclusive ownership, closure/readback (or link isolation), empty live sets and zero overlay traffic. Reconnect with a new authenticated full snapshot, validate against the durable floor, then execute the complete barrier before reopening. A running daemon's controller-only outage still preserves its ADR-045 lease; a delta never extends the gate timer (ADR-057).
9. **`TestAB10_AB11_BarrierCrashOrderingAndRevisionFloor`** — Kill/restart before and after closure, pending write, live flush, nft commit, every peer/route update, readback, durable commit and gate-open. Inject failures before/after file sync, rename and directory sync. Assert no traffic during a closed barrier, no old/wider permission or stale replies after reopening, monotonic floor across epochs, and higher-revision-only rollback. Missing/corrupt/foreign metadata and equal-revision policy conflicts stay closed; a fresh same-revision identical-policy snapshot may reconcile a pending install (ADR-055/057).
10. **`TestAB10_AB11_FilterOwnershipAndHostIsolation`** — Unknown table/interface name collisions do not authorize deletion. Compare unrelated namespace-local tables and traffic before/after failure and teardown; root-namespace nftables, routes and sysctls stay unchanged. Cleanup deletes the owned table only after the owned link/routes are proven absent (ADR-055/057).
11. **`TestAB12_EchoPermissionDoesNotWidenDisclosure`** — With only A -> B granted, A sees B with true initiation permission; B sees A with false permission and the inbound grant; unrelated C sees neither. Snapshot/upsert revocation clears the flag or removes the peer. Include the flag in equal-revision policy-conflict checks and protected state; no identity/key/endpoint leakage via status or resync (ADR-055).

Run these cases for IPv4 and IPv6 on both wireguard-go and Linux kernel WireGuard before claiming parity. P1-13 must measure live-set occupancy, slab memory, request/reply loss (including legitimate delayed replies), CPU, barrier-flush duration and transaction deadline behavior, recording source revision, Go 1.27.4, kernel/nft versions, hardware and backend. Limits remain `initial value`, not measured capacity guarantees.

All lab namespaces, links and tables must start with `zhlab-`, including the namespace-local `zhlab-<run>-filter` override of production `zedhub_filter`. Firewall, route and sysctl mutations run only under `ip netns exec zhlab-...`; never mutate root-namespace firewall/routes/sysctls. Create/clean up only explicitly owned `zhlab-` namespace/link objects, with failure traps; never flush a host ruleset. Use synthetic keys/traffic and secret-free evidence. P2 relayed equivalents wait for P2. SG-01 still requires measured revocation convergence for a disconnected agent; these planned cases do not close it.

## 21 — Test plan, acceptance and evidence

**R22 manager lifecycle component coverage:** `manager_test.go` exercises the
shared subprocess implementation with a synthetic child executable, without
executing nftables or changing any host networking. The Linux public constructor
uses this implementation; other platforms still return the explicit unsupported
error. Coverage includes refusing mutation/deletion before protected ownership is
established by `EnsureClosedTable`, rechecking the complete schema before writes,
restart gate/live-set clearing, bounded stdout and stderr, cancellation, failed
transactions, and closing an acknowledged gate when its timeout readback exceeds
the requested lifetime. A timed-out process is killed and reaped before returning
an unknown outcome; that manager refuses subsequent subprocess work. Its caller
must isolate the owned link before constructing a replacement manager and
reconciling against protected state. Failed schema verification cannot safely
authorize further table mutations and requires caller isolation. `DeleteTable`
requires a verified closed owned table; the caller separately proves the owned
link and routes absent. These tests provide process/manager component evidence
only; they do not establish packet containment, Linux kernel behavior, backend
parity, race freedom, or full lab acceptance. Observed command results belong in
the R22 U90 report; the coordinator records Linux execution separately.

**R21 packet-test implementation (execution pending):**
`internal/agent/filter/netns_packet_linux_test.go` adds
`TestAB03_AB10_AB11_AB12_NFTPackets`, enabled only by
`ZEDHUB_TEST_NFT_PACKETS=1` on Linux as root. Two exclusively created `zhlab-`
namespaces contain a veth pair created entirely inside the first namespace;
the peer end is then moved into the second. The agent child verifies its
namespace identity before constructing the manager; counter reads verify it
again before executing nft. All sysctl, neighbor and link configuration is
namespace-local, and cleanup is registered after each successful namespace
creation. IPv4/IPv6 cases exercise granted requests and matched replies,
unsolicited replies, ungranted source/destination, reverse initiation,
TCP/UDP, first/trailing fragments (plus IPv6 atomic fragments), grant removal
and live-state flushing, closed gate, CloseGate and timed gate expiry.
Negative cases require an actual nft drop-verdict counter increment, while
successful pings and an injected accepted echo provide positive controls.
These are filter component tests on a veth, not WireGuard backend-parity,
encryption, full fragment-matrix, crash or end-to-end revocation evidence.
They have not been executed on Linux at authoring time. Run:
`sudo env GOTOOLCHAIN=local ZEDHUB_TEST_NFT_PACKETS=1 go test -count=1 -v -timeout=60s ./internal/agent/filter -run '^TestAB03_AB10_AB11_AB12_NFTPackets$'`.

**Additional evidence (ADR-055/056/057):** Unit/property tests cover exact bounds, non-refreshing timeout semantics and revision-floor crash ordering; Linux component/lab tests execute every case in section 20 on both backends. P1-13 records occupancy, slab memory, CPU, delayed-reply loss and barrier duration. All are planned, not run; the full local suite and `make test-lab` remain completion gates.


All tests must use synthetic keys, isolated test networks, and synthetic ICMP traffic (`C-30`), and must map directly to `AC-06`, `AC-07`, and `AC-18` (for transactional grant audit). Because `P1-09` touches keys, protocol/netmap views, and packet authorization, the **full test suite plus `make test-lab`** on the Linux lab host is required before completion (`AGENTS.md`).

| Layer | Planned cases | Acceptance / AB mapping |
|---|---|---|
| Unit / property | (1) `AllowedIPs` generator and validator: accept exact `/32` and `/128` assigned node IPs; reject any wider CIDR (`/31`, `/24`, `/127`, `/48`, `0.0.0.0/0`, `::/0`) or unassigned IP. (2) Minimal reciprocal view compiler: `A -> B` yields `{B}` for `A`, `{A}` for `B`, `{}` for `C`; non-active nodes (`pending`/`disabled`/`expired`/`removed`) excluded. (3) Deny-barrier state machine: valid transition sequence (`validate -> close drop gate -> clear stale flows -> install -> verify -> open`), gate stays closed on injected step failure, delta `policy_revision` regression rejected, same `policy_revision` with differing canonical policy fails closed and triggers resync (`ADR-051`, `SG-16`). (4) Echo-only rule & live-request reply-matcher matrix: ICMPv4 `8/0` & `0/0`, ICMPv6 `128/0` & `129/0`, full tuple verification (network, `policy_revision`, node IDs, tunnel src/dst, family, id, seq), rejection of all ICMP error classes, unsolicited replies, fragments, and TCP/UDP (`ADR-043`). | `AB-03`, `AB-10`, `AB-11`, `AB-12`, `AB-21` |
| Storage integration (SQLite WAL) | `echo_grants` constraints (`ADR-062`): duplicate directed grant rejected; self-grant rejected; cross-network grant rejected by composite foreign key. Creating or deleting a grant increments durable `policy_revision` and commits atomically with its audit event and outbox commit position (`ADR-051`, `ADR-062`). Injected audit, revision, or outbox failure rolls back the grant mutation, revision, audit row and outbox row; assert nothing is written on rollback (`NFR-18`). | `AC-18`, `AB-15`, `AB-21` |
| Protocol & fuzz | Fuzz target for peer-admission / netmap-filter decoding (`AB-04`); boundary tests at `ADR-046` (`1 MiB` / `49` peers / `256 KiB`) and remaining `SG-03` limits; `buf breaking` clean against committed `main` baseline (`NFR-21`). | `AB-04`, `NFR-13`, `NFR-21` |
| Component integration | Real `wireguard-go` (and kernel WireGuard when available) configuration on Linux netns with agent-owned `inet` `nftables` table on `input` and `forward` paths (`ADR-042`): verify `AllowedIPs` matches assigned host IPs exactly; verify unrelated host `nftables` tables are never touched; verify `ADR-043` echo request + matched reply succeed while reverse `B -> A` echo initiation, unsolicited/mismatched replies, all ICMP errors, fragments, TCP, UDP, and forged-source packets drop; verify `policy_revision` mismatch keeps drop gate closed (`ADR-051`); verify sentinel secrets/payloads absent from logs/errors (`AB-21`). | `AB-03`, `AB-10`, `AB-11`, `AB-12`, `AB-21` |
| Linux NAT lab (`make test-lab`) | Two Linux nodes in isolated `zhlab-` namespaces (one behind NAT, one directly reachable) plus third node `C`: (1) With grant `A -> B`, `A` pings `B` over IPv4 and IPv6 WireGuard; capture underlay proving encrypted UDP only (`AC-06`). (2) `B` fails to initiate ping to `A`; unsolicited replies, ICMP errors, and TCP/UDP `A -> B` fail; `C` sees neither `A` nor `B`. (3) Spoofed source IP injection fails (`AB-03`). (4) Controller restart preserves ongoing `A -> B` ping within `ADR-045` offline lease (`AC-07`). (5) Revoking `A -> B` clears stale request state and closes path behind `nftables` drop gate without permissive window. (6) Pre-existing unrelated `nftables` tables on test namespaces remain untouched (`ADR-042`). Repeat for `wireguard-go` and kernel WireGuard backends (`04-DATA-PLANE-WIREGUARD.md`). | `AC-06`, `AC-07`, `AB-03`, `AB-10`, `AB-11`, `AB-12` |

Planned verification commands (to be executed on the Linux lab host when implementation exists; **not run** at specification time):
- `make check` (format, lint, `go vet`, `staticcheck`, `gosec`, `govulncheck`, `proto-check`)
- `make test` (`go test -race -count=1 -v ./...`)
- `make test-abuse` (`test/abuse` `TestABnn` suite)
- `make test-lab` (privileged `zhlab-` Linux NAT lab runner)

## 22 — Delivery, operations, documentation and open decisions

`ADR-062` settles the `echo_grants` table representation and constraints, the exact `may_initiate_echo` derivation, and network-scoped pre-auth lookup-tag uniqueness. These decisions remove the grant-representation and global-tag-uniqueness questions; remaining `PG-12` work is driver/Goose verification, pool/retry policy, migration compatibility, and implementation evidence. Grant constraint and transaction tests are planned in section 21 and remain unrun.

| Area | Specification |
|---|---|
| Phase work | `P1-09` belongs to Phase 1 (`Core Overlay`), depends on `P1-04`, `P1-05`, `P1-07`, and `P0-10`, and feeds `P1-10` and `P1-13`. No Phase 2+ work (relay, disco, P3 ACL compiler, P4 routing) may start before Phase 1 meets its exit criteria (`C-32`). |
| Deployment / release | No new listening ports or certificates beyond `P1-06`/`P1-07`. Linux `zedhubd` requires `CAP_NET_ADMIN` / `root` for WireGuard interface, routes, and packet filter configuration (`SG-06`). Reproducible signed builds remain `P0-09`/`P5-08` (`ADR-023`, `ADR-028`). |
| Operation | Emit bounded, secret-free structured logs and counters (`DET-03` drop reason/revision, `DET-06` peer-view revision changes). Never log private keys, credentials, or packet payloads (`SC-11`, `AB-21`). Metric schemas/alert thresholds await `PG-27`/`PG-28`; log storage/clock-sync await `PG-29`. |
| Documentation | This specification implements the target contract from `docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md`, `docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md`, `ADR-029`, `ADR-042`, `ADR-043`, `ADR-046`, and `ADR-051` without modifying `docs/PLAN/` or `docs/SECURITY/`. |
| Open decisions | **Decided behavior and remaining work:**<br>- **`PG-31` (`ADR-100`):** Phase 1 supports `nftables 1.1.6` only; any other version is refused before any ruleset write and the gate stays closed. How and when further versions are added one at a time with captured fixtures remains OPEN in `PG-31`.<br>- **`PG-14`:** ADR-055 settles layout, outbound permission and detachment; MTU and packet-queue sizing remain OPEN. Pre-defragmentation ordering on supported kernels and AB-10/11/12 evidence remain unrun.<br>- **`SG-13`:** ADR-055/056 settle fragment rejection and the 2,048-per-family, 5-second live-set contract; capacity, expiry and both-backend packet evidence remain unrun. P3 non-echo/IPv6-control policy remains open.<br>- **`SG-16`:** ADR-057 settles fresh-snapshot-only restart and interrupted-barrier recovery; protected installation-metadata/effective-policy-digest integration remains open under PG-09 where not covered by P1-08, and crash evidence remains unrun.<br>- **`SG-01`:** ADR-057/058 settle no disk reopening in P1 and HMAC-protected persisted state; revocation-convergence evidence stays OPEN.<br>- **`PG-09`:** ADR-051 wire contract plus ADR-055 field `7: bool may_initiate_echo` must be implemented in P1-08 and reviewed with `buf breaking`; ADR-058 record integration belongs to P1-08/P1-02.<br>- **`PG-08`, `SG-02`, `SG-03`, `SG-17`:** ADR-054 transcript and ADR-060 admission budgets are accepted; hello fields, support windows, P3 rotation messages, Cloudflare connection-scoped session identity, origin E2E evidence and remaining P2 budgets stay open where applicable. No transport contract is invented here.<br>- **`SG-06`:** ADR-059 fixes socket creation; no-follow `fchmodat`, systemd `RuntimeDirectory` behavior, remaining service/state-directory and cleanup integration, and AB-20 evidence require implementation verification in P1-02/P1-11.<br>- **`PG-04`, `PG-01`:** Remaining grant/collection bounds and exact host-only admin CLI checks/exposure/failure contract stay OPEN where not settled by the accepted decisions.<br>- **`PG-12`, `SG-05`:** ADR-061 settles the P1 physical schema; P1-01 owns its DDL/integration tests, while pepper provisioning/backup/rotation stays OPEN under SG-05.<br>- **`SG-10`:** Machine-key recovery/rotation and disco-key lifecycle stay OPEN.<br>- **`PG-05`, `PG-27`, `PG-28`, `PG-29`, `Q-10`:** Performance targets and remaining metric/alert/log/clock-sync/retention contracts stay visibly OPEN.<br>- **`SG-14`:** P3 full compiler/visibility matrix remains OPEN.<br>- **`ADR-019`:** Proposed, P5; controller membership trust remains the baseline. |
| Completion record | Upon implementation and passing local `make check`, `make test`, `make test-abuse`, and Linux `make test-lab` runs (no CI per `ADR-025`), record host, kernel, Go toolchain, commit, and sanitized evidence in `MEMORY/records/` and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md`. |
