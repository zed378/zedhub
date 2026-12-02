# 09 — Authorized Peer Admission and Narrow WireGuard Configuration

**Status:** Specified — aligned with `ADR-042` (agent-owned `inet` `nftables` enforcement), `ADR-043` (echo-only grants with matched replies, no ICMP errors), `ADR-046` (control-plane budgets), and `ADR-051` (`policy_revision` and netmap contract); remaining open details in `SG-13` (live-request state bounds/timeout, fragment handling), `PG-14` (exact rule layout, fail-closed behavior without `nftables`, MTU/queue bounds), `SG-16` (crash/restart recovery mid-barrier), `PG-04` / `SG-03` (remaining bounds), `SG-01` (persisted-cache format/integrity, revocation-convergence evidence), `SG-06` (socket creation details, cleanup guarantees), `PG-01`, and `PG-12`.

This specification defines the Phase 1 (`P1-09`) contract for authorized peer admission, minimal reciprocal peer visibility, narrow WireGuard configuration (`AllowedIPs`), and receiving-agent packet enforcement on Linux. It connects controller-side early grants (`ADR-029`, `ADR-043`) and netmap `policy_revision` delivery (`ADR-051`) to `zedhubd` WireGuard data-plane configuration and agent-owned `nftables` enforcement (`ADR-042`) without claiming that any code, packet filter, or lab validation is implemented.

## 01 — Metadata and traceability

| Field | Value |
|---|---|
| Task and phase | `P1-09` — Authorized peer admission and narrow WireGuard configuration, Phase 1 Core Overlay; surfaces: `controller`, `agent`. Depends on `P1-04`, `P1-05`, `P1-07`, and accepted Phase 0 exit (`P0-10`). |
| Baseline and authoring date | Zedhub baseline `2026-12-02`; authored `2026-12-02`. |
| Decision status | Accepted ADRs: `ADR-002` (L3 WireGuard, `wireguard-go` default / Linux kernel when available), `ADR-003` (controller authority), `ADR-006` (key separation), `ADR-009` and `ADR-031` (addressing, exact `AllowedIPs`), `ADR-010` (network tenancy), `ADR-013` (default deny, receiving-agent enforcement), `ADR-015` (subnet/exit deferred to P4), `ADR-024` (single controller), `ADR-029` (P1/P2 ping-only grants, minimal reciprocal view, deny barrier), `ADR-030` (snapshots/deltas, transactional outbox), `ADR-042` (agent-owned `inet` `nftables` receiving filter on tunnel `input`/`forward`, atomic updates, drop gate), `ADR-043` (echo-only initiation with live-request matched replies, no ICMP errors in P1), `ADR-044` (Linux `/run/zedhub/agent.sock` ownership/modes/peer checks), `ADR-045` (24 h offline snapshot lease bounded by `not_after - 5 min`), `ADR-046` (initial numeric budgets for control/netmap), `ADR-051` (typed netmap wire contract, durable per-network `policy_revision`, per-view outbox cutover, snapshot lease timestamps). Proposed ADR: `ADR-019` (network lock, P5). Owner decisions required for remaining open details: `SG-13`, `PG-14`, `SG-16`, `PG-04`, `PG-09` (persisted-cache format/integrity under `SG-01`), `SG-03`, `SG-01`, `SG-06`, `PG-01`, `PG-12`. |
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
- Deny-barrier view installation (`ADR-029`, `ADR-042`, `ADR-051`, `SG-16`): validate complete view including `policy_revision` monotonicity and consistency, close the `nftables` drop gate, clear disallowed/stale live request state, atomically install filter/peer/route state without touching unrelated tables, verify, and reopen gate (keeping gate closed on failure).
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
- Open owner decisions for remaining details (`SG-13` live-request bounds/timeout and fragments, `PG-14` exact rule layout/missing-`nftables` fail-closed/MTU/queues, `SG-16` mid-barrier crash recovery, `PG-04`/`SG-03` remaining bounds, `SG-01` persisted-cache format/integrity and revocation evidence, `SG-06` socket creation and host cleanup details, `PG-01`, `PG-12`) block the affected implementation surfaces until resolved in [TASKS/BACKLOG.md](../../TASKS/BACKLOG.md).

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
| Interrupted / failed view install or `policy_revision` integrity error | `zedhubd` | Gate `open` on revision `R` | Authenticated netmap view `R'` | View validation fails, `policy_revision` regresses on delta or repeats `R` with different effective policy (`ADR-051`), OR `nftables`/peer/route installation or verification fails inside deny barrier (`ADR-042`) | Packet gate stays `closed` (`ADR-029`, `ADR-042`, `ADR-051`, `SG-16`); no partial permissive state | Overlay traffic fails closed; error logged without secrets (`AB-10`, `AB-21`); awaits resync / valid higher `policy_revision` (`SG-16` crash recovery open) |
| Revoke grant (`A -> B`) | Authorized admin | `A -> B` `granted` | Controller admin authorization | Admin revokes grant `A -> B` in transaction with `policy_revision++` + audit + outbox (`ADR-051`) | Grant `absent`; new higher-`policy_revision` view removes peer `B` from `A` and `A` from `B` (unless `B -> A` exists) | Agents run deny barrier, clear live recorded echo-request state for revoked flow/prior revision (`ADR-043`), atomically update `nftables`/WireGuard/routes (`ADR-042`), and reopen gate; subsequent pings and late replies fail |
| Host interruption / restart | Host / `zedhubd` | Established overlay on last valid netmap | Local `root`/systemd lifecycle | Controller restarts OR `zedhubd` stops/restarts | Controller restart preserves tunnels on last netmap within `SG-01` validity; local stop tears down owned interface/routes (`SG-06`) | Restart during mid-install/closed gate recovery semantics remain open in `SG-16` and `SG-01` |

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| `FR-01`, `FR-05`, `FR-10` | Enforce single-network tenancy and `active` lifecycle state before admitting any node into another node's peer view. `pending`, `expired`, `disabled`, and `removed` nodes are never emitted as active WireGuard peers. | Cross-network or non-active nodes never appear in compiled peer views or WireGuard peer tables. | Unit/repo visibility tests; `AB-12`, `AB-15` |
| `FR-06`, `FR-13`, `C-26` | Construct every peer's WireGuard `AllowedIPs` from exact controller-assigned node tunnel addresses only (`/32` IPv4, `/128` IPv6 ULA from `P1-04`). Prohibit subnet/network/default CIDRs in P1. | `wg` / WireGuard interface inspection shows strictly `/32` and `/128` host entries per peer; packets with forged source IPs fail cryptokey routing. | `AB-03` source-spoofing unit and Linux NAT-lab tests |
| `FR-11`, `C-02`, `C-03` | Configure L3 point-to-point WireGuard peers on Linux using `wireguard-go` by default and Linux kernel WireGuard when available, without L2 bridging or broadcast/multicast emulation. | Bidirectional encrypted IPv4 and IPv6 ICMP echo over WireGuard between permitted peers in Linux lab (`AC-06`). | Linux NAT-lab direct-connectivity tests (`P1-10`, `P1-13`) |
| `FR-12`, `NFR-08` | Transmit and configure only Curve25519 WireGuard node public keys in peer views; private keys remain exclusively on the generating host. | Controller DB, netmap payloads, and agent diagnostics contain public keys only. | Inspection + `AB-21` sentinel checks |
| `FR-22`, `NFR-10`, `NFR-11` | Enforce default deny (`ADR-013`, `ADR-029`, `ADR-042`, `ADR-043`) in an agent-owned `inet` `nftables` table on the tunnel interface `input` and `forward` paths: permit only explicit audited directed grants (`A -> B`) for Echo Request initiation (`ICMPv4` 8/0, `ICMPv6` 128/0) and Echo Replies (`ICMPv4` 0/0, `ICMPv6` 129/0) that reverse a live recorded request; drop all ICMP error classes, reverse Echo Requests, TCP/UDP, and ungranted traffic. | Unsolicited reverse `B -> A` echo requests, unmatched echo replies, all ICMP errors, TCP/UDP traffic, and ungranted `A -> C` traffic are dropped at the receiving agent's `nftables` filter without touching unrelated tables (`ADR-042`, `ADR-043`). | Early `AB-11` and `AB-10` negative packet tests |
| `ADR-029` (`SG-14`) | Compile minimal reciprocal peer view for `A -> B`: emit only `{peer_id, node_public_key, assigned_ipv4, assigned_ipv6}` (plus transport endpoint metadata needed for connectivity once direct/NAT endpoints are exchanged) to `A` and `B`. Unrelated node `C` receives neither. | Inspecting `C`'s netmap and WireGuard peer list shows zero entries for `A` or `B`. | Early `AB-12` peer-visibility isolation tests |
| `ADR-029` (`SG-16`), `ADR-042`, `ADR-051` | Apply view updates behind the deny barrier: validate full view and `policy_revision` (`delta >= installed`; `same policy_revision` with differing effective policy fails closed + resyncs) -> close `nftables` drop gate -> clear stale live echo-request/flow state -> atomically install `nftables` filter, peer, and route state -> verify -> reopen gate. Keep gate closed on failure; rollback uses a higher `policy_revision` only. | Fault-injected installation failure or `policy_revision` integrity error leaves the `nftables` drop gate closed (zero leaked packets) rather than running new peers with stale filters. | Fault-injection deny-barrier tests (`AB-10`, `AB-11`) |
| `FR-08`, `FR-09`, `NFR-16` | Preserve established authorized tunnels across controller restarts using the last valid authenticated snapshot within the `ADR-045` / `ADR-051` 24 h offline lease (`initial value`) bounded by `not_after - 5 min` (persisted-cache format/integrity remains open in `SG-01`). | Ongoing permitted ping continues across controller restart in Linux lab (`AC-07`), while unauthorized peers remain excluded and expired leases close the gate. | Lab controller-restart continuity test (`P1-10`, `P1-13`) |
| `FR-36`, `NFR-18` | Commit every P1 grant creation/revocation together with its durable `policy_revision` increment (`ADR-051`), audit event, and netmap outbox record (`ADR-030`, `ADR-051`) in a single database transaction. | Rolled-back audit or outbox write leaves no persisted grant, leaves `policy_revision` unchanged, and emits no netmap update. | Storage transaction fault-injection test (`AC-18`) |

No functional requirement in [02-REQUIREMENTS.md](../../docs/PLAN/02-REQUIREMENTS.md) is weakened or bypassed.

## 07 — Quality targets and measurement

Applicable non-functional contracts: `NFR-08` through `NFR-13`, `NFR-16`, `NFR-18`, `NFR-21`, and `NFR-27`.

In accordance with [03-NON-FUNCTIONAL-REQUIREMENTS.md](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md) and [00-TARGETS-AND-METHOD.md](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md):
- **Scale context (`Q-02`):** Small initial target deployment: up to 5 networks, 50 nodes per network, 20 concurrent relayed sessions (`target`, `Q-02`).
- **Pending numeric targets (`PG-05`):** Exact numeric thresholds for `NFR-01` (direct-path setup time), `NFR-03` (netmap/policy update fan-out and local deny-barrier apply duration), and `NFR-04` (agent memory footprint in `wireguard-go` vs kernel WireGuard modes) remain **target pending** under `PG-05` and are not invented here.
- **Numeric resource budgets (`ADR-046`, `SG-03`):** `ADR-046` sets `initial values` for control-plane transport and netmap bounds (`1 MiB` serialized control message, `49` peers per recipient view, `256 KiB` serialized delta, `8` entries or `512 KiB` per-subscriber queue, `1` subscription per node, `250` controller streams, `10 s` unary / `15 s` handshake / `5 s` stream write deadlines, `1`–`60 s` full-jitter backoff). Maximum grants per network, per-field collection maxima, live-request state bounds and timeout (`SG-13`), maximum `nftables` rule count, packet-queue depths (`PG-14`), and unauthenticated CPU budgets remain **OPEN in `SG-03` / `SG-13` / `PG-14`** and must be proposed with `initial value` labels before enforcement parsers/queues ship.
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
|                          state -> atomic nftables + WG/routes -> verify |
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

## 10 — Data plane and WireGuard

This section specifies the core data-plane contract from [04-DATA-PLANE-WIREGUARD.md](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md):

1. **Encrypted packet flow:**
   - Outbound: Host routing directs overlay destination IP (`100.64.0.0/10` subnet or network ULA `/48`) into the `zedhubd`-owned WireGuard TUN/network interface -> WireGuard selects peer by destination IP matching `AllowedIPs` -> WireGuard encrypts with peer Curve25519 session keys -> UDP ciphertext sent to peer endpoint.
   - Inbound: WireGuard receives encrypted UDP -> decrypts and authenticates sender's Curve25519 node public key -> **WireGuard cryptokey routing verifies inner IP source address against that peer's `AllowedIPs`** -> **Receiving-agent packet gate & inbound filter in the agent-owned `inet` `nftables` table on the tunnel interface `input` and `forward` paths (`ADR-042`) + `ADR-043` echo/reply-state check inspect decrypted L3/L4 header** -> permitted packets are delivered to the host IP stack (or forwarded in future P4 router modes); all others are silently dropped (`DET-03`).
   - **Fail closed:** No error, timeout, or performance mode may disable WireGuard encryption, bypass source binding, or disable the inbound filter (`AB-10`, Hard rule 3).

2. **`AllowedIPs` exactness (Hard rule 6):**
   - For every admitted peer `P` in P1, `AllowedIPs(P)` MUST equal **strictly and exclusively** the host addresses assigned to `P` by controller IPAM (`P1-04`): `[P.ipv4 + "/32", P.ipv6 + "/128"]` (omitting a family only if not allocated to `P`).
   - Network prefixes (e.g., `100.64.0.0/16`, `/24`, `/48` ULA), arbitrary LAN CIDRs, and default routes (`0.0.0.0/0`, `::/0`) are **forbidden** in P1 (`ADR-015`, `ADR-031`).
   - Validation invariant: `zedhubd` MUST verify before installation that every peer `AllowedIPs` entry is a `/32` IPv4 or `/128` IPv6 host prefix matching that peer's assigned addresses in the verified view, and reject the view (keeping the deny-barrier gate closed) if any broader prefix appears (`AB-03`).

3. **P1 traffic allowance (`ADR-029`, `ADR-043`, `PG-04`, `SG-13`):**
   - Allowed overlay traffic in P1 is restricted strictly to ICMP (IPv4) and ICMPv6 echo traffic authorized by explicit audited `A -> B` admin grants (`ADR-029`, `ADR-043`):
     - **Initiation:** A directional grant permits **only** Echo Request initiation (`ICMPv4` type `8` code `0`; `ICMPv6` type `128` code `0`) from the granted source peer toward the receiving node.
     - **Matched replies:** An Echo Reply (`ICMPv4` type `0` code `0`; `ICMPv6` type `129` code `0`) is permitted **only** when it reverses a live request recorded by the initiating agent, matching **all** of: network ID, `policy_revision`, node identities (source and destination node IDs), tunnel source and destination addresses, address family (`IPv4` vs `IPv6`), ICMP identifier, and ICMP sequence number (`ADR-043`). A permitted reply never grants reverse initiation.
     - **No ICMP errors or other traffic:** **No ICMP error classes** (such as Destination Unreachable, Packet Too Big / Fragmentation Needed, Time Exceeded, or Parameter Problem) pass in P1 (`ADR-043`). Non-echo protocols (TCP, UDP, other IP protocols), other ICMP/ICMPv6 types/codes, unsupported extension-header chains, and malformed packets are dropped.
   - **Open (`SG-13`):** Live-request state bounds and request-tracking timeout (`SG-03` values apply where relevant), and IP fragment handling (drop) remain **OPEN in `SG-13`**.

4. **Backend parity and enforcement hook (`ADR-002`, `ADR-042`, `PG-14`):**
   - Linux uses `wireguard-go` userspace by default and Linux kernel WireGuard when available (`ADR-002`, `P1-09`).
   - Under `ADR-042`, decrypted traffic is filtered after leaving the WireGuard tunnel interface in an **agent-owned `inet` `nftables` table** on the **`input` and `forward` paths**, scoped strictly to the managed tunnel interface.
   - Identical policy semantics apply to both `wireguard-go` TUN and Linux kernel WireGuard, and (from P2 onward) direct and relayed ciphertext paths converge at the tunnel interface on the same filter (`ADR-042`). Neither backend may rely on kernel WireGuard alone as a substitute for inbound protocol/direction filtering (`AB-03`, `AB-11`).
   - Policy updates are applied **atomically**, with a **drop gate** kept closed until the `ADR-029` installation sequence verifies (`ADR-042`). `zedhubd` MUST **never** modify, flush, or delete other `nftables` tables (`ADR-042`).
   - **Open (`PG-14`):** Exact `nftables` rule layout (chain names, priorities, sets), fail-closed behavior when `nftables` is unavailable on the host, MTU behavior, and bounded packet queues remain **OPEN in `PG-14`**.

5. **Deny-barrier installation (`ADR-029`, `ADR-042`, `ADR-043`, `ADR-051`, `SG-16`):**
   - On every view update (snapshot or applied delta), `zedhubd` executes strictly in order:
     1. **Validate** the complete candidate view (recipient binding, `history_epoch`/`seq`/`base_seq`, `policy_revision`, key validity, non-overlapping exact `/32` and `/128` peer `AllowedIPs`, filter rules, `ADR-046` bounds). Per `ADR-051`: a delta MUST carry `policy_revision >= installed_policy_revision`, a snapshot may establish a higher `policy_revision` after an epoch change, and if the same `policy_revision` carries a different canonical effective policy state, treat it as an **integrity error**—resynchronize via fresh snapshot and keep the gate **closed** (`fail closed`). Purely stale/gapped sequence deltas rejected before opening the barrier trigger resubscription without weakening the active filter (`01-NETMAP.md`).
     2. **Close** the `nftables` overlay drop gate (`ADR-042`) so no inbound or outbound overlay packets traverse during reconfiguration.
     3. **Clear** any live recorded echo-request state (`ADR-043`) and any tracked flow state that is no longer authorized or belongs to a prior `policy_revision`.
     4. **Install** the updated `nftables` filter rules atomically (`ADR-042`), WireGuard peer configurations (`PublicKey`, exact `AllowedIPs`, endpoints), and host routes.
     5. **Verify** that the installed `nftables` table/rules, WireGuard peer state, and routes match the candidate view at `policy_revision`.
     6. **Reopen** the `nftables` drop gate only if verification succeeds.
   - If step 3, 4, or 5 fails (or on a `policy_revision` integrity error), the gate MUST remain **closed** (fail closed). Rollback is performed only by publishing and installing a new higher-`policy_revision` view, never by replaying an older revision (`ADR-029`, `ADR-051`).
   - **Open (`SG-16`):** Daemon restart/crash recovery behavior if `zedhubd` restarts while the gate was closed remains **OPEN in `SG-16`**.

## 11 — Agent and local host integration

Under [03-AGENT.md](../../docs/ARCHITECTURE/03-AGENT.md) and `P1-09` / `P1-10` / `P1-11`:
- **Interface, route, and `nftables` table ownership (`ADR-042`):** `zedhubd` creates and owns its Linux virtual WireGuard interface (`wireguard-go` TUN device by default, or kernel WireGuard netlink device when available), local assigned `/32` and `/128` interface addresses, network-scoped overlay routes, and its agent-owned `inet` `nftables` table scoped strictly to that managed tunnel interface. It must never disturb unrelated host interfaces, routes, or other `nftables` tables (`ADR-042`).
- **Privilege isolation (`ADR-044`):** Local control socket `/run/zedhub/agent.sock` resides in root-owned `/run/zedhub` (not writable by non-root), with `root:<operator-group>` mode `0660` when an operator group is explicitly configured or `root:root` mode `0600` otherwise, plus daemon-side Linux peer-credential and group checks (`AB-20`, Hard rule 10). No CLI or local client call can bypass receiving-agent `nftables` filtering, widen `AllowedIPs`, or export private keys.
- **Cleanup and shutdown:** On `zedhub down` or daemon stop, `zedhubd` closes the `nftables` drop gate, removes its owned WireGuard peers, routes, agent-owned `nftables` table, and interface cleanly without modifying unrelated host firewall tables (`ADR-042`).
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
- **Offline lease and expiry (`ADR-045`, `ADR-051`, `SG-01`):** Each authenticated full snapshot carries `lease_issued_unix_s` and `lease_expires_unix_s`, granting at most `24 hours` (`initial value`) of offline use bounded by `not_after` minus `5 minutes` (`initial value`), tracked with monotonic time within a process (`ADR-045`, `ADR-051`); persisted-cache format/integrity protection and revocation-convergence evidence remain **OPEN in `SG-01`**.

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
   - **Open (`PG-04`, `SG-13`, `SG-03`):** Live-request state bounds and timeout, IP fragment handling (drop), and grant/collection bounds remain **OPEN in `SG-13` / `PG-04` / `SG-03`**.
3. **Minimal reciprocal peer view compilation (`ADR-029`, `ADR-043`, `SG-14`):**
   - Given an active grant `A -> B` between two `active` nodes in the same network:
     - `A`'s compiled view includes `B` (`node_id`, `node_public_key`, `assigned_ips`), outbound route/peer config for `B`, and outbound request-tracking context so `A` accepts `B`'s Echo Reply (`0/0` / `129/0`) only when matching a live recorded request at the active `policy_revision` (`ADR-043`), while denying `B`-initiated Echo Requests and all ICMP errors unless `B -> A` is also granted.
     - `B`'s compiled view includes `A` (`node_id`, `node_public_key`, `assigned_ips`), WireGuard peer config for `A` (required so WireGuard can authenticate `A` and return encrypted replies), and inbound filter rule allowing `A`-initiated Echo Requests (`8/0` / `128/0`) toward `B`.
     - Any node `C` without a grant involving `A` or `B` has neither `A` nor `B` in its peer list and is absent from both `A`'s and `B`'s peer lists (`AB-12`).
4. **Receiving-agent enforcement (Hard rule 5, `ADR-042`, `ADR-043`):**
   - `B` (and `A` for replies) enforces the compiled filter on every decrypted packet in its agent-owned `inet` `nftables` table on the tunnel interface `input` and `forward` paths (`ADR-042`), after WireGuard cryptokey source verification (`AllowedIPs`).
   - Any packet not matching an active grant or live recorded echo request (e.g., TCP, UDP, unsolicited `B -> A` Echo Request when only `A -> B` is granted, unmatched/stale Echo Reply, any ICMP error packet, fragment, or spoofed source IP) is dropped before delivery to the host IP stack.

## 16 — Data model, transactions and migration

Governing contract: [00-DATA-MODEL.md](../../docs/DATABASE/00-DATA-MODEL.md), `ADR-004` (SQLite WAL default), `ADR-024` (single controller), and `ADR-030` (transactional outbox).

Logical facts required by `P1-09`:
- **Peer admission grants (logical table/model for P1 `PG-04`):** `grant_id`, `network_id` (FK to Networks), `src_node_id` (FK to Nodes in same network), `dst_node_id` (FK to Nodes in same network), `protocol_class` (P1: ICMP/ICMPv6 echo only), `created_at`, `created_by`, `revoked_at` (or deletion/tombstone per `PG-12`).
- **Constraints:**
  - `src_node_id` and `dst_node_id` MUST belong to the same `network_id` (enforced via composite FK or transactional domain check; cross-network grants rejected at DB/domain layer).
  - Self-grants (`src_node_id == dst_node_id`) rejected or explicitly specified in `PG-04`/`PG-12`.
  - Uniqueness on active `(network_id, src_node_id, dst_node_id, protocol_class)` to prevent duplicate grants.
  - No node private keys stored anywhere (`00-DATA-MODEL.md`).
- **Transaction boundary:** Every grant creation, grant revocation, or node lifecycle change affecting peer views MUST execute in a single SQLite WAL transaction that:
  1. Verifies network ownership and `active` node states (as applicable),
  2. Mutates the grant/membership record,
  3. Increments the network's durable monotonic `uint64 policy_revision` counter (`ADR-051`),
  4. Inserts the corresponding `AuditEvent` record (`FR-36`, Hard rule 8), and
  5. Inserts the transactional outbox entry with a monotonic commit position (`ADR-030`, `ADR-051`) so netmap streams publish only committed state.
  - If any step (including `policy_revision`, audit, or outbox insertion) fails, the entire transaction rolls back.
- **Open (`PG-12`):** Exact SQLite DDL, primary-key types, foreign-key cascade/restrict rules, tombstone retention, migration numbering, and transaction isolation settings remain **OPEN in `PG-12`**.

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
| Controller loss or partition | Established WireGuard peers and `nftables` filters continue operating on the last authenticated snapshot within the `ADR-045` / `ADR-051` 24 h offline lease (`initial value`), bounded by node-key `not_after - 5 min` (`FR-09`, `NFR-16`); when the lease expires, the agent closes the overlay gate. **Open (`SG-01`):** Persisted-cache format and integrity protection, and revocation-convergence evidence remain **OPEN in `SG-01`**. |
| Relay / direct-path loss | In P1 (direct path only), loss of the direct UDP path stops traffic cleanly (fail closed); no plaintext or unauthenticated fallback is permitted (`FR-22`, `AB-10`). Relay fallback arrives in `P2`, converging on the same `nftables` table (`ADR-042`). |
| Host / daemon interruption | On `zedhub down` or normal stop, `zedhubd` closes the drop gate and removes its owned interface, peers, routes, and agent-owned `nftables` table without touching unrelated host networking or other `nftables` tables (`ADR-042`, `SG-06`). **Open (`SG-16`, `SG-06`, `PG-14`):** Exact crash recovery when `zedhubd` restarts after dying mid-barrier (gate closed), stale interface/table cleanup guarantees, and fail-closed behavior if `nftables` is unavailable remain **OPEN in `SG-16`, `SG-06`, and `PG-14`**. |
| Clock skew | Node-key expiry uses controller-issued UTC `not_after` minus `5 minutes` (`initial value`); monotonic time governs within a single process lifetime, and after restart a wall clock earlier than the last persisted observation by more than the margin fails closed until authenticated state/time arrives (`ADR-045`). Persisted-cache integrity remains **OPEN in `SG-01`**. |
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

## 21 — Test plan, acceptance and evidence

All tests must use synthetic keys, isolated test networks, and synthetic ICMP traffic (`C-30`), and must map directly to `AC-06`, `AC-07`, and `AC-18` (for transactional grant audit). Because `P1-09` touches keys, protocol/netmap views, and packet authorization, the **full test suite plus `make test-lab`** on the Linux lab host is required before completion (`AGENTS.md`).

| Layer | Planned cases | Acceptance / AB mapping |
|---|---|---|
| Unit / property | (1) `AllowedIPs` generator and validator: accept exact `/32` and `/128` assigned node IPs; reject any wider CIDR (`/31`, `/24`, `/127`, `/48`, `0.0.0.0/0`, `::/0`) or unassigned IP. (2) Minimal reciprocal view compiler: `A -> B` yields `{B}` for `A`, `{A}` for `B`, `{}` for `C`; non-active nodes (`pending`/`disabled`/`expired`/`removed`) excluded. (3) Deny-barrier state machine: valid transition sequence (`validate -> close drop gate -> clear stale flows -> install -> verify -> open`), gate stays closed on injected step failure, delta `policy_revision` regression rejected, same `policy_revision` with differing canonical policy fails closed and triggers resync (`ADR-051`, `SG-16`). (4) Echo-only rule & live-request reply-matcher matrix: ICMPv4 `8/0` & `0/0`, ICMPv6 `128/0` & `129/0`, full tuple verification (network, `policy_revision`, node IDs, tunnel src/dst, family, id, seq), rejection of all ICMP error classes, unsolicited replies, fragments, and TCP/UDP (`ADR-043`). | `AB-03`, `AB-10`, `AB-11`, `AB-12`, `AB-21` |
| Storage integration (SQLite WAL) | Grant CRUD constraints: cross-network grant rejected; duplicate active grant rejected; grant create/revoke increments durable `policy_revision` and commits atomically with audit event and outbox commit position (`ADR-051`); injected audit or outbox failure rolls back grant and `policy_revision` (`NFR-18`). | `AC-18`, `AB-15`, `AB-21` |
| Protocol & fuzz | Fuzz target for peer-admission / netmap-filter decoding (`AB-04`); boundary tests at `ADR-046` (`1 MiB` / `49` peers / `256 KiB`) and remaining `SG-03` limits; `buf breaking` clean against committed `main` baseline (`NFR-21`). | `AB-04`, `NFR-13`, `NFR-21` |
| Component integration | Real `wireguard-go` (and kernel WireGuard when available) configuration on Linux netns with agent-owned `inet` `nftables` table on `input` and `forward` paths (`ADR-042`): verify `AllowedIPs` matches assigned host IPs exactly; verify unrelated host `nftables` tables are never touched; verify `ADR-043` echo request + matched reply succeed while reverse `B -> A` echo initiation, unsolicited/mismatched replies, all ICMP errors, fragments, TCP, UDP, and forged-source packets drop; verify `policy_revision` mismatch keeps drop gate closed (`ADR-051`); verify sentinel secrets/payloads absent from logs/errors (`AB-21`). | `AB-03`, `AB-10`, `AB-11`, `AB-12`, `AB-21` |
| Linux NAT lab (`make test-lab`) | Two Linux nodes in isolated `zhlab-` namespaces (one behind NAT, one directly reachable) plus third node `C`: (1) With grant `A -> B`, `A` pings `B` over IPv4 and IPv6 WireGuard; capture underlay proving encrypted UDP only (`AC-06`). (2) `B` fails to initiate ping to `A`; unsolicited replies, ICMP errors, and TCP/UDP `A -> B` fail; `C` sees neither `A` nor `B`. (3) Spoofed source IP injection fails (`AB-03`). (4) Controller restart preserves ongoing `A -> B` ping within `ADR-045` offline lease (`AC-07`). (5) Revoking `A -> B` clears stale request state and closes path behind `nftables` drop gate without permissive window. (6) Pre-existing unrelated `nftables` tables on test namespaces remain untouched (`ADR-042`). Repeat for `wireguard-go` and kernel WireGuard backends (`04-DATA-PLANE-WIREGUARD.md`). | `AC-06`, `AC-07`, `AB-03`, `AB-10`, `AB-11`, `AB-12` |

Planned verification commands (to be executed on the Linux lab host when implementation exists; **not run** at specification time):
- `make check` (format, lint, `go vet`, `staticcheck`, `gosec`, `govulncheck`, `proto-check`)
- `make test` (`go test -race -count=1 -v ./...`)
- `make test-abuse` (`test/abuse` `TestABnn` suite)
- `make test-lab` (privileged `zhlab-` Linux NAT lab runner)

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| Phase work | `P1-09` belongs to Phase 1 (`Core Overlay`), depends on `P1-04`, `P1-05`, `P1-07`, and `P0-10`, and feeds `P1-10` and `P1-13`. No Phase 2+ work (relay, disco, P3 ACL compiler, P4 routing) may start before Phase 1 meets its exit criteria (`C-32`). |
| Deployment / release | No new listening ports or certificates beyond `P1-06`/`P1-07`. Linux `zedhubd` requires `CAP_NET_ADMIN` / `root` for WireGuard interface, routes, and packet filter configuration (`SG-06`). Reproducible signed builds remain `P0-09`/`P5-08` (`ADR-023`, `ADR-028`). |
| Operation | Emit bounded, secret-free structured logs and counters (`DET-03` drop reason/revision, `DET-06` peer-view revision changes). Never log private keys, credentials, or packet payloads (`SC-11`, `AB-21`). Metric schemas/alert thresholds await `PG-27`/`PG-28`; log storage/clock-sync await `PG-29`. |
| Documentation | This specification implements the target contract from `docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md`, `docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md`, `ADR-029`, `ADR-042`, `ADR-043`, `ADR-046`, and `ADR-051` without modifying `docs/PLAN/` or `docs/SECURITY/`. |
| Open decisions | **Implementation of affected surfaces is blocked until the following remaining backlog items are resolved by the product owner:**<br>- **`SG-13` (DIRECTION DECIDED `ADR-043`; still open):** Live-request state bounds and timeout (`SG-03` values apply where relevant), and IP fragment handling (drop).<br>- **`PG-14` (DIRECTION DECIDED `ADR-042`; still open):** Exact `nftables` rule layout, fail-closed behavior when `nftables` is unavailable, MTU behavior, bounded packet queues, and `AB-10`/`AB-11`/`AB-12` evidence.<br>- **`SG-16` (DIRECTION DECIDED `ADR-029`, `ADR-051`; still open):** `zedhubd` crash/restart recovery when interrupted mid-barrier with the packet gate closed.<br>- **`PG-04` (DIRECTION DECIDED `ADR-029`; still open):** Exact remaining grant bounds (with `SG-03`) and host CLI / interim grant-management command contract (with `PG-01`).<br>- **`PG-09` & `SG-03` (DECIDED `ADR-030`, `ADR-051`, `ADR-046`; still open):** Persisted-cache format and integrity protection (shared with `SG-01`), `proto/` schema implementation in `P1-08` reviewed with `buf breaking`, unauthenticated CPU budgets, and remaining per-field/live-request bounds.<br>- **`SG-01` (DIRECTION DECIDED `ADR-045`; still open):** Persisted-cache format and integrity protection, and revocation-convergence evidence.<br>- **`SG-06` (DIRECTION DECIDED `ADR-044`; still open):** Stale-socket and symlink-safe creation details, host cleanup guarantees on crash/uninstall, and `AB-20` evidence.<br>- **`PG-01` (DIRECTION DECIDED `ADR-035`; still open):** Exact CLI command authorization checks, local-only exposure mechanism, and failure behavior.<br>- **`PG-12` (DIRECTION DECIDED `ADR-036`; still open):** Physical SQLite schema, DDL, migrations, retention, and isolation level for grants, `policy_revision`, audit, and outbox.<br>- **`PG-27` / `PG-29` (`OPEN`):** Concrete metric schemas and operational log/clock-sync contract.<br>- **`ADR-019` (`Proposed`, `P5`):** Network lock remains unapproved; baseline trust statement (`AB-24`) applies. |
| Completion record | Upon implementation and passing local `make check`, `make test`, `make test-abuse`, and Linux `make test-lab` runs (no CI per `ADR-025`), record host, kernel, Go toolchain, commit, and sanitized evidence in `MEMORY/records/` and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md`. |
