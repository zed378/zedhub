# P4-05: Approved Exit Nodes

**Status:** Accepted for implementation with ADR-216 on 2026-12-28, by delegation of the product owner. Where this text and ADR-216 differ, ADR-216 applies. Nothing in this document claims that exit-node routing is implemented or tested.

This specification describes how Zedhub nodes advertise `0.0.0.0/0` and `::/0` as exit nodes, how administrators approve or revoke them, how ACL policy grants internet egress without granting private networks, how users explicitly select an exit on a Linux client without automatic selection, how anti-loop routing prevents self-capture (and resolves `PG-58`), how clients fail closed with no plaintext fallback, and how exit nodes perform scoped masquerading while refusing private, loopback, link-local, metadata, and overlay destinations. It follows the [feature specification template](../../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md). All numeric limits and timing values are labelled `initial value` or `target`.

## 01: Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P4-05: Approved exit nodes](../../TASKS/PHASE-4-CONSOLE-ROUTING-PLATFORMS.md#p4-05--approved-exit-nodes). Phase 4: `controller`, `agent`, `cli`, `protocol`, `db`, `lab` (Linux agents first; Windows and macOS parity remain `P4-06` and `P4-07`). |
| Preceding gate | Phase 3 exit accepted on 2026-12-28 (ADR-212, rest work in `PG-57`). Dependency `P4-04` (approved subnet routes, Linux agents) completed on 2026-12-28 (ADR-214, lab VM only). |
| Baseline and authoring date | Baseline 2026-12-02. Drafted 2026-12-28. |
| Decision status | Accepted dependencies: ADR-002, ADR-003, ADR-004, ADR-010, ADR-013, ADR-015, ADR-021, ADR-024, ADR-026, ADR-029, ADR-030, ADR-031, ADR-042, ADR-043, ADR-045, ADR-046, ADR-050, ADR-051, ADR-055, ADR-056, ADR-057, ADR-058, ADR-067, ADR-068, ADR-081, ADR-088, ADR-089, ADR-090, ADR-092, ADR-094, ADR-097, ADR-099, ADR-100, ADR-111, ADR-118, ADR-131, ADR-162, ADR-167, ADR-171, ADR-189, ADR-197, ADR-198, ADR-199, ADR-202, ADR-203, ADR-204, ADR-205, ADR-206, ADR-208, ADR-209, ADR-210, ADR-211, ADR-212, ADR-214. Proposed (not accepted): ADR-019 (network lock). Decisions for this task: ADR-216 (options in section 22). |
| Traceability | Functional: [FR-01, FR-05, FR-08, FR-10, FR-12, FR-13, FR-22, FR-28, FR-29, FR-30, FR-31, FR-32, FR-34, FR-35, FR-36, FR-37, FR-40](../../docs/PLAN/02-REQUIREMENTS.md). Non-functional: [NFR-03, NFR-04, NFR-05, NFR-08, NFR-09, NFR-10, NFR-11, NFR-12, NFR-13, NFR-16, NFR-18, NFR-21](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md). Acceptance: [AC-15, AC-18, AC-21, AC-28](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md). Abuse cases: [AB-03, AB-04, AB-09, AB-10, AB-11, AB-12, AB-13, AB-15, AB-17, AB-18, AB-19, AB-20, AB-21, AB-24](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md). Open backlog gaps addressed: `PG-16` (exit-node part) and `PG-58` ([backlog](../../TASKS/BACKLOG.md)). |
| Review roles | Controller/netmap reviewer, protocol/protobuf reviewer, Linux routing/netlink/nftables reviewer, DNS reviewer, security reviewer, lab operator. No named assignees. |

## 02: Problem and intended outcome

### Current repository evidence

No exit-node support exists in the repository today. `P4-04` implemented non-default subnet routes only (`ADR-214`). Every layer actively refuses `0.0.0.0/0` and `::/0`:

1. `internal/subnet/subnet.go:29-38` defines `forbidden` with `0.0.0.0/8` (overlaps `0.0.0.0/0`) and `::/127` (overlaps `::/0`), plus loopback, link-local, `224.0.0.0/3`, `::ffff:0:0/96`, `fe80::/10`, and `ff00::/8`. `subnet.Parse` (`internal/subnet/subnet.go:42-53`) returns `ErrForbidden` whenever `p.Overlaps` matches any entry. `subnet.ParseList` (`internal/subnet/subnet.go:62-82`) also rejects overlaps between two entries in the same list (so `0.0.0.0/0` and `192.168.50.0/24` cannot share one list).
2. `internal/agent/config/config.go:95-145` (`Parse`) rejects unknown JSON fields and has no exit-offer field. `advertisedRoutes` (`internal/agent/config/config.go:296-315`) calls `subnet.Parse` and rejects overlaps.
3. `internal/controlproto/routes.go:41-55` (`ValidateRouteFields`) calls `subnet.ParseList(p.GetRoutes())` and rejects overlaps across peers. Lines `56-62` reject any route overlapping any peer's `allowed_ips` (which catches `0.0.0.0/0` and `::/0` because every overlay address falls inside them).
4. `internal/controlproto/routes.go:100-124` (`validateRouteRules`) calls `subnet.Parse(rule.DestinationPrefix)` at line `108`, rejecting `0.0.0.0/0` and `::/0`.
5. `internal/controlproto/routes.go:127-139` (`ValidateSetAdvertisedRoutesRequest`) calls `subnet.ParseList(req.Prefixes)` at line `134`.
6. `internal/controller/policy/policy.go:271-287` (`readSelector`) rejects `p.Bits() == 0` and `!unicast(p.Addr())` for `cidr:` (`line 273`) and `!unicast(a)` for `ip:` (`line 278`). `unicast` (`line 286`) rejects `a.IsUnspecified()`, which is true for `0.0.0.0` and `::`.
7. `internal/controller/policy/evaluate.go:270-285` (`resolver.selector`, `case KindCIDR`) rejects any destination prefix overlapping the overlay prefix while extending outside it (`line 276`: `if !destination || network.Overlaps(sel.Prefix)`). Both default routes fail this check.
8. `internal/controller/policy/routes.go:41-55` (`usableRoutes`) rejects `subnet.Overlaps(r.Prefix, overlay)` and any overlap between two routes (`line 47-49`), returning `ErrFacts`.
9. `internal/controller/store/sqlite/repo_routes.go:42` (`scanSubnetRoute`) calls `subnet.Parse(prefixStr)` and returns `store.ErrStorage`.
10. `internal/controller/store/sqlite/repo_routes.go:154-179` (`SetAdvertisedRoutes`) calls `subnet.ParseList(strs)` (`line 154`) and rejects `subnet.Overlaps(p, overlay)` (`lines 173-177`).
11. `internal/controller/store/sqlite/repo_routes.go:399-415` (`ApproveSubnetRoute`) refuses `other.Overlaps(r.Prefix)` against any approved prefix of another node, which would forbid approving a second exit node in the same network if exit rows lived in `subnet_routes`.
12. `internal/agent/admission/routes.go:22-41` (`validateRoutes`) rejects `subnet.Overlaps(r, all)`, `subnet.Overlaps(r, hosts)` (`line 32`), and `subnet.Parse(r.String())` (`line 35`).
13. `internal/agent/wg/wg.go:175-194` (`validateSubnetRoutes`) calls `subnet.Parse(r.String())`, rejects `subnet.Overlaps(r, all)`, and rejects `r.Contains(addr)` for every overlay host address (`lines 187-191`).
14. `internal/agent/filter/routes.go:224-228` (`validRouteEntries`) calls `validFilterAddr(e.First, v4)` and `validFilterAddr(e.Last, v4)`. `validFilterAddr` (`internal/agent/filter/plan.go:462-464`) rejects `IsUnspecified()` (`0.0.0.0`, `::`) and `IsMulticast()` (which covers `LastAddr(::/0)` because `ff00::/8` matches `ffff:...:ffff`).
15. `internal/agent/filter/plan.go:196-260` (`RenderCreateClosedTable`) has no NAT table or postrouting hook, and `internal/agent/filter/routes.go:118` drops tunnel-to-tunnel forwarding. `P4-04` does no masquerading (`ADR-214` point 3).
16. `internal/agent/wg/netlink_linux.go:639-755` only inspects and writes `unix.RT_TABLE_MAIN` (`lines 651, 730`). It has no policy-routing (`RTM_NEWRULE`/`RTM_DELRULE`/`RTM_GETRULE`) helpers and no `RTN_BLACKHOLE` route helper. `addSubnetRoute` (`lines 714-716`) uses `NLM_F_EXCL` and `subnetRouteMetric = 32000`, so a host default route in `main` always beats it.
17. Agent sockets for controller (`internal/agent/control/client.go:924-929`, `internal/agent/control/proxy.go:295-305`), relay (`internal/agent/relayclient/dial.go:64-78`), and upstream DNS (`internal/agent/dns/forward.go:118-120, 152-154`) use plain `net.Dialer` with no `SO_MARK` callback. `MuxBind.SetMark` (`internal/agent/wg/mux_bind.go:258-265`) forwards to `inner.SetMark`, but `device_linux.go:404-417` (`Apply`) never sets `FirewallMark`.
18. `internal/agent/bootstrap/subnets.go` and `internal/agent/lifecycle/handler.go:93-114` have no exit-offer, exit-selection, exit-state, or blocked-family status fields. `internal/cli/run.go:63` defines only `up`, `down`, `status`, `ping`, and `netcheck`.

### Intended outcome

After P4-05 ships for Linux:

1. A Linux node operator can opt to offer IPv4 (`0.0.0.0/0`), IPv6 (`::/0`), or both as an exit node, independently of `advertiseRoutes`, so one node can serve as both a subnet router and an exit node.
2. An exit offer has zero effect until an authorized `owner` or `network-admin` approves it and an ACL policy explicitly permits internet access through that exit.
3. Multiple exit nodes may be approved in the same network. A client **never** selects an exit automatically; the local operator explicitly chooses at most one exit via CLI, stored locally.
4. Linux clients prevent routing loops for WireGuard, controller, relay, proxy, STUN, disco, and bootstrap DNS sockets using a firewall mark and policy routing, which also resolves `PG-58` for `P4-04` subnet routes.
5. Clients fail closed (no plaintext fallback) when the selected exit is lost, expired, revoked, lacks one address family, or when `zedhubd` crashes.
6. The exit node performs scoped source masquerading in its own nftables table for authorized exit clients only, and refuses private, loopback, link-local, metadata, multicast, reserved, local-LAN, and overlay destinations.
7. Operators and users are explicitly informed that an approved exit node decrypts overlay traffic leaving toward the internet and can observe non-application-encrypted payloads and destination metadata (unlike relays or the controller).

## 03: Scope, exclusions and dependencies

| Category | Items |
|---|---|
| Included (proposed) | Exit-node offer configuration on Linux (`0.0.0.0/0`, `::/0`); separate exit-route state and approval lifecycle; SQLite migration `00019_exit_nodes.sql`; additive protocol minor `1.6`, `AuthorizationDigestDomainV4`, `EnvelopeDigestDomainV8`, and pre-`1.6` compatibility; policy selector separating internet egress from overlay nodes and subnet routes; local client exit selection (`zedhub exit list|set|clear`), local persistence, and `--allow-lan`; Linux policy routing with `SO_MARK`, dedicated tables, `ip rule`, `blackhole` fail-closed routes, and `PG-58` resolution; IPv4-only / IPv6-only leak prevention; DNS leak and bootstrap-loop handling; exit-side scoped masquerading (`inet zedhub_exit_nat`) and mandatory destination denylist; status fields, audit actions, and `test/lab/exit.sh`. |
| Excluded | Console exit screens (`P4-03`); Windows and macOS policy routing, kill-switch, and NAT implementation (`P4-06`, `P4-07`); automatic exit selection or automatic failover between exits (`AB-19`); per-application split tunneling; egress content inspection or TLS interception; L2 bridging (`ADR-002`); multi-network membership (`ADR-010`, `Q-06`); SaaS exit providers or commercial VPN integration; modifying host sysctls (`ip_forward`, `rp_filter`, `src_valid_mark`). |
| Product boundaries | L3 IP routing only; no mobile clients; no third-party VPN protocol compatibility; no SaaS dependency; no Kubernetes operators ([product scope](../../docs/PLAN/01-PRODUCT-SCOPE.md)). |
| Dependencies | `P4-04` (`ADR-214`, Linux subnet routes); resolution of `OD-P4-05-1` through `OD-P4-05-12` (section 22), closing the exit-node part of `PG-16` and `PG-58`. |

## 04: Actors, ownership and permissions

Uses the accepted RBAC table ([Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md), `ADR-026`) and existing permission constants in `internal/controller/store/authz.go:29-30` (`PermRouteRead = "route:read"`, `PermRouteApprove = "route:approve"`). No new RBAC permission is required.

| Role / actor | Scope | `route:read` | `route:approve` | Local exit selection |
|---|---|---|---|---|
| `owner` | Global | Yes | Yes | No remote API control (local host socket only) |
| `network-admin` | Single network | Yes | Yes | No remote API control |
| `network-auditor` | Single network | Yes | No (`403`) | No |
| `member` | Single network | No (`403`) | No (`403`) | Local user on own host only if root or in `operatorGroup` |
| Offering node (`zedhubd`) | Own node on `Connect` | No | No | Offers/withdraws only its own `0.0.0.0/0` / `::/0` |
| Local host root / `operatorGroup` | Local host `/run/zedhub/agent.sock` | Sees only permitted exits in installed view | No | May run `zedhub exit list|set|clear` (`SG-06`, `AB-20`) |
| Unauthenticated / foreign caller | Untrusted | `401` / `404` | `401` / `404` | Denied by Unix socket permissions |

Trust disclosure (`docs/SECURITY/01-THREAT-ACTORS.md:69-74`, `AB-19`):
- **An approved exit node is a plaintext egress endpoint.** It decrypts WireGuard packets from clients that select it and sends IP packets onto the internet (after masquerading). Confidentiality on the internet depends on application encryption (TLS, SSH), not WireGuard.
- The controller and relays still see ciphertext only.
- Note on `operatorGroup` (`SG-06`): delegating `zedhub exit clear` to `operatorGroup` lets those local users disable the client's fail-closed exit lock. Document this explicitly in operator guidance (`OD-P4-05-12`).

## 05: User flows and state transitions

### Exit-offer states (controller DB, proposed `exit_routes`)

Each row tracks one `(network_id, node_id, prefix)` where `prefix` is strictly `'0.0.0.0/0'` or `'::/0'`. Unlike `subnet_routes`, **multiple nodes in one network may hold `approved` rows for `'0.0.0.0/0'` and `'::/0'` simultaneously** (`OD-P4-05-1`).

| State | Meaning | Distributed in netmap? |
|---|---|---|
| `advertised` | Node offered `ipv4` (`0.0.0.0/0`) and/or `ipv6` (`::/0`) via `SetExitOfferRequest`. Waiting for admin decision. | **No.** |
| `approved` | Authorized admin approved `(node_id, prefix)`. | **Only while** node is `active`, key unexpired (`not_after - 5 min`), node still offers that family, recipient runs protocol `1.6+`, and policy explicitly permits the recipient to use that exit in that family. |
| `withdrawn` | Node stopped offering that family, or node was `removed`. | **No.** Immediately removed at a higher `policy_revision`. |
| `revoked` | Admin revoked an `approved` exit or rejected an `advertised` offer. | **No.** Immediately removed at a higher `policy_revision`. |

### Controller transition table

| Prior state | Event | Actor | Auth check | Resulting state | DB / netmap / audit effect |
|---|---|---|---|---|---|
| *(none)* | Node sends `SetExitOfferRequest` with `ipv4=true` / `ipv6=true` | Active node (`1.6`) | Authenticated `Connect` stream | `advertised` | Insert row; no `policy_revision` bump; no netmap delta. |
| `advertised` | Admin approves `exitId` | `owner` / `network-admin` | `route:approve` on real network; node is `active` | `approved` | Atomic write tx: update row, bump `policy_revision`, write `audit_events` (`exit.approve`), write `netmap_outbox` (`route.updated`). |
| `advertised` | Admin revokes `exitId` | `owner` / `network-admin` | `route:approve` on real network | `revoked` | Atomic write tx: update row, write `audit_events` (`exit.revoke`). No revision bump. |
| `approved` | Admin revokes `exitId` | `owner` / `network-admin` | `route:approve` on real network | `revoked` | Atomic write tx: update row, bump `policy_revision`, write `audit_events` (`exit.revoke`), write `netmap_outbox` (`route.updated`). |
| `approved` | Node sends `SetExitOfferRequest` omitting that family | Active node (`1.6`) | Authenticated `Connect` stream | `withdrawn` | Update row, bump `policy_revision`, write `audit_events` (`exit.withdraw`, actor `node:<nodeId>`), write `netmap_outbox`. Re-offering later requires fresh approval. |
| `approved` | Node becomes `disabled` or `expired` | Admin / sweep | Controller lifecycle | Row stays `approved`; effective = **false** | Node leaves all peer views via existing `node.state.*` outbox. |
| `advertised` or `approved` | Node becomes `removed` | Admin / member (own) | `node:delete` | `withdrawn` | Same transaction as node removal (parallels `withdrawNodeRoutesTx` at `repo_routes.go:133`). |
| `withdrawn` or `revoked` | Node offers family again | Active node (`1.6`) | Authenticated `Connect` stream | `advertised` | Never auto-approves. |
| `withdrawn` or `revoked` | Admin calls `approve` | `owner` / `network-admin` | `route:approve` | Rejected (`409 conflict`) | Cannot approve a family the node is not offering. |

### Client exit-selection state machine (local only, never automatic)

| Prior client state | Event | Resulting state | Routing / WireGuard effect |
|---|---|---|---|
| `none` | New netmap contains approved exits `E1`, `E2` | `none` | **No change.** User traffic stays on `main`. `E1` and `E2` keep host `/32`+`/128` `AllowedIPs` only. |
| `none` | User runs `zedhub exit set E1 [--allow-lan]` | `active` (if `E1` in installed view with >=1 exit family) | Persist choice; run deny barrier; install `0.0.0.0/0`/`::/0` on `E1` in `wgctrl` (only offered+permitted families); install `blackhole` for unoffered family; install `SO_MARK` rule + `exitTable` (`default dev zedhub0 metric 100`, `blackhole default metric 32700`). |
| `none` | User runs `zedhub exit set X` where `X` is unknown, unapproved, or unpermitted | Rejected (`PEER_NOT_FOUND` / `POLICY_DENIED`, exit `6`) | No state change, no routing change. |
| `active` (`E1`) | `E1` path lost / handshake dead / relay down | `offline` | Keep `exitTable` pointing at `zedhub0` with `blackhole` fallback. Marked agent sockets bypass `exitTable`. Zero plaintext fallback; never switch to `E2`. |
| `active` (`E1`) | `E1` removed from netmap (revoked, withdrawn, expired, disabled, ACL removed) | `revoked` | Persist choice stays set; run deny barrier; remove `0.0.0.0/0`/`::/0` from `wgctrl`; replace `exitTable` with `blackhole 0.0.0.0/0` and `blackhole ::/0`. Zero plaintext fallback (`AB-19`). |
| `revoked` (`E1`) | `E1` re-approved and reappears in netmap | `active` or stay `revoked` (`OD-P4-05-5`) | Recommended: require explicit re-selection on revocation (`OD-P4-05-5`), while transient `offline` resumes automatically. |
| `active` / `offline` / `revoked` | `zedhubd` starts with persisted exit choice (before fresh netmap) | `blocked` | Install `SO_MARK` bypass rule + `blackhole 0.0.0.0/0` + `blackhole ::/0` in `exitTable` **before** dialing controller (`ADR-057`). |
| Any | User runs `zedhub exit clear` | `none` | Delete persisted choice; run deny barrier; strip `0.0.0.0/0`/`::/0` from `wgctrl`; delete `exitTable` routes and exit `ip rule` entries; restore direct routing. |

## 06: Functional requirements

| Requirement | P4-05 obligation | Observable result | Planned test |
|---|---|---|---|
| FR-01, FR-10 | Store exit offers and approvals scoped to one network; no private keys. | Cross-network calls return `404`. | `TestAB15_ExitNodes_NetworkIsolation` |
| FR-05 | Withdraw effective exit when node is `disabled`, `expired`, or `removed`. | Clients lose exit peer and switch `exitTable` to `blackhole`. | `TestAB13_ExitNodes_InactiveExitBlocks` |
| FR-08 | Deliver exit approval and policy changes over `ControlService.Connect`. | Connected clients update via snapshot or delta without restart. | `TestExitNodes_SnapshotAndDelta` |
| FR-12 | Keep private keys on generating nodes. | Wire messages carry booleans/prefixes only. | `TestAB21_ExitNodes_NoSecrets` |
| FR-13 | `PeerView.allowed_ips` stays `/32`+`/128`; `wgctrl` `AllowedIPs` adds `0.0.0.0/0`/`::/0` only for the single selected exit. | `wgctrl` readback shows default route on selected exit only. | `TestAB03_ExitNodes_ExactAllowedIPs` |
| FR-22 | Fail closed on lost/revoked exit, unoffered family, or crashed agent. | Zero packets leave client underlay NIC in plaintext. | `TestAB10_ExitNodes_FailClosed` |
| FR-28 | Check `route:read` and `route:approve` against row's real network on every request. | Denied callers get `401`, `403`, or `404` with zero mutation. | `TestAB15_ExitNodes_RBACMatrix` |
| FR-29, FR-30, FR-31 | Dedicated internet selector; never implicitly matches overlay nodes or subnet routes; default deny. | Unpermitted clients never receive exit offer metadata. | `TestAB11_ExitNodes_PolicyIsolation`, `TestAB12_ExitNodes_Visibility` |
| FR-32 | Receiving exit enforces `fwd_exit` allow rules and destination denylist on every packet. | Denied port/host/metadata/LAN packets dropped at exit. | `TestAB11_ExitNodes_ExitFilterPackets` |
| FR-34, FR-35 | Prevent DNS leaks during exit use without breaking controller/relay bootstrap resolution. | Non-internal queries do not leak to ISP; controller hostname resolves when blocked. | `TestAB17_ExitNodes_DNSNoLeak` |
| FR-36 | Approval, revocation, withdrawal (of approved), revision bump, outbox, and audit commit atomically. | Fault-injected audit failure rolls back approval. | `TestSQLite_ExitNodes_AuditAtomicRollback` |
| FR-37 | Expose REST endpoints for exit routes under `/api/v1`. | Full lifecycle works via REST without a console. | `TestExitNodes_HTTPRoutes` |
| FR-40 | Unapproved `0.0.0.0/0` and `::/0` never take effect; approved exits require ACL and explicit client opt-in. | Lab captures prove zero forwarding before approval/opt-in. | `TestAB19_ExitNodes_ApprovalAndOptIn` |

## 07: Quality targets and measurement

| Parameter | Value | Label | Source |
|---|---:|---|---|
| Netmap fan-out to one network | `<= 5 s` | `target` | ADR-126 |
| Max exit offers per node | `2` (`0.0.0.0/0` and `::/0`) | `initial value` | This draft |
| Max approved exit nodes per network | `16` (up to `32` rows across IPv4+IPv6) | `initial value` | `OD-P4-05-10` |
| Max exit rules per node per direction | `256` (shares or mirrors `MaxViewRules`) | `initial value` | `ADR-202` / `OD-P4-05-10` |
| Max port ranges per exit rule | `64` | `initial value` | `ADR-202` |
| Default `fwmark` / mask (Linux) | `0x00080000` / `0x00080000` | `initial value` | `OD-P4-05-3` |
| Default `exitTable` / `overlayTable` IDs (Linux) | `51820` / `51821` | `initial value` | `OD-P4-05-3` |
| Default `ip rule` priorities (bypass / LAN / overlay / exit) | `5180` / `5185` / `5190` / `5200` | `initial value` | `OD-P4-05-3` |
| `exitTable` active / blackhole route metrics | `100` / `32700` | `initial value` | This draft |
| Exit client revocation stop latency | Measure p50/p95/max in lab (compare to `0.9 s` single run in P4-04 round 95) | `estimate` | Unmeasured |
| Masquerade throughput / overhead | Measure direct vs relay vs exit in lab | `estimate` | Unmeasured |

Measurement method follows [performance targets and method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md). No exit-node measurement exists yet.

## 08: Architecture and trust boundaries

```text
+-------------------+         ControlService.Connect (TLS 1.3; SO_MARK bypass)
| zedhub-controller | <---------------------------------------------------------+
| - exit_routes     |                                                           |
| - policy compiler |                                                           |
| - netmap hub      |                                                           |
+-------------------+                                                           |
                                                                                |
  Client C (exit selected: E)          [Encrypted WireGuard]       Exit Node E  |
+----------------------------+  direct UDP or zedhub-relay (TLS)  +-----------+ |
| App -> exitTable (5200)    | =================================> | zedhub0   | |
|   0.0.0.0/0, ::/0 -> WG    |  (WG/relay/STUN/disco/ctrl carry   | WG decrypt| |
|   blackhole fallback 32700 |   SO_MARK -> prio 5180 -> main)    | fwd_exit  | |
| overlay/subnets -> 5190    |                                    |  denylist | |
| Agent sockets -> SO_MARK   |                                    |  ACL check| |
+----------------------------+                                    +-----+-----+ |
                                                                        |       |
                                                                PLAIN IP +      |
                                                         zedhub_exit_nat (SNAT) |
                                                                        v       |
                                                                    Internet    |
+-------------------------------------------------------------------------------+
```

Trust boundaries:
- **Controller:** Approves exits and compiles policy. Never sees user traffic plaintext. Remains fully trusted for membership and approvals until optional network lock (`ADR-019` Proposed, `AB-24`).
- **Relays (`zedhub-relay`):** Forward WireGuard ciphertext only. Never see internet destination IPs or plaintext.
- **Approved exit node:** Decrypts WireGuard packets and performs masquerading to reach the internet. It can inspect all metadata and any traffic not encrypted by the application (HTTPS, SSH). Unlike a relay, an exit is an endpoint.
- **Client's ISP / local network:** Sees encrypted WireGuard UDP or relay TLS traffic only (plus DNS only if misconfigured; see section 18). Cannot see plaintext user traffic even when the exit fails, because the client fails closed to `blackhole`.

## 09: Control protocol contract

### Current baseline

`proto/zedhub/control/v1/control.proto` supports protocol minors `0` to `5` (`internal/controlproto/limits.go:41`: `MaxSupportedProtocolMinor = 5`, `internal/controlproto/routes.go:14`: `SubnetRoutesMinor = 5`). `AgentMessage` uses tags `1`–`12` (`control.proto:459-473`); `ControllerMessage` uses `1`–`15` (`control.proto:477-494`); `PeerView` uses `1`–`12` (`control.proto:307-331`); `PolicyFilter` uses `1`–`4` (`control.proto:198-210`). `buf lint` and `buf breaking` must pass (Hard rule 16).

### Proposed additive protocol minor `1.6` (`ExitNodesMinor = 6`)

Widen `MaxSupportedProtocolMinor` from `5` to `6`. All additions use new field numbers and leave `1.0`–`1.5` wire encodings and digests unchanged (`ADR-167`):

| Message | Additive field (proposed) | Semantics (`1.6` only) |
|---|---|---|
| `SetExitOfferRequest` | `1: bool ipv4`, `2: bool ipv6` | Full declarative replacement of this node's exit offer. Both false withdraws all exit offers. Independent of `SetAdvertisedRoutesRequest`. |
| `SetExitOfferResponse` | `1: bool accepted_ipv4`, `2: bool accepted_ipv6` | Echoes stored offer flags (never reveals other nodes or conflicts, `AB-12`). |
| `AgentMessage` | `13: SetExitOfferRequest set_exit_offer` | Accepted after authentication and `SubscribeNetmapRequest`, on `1.6` only. |
| `ControllerMessage` | `16: SetExitOfferResponse set_exit_offer_response` | Returned on the same `Connect` stream. |
| `PeerView` | `13: repeated string exit_routes` | Approved exit prefixes (`"0.0.0.0/0"` and/or `"::/0"`) that the recipient is permitted to use on this peer, ascending, at most `2`. `allowed_ips` keeps strictly `/32`+`/128`; `routes` keeps strictly P4-04 non-default subnet routes. |
| `ExitRule` | `1: string peer_node_id`, `2: AddressFamily family`, `3: RuleProtocol protocol`, `4: repeated PortRange destination_ports` | Permits internet traffic (outside the exit denylist) between recipient and `peer_node_id` in one family/protocol. `destination_ports` empty exactly for echo. |
| `PolicyFilter` | `5: repeated ExitRule inbound_exit_rules`, `6: repeated ExitRule outbound_exit_rules` | Inbound: on the exit node, what `peer_node_id` may send to the internet through this exit. Outbound: on the client, what it may send through `peer_node_id` if selected as exit. |

Validation rules (`controlproto`, pre-allocation prescan, Hard rule 9, `AB-04`):
- Refuse `set_exit_offer`, `set_exit_offer_response`, `PeerView.exit_routes`, `inbound_exit_rules`, and `outbound_exit_rules` when `minor < 6`.
- `PeerView.exit_routes` accepts only `"0.0.0.0/0"` and `"::/0"`, strictly ascending (IPv4 before IPv6), unique, max `2`.
- `ExitRule` rejects unknown fields, `peer_node_id == self`, unspecified `family` or `protocol`, unsorted/duplicate `(peer_node_id, family, protocol)`, invalid/adjacent/overlapping port ranges, and `len > MaxPolicyRulesPerDirection` (`256`, `initial value`).
- Complete-view invariants (`ValidateExitFields`, parallel to `ValidateRouteFields` at `internal/controlproto/routes.go:28-97`): require `PolicyFilter != nil` when any exit field is present; every `PeerView.exit_routes` entry must have at least one matching `outbound_exit_rules` entry for that `(peer, family)`; every `outbound_exit_rules` entry must reference a family present in that peer's `exit_routes`.
- `PeerView.exit_routes` entries are sorted canonically in `receiver.go` (`canonicalizeSnapshot`, `internal/agent/netmap/receiver.go:1017-1028`).
- Fuzz targets required before merge: `FuzzDecodeExitOffer`, `FuzzDecodeExitRules`, and extension of `FuzzDecodePolicyFilter` (`ADR-082`, Hard rule 9).

### Digests (`internal/netmapdigest/digest.go`)

Existing domains (`internal/netmapdigest/digest.go:19-39`): `AuthorizationDigest` uses `v1`–`v3`; `EnvelopeDigest` uses `v1`–`v7`.

Proposed `1.6` domains:
- **`AuthorizationDigestDomainV4`** (`"zedhub.netmap.v1/authorization-digest/v4"`): selected **only** when any `PeerView.exit_routes`, `inbound_exit_rules`, or `outbound_exit_rules` is non-empty. Encodes all `v3` fields (including `appendRoutes` when routes exist; note a presence byte for `hasRoutes` if exits appear without subnet routes so `v4` stays unambiguous!), then for each sorted peer `appendList(p.GetExitRoutes())` (empty list included so an exit cannot move to another peer), then `inbound_exit_rules` and `outbound_exit_rules` in canonical `(peer_node_id, family, protocol, destination_ports)` order.
- **`EnvelopeDigestDomainV8`** (`"zedhub.netmap.v1/envelope-digest/v8"`): selected **only** when any exit field is present. Encodes all `v7` fields (with explicit presence flag for `hasRoutes` when exits exist without subnet routes), then the same `appendExits` payload.
- All `v1`–`v3` auth digests and `v1`–`v7` envelope digests remain byte-identical when no exit field is present. Golden vectors are required before merge.

### Behavior of `1.0` to `1.5` agents

Omitting exit routes and exit rules only **removes** access (same reasoning as `ADR-214` point 8, opposite of `ADR-202` where port rules required an empty view):
- For subscribers with `protocolMinor < 6`, the controller omits `exit_routes`, `inbound_exit_rules`, `outbound_exit_rules`, and peers visible solely because of an exit rule. All overlay peers, overlay rules, and (for `1.5`) P4-04 subnet routes remain intact.
- Add `nodes.netmap_exit INTEGER NOT NULL DEFAULT 0 CHECK (IN (0, 1))` (migration `00019_exit_nodes.sql`, parallel to `00013_node_netmap_filter.sql` and `00018_subnet_routes.sql:25`). Switching between `< 1.6` and `>= 1.6` while approved exits exist bumps `policy_revision` once (`ADR-203` pattern).
- Report affected active nodes in `nodesWithoutExitNodes` (`{"count": N, "nodeIds": [...]}`) on `GET`/`PUT`/`validate` policy responses (parallel to `nodesWithoutPortFilter` of `ADR-211` and `nodesWithoutSubnetRoutes` of `ADR-214`).
- `HasPermission` on `store` snapshot peer filtering takes `withExit` alongside `withRoutes`.
- Note for `P4-05` implementers: an older `1.0`–`1.5` agent that negotiates `< 1.6` with a `1.6` controller sends no `set_exit_offer` and receives no exit fields. A `1.6` agent connected to a `<= 1.5` controller negotiates `<= 1.5`, does not send `set_exit_offer`, and reports `exitOfferedState = "unsupported"`.

## 10: Data plane and WireGuard

### Exact `AllowedIPs` invariant (Hard rule 6)

- `PeerView.allowed_ips` stays strictly `/32`+`/128` (`internal/controlproto/validate.go:1084`, `internal/agent/admission/admission.go:240-272`).
- `PeerView.routes` stays strictly P4-04 non-default subnet routes (`internal/subnet/subnet.go:42-53` stays unchanged for subnet routes, preserving defense in depth!).
- On the client, `wgctrl` `AllowedIPs` for a peer is:
  - Unselected peer (even if permitted as an exit): `[host/32, host/128]` + approved subnet `routes`.
  - **The single user-selected exit peer:** `[host/32, host/128]` + approved subnet `routes` + the offered-and-permitted exit families (`0.0.0.0/0` and/or `::/0`).
- Because **at most one** peer ever holds `0.0.0.0/0` and at most one holds `::/0`, WireGuard cryptokey routing never reassigns a default prefix across peers.
- Extend `admission.ValidateView` / `wg.ValidateDeviceSpec` (`internal/agent/wg/wg.go:175-194`) with a separate `ExitRoutes []netip.Prefix` field on `WireGuardPeer` (only allowed on the selected exit peer, max `2`, strictly `0.0.0.0/0` or `::/0`, never overlapping another peer's `ExitRoutes`), while keeping `validateSubnetRoutes` completely strict against default routes and overlay overlaps.
- **Anti-spoofing (`AB-03`) on the client:** With `0.0.0.0/0` in the exit peer's `AllowedIPs`, WireGuard would decrypt a packet arriving from the exit peer whose inner source IP is an *unlisted* overlay IP (e.g., `100.64.0.99`, not matching any visible peer's `/32`). Therefore, the client's `in_filter` / `exit_in` **must drop packets arriving from the tunnel whose source falls inside `@overlay4` / `@overlay6` unless they match `@peer4` / `@peer6`** (already true for `in_filter` because `route_in` accepts only reversed tuples in `@route_out*` / `@exit_out*`, and `@exit_out*` must explicitly exclude `@overlay4`/`@overlay6` as destinations!).

### Longest-prefix match and LAN access on the client

| Destination | With `--allow-lan` OFF (default, recommended) | With `--allow-lan` ON |
|---|---|---|
| Loopback (`127.0.0.0/8`, `::1/128`) | Stays local (`lo`, kernel table `255` at priority `0`) | Stays local (`lo`) |
| Agent's own `SO_MARK` sockets (WG, controller, relay, proxy, STUN, disco, bootstrap DNS) | Priority `5180` -> `lookup main` (bypasses overlay and exit) | Priority `5180` -> `lookup main` |
| Overlay peers (`/32`, `/128`) | Priority `5190` -> `overlayTable` -> `zedhub0` (and LPM in WireGuard) | Priority `5190` -> `overlayTable` -> `zedhub0` |
| Approved P4-04 subnet routes | Priority `5190` -> `overlayTable` -> `zedhub0` (unless local conflict) | Priority `5190` -> `overlayTable` -> `zedhub0` (unless local conflict) |
| Client's directly connected LAN prefixes | Priority `5200` -> `exitTable` -> `zedhub0` (or `blackhole` if blocked) | Priority `5185` -> `lanTable` (only connected interface prefixes from `listOtherAddrs`, **not** `suppress_prefixlength 0` which would also leak `/1` or static `/32` host routes!) |
| Everything else (`0.0.0.0/0`, `::/0`) | Priority `5200` -> `exitTable` -> `zedhub0` (`metric 100`) or `blackhole` (`metric 32700`) | Same |

Trade-off on `--allow-lan`:
- Option (a) **Explicit connected-prefix `lanTable` at priority `5185`** (recommended): leaks only directly attached LAN subnets, never static host routes or split-default `/1` routes from another VPN.
- Option (b) **`lookup main suppress_prefixlength 0` rule**: simpler one-liner, but any non-default route in `main` (e.g., ISP pushed static `/24` or `/32` to a DNS server or corporate VPN `/1`) bypasses the exit silently.

### Exit-side packet filter (`inet zedhub_filter`) and denylist

Because adding rules changes `inet zedhub_filter`'s canonical schema, a new agent will refuse a stale table left by a killed older agent (same documented behavior as `ADR-204` and `ADR-214`).

Add to `inet zedhub_filter` (verified by `canonical.go` and `nft -j` readback under pinned `nftables 1.1.6`, `ADR-100`):
- **Sets:**
  - `overlay4` (`ipv4_addr`, `flags interval`, size `16`) and `overlay6` (`ipv6_addr`, `flags interval`, size `16`): network overlay prefixes.
  - `exit_deny4` (`ipv4_addr`, `flags interval`, size `256`) and `exit_deny6` (`ipv6_addr`, `flags interval`, size `256`): mandatory denylist (below), populated on the exit node.
  - `exit_in4` / `exit_in6` (`addr . inet_proto . inet_service`, `flags interval`, size `2048` `initial value`): on the exit, `(client_src, proto, dport)` permitted to reach global internet destinations outside `exit_deny*`.
  - `exit_out4` / `exit_out6` (`addr . inet_proto . inet_service`, `flags interval`, size `2048` `initial value`): on the client, `(self_src, proto, dport)` permitted to reach global internet destinations through the selected exit (excluding `overlay*` and `exit_deny*`? Client should still allow reaching `exit`'s permitted global destinations; client's `route_open` tracks `tcp_flow*`/`udp_flow*`/`live*`, and `route_reply` drops unsolicited replies!).
  - Notice separate sets avoid mixing `0.0.0.0/0` into `route_in*`/`route_out*` or breaking `validFilterAddr` (`internal/agent/filter/plan.go:462`).
- **Mandatory `exit_deny4` / `exit_deny6` contents on the exit node (dropped BEFORE `exit_in*` and BEFORE NAT):**
  1. Unspecified & loopback: `0.0.0.0/8`, `127.0.0.0/8`, `::/128`, `::1/128`.
  2. Link-local: `169.254.0.0/16`, `fe80::/10`.
  3. Cloud metadata endpoints: `169.254.169.254/32` (covered by link-local), `169.254.170.2/32` (covered by link-local), `100.100.100.200/32` (covered by CGNAT), `fd00:ec2::254/128` (covered by ULA), and **`168.63.129.16/32`** (Azure WireServer, in global unicast space!).
  4. Multicast, reserved, broadcast, 4-in-6: `224.0.0.0/3` (includes `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255/32`), `::ffff:0:0/96`, `ff00::/8`.
  5. Private / shared / ULA ranges (default-blocked even if unattached): `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`.
  6. Exit host's **own local interface prefixes** (read from `nl.listOtherAddrs`, catching public/PI LAN subnets on the exit host too!).
  7. **Network overlay prefixes** (`@overlay4`, `@overlay6`).
  8. **Tunnel-to-tunnel** (`oifname IF` already dropped in `fwd_in` at `internal/agent/filter/routes.go:118`).
  - Access to an exit's LAN requires a separate approved `P4-04` subnet route and ACL rule, never an exit route.
- **Chain ordering on the exit (`fwd_in` and `fwd_out`):**
  - `fwd_in`: `jump gate` -> `oifname IF drop` -> check `fwd_serve` (`@route_in4`/`@route_in6` for P4-04 subnet routes) -> drop if `daddr` in `@exit_deny4`/`@exit_deny6` -> check `@exit_in4`/`@exit_in6` (with `tcp doff >= 5`, `udp length >= 8`, ICMP echo request `code 0`) -> `accept`; terminal `counter drop`.
  - `fwd_out`: `jump gate` -> drop fragments/IPv4 options/non-`{tcp,udp,ipv6-icmp}` v6 headers -> check `fwd_answer` (`@route_in*`) -> drop if `saddr` in `@exit_deny4`/`@exit_deny6` -> check reversed tuple in `@exit_in4`/`@exit_in6` with TCP `flags & (syn | ack) != syn` (and UDP / echo reply `code 0`) -> `accept`; terminal `counter drop`.
  - Exit keeps no flow state (consistent with `ADR-214` point 7): a TCP `SYN` from the internet is dropped at the exit; unsolicited UDP/echo replies from a permitted port reach the client and are dropped by the client's `tcp_flow*`/`udp_flow*`/`live*` checks.
  - Because `fwd_in` checks `exit_in*` on every packet, revoking a client's exit permission stops its egress on the very next packet.
- **ICMP Packet Too Big / PMTU:** Same rule as `ADR-214` point 7 (`ADR-204` point 7): all ICMP errors remain dropped inside the tunnel. Tunnel MTU is `1280` (`internal/agent/wg/wg.go:23`) while internet MTU is usually `1500`; the exit's kernel replies Packet Too Big / Frag Needed to the remote internet host outside the tunnel. Non-DF packets larger than `1280` bytes are dropped by the client. Optional TCP MSS clamping in a `mangle`/`forward` rule is left out unless lab runs show broken flows (`OD-P4-05-11`).

### Exit-side address translation (scoped masquerading)

`P4-04` does no translation (`ADR-214` point 3). An internet exit **requires** masquerading because public hosts cannot route back to `100.64.x.x` or ULA `fd00::/8`.

- **Who installs it (`OD-P4-05-8`):** Recommended that `zedhubd` installs a **separate agent-owned table `inet zedhub_exit_nat`** on exit nodes only (leaving `inet zedhub_filter` unchanged on non-exit nodes and leaving operator-owned NAT tables untouched). Note honestly that nftables `masquerade` uses Linux `nf_conntrack` on the exit node only (diverging from `ADR-204` point 3 on exit nodes; clients and P4-04-only subnet routers keep zero conntrack).
- **Table layout (verified by `nft -j` readback under `nftables 1.1.6`, `5 s` timeout):**
  ```nft
  table inet zedhub_exit_nat {
    set exit_src4 { type ipv4_addr; size 49; }
    set exit_src6 { type ipv6_addr; size 49; }
    set subnet_dst4 { type ipv4_addr; flags interval; size 64; }
    set subnet_dst6 { type ipv6_addr; flags interval; size 64; }
    chain post_nat {
      type nat hook postrouting priority 100; policy accept;
      iifname != "zedhub0" return
      oifname "zedhub0" return
      ip daddr @subnet_dst4 return
      ip6 daddr @subnet_dst6 return
      ip saddr @exit_src4 masquerade
      ip6 saddr @exit_src6 masquerade
    }
  }
  ```
- **Source limits (`AB-18`, `AB-19`):** `exit_src4`/`exit_src6` contain **only** the `/32`/`/128` overlay addresses of currently authorized, unexpired clients with an active `inbound_exit_rules` entry on this node. Never masquerade `100.64.0.0/10`, `fc00::/7`, unauthorized peers, or packets destined to this node's P4-04 `advertiseRoutes` (`@subnet_dst*`).
- **Removal:** Inside the five-step deny barrier (`internal/agent/install/barrier.go`), close `gate_open`, flush/replace `exit_src*` and `exit_in*` and `exit_deny*`, update `wgctrl`, verify readback, then reopen `gate_open`. On `zedhub down` or when no exit offer is active, delete `inet zedhub_exit_nat` only after proving `zedhub0` is absent (or `exit_src*` is empty).
- **Forwarding sysctl:** Same rule as `ADR-214` point 4 (`deploy/systemd/zedhubd.service:36` sets `ProtectKernelTunables=yes`). Operator enables `net.ipv4.ip_forward=1` and `net.ipv6.conf.all.forwarding=1`. `zedhubd` only reads `/proc/sys/...` and reports `exitForwardingOff` in `zedhub status`.
- **IPv6 masquerading note:** Linux `inet` `masquerade` works for IPv6 when the kernel supports `nf_nat` / `nft_masq` and the exit has a global IPv6 address. If `inet zedhub_exit_nat` fails capability probe on an IPv6-only kernel module gap, fail closed (do not forward un-translated ULA packets to the internet) and report `filter_unavailable` (or exit disabled).

### Deny-barrier ordering

Extends the five-step barrier (`internal/agent/install/barrier.go:240-405`):
1. Flush `gate_open` and verify empty; persist raised `revision_floor` and `pending=true`.
2. Replace static sets in `inet zedhub_filter` (including `exit_in*`, `exit_out*`, `exit_deny*`, `overlay*`) and on exit nodes replace `exit_src*`/`subnet_dst*` in `inet zedhub_exit_nat` (keep `gate_open` empty).
3. Update `wgctrl` (`AllowedIPs` + `FirewallMark`), reconcile `overlayTable` (`5190`), `lanTable` (`5185` if `--allow-lan`), `exitTable` (`5200` with `blackhole metric 32700` always present under any active `default dev zedhub0 metric 100`), and `ip rule` entries (`5180`, `5185`, `5190`, `5200`).
4. Read back and verify `inet zedhub_filter`, `inet zedhub_exit_nat` (if present), `wgctrl` `AllowedIPs` and `FirewallMark`, netlink routes in `overlayTable`/`exitTable`, and netlink `ip rule` entries; persist committed state and clear `pending=false`.
5. Reopen `gate_open` with remaining lease TTL.

## 11: Agent and local host integration

### Anti-loop comparison: `SO_MARK` + policy routing vs pinned host routes (`PG-58`)

| Criterion | Option A: `SO_MARK` + dedicated tables + `ip rule` | Option B: Pinned `/32` + `/128` host routes in `RT_TABLE_MAIN` |
|---|---|---|
| Dynamic CDN IPs (Cloudflare Tunnel, `ADR-021`) | Works automatically; socket is marked regardless of destination IP | Fails when CDN IP rotates or resolves differently |
| Roaming / DHCP gateway change | Works automatically; `main` table updates naturally | Stale pinned gateway breaks controller/relay/WG until re-pinned |
| Peer UDP endpoint candidates (`P2-03`) | Zero race window; `MuxBind` socket is marked once | Race before pin exists; fails for many ephemeral endpoints |
| Resolves `PG-58` (subnet route covering controller/relay/endpoint) | **Yes, completely.** Moving P4-04 subnet routes to `overlayTable` (`5190`) puts them below priority `5180` (`fwmark -> lookup main`) | Partial only; fails for unknown/changing IPs |
| Crash survival for fail-closed | `ip rule` + `blackhole` in `exitTable` survive link delete and `SIGKILL` | Default route removal opens plaintext leak if link disappears |
| Kernel / capability needs | `CAP_NET_ADMIN` (already in `deploy/systemd/zedhubd.service:24`), policy routing (`CONFIG_IP_MULTIPLE_TABLES`) | Needs `CAP_NET_ADMIN` only |
| Linux `rp_filter` caveat | Strict `rp_filter=1` can drop asymmetric replies unless `net.ipv4.conf.all.src_valid_mark=1` or loose mode (`2`) is set by the operator (document clearly; `zedhubd` never writes sysctls) | No `rp_filter` mark issue |

**Recommendation (`OD-P4-05-3`):** **Option A (`SO_MARK` + policy routing)**.

### Exact sockets that must carry `SO_MARK`

| Component | Current code | Required change |
|---|---|---|
| WireGuard UDP + STUN + disco | `internal/agent/wg/device_linux.go:303` (`conn.NewDefaultBind()`), `internal/agent/wg/mux_bind.go:258` (`SetMark`) | Set `FirewallMark` via `wgctrl` / `mux.SetMark(mark)` and verify in `verifyWGPeers` (`device_linux.go:863`). |
| Controller gRPC + HTTP CONNECT proxy | `internal/agent/control/client.go:924-929`, `internal/agent/control/proxy.go:295-305` | Pass `net.Dialer{Control: setSocketMark(mark)}` into both direct dial and `dialHTTPConnect`. |
| Relay TCP/TLS + HTTP CONNECT proxy | `internal/agent/relayclient/dial.go:64-78`, `internal/agent/control/proxy.go:295-305` | Same `Control` callback. |
| Bootstrap DNS (controller, relay, proxy hostnames only) | `internal/agent/dns/forward.go:118-120, 152-154` | Use `SO_MARK` **only** on the bootstrap resolver for agent infrastructure hostnames. Normal client DNS and split DNS to subnet routes remain **unmarked** (see section 18). |
| Port mapping (UPnP/NAT-PMP/PCP) | `internal/agent/bootstrap/portmap.go:30-45` | Talk to local gateway via `SO_MARK` so router mapping continues with `--allow-lan` OFF (or pause port mapping while exit active if unwanted). |

### Exact netlink objects and crash cleanup (`internal/agent/wg/netlink_linux.go`)

Add `RTM_NEWRULE`, `RTM_DELRULE`, `RTM_GETRULE` using `golang.org/x/sys/unix` (`RtAttr` types `FRA_PRIORITY`, `FRA_FWMARK`, `FRA_FWMASK`, `FRA_TABLE`, `FRA_SRC`, `FRA_DST`, `FRA_OIFNAME`) and support `Table != RT_TABLE_MAIN`, `RTA_TABLE` (for table IDs `> 255`), and `Type: unix.RTN_BLACKHOLE` in `changeRoute` / `listRoutes` (extending `netlink_linux.go:639-755`):

| Object | Family | Fields | Purpose |
|---|---|---|---|
| Rule `5180` | `AF_INET`, `AF_INET6` | `Priority=5180`, `FRA_FWMARK=0x80000`, `FRA_FWMASK=0x80000`, `Action=FR_ACT_TO_TBL`, `Table=RT_TABLE_MAIN` | Agent socket bypass (anti-loop + `PG-58`) |
| Rule `5185` (only if `--allow-lan`) | `AF_INET`, `AF_INET6` | `Priority=5185`, `Action=FR_ACT_TO_TBL`, `Table=51822` (`lanTable`) | Optional directly-connected LAN bypass |
| Rule `5190` | `AF_INET`, `AF_INET6` | `Priority=5190`, `Action=FR_ACT_TO_TBL`, `Table=51821` (`overlayTable`) | Overlay `/32`+`/128` + P4-04 subnet routes (moved out of `main` to fix `PG-58`) |
| Rule `5200` (only if exit selected) | `AF_INET`, `AF_INET6` | `Priority=5200`, `Action=FR_ACT_TO_TBL`, `Table=51820` (`exitTable`) | Default exit route + fail-closed blackhole |
| Route (active family) | `AF_INET`, `AF_INET6` | `Table=51820`, `Protocol=99`, `Type=RTN_UNICAST`, `Scope=RT_SCOPE_UNIVERSE`, `RTA_OIF=zedhub0`, `Priority=100`, `Dst=0.0.0.0/0` or `::/0` | Sends traffic into exit peer |
| Route (fail-closed backstop) | `AF_INET`, `AF_INET6` | `Table=51820`, `Protocol=99`, `Type=RTN_BLACKHOLE`, `Priority=32700`, `Dst=0.0.0.0/0` or `::/0` | Catches traffic if `zedhub0` vanishes or family is unoffered; prevents fallthrough to `main` |

Note on `RTM_GETRULE` dump bounds: enforce the existing `ADR-120` limit (`netlinkMaxBytes = 256 << 10`, `netlinkMaxMessages` at `netlink_linux.go:30-31`). Note on `listRoutes`: check `RTA_TABLE` (not only `rtm.Table`) because Linux encodes table IDs `>= 256` (`51820`, `51821`) in `RTA_TABLE` with `rtm.Table == RT_TABLE_COMPAT (252)`!

**Crash cleanup and recovery:**
- `ip rule` entries and `RTN_BLACKHOLE` routes survive `SIGKILL` and `zedhub0` deletion. This is **intentional** while an exit is selected: fail-closed persists across crashes.
- On `zedhubd` restart (`Installer.Start`): hold `agent.lock` (`ADR-111`), load persisted exit choice; if present, immediately verify/ensure rules `5180`, `5190`, `5200` and `blackhole metric 32700` **before** dialing the controller.
- On `zedhub exit clear`: delete rule `5200`, rule `5185`, and all `Protocol=99` routes in `exitTable`/`lanTable`; delete persisted exit choice file atomically.
- On `zedhubd --clear-exit [--config path]` (stopped agent, parallel to `--reset-identity` of `ADR-162`): removes persisted exit choice, rules `5185`/`5200`, and `exitTable` routes without needing a running daemon or controller.
- On package uninstall: remove only rules matching Zedhub's exact priorities/table IDs/mark and `inet zedhub_exit_nat`.

### `agent.json` configuration (proposed)

Extend `internal/agent/config/config.go` (`maxConfigBytes = 4 << 10`):
- `advertiseExit`: optional `[]string` containing `"ipv4"`, `"ipv6"` (or `"0.0.0.0/0"`, `"::/0"`; pick one canonical form in `OD-P4-05-2`, recommended `["ipv4", "ipv6"]` or `["0.0.0.0/0", "::/0"]` matching `FR-40`).
- `exitRouteTable` (optional `uint32`, default `51820`) and `exitFwmark` (optional `uint32`, default `0x80000`) for hosts with conflicting policy-routing IDs.
- Client exit **selection** is **not** stored in `agent.json` (`OD-P4-05-2`), so `zedhub exit set|clear` works live without restarting `zedhubd`. It is persisted in `stateDir` (`0600`, root-owned, HMAC-protected with the `ADR-058` key in `exit.state` or an upgraded `install.state` v3 record).

### `zedhubd.service`

`deploy/systemd/zedhubd.service:24` already includes `CAP_NET_ADMIN` (covers `SO_MARK`, `ip rule`, custom tables, and `inet zedhub_exit_nat`). Line `36` sets `ProtectKernelTunables=yes`, reinforcing that `zedhubd` cannot change `ip_forward` or `rp_filter`.

## 12: NAT traversal, roaming and path selection

Reuses Phase 2 direct-UDP and TCP/TLS relay paths without protocol change.
- `addPaths` runs after policy compilation; hidden exit nodes disclose no candidates or home relay (`AB-12`).
- Because WireGuard, STUN, disco, relay, and controller sockets carry `SO_MARK`, roaming and relay-to-direct upgrades continue working while an exit is active or blocked!
- **Roaming caveat:** when the client changes underlay network (`internal/agent/bootstrap/roaming.go`), `lanTable` (`5185`, if `--allow-lan`) must refresh connected prefixes immediately on the existing `networkChanged` callback so old-LAN prefixes are removed and new-LAN prefixes are added.
- If the exit node itself roams, clients stay on `exitTable -> zedhub0` (and fall back to relay if direct fails, `ADR-185`).

## 13: Relay behavior and resource limits

Not applicable to `zedhub-relay`. Relays forward WireGuard ciphertext addressed by destination node key only (`ADR-008`, `ADR-168`).
- Relays never see internet destination IPs or decrypted exit traffic (`AB-09`).
- Relay token eligibility (`seeEachOther` in `internal/controller/store/sqlite/repo_policy.go:296-309`) requires mutual view visibility; unpermitted clients cannot obtain a relay token to an exit (`AB-08`, `AB-12`).

## 14: Keys, enrollment and lifecycle

No new key type. Machine (Ed25519), node (Curve25519), and disco (Curve25519) private keys never leave the generating node (Hard rule 1).
- `pending` (`join_requests`): cannot offer or use exits.
- `active`: may offer exits; approved exits remain effective while `expires_at - 5 min > nowUnix` (`ADR-045`, `ADR-205`).
- `disabled` / `expired`: exit approval rows remain (matching `ADR-214` point 5), effective = **false**; selected clients immediately move `exitTable` to `blackhole`.
- `removed`: terminal; all exit rows become `withdrawn` in the same transaction.
- Key rotation (`--rotate-key`) and re-auth (`--reauth`, `ADR-208`) keep `node_id`, preserving exit approvals and client selection.

## 15: Identity, admin authorization and network ACL

### Controller-side API authorization

Every exit endpoint uses `a.view(req, store.Access{...})` checking `store.PermRouteRead` (`owner`, `network-admin`, `network-auditor`) or `store.PermRouteApprove` (`owner`, `network-admin`) inside the DB transaction. Missing or foreign `{net}` or `{exit}` returns `404` (`ADR-198`); forbidden role on visible network returns `403`.

### Policy model: permitting internet without permitting private networks

Reusing bare `cidr:0.0.0.0/0` in `allow` is **rejected as the primary design** because `cidr:` in `P4-04` overlaps overlay nodes and subnet routes (`internal/controller/policy/evaluate.go:270-285`), which would invite accidental lateral access to private networks.

Compare options (`OD-P4-05-9`):
- **Option A (Recommended): Explicit exit selector** (e.g., `exit:<node-id>` or `exit:ipv4`/`exit:ipv6` paired with approved exit nodes, no wildcards per `ADR-197`):
  ```json
  {
    "version": 2,
    "groups": [],
    "allow": [
      {
        "sources": ["user:11111111-1111-4111-8111-111111111111"],
        "destinations": ["exit:22222222-2222-4222-8222-222222222222"],
        "protocol": "tcp",
        "destinationPorts": [80, 443]
      }
    ],
    "tests": [
      {
        "source": "user:11111111-1111-4111-8111-111111111111",
        "destination": "ip:198.51.100.10",
        "protocol": "tcp",
        "destinationPort": 443,
        "expect": "allow"
      },
      {
        "source": "user:11111111-1111-4111-8111-111111111111",
        "destination": "ip:192.168.1.1",
        "protocol": "tcp",
        "destinationPort": 443,
        "expect": "deny"
      }
    ]
  }
  ```
  - `exit:<node-id>` **never** matches overlay nodes, **never** matches `P4-04` subnet routes, and **never** matches the exit denylist (private, loopback, link-local, metadata, multicast, reserved, overlay, exit host LAN).
  - Supports `tcp`, `udp`, `echo` and explicit `destinationPorts`.
  - Version choice: bumping to `"version": 2` (while continuing to parse `"version": 1`) makes incompatibility explicit, whereas adding `exit:` to `version: 1` fails cleanly on older parsers (`policy.go:283` returns `CodeInvalidSelector`).
  - Policy `tests` treat non-overlay, non-subnet, non-denied global unicast `ip:`/`cidr:` assertions (like `198.51.100.10`) as testing the exit rule, and private/overlay assertions as **not** matched by `exit:`.
- **Option B: Reinterpret `cidr:0.0.0.0/0` and `cidr:::/0` with implicit exclusions.** Shorter syntax, but blurs `P4-04` overlap semantics and surprises operators who expect `0.0.0.0/0` to include RFC 1918.

## 16: Data model, transactions and migration

Latest existing migration is `internal/controller/store/sqlite/migrations/00018_subnet_routes.sql`.

Proposed migration **`00019_exit_nodes.sql`** (`OD-P4-05-7`):
```sql
-- +goose Up
CREATE TABLE exit_routes (
    exit_id BLOB NOT NULL PRIMARY KEY CHECK (length(exit_id) = 16),
    network_id BLOB NOT NULL CHECK (length(network_id) = 16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    node_id BLOB NOT NULL CHECK (length(node_id) = 16),
    prefix TEXT NOT NULL CHECK (prefix IN ('0.0.0.0/0', '::/0')),
    family INTEGER NOT NULL CHECK (family IN (4, 6)),
    state TEXT NOT NULL CHECK (state IN ('advertised', 'approved', 'withdrawn', 'revoked')),
    advertised_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    approved_at INTEGER NULL,
    approved_by BLOB NULL CHECK (approved_by IS NULL OR length(approved_by) = 16),
    revoked_at INTEGER NULL,
    revoked_by BLOB NULL CHECK (revoked_by IS NULL OR length(revoked_by) = 16),
    FOREIGN KEY (network_id, node_id) REFERENCES nodes(network_id, node_id) ON DELETE RESTRICT,
    UNIQUE (network_id, node_id, prefix),
    CHECK ((family = 4 AND prefix = '0.0.0.0/0') OR (family = 6 AND prefix = '::/0')),
    CHECK ((state = 'approved') = (approved_at IS NOT NULL AND approved_by IS NOT NULL)),
    CHECK ((state = 'revoked') = (revoked_at IS NOT NULL AND revoked_by IS NOT NULL))
) STRICT;
CREATE INDEX exit_routes_network_state ON exit_routes(network_id, state, node_id, exit_id);
ALTER TABLE nodes ADD COLUMN netmap_exit INTEGER NOT NULL DEFAULT 0 CHECK (netmap_exit IN (0, 1));
```

Why a separate `exit_routes` table instead of modifying `subnet_routes`:
- Keeps `subnet_routes` conflict checks (`repo_routes.go:399-415`) and `subnet.MaxPerNetwork = 64` untouched.
- Prevents `0.0.0.0/0` / `::/0` from ever passing `scanSubnetRoute` (`repo_routes.go:42`) or leaking into `P4-04` `approvedRoutesTx`.
- Enforces `prefix IN ('0.0.0.0/0', '::/0')` directly in SQLite `STRICT` schema.
- Note: `approved_by` and `revoked_by` carry no FK to `users` (same pattern as `00018_subnet_routes.sql`).

### Transactions and audit actions

Every admin mutation executes in one `BEGIN IMMEDIATE` transaction (Hard rule 8). Add to `auditActions` in `internal/controller/store/audit.go`:
- `exit.approve`: `{"nodeId", "prefix", "family"}` (target type `exit_route`, target ID `exitId`).
- `exit.revoke`: `{"nodeId", "prefix", "family"}`.
- `exit.withdraw`: `{"nodeId", "prefix", "family"}` (actor `node:<nodeId>`, written when an approved exit withdraws its offer, paralleling `route.withdraw` at `repo_routes.go:219-231`).

## 17: REST API, CLI and console

### REST API (`/api/v1`, proposed)

| Method and path | Permission | Notes |
|---|---|---|
| `GET /networks/{net}/exits` | `route:read` | Optional filters `state`, `nodeId`, `limit` (`50`/`200`), `cursor`. Returns `{"items": [exitRouteView], "nextCursor": "..."}`. |
| `GET /networks/{net}/exits/{exit}` | `route:read` | Single `exitRouteView`. Missing/foreign returns `404`. |
| `POST /networks/{net}/exits/{exit}/approve` | `route:approve` | Empty body, `Idempotency-Key`, `Origin` + `X-CSRF-Token` (or Bearer API token with `route:approve`). |
| `POST /networks/{net}/exits/{exit}/revoke` | `route:approve` | Empty body, `Idempotency-Key`. Revokes `approved` or rejects `advertised`. |

`exitRouteView`: `exitId`, `networkId`, `nodeId`, `prefix` (`"0.0.0.0/0"` or `"::/0"`), `family` (`"ipv4"` or `"ipv6"`), `state`, `advertisedAt`, `updatedAt`, `approvedAt`, `approvedBy`, `revokedAt`, `revokedBy`.

Problem types: reuses `400`, `401`, `403`, `404`, `409` (`conflict`), `409` (`route-limit` when exceeding `16` approved exit nodes), `429`, `503`. Policy routes (`GET`/`PUT`/`validate /networks/{net}/policy`) add `nodesWithoutExitNodes: {"count": N, "nodeIds": [...]}`.

### CLI (`internal/cli/run.go`, `internal/cli/output.go`, `internal/agent/lifecycle/handler.go`)

| Command | Behavior |
|---|---|
| `zedhub exit list [--json]` | Lists approved, policy-permitted exit nodes visible in this client's installed netmap (`nodeID`, `name`, `families`, `selected`). |
| `zedhub exit set <node-id|name> [--allow-lan] [--json]` | Persists local exit choice and applies deny barrier. Refuses unknown/unapproved/unpermitted target with exit `6`. Prints trust notice: selected exit decrypts internet-bound traffic. |
| `zedhub exit clear [--json]` | Removes persisted choice, `exitTable` routes, and exit `ip rule` entries; restores direct routing. |
| `zedhubd --clear-exit [--config path]` | Stopped-agent recovery flag (parallel to `--reset-identity`, `ADR-162`) removing persisted exit lock and kernel exit rules. |

New optional `zedhub status` fields (in `lifecycle.Status` at `internal/agent/lifecycle/handler.go:93-114` and `cli.statusResult` at `internal/cli/output.go:100-120`):
- `exitOffered` (`[]string`, e.g., `["ipv4", "ipv6"]`)
- `exitOfferedState` (`"waiting" | "accepted" | "refused" | "unsupported"`)
- `exitForwardingOff` (`[]string`)
- `exitSelected` (`string`, `nodeID` of locally chosen exit)
- `exitState` (`"none" | "active" | "blocked" | "offline" | "revoked"`)
- `exitAllowLAN` (`bool`, omitted when false)
- `exitBlockedFamilies` (`[]string`, e.g., `["ipv6"]` when IPv4-only exit is active)

Console screens belong to `P4-03` (`ADR-018`, `Q-07`) and must call these exact REST endpoints (displaying the plaintext-egress warning before approval).

## 18: Addressing, routing and DNS

### IPv4-only and IPv6-only exits (no leak of unoffered family)

If the selected exit offers/permits IPv4 only (`0.0.0.0/0` only), a dual-stack client **must not** send IPv6 directly over its ISP interface (browsers prefer IPv6 via Happy Eyeballs and would silently leak!). The same applies in reverse for IPv6-only exits.
- **Recommended default (`OD-P4-05-6`):** Install `blackhole ::/0` (for IPv4-only) or `blackhole 0.0.0.0/0` (for IPv6-only) in `exitTable` (`5200`), and list the blocked family in `exitBlockedFamilies` in `zedhub status`.
- Same rule applies when an exit offers both families, both are approved, **but** ACL policy grants this client only one family.
- Alternative (rejected as default): allow unoffered family direct via `main`. Violates fail-closed expectations for `AB-19`.

### DNS while an exit is active (`OD-P4-05-7`)

Current code (`internal/agent/bootstrap/dns.go:154-156`, `internal/agent/dns/forward.go:118-154`) binds `127.0.0.55:53` only when internal DNS is enabled, forwards non-internal queries to `Previous()` (the host's previous resolver, e.g., ISP or LAN router), and configures `systemd-resolved` with routing-only domains (`routingDomains(want)` at `dns.go:316-326`), **not** catch-all `~.`!

Risks when an exit is active:
1. **DNS leak:** Marking `forward.go`'s upstream socket with `SO_MARK` would leak every DNS query to the ISP outside the exit.
2. **Bootstrap deadlock:** Leaving `forward.go`'s upstream socket unmarked breaks DNS resolution of the **controller**, **relay**, and **proxy** hostnames whenever the exit is down or blackholed.
3. **Host bypass:** Without `~.` on `systemd-resolved` (or replacing `/etc/resolv.conf` nameservers), OS queries bypass `127.0.0.55:53` completely and leak on `--allow-lan` or fail when blocked.

Recommended design:
- **Bootstrap resolver (internal to `zedhubd`):** A tiny marked (`SO_MARK`) resolver used **only** for hostnames of `controllerURL`, `proxyFile`, and `RelayMap` entries, querying captured `Previous()` resolvers directly. Never exposed on `127.0.0.55:53` to host apps.
- **Host DNS queries while an exit is active:**
  - Internal `<node>.<network>.<base-domain>` and overlay reverse zones: answered locally (`ADR-209`).
  - Split DNS routes: sent **unmarked** to their configured servers (so a split DNS server behind a `P4-04` subnet route continues to work via `overlayTable`).
  - All other queries: sent **unmarked** through the exit tunnel (either to a configured exit DNS upstream, e.g., the exit node's own overlay loopback-forwarded resolver on port `53` allowed by policy, or to public DNS servers allowed by the client's exit ACL rule; never to the host's ISP `Previous()` resolver). When the exit is down/blackholed, queries return `SERVFAIL` (no ISP fallback, `AB-17`).
  - Configure `systemd-resolved` with catch-all domain `~.` on `zedhub0` (or plain `/etc/resolv.conf` pointing solely to `127.0.0.55`), restoring previous config on `zedhub exit clear` / `down` via `dns-backup.state`.
  - When internal DNS is **off** for the network, `zedhub exit set` must either warn clearly and keep DNS blocked (if `--allow-lan` is off) or start a minimal DNS-forwarding listener pointing through the exit (`OD-P4-05-7`). Note `PG-56`: `systemd-resolved` is tested with a fake runner only, not on a real host.

## 19: Failures, recovery and compatibility

| Failure class | Proposed behavior |
|---|---|
| Selected exit offline / path lost | `exitTable` keeps `default dev zedhub0 metric 100` with `blackhole default metric 32700`. Agent's `SO_MARK` sockets stay on `main`. No plaintext fallback; never auto-switches to another exit. |
| Selected exit expired, disabled, removed, revoked, or ACL removed | Client removes `0.0.0.0/0`/`::/0` from `wgctrl` and replaces `exitTable` with `blackhole 0.0.0.0/0` and `blackhole ::/0`. Status reports `exitState = "revoked"`. Traffic stays blocked until `zedhub exit clear` or selecting another exit. |
| `zedhub down` / `SIGTERM` (`OD-P4-05-4`) | Recommended: on `SIGTERM` / unexpected stop while an exit is selected, keep `ip rule 5200` + `blackhole` routes in place (fail closed). On explicit `zedhub down`, either keep `blackhole` (strictest; document lockout warning) or allow `zedhub down --allow-direct`. |
| `zedhubd` crash (`SIGKILL` / OOM) | `ip rule` (`5180`, `5190`, `5200`) and `blackhole metric 32700` survive in kernel even if `zedhub0` disappears. No plaintext leak. Restart installs `blackhole` immediately before connecting (`ADR-057`). |
| Boot / reboot | Kernel rules are ephemeral. Until `zedhubd` starts and reads persisted exit choice, there is a **boot leak window** unless an early-boot unit (`Before=network-online.target`) installs `blackhole` when the exit-choice file exists (`OD-P4-05-4`). Document honestly. |
| Controller loss or partition | Running clients and exits continue on the last netmap up to `24 h` / `not_after - 5 min` (`ADR-045`). Restarted agents stay closed/blackholed until a fresh authenticated snapshot arrives (`ADR-057`). Revocation convergence remains `SG-01`. |
| Clock skew | Key expiry uses controller UTC `not_after - 5 min`, monotonic within process (`ADR-045`). Backward clock on restart fails closed. |
| Mixed versions | `1.0`–`1.5` agents get views with exit fields omitted (overlay + subnet routes stay intact) and appear in `nodesWithoutExitNodes`. Old `zedhubd` table refused by new `zedhubd` (`ADR-204`). |

How a person turns fail-closed off again:
1. Normal: `zedhub exit clear`.
2. Stopped/broken daemon: `zedhubd --clear-exit --config /etc/zedhub/agent.json`.
3. Emergency root manual recovery (documented in runbook): `ip rule del pref 5200`, `ip -6 rule del pref 5200`, `ip rule del pref 5185`, `ip -6 rule del pref 5185`, `ip route flush table 51820`, `ip -6 route flush table 51820`.

## 20: Threats, abuse cases, controls and detection

| AB reference | Exposure in P4-05 | Preventive control | Detection reference | Planned negative test |
|---|---|---|---|---|
| AB-03 | Exit peer sends spoofed overlay IP source to client using `0.0.0.0/0` `AllowedIPs` | WireGuard LPM + client `in_filter` rejects overlay sources from exit; exit binds client peers to `/32`+`/128` (SC-05, SC-06) | DET-03 | Inject forged overlay IP from exit toward client; assert dropped |
| AB-04 | Malformed/oversized `SetExitOfferRequest`, `ExitRule`, or `exit_routes` | Pre-allocation prescan, strict bounds, fuzz targets (SC-08) | DET-02 | Fuzz + over-limit inputs rejected with zero state mutation |
| AB-09 | Relay operator or exit operator inspects traffic | Relay sees WireGuard ciphertext only; **exit decrypts onward traffic (documented residual risk, not prevented)** (SC-01, SC-11) | DET-05 (relay only) | Relay pcap scan confirms zero canary plaintext; trust notice verified in CLI/API docs |
| AB-10 | Exit failure, downgrade to `1.5`, or unoffered IPv6 triggers plaintext fallback | `blackhole` backstop, unoffered family blackholed, `SO_MARK` bypass, `1.5` omits exits (SC-01, SC-02) | DET-04, DET-05 | Kill exit, revoke exit, test IPv4-only exit on dual-stack client; capture underlay NIC shows zero leak |
| AB-11 | Client uses exit rule to reach exit's LAN, cloud metadata, loopback, or denied port | `fwd_exit` applies `exit_deny*` first then `exit_in*` on every packet (SC-05) | DET-03, DET-06 | Bypass client filter; send to `169.254.169.254`, `168.63.129.16`, `fd00:ec2::254`, LAN, RFC 1918, denied port; assert exit drops |
| AB-12 | Unpermitted client learns exit offers or candidates | Minimal reciprocal peer view compiled after ACL check; `addPaths` runs after compilation (SC-05) | DET-06 | Unpermitted client sees zero exit peer or offer |
| AB-13 | Expired/disabled/removed exit continues forwarding | Controller withdrawal; `PeerExpiry` / lease cutoff; exit removes `exit_src*` and `exit_in*` (SC-04) | DET-06 | Expire/disable exit during active TCP stream; assert stopped and client blackholed |
| AB-15 | Cross-network admin reads/approves/revokes exit | `store.Authorized` checks `route:read`/`route:approve` against real `network_id` (SC-10, SC-12) | DET-07 | Cross-network 4-role matrix returns `404`/`403` |
| AB-17 | DNS leaks to ISP while exit active, or bootstrap deadlocks | Marked bootstrap resolver for infra only; `~.` / `/etc/resolv.conf` routes app DNS through exit; no ISP fallback (SC-13) | DET-09 | Capture underlay port `53` during exit use; assert zero leaked app queries |
| AB-18 | Node mixes `0.0.0.0/0` into `advertiseRoutes` or exit masquerades non-exit sources | `subnet.Parse` keeps refusing defaults; `exit_src*` holds only authorized client `/32`+`/128` (SC-06) | DET-06 | Offer `0.0.0.0/0` via `advertiseRoutes` -> refused; verify `exit_src*` exact |
| AB-19 | Unapproved exit, auto-selected exit, silent failover, or hidden plaintext egress | Admin approval + ACL + explicit local selection + no failover + trust disclosure (SC-06) | DET-06 | Unapproved/unselected exit carries zero traffic; killing `E1` never switches to `E2` |
| AB-20 | Unprivileged local user runs `zedhub exit clear` or edits `exit.state` | Root-owned `0600` state file; Unix socket restricted to root/`operatorGroup` (`SG-06`) (SC-14) | DET-09 | Unprivileged socket call rejected |
| AB-21 | Secrets or payloads leak in exit logs, status, or audit | Fixed error categories; allowlisted audit keys (`nodeId`, `prefix`, `family`) (SC-11) | DET-08 | Sentinel scan across errors, audit, and logs |
| AB-24 | Compromised controller approves rogue exit | Baseline trust limit; local opt-in limits silent redirection of clients that already picked another exit (still cannot stop a controller compromising the chosen exit's netmap until `ADR-019` Proposed) (SC-17) | DET-06, DET-10 | Document limit; no baseline prevention claim |

## 21: Test plan, acceptance and evidence

| Layer | Planned tests | Coverage |
|---|---|---|
| Unit (`controlproto`, `netmapdigest`, `policy`, `config`, `admission`) | `ValidateExitFields`, `SetExitOfferRequest/Response`, `AuthorizationDigest v4` / `EnvelopeDigest v8` golden vectors (plus `v1`–`v3`/`v1`–`v7` regression); `exit:` selector in policy parser/evaluator/tests; `advertiseExit` strict parsing; `subnet.Parse` still rejects `0.0.0.0/0` and `::/0`; fuzz `FuzzDecodeExitOffer`, `FuzzDecodeExitRules`. | AB-04, AB-11, AB-18, AB-19 |
| Repository (`store/sqlite`) | Migration `00019_exit_nodes.sql` up/upgrade; multiple approved exits allowed; `advertised`/`approved`/`withdrawn`/`revoked` transitions; re-offer needs fresh approval; `disabled`/`expired`/`removed` behavior; `16`-exit limit; atomic audit rollback with DB reopen; `netmap_exit` revision bump; cross-network isolation. | AB-13, AB-15, AB-18, AB-19, AB-21 |
| Controller HTTP & netmap (`httpapi`, `netmap`) | `/exits` 4-role RBAC + cross-network matrix; `Idempotency-Key` replay; `1.0`–`1.5` agents omit exit fields while keeping overlay/subnet rules; `nodesWithoutExitNodes` notice; `addPaths` hides non-visible exits. | AB-10, AB-12, AB-15, AB-19 |
| Linux kernel netns (`agent/wg`, `agent/filter`, `agent/dns`) | `RTM_NEWRULE`/`RTM_DELRULE`/`RTM_GETRULE` and `RTA_TABLE` (`>= 256`); `RTN_BLACKHOLE` backstop; `SO_MARK` bypass; `PG-58` subnet covering controller IP; `lanTable` vs default `--allow-lan` off; `fwd_exit` denylist packet matrix (IPv4/IPv6, metadata, RFC 1918, ULA, local LAN, overlay, denied port, unsolicited SYN); `inet zedhub_exit_nat` readback and exact `exit_src*`; `in_filter` drops spoofed overlay src from exit; bootstrap DNS resolver isolation. | AB-03, AB-10, AB-11, AB-17, AB-18, AB-19 |
| Abuse suite (`test/abuse`) | End-to-end `TestAB19_*` (unapproved, unselected, no failover, IPv6 leak), `TestAB18_*` (default refused in subnet routes), `TestAB03_*`, `TestAB11_*`, `TestAB15_*`, `TestAB17_*`, `TestAB21_*`. | AC-21, AC-28 |
| Cross-platform | `scripts/build-all.sh` confirms compile only; Windows/macOS exit parity belongs to `P4-06`/`P4-07`/`P4-10`. | AC-22 (later) |

### Lab scenario (`test/lab/exit.sh`)

Namespaces (`zhlab-`, extending `test/lab/subnet.sh`):
- Controller, Relay1, Relay2.
- Client `C` (dual-stack underlay with ISP router + local LAN `lanC` + fake ISP DNS resolver).
- Exit `E1` (dual-stack, `ip_forward=1`, local LAN `L_E` on `192.0.2.10`/`2001:db8:50::10`, fake metadata `M` with `169.254.169.254`, `168.63.129.16`, `fd00:ec2::254`, fake internet host `W` on `198.51.100.10`/`2001:db8:200::10`).
- Exit `E2` (IPv4-only exit, approved for `C`).
- Unpermitted client `C2`.

Checks (with packet captures):
1. **Unapproved offer (`AB-19`):** `E1` offers IPv4+IPv6; assert zero exit fields in `C`'s view, zero packets on `W`.
2. **Approved without ACL (`AB-11`):** Admin approves `E1`; assert `C` still cannot select `E1` (`POLICY_DENIED`), zero packets on `W`.
3. **Approved + ACL, unselected (`AB-19`):** Publish `exit:E1` rule; assert `C` keeps direct route until `zedhub exit set E1` runs.
4. **Active exit, anti-loop, masquerade, relay ciphertext (`AB-09`, `AB-10`, `PG-58`):** Select `E1` over relay then direct:
   - Assert `W` sees `E1`'s WAN IP (not `C`'s overlay IP) for TCP, UDP, and ping (IPv4+IPv6).
   - Assert relay pcaps contain zero canary plaintext.
   - Assert controller stream stays connected and `SO_MARK` keeps WG/relay/STUN/ctrl on `main`.
   - **`PG-58` check:** Approve a subnet route on `E2` covering the controller IP (in a synthetic range); assert `C`'s controller stream stays connected.
5. **Denylist on `E1` (`AB-11`, `AB-18`, `AB-19`):** Bypass `C`'s filter and send packets to `169.254.169.254`, `168.63.129.16`, `fd00:ec2::254`, `127.0.0.1`, `::1`, `192.0.2.10`, `2001:db8:50::10`, RFC 1918, ULA, and overlay IP; assert zero captured on `M` and `L_E`.
6. **Spoofed overlay source (`AB-03`):** From `E1`, inject forged overlay IP toward `C`; assert dropped at `C`'s `in_filter`.
7. **LAN access off vs on:** With `--allow-lan` off, assert `lanC` unreachable; with `--allow-lan` on, assert `lanC` reachable while a non-connected static `/32` in `main` still uses `E1`.
8. **No auto-failover (`AB-19`) and IPv4-only exit (IPv6 leak):** Select `E2` (IPv4-only); assert `C` installs `blackhole ::/0` and zero IPv6 packets appear on `C`'s underlay NIC. Stop `E2`; assert traffic stays blocked and never moves to `E1`.
9. **DNS leak & bootstrap (`AB-17`):** Capture port `53` on `C`'s underlay NIC; assert app queries do not hit fake ISP DNS directly while controller hostname still resolves when `E1` is blocked.
10. **Revocation under active stream (`AB-12`, `AB-13`, `AB-19`):** Revoke `E1`'s approval during an open TCP stream to `W`; assert stream stops, `exitTable` switches to `blackhole`, `E1` empties `exit_src4`/`exit_src6`, and zero packets leak on `C`'s underlay NIC.
11. **Crash recovery (`AB-10`, Hard rule 3):** `SIGKILL` `zedhubd` on `C` (and delete `zedhub0`); assert `exitTable` `blackhole` persists and zero packets leak on `C`'s underlay NIC. Restart `zedhubd` without controller; assert still blocked. Run `zedhub exit clear` (and test `zedhubd --clear-exit` on a stopped daemon); assert direct egress returns.
12. **Host hygiene and secret scan (`AB-21`):** Assert root namespace links, tables, rules, and nftables untouched; no secrets in logs/output.

## 22: Delivery, operations, documentation and open decisions

| Area | Plan |
|---|---|
| Phase work | `P4-05` follows `P4-04`. `P4-03` (console) depends on `P4-04`/`P4-05`. `P4-06`/`P4-07` carry Windows/macOS exit parity. |
| Deployment / release | Controller runs `00019_exit_nodes.sql` automatically at `serve` start (`ADR-080`). Exit operator enables `ip_forward`. Hosts with strict `rp_filter=1` need `src_valid_mark=1` or loose `rp_filter=2`. Optional early-boot systemd unit closes the boot leak window. No new ports or certificates. |
| Operation | Fixed `event=exit` logs (no secrets or payloads). Document plaintext-egress trust limit prominently in CLI output and docs. Audit retention 365 days (`Q-10`, `ADR-210`). `P5-03` backup/restore includes `exit_routes`. Runbook adds emergency `ip rule` / `table` cleanup commands. |
| Documentation | After approval and implementation, update `docs/PROTOCOL/00`, `01`, `docs/API/01`, `docs/DATABASE/00`, `docs/ARCHITECTURE/04`, `07`, `08`, `docs/AUTHORIZATION/01`, `02`, `TASKS/PROGRESS.md`, `TASKS/PHASE-4-CONSOLE-ROUTING-PLATFORMS.md`, `TASKS/BACKLOG.md` (`PG-16`, `PG-58`), and add a `MEMORY/records/` record. Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect (Hard rule 15). |
| Completion record | Record exact commit, lab VM run, `make check`, `make test`, `make test-abuse`, `test/lab/exit.sh`, and `test/lab/subnet.sh` (`PG-58`) results in `MEMORY/records/` (`ADR-025`). |

### Differences from the proposal

The protocol, policy and store are smaller than sections 09, 15 and 16 propose. Where they differ, this list applies:

- There is no `ExitRule` message and no `PeerView.exit_routes`. `PolicyFilter.inbound_exit_rules` and `outbound_exit_rules` use `PolicyRule`. A client may use a family of an exit when an outbound exit rule for that peer and family exists. A second list of the same fact could only disagree with the rules.
- `SetExitOfferResponse` has one field, `accepted`. The agent knows what it offered.
- A policy test names the exit as `exit:<node-id>`. A public `ip:` would not tell which exit it means.
- `exit:` is a destination only.
- `exit_routes` has no `family` column, because the prefix says it. The column of `nodes` is `netmap_exits`. Audit metadata holds `nodeId` and `prefix`.

The agent differs in these points:

- **Tables:** `5180`, `5185`, `5190`, `5195` and `5200` ([data plane](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md#policy-routing-and-exit-nodes-linux-only)), not `51820` and `51821`, whose priorities would come after the main table. The routes of peers moved there too, so a static host route to the same prefix no longer wins.
- **IPv4 block:** a route to `lo` with a high metric, not a blackhole. With a blackhole and loose reverse path filtering the kernel drops what the agent receives from the internet.
- **Port 53** never goes to the local network while an exit is selected, also with `--allow-lan`.
- **NAT table:** its name is `zedhub_filter_nat`. It also drops packets that connection tracking cannot follow (`ct state invalid`), because the kernel does not translate them and they would leave with an overlay address.
- **Refused destinations** for IPv6 are everything outside `2000::/3`, not a list of ranges.
- **`exit.state`** has no HMAC. Whoever can write it is root. An unreadable file blocks the traffic. It stores the resolvers of the choice, because the next network can have others.
- A node that offers itself as an exit cannot select one.

### Decisions (ADR-216)

The coordinator took the recommended option of every row, with these additions:

- `OD-P4-05-4`: `zedhub down` has no `--allow-direct` option. It keeps the block and says so. Only `zedhub exit clear` or `zedhubd --clear-exit` ends it. The early-boot unit is not part of this task.
- `OD-P4-05-7`: other queries go through the exit. If the resolver of the host is not a public address, `zedhub exit set` needs `--dns` with a public resolver. The exit offers no resolver.
- `OD-P4-05-12`: option (a). The operator group may use `exit set` and `exit clear`, as it may use `down`.

| ID | Question | Options | Recommendation |
|---|---|---|---|
| `OD-P4-05-1` | Multiple approved exits in one network | (a) Allow multiple approved nodes for `0.0.0.0/0` and `::/0`; (b) Allow only one exit per family per network (like `P4-04` subnet routes) | **(a)** (clients pick one explicitly; no conflict because only the selected exit enters client `AllowedIPs`) |
| `OD-P4-05-2` | How exits are offered and where client choice is stored | (a) Separate `advertiseExit` in `agent.json` + local HMAC-protected `exit.state` in `stateDir`; (b) Reuse `advertiseRoutes` + `agent.json` client field (restart required); (c) Controller-stored client exit preference | **(a)** (coexists with subnet routes, dynamic CLI without restart, keeps exit choice out of controller control) |
| `OD-P4-05-3` | Anti-loop mechanism (also solves `PG-58`) | (a) `SO_MARK` (`0x80000`) + `overlayTable` (`51821`) + `exitTable` (`51820`) + `ip rule`; (b) Pinned `/32`+`/128` host routes in `main` | **(a)** (handles rotating CDN IPs, roaming, dynamic peer endpoints, and `PG-58`) |
| `OD-P4-05-4` | `zedhub down` / `SIGTERM` / boot fail-closed behavior | (a) Keep `blackhole` on crash & `SIGTERM`; `zedhub down` keeps `blackhole` unless `--allow-direct`; optional early-boot guard unit; (b) `zedhub down` always removes `exitTable` and restores direct egress | **(a)** (prevents silent plaintext fallback per Hard rule 3; document headless lockout recovery) |
| `OD-P4-05-5` | When a revoked exit is later re-approved | (a) Require explicit `zedhub exit set` again (transient `offline` still auto-resumes); (b) Auto-resume as soon as same `node_id` reappears | **(a)** (revocation often means trust change; matches `ADR-214` re-approval principle) |
| `OD-P4-05-6` | Unoffered or unpermitted address family on selected exit | (a) Install `blackhole` for unoffered family and report `exitBlockedFamilies`; (b) Leave unoffered family on `main` | **(a)** (prevents silent IPv6 Happy Eyeballs leaks on IPv4-only exits) |
| `OD-P4-05-7` | DNS while exit is active (and when internal DNS is off) | (a) Marked bootstrap resolver for infra hostnames only; app/split DNS unmarked via exit + `~.` on `systemd-resolved`; (b) Keep `Previous()` marked (leaks DNS); (c) Also require exit node to expose an overlay DNS stub | **(a)** (with exit overlay stub or operator-configured public resolver rule decided before coding) |
| `OD-P4-05-8` | Exit-side masquerading ownership and table | (a) Agent installs `inet zedhub_exit_nat` (only on exits, exact `exit_src*`); (b) Operator configures host masquerading manually | **(a)** (enforces `AB-18`/`AB-19` source scoping and cleans up automatically; keeps non-exits conntrack-free) |
| `OD-P4-05-9` | Policy selector and schema version for internet egress | (a) New `exit:<node-id>` selector in policy `version: 2` (excludes overlay, subnets, denylist); (b) Add `exit:` to `version: 1`; (c) Reinterpret `cidr:0.0.0.0/0` with implicit exclusions | **(a)** (explicit, zero confusion with `P4-04` `cidr:`, no wildcards per `ADR-197`) |
| `OD-P4-05-10` | Data model, REST path, and limits | (a) New `exit_routes` table (`00019`), `/networks/{net}/exits`, max `16` approved exits/network; (b) Reuse `subnet_routes` with `kind` column and `/routes?kind=exit` | **(a)** (clean SQLite `STRICT` separation; zero risk of leaking defaults into `P4-04` logic) |
| `OD-P4-05-11` | TCP MSS clamping on exit | (a) Defer unless lab runs show broken PMTU flows (same as `ADR-214` point 7); (b) Clamp TCP MSS to `1240`/`1220` in `forward` | **(a)** (avoid extra packet rewriting before lab evidence) |
| `OD-P4-05-12` | May `operatorGroup` run `zedhub exit clear`? | (a) Yes, same local socket policy as `zedhub down` (documented in `SG-06`); (b) Root only for `exit set`/`exit clear` | **(b)** if shared hosts need non-root status without disabling kill-switch; **(a)** if matching existing `operatorGroup` delegation |
