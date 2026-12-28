# P4-04 — Approved Subnet Routes

**Status:** Specified. ADR-214 decides `OD-P4-04-1` to `OD-P4-04-16`. Implemented for the controller and Linux agents ([round 95 record](../records/2026-12-28-P4-04-round95-subnet-routes.md)). Where a plan below and ADR-214 differ, ADR-214 describes what was built.

This specification defines how Zedhub nodes advertise LAN IPv4 and IPv6 prefixes as subnet routers, how authorized administrators approve or revoke those prefixes, how approved routes enter the netmap and ACL compiler, and how receiving routers and clients enforce them on Linux. It follows the [feature specification template](../../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md) and separates existing repository code from planned Phase 4 changes. Nothing in this document claims that subnet routing is implemented or tested.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P4-04 — Approved subnet routes](../../TASKS/PHASE-4-CONSOLE-ROUTING-PLATFORMS.md#p4-04--approved-subnet-routes). Phase 4: `controller`, `agent`, `protocol`, `db`, `lab`. |
| Preceding gate | Phase 3 exit accepted on 2026-12-28 (ADR-212). Remaining Phase 3 items live in `PG-57`. |
| Baseline and authoring date | Baseline 2026-12-02. Authored 2026-12-28. |
| Decision status | Accepted: ADR-002, ADR-003, ADR-004, ADR-009, ADR-010, ADR-013, ADR-015, ADR-024, ADR-026, ADR-029, ADR-030, ADR-031, ADR-042, ADR-045, ADR-046, ADR-051, ADR-055, ADR-057, ADR-058, ADR-061, ADR-062, ADR-067, ADR-077, ADR-078, ADR-079, ADR-086, ADR-088, ADR-089, ADR-090, ADR-092, ADR-094, ADR-114, ADR-154, ADR-155, ADR-167, ADR-171, ADR-197, ADR-198, ADR-199, ADR-201, ADR-202, ADR-203, ADR-204, ADR-205, ADR-206, ADR-208, ADR-209, ADR-210, ADR-211, ADR-212. Proposed (not accepted): ADR-019 (network lock). ADR-214 decides `OD-P4-04-1` to `OD-P4-04-16` (section 22). |
| Traceability | Functional: [FR-01, FR-05, FR-08, FR-10, FR-12, FR-13, FR-22, FR-28, FR-29, FR-30, FR-31, FR-32, FR-36, FR-37, FR-40](../../docs/PLAN/02-REQUIREMENTS.md). Non-functional: [NFR-03, NFR-04, NFR-05, NFR-08, NFR-09, NFR-10, NFR-11, NFR-12, NFR-13, NFR-16, NFR-18, NFR-21](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md). Acceptance: [AC-15, AC-18, AC-21, AC-28](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md). Abuse cases: [AB-03, AB-04, AB-10, AB-11, AB-12, AB-13, AB-15, AB-18, AB-19, AB-20, AB-21, AB-24](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md). Open gap: `PG-16` ([backlog](../../TASKS/BACKLOG.md)). |
| Review roles | Controller/netmap reviewer, protocol/protobuf reviewer, Linux agent/filter reviewer, security reviewer, lab operator. No named assignees. |

## 02 — Problem and intended outcome

### Current repository evidence

No subnet routing exists in the codebase today:

- `internal/controller/store/sqlite/migrations/` ends at `00017_api_tokens.sql`. There is no route table.
- `internal/controller/store/authz.go` defines `PermRouteRead` (`"route:read"`) and `PermRouteApprove` (`"route:approve"`) in `permissionTable`, but `internal/controller/httpapi/authroutes.go` (`API.routes`) registers no `/routes` paths.
- `internal/controller/httpapi/networkroutes.go` (`nodeView`, `viewNode`) returns no `advertisedRoutes` or `lastSeen` fields.
- `proto/zedhub/control/v1/control.proto` defines `ControlService.Connect` with `AgentMessage` fields `1` to `11` and `ControllerMessage` fields `1` to `14`. It has no route-advertisement message or approved-route field. `internal/controlproto/protocol.go` caps `MaxSupportedProtocolMinor` at `4`.
- `internal/controlproto/validate.go` (`validateHostAddressSet`, `MaxAddressesPerNode = 2`), `internal/netmapdigest/digest.go` (`sortAndValidatePeers`), `internal/agent/admission/admission.go` (`ValidateAllowedIPs`, `splitExactHostPrefixes`), `internal/agent/wg/wg.go` (`ValidateDeviceSpec`), and `internal/agent/wg/device_linux.go` (`ipNetsToPrefixes`) reject every prefix wider than `/32` or `/128` and more than two addresses per peer.
- `internal/controller/policy/policy.go` (`readSelector`) rejects `Bits() == 0` and non-unicast prefixes. `internal/controller/policy/evaluate.go` (`resolver.selector`, `case KindCIDR`) rejects any CIDR outside the network's overlay `IPv4Prefix` or `IPv6Prefix`.
- `internal/agent/filter/plan.go` (`RenderCreateClosedTable`) and `internal/agent/filter/canonical.go` (`canonicalObjects`) drop every packet in `fwd_filter` matching `iifname IF` or `oifname IF`. `in_filter` and `out_filter` allow only `@peer4`/`@peer6` to/from `@self4`/`@self6`.
- `internal/agent/wg/netlink_linux.go` (`changeRoute`) installs routes into `RT_TABLE_MAIN` with `zedhubRouteProtocol = 99`, IPv4 `RT_SCOPE_LINK`, and IPv6 `RT_SCOPE_UNIVERSE`. `listRoutes` returns all non-kernel-address unicast routes on `ifindex` in `RT_TABLE_MAIN`.

### Intended outcome

After P4-04 ships:

1. A Linux node operator can list LAN IPv4 and IPv6 prefixes in `agent.json` to advertise that node as a subnet router.
2. Advertised prefixes remain inert until an authorized `owner` or `network-admin` approves each `(node_id, prefix)` through the REST API (with audit and outbox written in the same transaction).
3. Approved routes enter `PeerView.allowed_ips` (and client kernel routes) and remain strictly bounded by the ACL policy.
4. The receiving subnet router enforces ACL rules on every packet entering or leaving the tunnel, including forwarded packets to and from its LAN.
5. Withdrawn, revoked, expired, disabled, or removed routes disappear from `AllowedIPs`, nftables sets, and kernel routes behind the ADR-029/055 deny barrier.
6. Default routes (`0.0.0.0/0`, `::/0`) remain rejected by P4-04 and belong to P4-05.

This work belongs in Phase 4 per ADR-015 and the [roadmap](../../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md).

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| Included (planned) | `agent.json` `advertiseRoutes` strict JSON field; protocol minor `1.5` additive route advertisement and approved-route distribution; validation and forbidden-prefix rejection; `advertised`, `approved`, `withdrawn`, and `revoked` states and transitions; SQLite migration `00018_subnet_routes.sql` and atomic audit/outbox; REST API `/api/v1/networks/{net}/routes` and approve/revoke routes; `AuthorizationDigest` / `EnvelopeDigest` extension; ACL policy `cidr:`/`ip:` selection of routed destinations; receiving-router `fwd_filter` and packet enforcement on Linux; return-traffic design and SNAT trade-offs; IPv4 and IPv6; equal/overlapping router and client-LAN conflict handling; removal order; old-agent behavior (`1.0` to `1.4`); `ip_forward` handling; crash recovery; lab scenario with packet captures. |
| Excluded | Default routes `0.0.0.0/0` and `::/0` (exit nodes, P4-05, AB-19); console routing screens (P4-03); scoped API tokens (P4-01); Windows and macOS forwarding/routing implementation (P4-06, P4-07); automatic LAN discovery; implicit route approval; dynamic routing protocols (BGP, OSPF); L2 Ethernet bridging, broadcast, or multicast forwarding (ADR-002); automatic router failover/HA (`OD-P4-04-1`); multi-network membership (ADR-010, Q-06). |
| Product boundaries | L3 IP routing only; no mobile clients; no third-party VPN protocol compatibility; no SaaS dependency; no Kubernetes operators ([product scope](../../docs/PLAN/01-PRODUCT-SCOPE.md), ADR-020). |
| Dependencies | Phase 3 exit gate (ADR-212); resolution of `PG-16` items listed as `OD-P4-04-1` through `OD-P4-04-16` in section 22. |

## 04 — Actors, ownership and permissions

Existing permissions in `internal/controller/store/authz.go` (`permissionTable`):

| Role / actor | Scope | `route:read` | `route:approve` | Notes |
|---|---|---|---|---|
| `owner` | Global | Yes | Yes | `Principal.IsOwner()` grants all permissions. |
| `network-admin` | Single network | Yes | Yes | `adminOnly` in `authz.go`. Cannot cross network boundaries (AB-15). |
| `network-auditor` | Single network | Yes | No | `staff` in `authz.go`. Read-only; mutations return `403`. |
| `member` | Single network | No | No | Excluded to prevent topology disclosure ([Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md)). |
| Advertising node (`zedhubd`) | Own node over `ControlService.Connect` | No | No | May advertise and withdraw only its own prefixes. Cannot approve routes, tag itself, or claim another node's ID. |
| Unauthenticated / foreign caller | Untrusted | No | No | Returns `401` (unauthenticated) or `404` (foreign/missing network or route, ADR-198). |

Rules:
- Authorization is enforced inside every SQLite write/read transaction via `store.Authorized` (`internal/controller/store/sqlite/authz.go`).
- UI hiding never provides authorization.
- Route approval grants no API privileges and no packet ACL bypass.

## 05 — User flows and state transitions

### Route states (planned)

Each row in the planned `subnet_routes` table tracks one `(network_id, node_id, prefix)` tuple. A prefix change never edits an existing row in place (`OD-P4-04-5`).

| State | Meaning | Enters netmap / `AllowedIPs` / filter? |
|---|---|---|
| `advertised` | Node sent a valid non-forbidden prefix in `SetAdvertisedRoutesRequest`. Waiting for admin decision. | **No.** Never enters netmap, `AllowedIPs`, policy, or kernel routes. |
| `approved` | Authorized admin approved the exact `(node_id, prefix)` tuple. | **Only while** the router is `active`, its key is unexpired (`not_after - 5 min`), it is currently advertising the prefix, and the recipient's ACL policy permits traffic to/from that prefix. |
| `withdrawn` | Router stopped advertising the prefix (removed from `agent.json`, sent empty list, or node removed). | **No.** Immediately removed from netmaps at a higher `policy_revision`. |
| `revoked` | Admin revoked an `approved` route (or rejected an `advertised` route, if using the same terminal state; see `OD-P4-04-12`). | **No.** Immediately removed from netmaps at a higher `policy_revision`. |

### Transition table

| Prior state | Event | Actor | Auth check | Resulting state | DB / netmap / audit effect |
|---|---|---|---|---|---|
| *(none)* | Node advertises valid prefix `P` | Active router (`zedhubd`, `1.5`) | Authenticated `Connect` stream, own `node_id` | `advertised` | Insert row; no `policy_revision` bump (`OD-P4-04-14`); no netmap delta. Audit event: see `OD-P4-04-14`. |
| `advertised` | Admin approves `route_id` | `owner` / `network-admin` | `route:approve` on real network; conflict check (`OD-P4-04-1`) | `approved` | Atomic write tx: update state, set `approved_by`/`approved_at`, bump `policy_revision`, insert `audit_events` (`route.approve`), insert `netmap_outbox` (`route.updated`). |
| `advertised` | Admin revokes `route_id` | `owner` / `network-admin` | `route:approve` on real network | `revoked` | Atomic write tx: update state, set `revoked_by`/`revoked_at`, insert `audit_events` (`route.revoke`). No `policy_revision` bump needed because it was never effective. |
| `advertised` | Router omits `P` from full list | Active router (`1.5`) | Authenticated `Connect` stream | `withdrawn` | Update state; no `policy_revision` bump; no netmap delta. |
| `approved` | Admin revokes `route_id` | `owner` / `network-admin` | `route:approve` on real network | `revoked` | Atomic write tx: update state, bump `policy_revision`, insert `audit_events` (`route.revoke`), insert `netmap_outbox` (`route.updated`). |
| `approved` | Router omits `P` from full list | Active router (`1.5`) | Authenticated `Connect` stream | `withdrawn` | Atomic write tx: update state, bump `policy_revision`, insert `netmap_outbox` (`route.updated`). Re-advertising `P` later requires fresh approval (`OD-P4-04-10`). |
| `approved` | Router changes `P` to `P'` (wider, narrower, or different) | Active router (`1.5`) | Authenticated `Connect` stream | `P -> withdrawn`, `P' -> advertised` | Old `P` loses effect and bumps `policy_revision`. New `P'` waits unapproved (`OD-P4-04-5`). |
| `approved` | Router becomes `disabled` or `expired` | Admin / sweep / account delete | Controller lifecycle | Row stays `approved` (`OD-P4-04-10`); effective = **false** | Router leaves all peer views immediately (existing `node.state.*` outbox). |
| `approved` or `advertised` | Router becomes `removed` | Admin / member (own) | `node:delete` | `withdrawn` (`OD-P4-04-10`) | Same transaction as node removal; no route survives removal. |
| `withdrawn` or `revoked` | Router advertises `P` again | Active router (`1.5`) | Authenticated `Connect` stream | `advertised` (new approval required) | Updates state to `advertised` (or inserts new row, `OD-P4-04-12`); never auto-approves. |
| `withdrawn` or `revoked` | Admin calls `approve` | `owner` / `network-admin` | `route:approve` | Rejected (`409 Conflict`) | Cannot approve a prefix the router is not currently advertising. |

### Denied, interrupted, and retry flows

- **Denied:** Unapproved prefix sent in traffic is dropped by both the client's WireGuard `AllowedIPs` (no route) and the router's `fwd_filter`. Foreign-network approve/revoke returns `404`. `network-auditor` or `member` approve/revoke returns `403`. Forbidden prefix advertisement fails validation on both agent and controller without inserting a row.
- **Interrupted:** If `zedhub-controller` crashes or restarts before committing an approval, rollback leaves no row change, no audit event, no outbox row, and no netmap change. If a client or router stream disconnects transiently without sending a new `SetAdvertisedRoutesRequest`, stored `advertised`/`approved` rows remain unchanged (`OD-P4-04-15`).
- **Retry:** Repeat `SetAdvertisedRoutesRequest` with identical list is a no-op. Repeat `POST .../approve` or `.../revoke` with the same `Idempotency-Key` returns the current route state (`ADR-199`).

### When an approved route is in effect

A route `(router R, prefix P)` is **effective** on a client node `C` if and only if all of the following hold:
1. Row state is `approved` (not `advertised`, `withdrawn`, or `revoked`).
2. `R` is `active` with an unexpired key (`expires_at - 5 min > nowUnix`).
3. `C` is `active` with an unexpired key (`expires_at - 5 min > nowUnix`).
4. The network has an active ACL policy (not legacy `echo_grants`, `OD-P4-04-6`) with at least one rule permitting traffic between `C` and a destination/source intersecting `P` in `P`'s address family.
5. `C` is running protocol `1.5` or later (older agents follow `OD-P4-04-8`).
6. `P` does not conflict with `C`'s local non-overlay interface prefix (`OD-P4-04-2`).
7. On `R`, host `ip_forward` is enabled for `P`'s address family (`OD-P4-04-4`).

## 06 — Functional requirements

| Requirement | P4-04 obligation | Observable result | Planned test |
|---|---|---|---|
| FR-01, FR-10 | Store route advertisements and approvals scoped to one network; never store private keys. | Cross-network queries return `404`; DB contains only public prefixes and node IDs. | `TestAB15_SubnetRoutes_NetworkIsolation` |
| FR-05 | Withdraw effective routes when a router is `disabled`, `expired`, or `removed`. | Peers lose the route and `AllowedIPs` entry on the next delta. | `TestAB13_SubnetRoutes_InactiveRouterRemoved` |
| FR-08 | Distribute approved routes through `NetmapSnapshot` and `NetmapDelta` over `ControlService.Connect`. | Connected clients converge without restarting `zedhubd`. | `TestSubnetRoutes_SnapshotAndDelta` |
| FR-12 | Keep all private keys on their generating devices. | Advertisement and approval payloads hold prefixes only. | `TestAB21_SubnetRoutes_NoSecrets` |
| FR-13 | `AllowedIPs` for a peer equal exactly its assigned `/32` and `/128` plus its approved routes. | `wgctrl` readback matches exact prefix list; wider prefixes rejected. | `TestAB03_SubnetRoutes_ExactAllowedIPs` |
| FR-22 | Fail closed on unapproved routes, malformed messages, old agents, or filter failures. | No unapproved prefix ever forwards; barrier failure closes gate and isolates link. | `TestAB10_SubnetRoutes_FailClosed` |
| FR-28 | Check `route:read` and `route:approve` on every API request against the route's real network. | Denied callers receive `401`, `403`, or `404` with zero state change. | `TestAB15_SubnetRoutes_RBACMatrix` |
| FR-29, FR-30, FR-31 | Policy selects routed destinations explicitly; default deny; routers appear only to authorized peers. | Unpermitted clients never receive the route or router peer entry. | `TestAB11_SubnetRoutes_PolicySelection`, `TestAB12_SubnetRoutes_Visibility` |
| FR-32 | Receiving router enforces ACL rules on every packet, including forwarded packets. | Packet sent past the client's filter to an unpermitted LAN port is dropped at the router. | `TestAB11_SubnetRoutes_ForwardFilterPackets` |
| FR-36 | Approval/revocation, `policy_revision` bump, `netmap_outbox`, and `audit_events` commit atomically. | Injected audit failure rolls back approval and outbox. | `TestSQLite_SubnetRoutes_AuditAtomicRollback` |
| FR-37 | Expose `/api/v1/networks/{net}/routes`, `approve`, and `revoke`. | Full REST lifecycle works without a console. | `TestSubnetRoutes_HTTPRoutes` |
| FR-40 | Advertised LAN prefixes take effect only after admin approval and remain subject to ACL. Default routes (`0.0.0.0/0`, `::/0`) are rejected. | Lab captures prove denial before approval and allow only under ACL after approval. | `TestAB18_SubnetRoutes_UnapprovedDenied`, `TestAB19_SubnetRoutes_DefaultRoutesRejected` |

## 07 — Quality targets and measurement

All route limits below are **`initial value`** from ADR-214. Existing scale targets come from Q-02 and ADR-126.

| Parameter | Value | Label | Source |
|---|---:|---|---|
| Netmap fan-out to all nodes of one network | `<= 5 s` | `target` | ADR-126 |
| Controller RSS at Q-02 scale (5 networks, 50 nodes/network) | `<= 256 MiB` | `target` | ADR-126 |
| Max advertised prefixes per node (`advertiseRoutes`) | `16` | `initial value` | ADR-214 |
| Max approved routes per network | `64` | `initial value` | ADR-214 |
| Max `PeerView.allowed_ips` on protocol `1.5` | `18` (`2` host + `16` routes) | `initial value` | ADR-214 |
| Max forward rules per router direction | `256` | `initial value` | Mirrors ADR-202 (`OD-P4-04-9`) |
| Max port ranges per forward rule | `64` | `initial value` | Mirrors ADR-202 |
| Max serialized `SetAdvertisedRoutesRequest` | `1,024 B` | `initial value` | Proposed (`16` × `43 B` + framing) |
| Max netmap envelope / delta | `1 MiB` / `256 KiB` | `initial value` | ADR-046 (existing) |
| Route-change gate closure | Measure p50/p95/max in lab (compare to `45 ms` round-86 median) | `estimate` | Unmeasured for P4-04 |

Measurement method follows [performance targets and method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md): record host, kernel, Go version, commit, route count, peer count, and gate-closure duration. No P4-04 latency or throughput result exists yet.

## 08 — Architecture and trust boundaries

```text
+-------------------+         ControlService.Connect (TLS 1.3; ADR-034 edge)
| zedhub-controller | <---------------------------------------------------------+
| - subnet_routes   |                                                           |
| - policy compiler |                                                           |
| - netmap hub      |                                                           |
+-------------------+                                                           |
                                                                                |
  Client C                  [Encrypted WireGuard]               Subnet Router R |
+------------+   direct UDP or ciphertext relay (zedhub-relay)   +------------+ |
| App        | ===============================================> | zedhub0    | |
| kernel rt  |   dst = LAN host (e.g., 192.168.50.10)           | WG decrypt | |
| AllowedIPs |                                                  | fwd_filter | |
| = R host   |                                                  | (ACL check)| |
| + approved |                                                  +-----+------+ |
+------------+                                                        |        |
                                                      PLAIN IP (outside WG)    |
                                                                      v        |
                                                                 LAN interface |
                                                                192.168.50.10  |
+------------------------------------------------------------------------------+
```

Trust boundaries:
- The controller coordinates route approvals, policy, and public keys. It never sees user traffic plaintext.
- Relays (`zedhub-relay`) forward WireGuard ciphertext only. They never see LAN destination IPs or plaintext.
- **A subnet router is a plaintext endpoint for traffic routed onward to its LAN.** Unlike a relay, the router decrypts WireGuard packets and forwards IP packets onto the LAN. End-to-end confidentiality on the LAN depends on application-layer encryption (TLS, SSH), not WireGuard.
- Cloudflare Tunnel (ADR-021, ADR-034) can read/alter control-plane route approvals and netmaps in the tunnel deployment. It never sees user traffic plaintext or node private keys.
- Until optional network lock (ADR-019 Proposed, AB-24), the controller is fully trusted for route approvals and membership.

## 09 — Control protocol contract

### Existing contract

`ControlService.Connect(stream AgentMessage) returns (stream ControllerMessage)` is the sole control RPC (`proto/zedhub/control/v1/control.proto`). Protocol minors `0` to `4` are supported (`internal/controlproto/protocol.go`: `MaxSupportedProtocolMinor = 4`). Unknown fields are rejected on every version. `buf lint` and `buf breaking` must pass (Hard rule 16, ADR-086).

### Planned additive protocol minor `1.5`

Widen `MaxSupportedProtocolMinor` from `4` to `5` (`SubnetRoutesMinor = 5`). Use additive fields only; keep `1.0` to `1.4` wire layouts and golden vectors unchanged (ADR-167):

| Message | Additive field (planned) | Semantics (`1.5` only) |
|---|---|---|
| `SetAdvertisedRoutesRequest` | `1: repeated string prefixes` | Full declarative replacement of this node's advertised prefixes (`OD-P4-04-15`). Sorted, unique, canonical masked CIDR strings (`<= 43 B` each, max `16`). Empty list withdraws all routes. |
| `SetAdvertisedRoutesResponse` | `1: uint32 accepted_count` | Number of stored prefixes, at most `16`. Never reveals other nodes or conflicts with other routers (AB-12). |
| `AgentMessage` | `12: SetAdvertisedRoutesRequest set_advertised_routes` | Accepted only after authentication and `SubscribeNetmapRequest`, on `1.5` only. |
| `ControllerMessage` | `15: SetAdvertisedRoutesResponse set_advertised_routes_response` | Returned on the same `Connect` stream. |
| `PeerView` | `12: repeated string routes` | Approved routes of this peer that the recipient may use, ascending and without an overlap, at most `16`. `allowed_ips` keeps exactly the two host addresses, so every existing check of it stays as strict as before. The WireGuard `AllowedIPs` are `allowed_ips` plus `routes`. |
| `PolicyFilter` | `3: repeated RouteRule inbound_route_rules`, `4: repeated RouteRule outbound_route_rules` | `RouteRule` has `peer_node_id`, `destination_prefix`, `protocol` and `destination_ports`. Inbound is for the router: the peer may open connections to the destination behind it. Outbound is for the client: it may open them through the peer. |

Validation rules (`controlproto`, pre-allocation prescan per Hard rule 9, AB-04):
- Refuse `set_advertised_routes`, the route rules, or `PeerView.routes` on protocol `1.0` to `1.4`.
- Reject unknown fields, unsorted or duplicate prefixes, non-canonical prefixes (`p != p.Masked()` or `p.String() != s`), `len(s) > 43`, and `len(prefixes) > 16`.
- Reject every forbidden prefix listed in section 18 (`0.0.0.0/0`, `::/0`, overlay overlap, loopback, link-local, multicast, unspecified, 4-in-6, broadcast).
- Keep `1 MiB` outer wrapper cap, `256 KiB` delta cap, `5 s` send deadline, `15 s` auth handshake, and `8` entries / `512 KiB` subscriber queue (ADR-046).
- Fuzz targets must cover `SetAdvertisedRoutesRequest`, `SetAdvertisedRoutesResponse`, `RouteRule`, and `ValidateRouteFields` before shipping (ADR-082, Hard rule 9).

### Digests (`internal/netmapdigest/digest.go`)

Existing digest domains in `internal/netmapdigest/digest.go`:
- `AuthorizationDigest`: `v1` (no filter), `v2` (with `PolicyFilter`). Includes `SelfNode`, `PeerView.allowed_ips`, `InboundEchoGrant`, `PolicyFilter`. Excludes endpoints, `relay_map`, `disco_public_key`, `home_relay_id`, `candidates`, `node_name`, `DnsConfig`.
- `EnvelopeDigest`: `v1` (base), `v2` (`RelayMap`), `v3` (`disco_public_key`), `v4` (`home_relay_id` or `candidates`), `v5` (`PolicyFilter`), `v6` (`DnsConfig` or any non-empty `node_name`).

Planned `1.5` digest domains (`OD-P4-04-14`):
- **`AuthorizationDigestDomainV3`** (`"zedhub.netmap.v1/authorization-digest/v3"`): used when `inbound_route_rules`, `outbound_route_rules`, or any `PeerView.routes` is present. Covers all `v2` fields plus the forward rule slices in canonical `(peer_node_id, family, destination_prefix, protocol, ports)` order. (Because `appendPeerFields` already hashes `PeerView.allowed_ips`, approved routes are bound into the authorization digest.)
- **`EnvelopeDigestDomainV7`** (`"zedhub.netmap.v1/envelope-digest/v7"`): used when `inbound_route_rules`, `outbound_route_rules`, or any `PeerView.routes` is present. Covers all `v6` fields plus the forward rules.
- All `v1`–`v2` auth digests and `v1`–`v6` envelope digests stay byte-identical when no route fields are present. Golden vectors are required before merge.

### Effect on old agents (`1.0` to `1.4`)

Old agents cannot parse `1.5` fields and reject non-host `AllowedIPs`. When the controller compiles a view for a subscriber with `protocolMinor < 5`:
- Per `OD-P4-04-8` and ADR-214 point 8, leave out approved routes, forward rules, and peers that would be visible only because of a route. All other peers and rules stay. This only takes access away, so it differs from the empty view of ADR-202, where an old agent would allow more than the policy says.
- Report affected active nodes in `nodesWithoutSubnetRoutes` on route/policy API responses (parallel to `nodesWithoutPortFilter` of ADR-211).
- Extend `nodes.netmap_filter` (or add `nodes.netmap_routes`, `OD-P4-04-8`) following the ADR-203 pattern: when a node switches between `< 1.5` and `>= 1.5` while approved routes exist in the network, bump `policy_revision` and write an outbox event so the agent never sees two different authorization digests under one revision.

## 10 — Data plane and WireGuard

### Exact `AllowedIPs` invariant (Hard rule 6)

- **Existing code:** `admission.ValidateAllowedIPs` (`internal/agent/admission/admission.go`), `wg.ValidateDeviceSpec` (`internal/agent/wg/wg.go`), and `ipNetsToPrefixes` (`internal/agent/wg/device_linux.go`) permit only `/32` and `/128`.
- **Planned change:** For each peer `P`, `AllowedIPs` equals exactly `[P.IPv4/32, P.IPv6/128]` **plus** `P`'s currently effective approved routes. `SelfAddresses` stays strictly `[self.IPv4/32, self.IPv6/128]`.
- `wg.ValidateDeviceSpec` must reject duplicate or **overlapping** prefixes across different peers (not just identical `netip.Addr` keys), because `wgctrl` otherwise silently reassigns overlapping `AllowedIPs` inside WireGuard.
- `device_linux.go` (`ipNetsToPrefixes`) must verify each returned `net.IPNet` equals one of the exact expected host or approved route prefixes — never arbitrary wider masks.
- WireGuard cryptokey routing binds source addresses of packets arriving from peer `P` to `P`'s `AllowedIPs`. A client cannot spoof another client's tunnel IP (AB-03), and a peer cannot spoof a LAN prefix that is not approved for that peer (AB-18).

### Receiving-router packet enforcement (`inet zedhub_filter`)

- **Existing code:** `internal/agent/filter/plan.go` (`RenderCreateClosedTable`) and `canonical.go` (`canonicalObjects`) drop every packet in `fwd_filter`:
  ```nft
  chain fwd_filter {
    type filter hook forward priority -10; policy accept;
    iifname "zedhub0" counter drop
    oifname "zedhub0" counter drop
  }
  ```
  Also `pre_frag` and `out_frag` run at priority `-450` and drop fragments, IPv4 options (`ip hdrlength != 5`), and IPv6 extension headers other than `{ tcp, udp, ipv6-icmp }`.
- **Planned change on the subnet router:**
  0. **As built (round 95):** the permission sets are `route_in4/6` (behind this node) and `route_out4/6` (behind a peer) with source, destination range, protocol and port range. The chains are `fwd_in`, `fwd_out`, `fwd_serve`, `fwd_answer`, `route_serve` and `route_answer` on the router and `route_out`, `route_open`, `route_in` and `route_reply` on the client. The names in the points below are the ones of the plan.
  1. Replace the unconditional drop in `fwd_filter` with explicit rule chains (`fwd_in` for `iifname IF`, `fwd_out` for `oifname IF`) ending in a terminal `counter drop`. Leave `fwd_filter` dropping everything for non-router nodes or when the route rules is empty.
  2. For packets entering `IF` (`iifname IF`, going from overlay client `C` to LAN host `D`):
     - Require `jump gate` (closed gate drops forwarded traffic too).
     - Require `ip saddr @peer4` (or `ip6 saddr @peer6`) and `(src, dst_prefix, dport)` in the new interval permission sets (`fwd_tcp_in4/6`, `fwd_udp_in4/6`, `fwd_echo_in4/6`).
     - Validate header length/fragment rules (no fragments, no IPv4 options, no IPv6 extension headers; short TCP/UDP dropped).
     - Terminal `counter drop`.
  3. For return packets leaving toward `IF` (`oifname IF`, going from LAN host `D` back to overlay client `C`):
     - Require `jump gate`.
     - Check that `(C, D, sport)` still matches the active forward permission set, and for TCP that the packet is not `SYN` without `ACK`. The router keeps no flow state (ADR-214 point 7): the client matches replies against its own flow sets.
     - A revoked route or removed ACL rule therefore stops return packets on the next packet.
     - If `LAN -> overlay` initiation is allowed in the future (`OD-P4-04-7`), it requires its own explicit reverse rule set; it is never implied by `overlay -> LAN`.
  4. On the **client** node, `out_filter` allows packets destined to `@fwd_out*` prefixes matching `outbound_route_rules`, and `in_filter` accepts replies matching the client's own flow sets and active rule (never allowing unsolicited LAN initiation).
  5. **ICMP errors / PMTU (ADR-204 point 7):** All ICMP errors stay dropped in the tunnel. A LAN typically has MTU `1500` while `zedhub0` has MTU `1280` (ADR-092). The kernel of the router answers a packet that is too big into the LAN, outside the tunnel, so no rule is needed (ADR-214 point 7).
  6. **Readback verification:** `internal/agent/filter/canonical.go` and `filter.go` must extend `expectedSets`, `expectedRegularChains`, and `verifyCanonical` to verify the new forward chains and sets strictly, matching ADR-100 (`nftables 1.1.6` or any newly added version). Note that changing the table layout will cause a new agent to refuse a stale table left by a killed older agent (same documented behavior as ADR-204).
  7. **Userspace backend:** Phase 1–3 Linux agents run `wireguard-go` only (ADR-118). Forwarded packets decrypted from `zedhub0` traverse the Linux kernel `forward` hook and `inet zedhub_filter`. Direct and relay paths both traverse this identical filter (AB-10).

### Removal order (withdrawal, revocation, or policy narrowing)

Inside the existing five-step deny barrier (`internal/agent/install/barrier.go`, `Installer.Apply`, ADR-029/055):
1. **Step 1:** Flush `gate_open` and verify it is empty (stops all overlay input, output, and forwarding immediately). Persist raised `revision_floor` and `pending=true` in `install.state`.
2. **Step 2:** Atomically replace all static nftables sets (`ReplaceSets`), removing the revoked route's filter rules and flushing `live4`/`live6` (and `fwd_live4`/`fwd_live6`). Keep `gate_open` empty.
3. **Step 3:** Update WireGuard peer `AllowedIPs` first (narrowing/removing the prefix via `wgctrl` in `device_linux.go`, `Apply`), then delete the removed kernel route from `RT_TABLE_MAIN` (`reconcileRoutesLocked` calling `nl.delRoute`).
4. **Step 4:** Read back and verify filter sets, `wgctrl` `AllowedIPs`, and `netlink` routes match the narrowed candidate. Persist committed metadata and clear `pending=false`.
5. **Step 5:** Reopen `gate_open` with the remaining lease TTL.

Logical teardown order on a route is therefore: **gate closed → filter rules replaced → `AllowedIPs` narrowed → kernel route deleted → readback verified → gate reopened**. Because no kernel transaction spans nftables, WireGuard, and netlink, barrier closure isolates the swap (ADR-055).

## 11 — Agent and local host integration

### `agent.json` configuration (planned)

Extend `internal/agent/config/config.go` (`Config`, `Parse`, `maxConfigBytes = 4 << 10`, strict JSON rejecting unknown and repeated fields):
- Add optional `advertiseRoutes` (`[]string`, default empty).
- Each entry must be a canonical masked IPv4 or IPv6 CIDR passing the forbidden-prefix rules of section 18 (`max 16` entries, `<= 43 B` each). Reject `null`, duplicates, overlapping entries within one node, non-canonical host bits, and default routes (`0.0.0.0/0`, `::/0`).
- Changing `advertiseRoutes` requires restarting/reloading `zedhubd` (or adding an explicit local socket reload in a follow-up card; P4-04 keeps startup read from `agent.json`).
- On `zedhubd` startup and after every `Connect` subscription on `1.5`, the agent sends `SetAdvertisedRoutesRequest` with the full list from `agent.json` (sending empty list `[]` if `advertiseRoutes` was removed, which withdraws previously advertised routes).

### Linux kernel routes (`internal/agent/wg/netlink_linux.go`)

- `zedhubRouteProtocol = 99` marks agent-installed routes in `RT_TABLE_MAIN`.
- `changeRoute` installs IPv4 routes with `RT_SCOPE_LINK` and IPv6 routes with `RT_SCOPE_UNIVERSE`, `Table: RT_TABLE_MAIN`, `Type: RTN_UNICAST`.
- For approved subnet routes, `desiredPeerRoutes` (`internal/agent/wg/device_linux.go`) already collects `p.AllowedIPs` across all peers, so once `AllowedIPs` carries approved routes, `reconcileRoutesLocked` and `Verify` automatically manage and read back those kernel routes (excluding client-LAN conflicts under `OD-P4-04-2`).
- Existing `listRoutes` returns every `RT_TABLE_MAIN` unicast route with `RTA_OIF == ifindex` except `isKernelAddressRoute` (`RTPROT_KERNEL` link-local or IPv6 `/128`). See contradiction note in section 22.
- On `zedhub down`, `Isolate`, and `Teardown`, `isolateLinkLocked` deletes all owned routes before deleting the link and table.

### `ip_forward` sysctl

- Forwarding packets between `zedhub0` and a LAN interface on Linux requires `net.ipv4.ip_forward=1` (for IPv4 routes) and `net.ipv6.conf.all.forwarding=1` (for IPv6 routes).
- **Who turns it on (`OD-P4-04-4`):** Recommended that the **operator** enables it (e.g., via `/etc/sysctl.d/`). `zedhubd` reads `/proc/sys/net/ipv4/ip_forward` and `/proc/sys/net/ipv6/conf/all/forwarding` only, never writes global host sysctls, and reports `forwardingDisabled` in `status` and logs a fixed warning if an approved route on this node lacks kernel forwarding.

### Local socket and CLI

- Local socket remains `/run/zedhub/agent.sock` (`root` or configured `operatorGroup`, ADR-044, ADR-059). No new socket privilege is added; unprivileged users cannot advertise or inspect routes (AB-20).
- Extend `zedhub status` (ADR-099) with optional read-only fields: `advertisedRoutes` (own configured prefixes and controller-echoed state if available), `routeConflicts` (local LAN conflicts skipped under `OD-P4-04-2`), and `ipForwarding` (`{ipv4, ipv6}` booleans). No unauthorized peer routes are shown (AB-12).

### Non-Linux agents

Windows (`P4-06`, Wintun) and macOS (`P4-07`, utun) agents are out of scope for P4-04 implementation and must reject or leave subnet-route forwarding unsupported until their platform cards implement equivalent enforcement.

## 12 — NAT traversal, roaming and path selection

Not applicable to route authorization or compilation. Subnet routing reuses the existing Phase 2 direct-UDP and TCP/TLS relay transport without changing STUN, disco probing, or port-mapping protocols.

Boundary proof:
- `addPaths` (`internal/controller/netmap/paths.go`) runs strictly after policy compilation on visible `Peers` only. A hidden subnet router discloses no candidates or home relay (AB-12).
- Path changes never modify `AllowedIPs`, route approvals, or `fwd_filter`.
- A subnet router that roams preserves its approved routes while its node stays `active` and its control stream remains valid (ADR-189, ADR-190).

## 13 — Relay behavior and resource limits

Not applicable to `zedhub-relay`. Relays forward WireGuard ciphertext addressed by destination node public key only (ADR-008, ADR-168).

Boundary proof:
- Relays never parse inner IP headers, never inspect routed LAN destination addresses, and never store route tables.
- Relay token eligibility (`seeEachOther` in `internal/controller/store/sqlite/repo_policy.go`) requires both the client and the subnet router to be mutually visible in each other's compiled policy view. Unpermitted clients cannot obtain a relay token to reach a router (AB-08, AB-12).
- Route forwarding adds no new relay protocol framing or token fields.

## 14 — Keys, enrollment and lifecycle

Subnet routing introduces no new key type. Machine (Ed25519), node (Curve25519), and disco (Curve25519) private keys remain on their generating node (ADR-006, Hard rule 1). Possession of a valid WireGuard key grants zero route authority.

Lifecycle effects (`ADR-068` states):
- **`pending` (`join_requests`):** Has no node ID or routes; cannot advertise.
- **`active`:** May advertise prefixes (up to `16`). Approved routes are effective while key expiry `not_after - 5 min > nowUnix` (ADR-045, ADR-205).
- **`disabled` / `expired`:** Effective routes drop from all peer views immediately (existing `node.state.*` handling). Approval rows remain per `OD-P4-04-10`.
- **`removed`:** Terminal. All `advertised` and `approved` routes transition to `withdrawn` in the same transaction.
- **Key rotation (`--rotate-key`, ADR-208) and re-auth (`--reauth`, ADR-208):** Preserve `node_id`, so approved routes stay bound to the node.

## 15 — Identity, admin authorization and network ACL

### Controller-side API authorization

Every route endpoint calls `a.view(req, store.Access{...})` (`internal/controller/httpapi/manage.go`), which runs `guard.check` / `guard.beforeWrite` (`internal/controller/store/sqlite/authz.go`) inside the database transaction.
- `GET /api/v1/networks/{net}/routes` requires `store.PermRouteRead` (`owner`, `network-admin`, `network-auditor`).
- `POST /api/v1/networks/{net}/routes/{route}/approve` and `.../revoke` require `store.PermRouteApprove` (`owner`, `network-admin`).
- Foreign or missing `{net}` or `{route}` returns `404` (`ADR-198`). Forbidden action on a visible network returns `403`.

### Policy selection of routed destinations

- **Existing code:** `internal/controller/policy/evaluate.go` (`resolver.selector`, `case KindCIDR`) rejects every CIDR outside the network's overlay `IPv4Prefix` or `IPv6Prefix` with `CodeInvalidSelector`, and matches only `n.IPv4` / `n.IPv6` of overlay nodes.
- **Planned change (`OD-P4-04-6`):**
  1. Allow `cidr:` and `ip:` destination selectors (and source selectors if `LAN -> overlay` is enabled under `OD-P4-04-7`) to fall outside the overlay prefix when they intersect an `approved` route in the network.
  2. Never allow `0.0.0.0/0` or `::/0` in P4-04 policy (reserved for P4-05).
  3. Require both **admin route approval** and an **explicit matching ACL allow rule**. Approving a route alone allows zero packets (default deny). Publishing a policy rule alone grants zero routing without route approval (AB-18).
  4. Resolve peer visibility minimally: client `C` learns router `R` and `R`'s approved prefix `P` only when some rule permits traffic between `C` and `P` (ADR-029).
  5. Keep `echo_grants` (legacy pre-policy mode) unable to authorize subnet routes (`OD-P4-04-6`).
  6. Run policy assertions (`tests` in policy JSON) against routed destinations as well, so administrators can assert allow/deny to LAN IPs before publishing.

### Receiving-router enforcement

- The receiving subnet router enforces the compiled `inbound_route_rules` on **every forwarded packet**, regardless of what the sending client sends or runs (Hard rule 5).
- A compromised client that widens its own `AllowedIPs` or skips `out_filter` still has every unauthorized packet dropped at the router's `fwd_filter` (AB-03, AB-11, AB-18).
- A compromised router still decrypts its own approved routes and controls its own host kernel; it cannot forge another node's overlay tunnel address to other peers (WireGuard `AllowedIPs`) or approve its own routes on the controller.

## 16 — Data model, transactions and migration

### Existing schema baseline

Latest implemented migration is `internal/controller/store/sqlite/migrations/00017_api_tokens.sql` (`32` application tables). `networks.policy_revision` is a nonnegative signed 64-bit counter (`store.MaxSignedRevision = 2^63-1`). `netmap_outbox` uses `commit_pos INTEGER PRIMARY KEY AUTOINCREMENT`.

### Planned migration `00018_subnet_routes.sql`

```sql
-- +goose Up
CREATE TABLE subnet_routes (
    route_id BLOB NOT NULL PRIMARY KEY CHECK (length(route_id) = 16),
    network_id BLOB NOT NULL CHECK (length(network_id) = 16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    node_id BLOB NOT NULL CHECK (length(node_id) = 16),
    prefix TEXT NOT NULL CHECK (length(prefix) BETWEEN 4 AND 43),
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
    CHECK ((state = 'approved') = (approved_at IS NOT NULL AND approved_by IS NOT NULL)),
    CHECK ((state = 'revoked') = (revoked_at IS NOT NULL AND revoked_by IS NOT NULL))
) STRICT;
CREATE INDEX subnet_routes_network_state ON subnet_routes(network_id, state, node_id, route_id);
CREATE INDEX subnet_routes_node ON subnet_routes(network_id, node_id, prefix);
```

Notes:
- `approved_by` and `revoked_by` carry no FK to `users` so route history survives account deletion (same pattern as `policy_revisions.created_by` in `00012_policy_revisions.sql`).
- `DeleteNetwork` deletes `subnet_routes` rows only when `hasHistory == 0` (already guaranteed since a node FK exists).
- Optional column on `nodes` for `1.5` capability tracking (parallel to `00013_node_netmap_filter.sql`, `nodes.netmap_routes INTEGER NOT NULL DEFAULT 0 CHECK (IN (0, 1))`) if `OD-P4-04-8` adopts ADR-203 revision bumping.

### Transaction and audit invariants

Every state-changing admin action runs in one `BEGIN IMMEDIATE` transaction (`internal/controller/store/sqlite/helpers.go`):
- `approve`: re-check `route:approve`, verify row is `advertised`, check node is not `removed`, run conflict check (`OD-P4-04-1`) and cap check (`64` approved/network), update row to `approved`, call `incrementPolicyRevision`, call `insertAuditEvent` (`route.approve`), call `insertOutboxEvent` (`route.updated`).
- `revoke`: re-check `route:approve`, verify row is `advertised` or `approved`, update row to `revoked`, if it was `approved` call `incrementPolicyRevision` and `insertOutboxEvent` (`route.updated`), always call `insertAuditEvent` (`route.revoke`).
- Audit failure or busy timeout rolls back the entire transaction (Hard rule 8, `store.ErrBusy`).

Add to `auditActions` in `internal/controller/store/audit.go`:
- `route.approve`: `{"nodeId", "prefix", "family", "previousState"}`
- `route.revoke`: `{"nodeId", "prefix", "family", "previousState"}`
- `route.withdraw` *(if audited; see `OD-P4-04-14`)*: `{"nodeId", "prefix", "family", "reason"}`

No private keys, tokens, or secrets are stored. Removed-node pruning keeps or deletes withdrawn route rows along with node detail per `ADR-142` (`OD-P4-04-10`). SQLite remains the sole 1.0 backend (ADR-004, ADR-024).

## 17 — REST API, CLI and console

Matches [management API](../../docs/API/01-MANAGEMENT-API.md) and [API standards](../../docs/API/00-API-STANDARDS.md). All paths sit under `/api/v1`.

| Method and path | Permission | Headers / query | Response |
|---|---|---|---|
| `GET /networks/{net}/routes` | `route:read` | Optional `state` (`advertised`, `approved`, `withdrawn`, `revoked`), `nodeId` (UUID), `limit` (default `50`, max `200`), `cursor` | `200`: `{"items": [routeView], "nextCursor": "..."}` |
| `POST /networks/{net}/routes/{route}/approve` | `route:approve` | Optional `Idempotency-Key`; empty body; `Origin` + `X-CSRF-Token` | `200`: `routeView` (+ `nodesWithoutSubnetRoutes` per `OD-P4-04-8`) |
| `POST /networks/{net}/routes/{route}/revoke` | `route:approve` | Optional `Idempotency-Key`; empty body; `Origin` + `X-CSRF-Token` | `200`: `routeView` |

`routeView` (`camelCase`, RFC 3339 UTC timestamps):
```json
{
  "routeId": "<uuid>",
  "networkId": "<uuid>",
  "nodeId": "<uuid>",
  "prefix": "192.168.50.0/24",
  "family": "ipv4",
  "state": "approved",
  "advertisedAt": "2026-12-28T10:00:00Z",
  "updatedAt": "2026-12-28T10:01:00Z",
  "approvedAt": "2026-12-28T10:01:00Z",
  "approvedBy": "<user-uuid>",
  "revokedAt": null,
  "revokedBy": null
}
```

RFC 9457 problem types:
- `400` `invalid-query`: bad filter, repeated parameter, invalid cursor.
- `401` `session-required`: missing/expired session.
- `403` `forbidden` / `origin-rejected` / `csrf-rejected`: role or CSRF failure.
- `404` `not-found`: unknown, malformed, or foreign-network `{net}` or `{route}`.
- `409` `route-conflict`: equal or overlapping prefix already approved on another router (`OD-P4-04-1`).
- `409` `route-limit`: network exceeded `64` approved routes (`OD-P4-04-9`).
- `409` `conflict`: approving a `withdrawn`/`revoked` route or repeating an invalid transition.
- `429` / `503`: existing rate-limit and busy/overload handling (`httpapi/problem.go`).

Also update `nodeView` (`internal/controller/httpapi/networkroutes.go`) to include `advertisedRoutes` and `approvedRoutes` arrays (or document link to `GET /routes?nodeId=...`, `OD-P4-04-12`).

Console screens belong to `P4-03` (SvelteKit, ADR-018, Q-07). Every console action will call these exact REST endpoints with loading, empty, denied, conflict, and error states. Host CLI parity (`zedhub-controller admin route list|approve|revoke`) follows `ADR-070`/`ADR-075` (root-only direct DB access, same store transactions).

## 18 — Addressing, routing and DNS

### IPv4 and IPv6 support

- Both IPv4 (`1..32` prefix length) and IPv6 (`1..128` prefix length) are supported.
- Stored and transmitted strictly in canonical masked CIDR form (`p == p.Masked()` and `p.String() == input`, no host bits set).
- `100.64.0.0/10` conflicts and per-network IPv4 `/16`–`/26` and IPv6 ULA `/48` allocation rules remain governed by ADR-031, ADR-077, ADR-078, and ADR-079.

### Forbidden prefixes (rejected on agent, protocol, and controller)

| Class | IPv4 | IPv6 | Reason |
|---|---|---|---|
| Default route | `0.0.0.0/0` | `::/0` | Belongs to exit nodes (`P4-05`, AB-19). |
| Overlay overlap | Any prefix overlapping the network's `ipv4_prefix` | Any prefix overlapping the network's `ipv6_ula_prefix` | Prevents shadowing or spoofing overlay node addresses (AB-03, AB-18). |
| Loopback | Overlaps `127.0.0.0/8` | Overlaps `::1/128` | Local host boundary; breaks DNS resolver (`127.0.0.55:53`). |
| Link-local | Overlaps `169.254.0.0/16` | Overlaps `fe80::/10` | Non-routable link scope. |
| Multicast | Overlaps `224.0.0.0/4` | Overlaps `ff00::/8` | L3 unicast only (ADR-002). |
| Unspecified / zero | `0.0.0.0/8` | `::/128` | Invalid destination/source. |
| Broadcast / reserved | `255.255.255.255/32`, `240.0.0.0/4` (if restricted; confirm `OD-P4-04-11`) | `::ffff:0:0/96` (IPv4-mapped IPv6) | Non-unicast / ambiguous representation. |

Additional public/private prefix rules (e.g., whether RFC 1918/ULA only or any unicast) are decided by `OD-P4-04-11`: any unicast prefix outside the classes above.

### Conflict handling

| Conflict | Required treatment / open decision |
|---|---|
| Two routers advertise equal prefix `P` | Decided by `OD-P4-04-1` (refuse approving the second until the first is revoked/withdrawn). Both may appear as `advertised`. |
| Two routers have overlapping prefixes (`192.168.0.0/16` vs `192.168.50.0/24`) | Decided by `OD-P4-04-1` (refuse approving the overlapping prefix; `wg.ValidateDeviceSpec` must reject overlapping peer `AllowedIPs`). |
| Approved route overlaps a client's local LAN interface prefix | Decided by `OD-P4-04-2` (skip installing that kernel route on that conflicting client, keep `AllowedIPs` complete, never modify unrelated host routes per ADR-078, and report in `zedhub status`). |
| Approved route overlaps the controller's overlay prefix | Always forbidden (table above). |
| Advertised route overlaps a split-DNS server address | Split DNS still routes packets via OS table; if a split-DNS server sits inside an approved subnet, loss of the route makes that upstream return `SERVFAIL` with no fallback ([DNS architecture](../../docs/ARCHITECTURE/08-DNS.md), ADR-209). |

### Return traffic: SNAT vs no SNAT (`OD-P4-04-3`)

| Approach | How return traffic reaches client | Benefits | Trade-offs |
|---|---|---|---|
| **Without SNAT (pure routing)** | LAN hosts/gateway need a static route for the network's IPv4/IPv6 overlay prefix pointing to the router's LAN IP. | Preserves real overlay source IP on LAN (accurate logs/ACLs); zero NAT table; zero kernel conntrack (matches ADR-204 point 3); simpler IPv6 behavior. | Requires operator configuration on the LAN gateway/hosts. Asymmetric routing if LAN gateway uses another path. |
| **With SNAT (masquerade)** | Router rewrites overlay source IP to its own LAN interface IP before forwarding out to the LAN. Replies return to the router directly. | Zero LAN gateway/host configuration; works on unmanaged LANs. | Hides real overlay source IP from LAN hosts; requires an `inet`/`ip` NAT postrouting chain and **kernel conntrack** (diverges from ADR-204 point 3); complicates multi-client troubleshooting and IPv6 NAT66 semantics. |

DNS interaction: `P4-04` does not change `internal/agent/dns` or `internal/agent/hostdns`. LAN hostnames are not automatically injected into `<base-domain>`. Split DNS (`ADR-209`) handles LAN domains when configured by an admin.

## 19 — Failures, recovery and compatibility

| Failure class | Behavior |
|---|---|
| Controller loss or partition | Continuously running routers and clients keep installed approved routes and `AllowedIPs` until the ADR-045 snapshot lease (`24 h`, `initial value`) or node-key expiry (`not_after - 5 min`). No new approvals or revocations arrive during outage. Restarted agents stay closed until a fresh authenticated snapshot arrives (ADR-057). Revocation convergence remains open under `SG-01`. |
| Relay or direct-path loss | Traffic falls back between authenticated direct UDP and TCP/TLS relay paths with identical `AllowedIPs` and `fwd_filter` rules. Loss of both fails closed; never falls back to plaintext (AB-10). |
| Host interruption / crash recovery | `zedhubd` crash during steady operation leaves the kernel table closed at gate timeout (and service manager should invoke link isolation). On restart, `agent.lock` is acquired first (`ADR-111`), `Installer.Start` (`internal/agent/install/barrier.go`) closes the gate, clears live sets, removes stale owned interface/routes, and waits for a fresh authenticated snapshot before reinstalling approved routes. Crash during a closed barrier leaves the gate closed until restart reconciles. |
| Clock skew | Node-key expiry uses controller-issued UTC `not_after - 5 min` measured monotonically within one process lifetime (ADR-045). Backward clock on restart fails closed. Route approval timestamps are diagnostic/audit only, never lease authority. |
| Mixed versions | Protocol `1.0`–`1.4` agents never receive `1.5` fields and get no route and no route rule (`OD-P4-04-8`). An older controller rejects `1.5` advertisement messages (or negotiates `1.4` in hello, so the `1.5` agent knows subnet routing is unsupported and logs a fixed warning without advertising). Upgrading `zedhubd` past the new nftables table layout rejects a leftover table from a killed older daemon (same as ADR-204). |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Exposure in P4-04 | Preventive control | Detection reference | Planned negative test |
|---|---|---|---|---|
| AB-03 | Peer spoofs overlay or unapproved LAN source IP via broad `AllowedIPs` | Exact `AllowedIPs` (host + approved routes only); `wg.ValidateDeviceSpec` rejects overlaps; `fwd_filter` checks peer source (SC-05, SC-06) | DET-03 | Inject forged overlay and LAN source IPs from client; assert dropped by WireGuard and `fwd_filter` |
| AB-04 | Oversized or malformed `SetAdvertisedRoutesRequest` / `RouteRule` / CIDR strings | Pre-allocation prescan (`<= 16` prefixes, `<= 43 B`, `<= 1,024 B`), strict JSON `agent.json`, fuzzing (SC-08) | DET-02 | Boundary, over-limit, malformed, and fuzz inputs rejected with zero state mutation |
| AB-10 | Downgrade to `1.0`–`1.4` or relay-vs-direct path bypass or plaintext fallback | Old agents get no route and no route rule (`OD-P4-04-8`); identical filter on direct/relay; no plaintext fallback (SC-01, SC-02) | DET-04, DET-05 | Negotiate `1.4` with approved route; verify that only the route parts are missing; compare direct vs relay forwarding |
| AB-11 | Client reaches unpermitted LAN host/port by bypassing its own filter | Receiving router enforces `fwd_filter` on every forwarded packet; default deny; `cidr:` policy validation (SC-05) | DET-03, DET-06 | Send packet past client filter to denied LAN port/host; assert router drops and increments counter |
| AB-12 | Unauthorized peer learns router existence, candidates, or approved LAN prefixes | Minimal reciprocal peer view compiled after ACL check; `addPaths` runs after compilation (SC-05) | DET-06 | Client with no matching rule gets zero router peer, candidate, or route in netmap |
| AB-13 | Expired, disabled, or removed router keeps forwarding traffic | Lifecycle withdrawal on controller; `PeerExpiry` / lease cutoff on clients and router (SC-04) | DET-06 | Expire/disable router during LAN flow; assert route removed and flow drops |
| AB-15 | Admin of network A reads, approves, or revokes routes of network B | `store.Authorized` checks `route:read` / `route:approve` against row's real `network_id` (SC-10, SC-12) | DET-07 | Cross-network GET/approve/revoke matrix for all 4 roles returns `404`/`403` with zero mutation |
| AB-18 | Malicious node advertises broad, overlapping, or forbidden prefix or modifies an approved prefix | Admin approval required; prefix-change resets to `advertised`; forbidden prefixes rejected; `AllowedIPs` exact (SC-06) | DET-06 | Advertise `10.0.0.0/8`, overlay overlap, loopback, link-local, multicast; verify zero forwarding before approval |
| AB-19 | Node advertises `0.0.0.0/0` or `::/0` to capture default traffic via P4-04 | Explicit rejection in `agent.json`, `controlproto`, and controller store (SC-06) | DET-06 | Advertise `0.0.0.0/0` and `::/0`; assert rejected at all three layers |
| AB-20 | Unprivileged local user alters `advertiseRoutes` or probes local socket | Root-owned `0600` `agent.json`; root/operator-group socket check (SC-14) | DET-09 | Unprivileged local access fails closed |
| AB-21 | Secrets or raw request payloads leak in route audit, logs, or errors | Fixed RFC 9457 error categories; allowlisted audit metadata in `audit.go` (SC-11) | DET-08 | Sentinel scan across route API errors, audit events, and agent logs |
| AB-24 | Compromised controller approves rogue route | Residual baseline trust limit; documented explicitly. Network lock (ADR-019 Proposed) is Phase 5 (SC-17) | DET-06, DET-10 | Document limit; no baseline prevention claim |

Note on AB-19 residual trust: even in P4-04, an **approved** subnet router decrypts onward LAN traffic. Operators must treat the router host as a plaintext endpoint for its approved LAN prefixes.

## 21 — Test plan, acceptance and evidence

This was the plan. The [round 95 record](../records/2026-12-28-P4-04-round95-subnet-routes.md) lists the tests that exist and their results.

| Layer | Planned tests | Coverage |
|---|---|---|
| Unit (`controlproto`, `netmapdigest`, `policy`, `config`, `admission`) | Prefix canonicalization and forbidden-prefix table (IPv4/IPv6, `0.0.0.0/0`, `::/0`, overlay overlap, loopback, link-local, multicast, unspecified, 4-in-6); `agent.json` strict parsing; `ValidateRouteFields`; `AuthorizationDigest v3` / `EnvelopeDigest v7` golden vectors; `policy.Check`/`View` with routed `cidr:` and `ip:`; fuzz targets (`FuzzDecodeAdvertisedRoutes`, `FuzzDecodePolicyFilter`). | AB-03, AB-04, AB-10, AB-11, AB-18, AB-19 |
| Repository (`store/sqlite`) | Migration `00018_subnet_routes.sql` up/upgrade test; state-transition matrix (`advertised`, `approved`, `withdrawn`, `revoked`); prefix-change withdrawal + new `advertised` row; equal/overlapping conflict check (`OD-P4-04-1`); `64`-route limit; audit insert/commit fault rollback with DB reopen; `node.state.*` and `removed` interaction; cross-network isolation. | AB-13, AB-15, AB-18, AB-21 |
| Controller HTTP & netmap (`httpapi`, `netmap`) | `TestAB15_RBACRouteMatrix` extended for `/routes`, `/approve`, `/revoke`; `Idempotency-Key` replay; `404` vs `403`; old-agent (`1.0`–`1.4`) delivery without routes (`OD-P4-04-8`) and `policy_revision` bump; `nodesWithoutSubnetRoutes` notice; `addPaths` hides non-visible routers. | AB-10, AB-12, AB-15, AB-18 |
| Linux kernel netns (`agent/filter`, `agent/wg`) | `fwd_filter` packet matrix (IPv4 and IPv6, TCP/UDP/echo, allowed, denied port, denied host, unsolicited LAN initiation, fragments, options, extension headers, full flow sets); `wg.ValidateDeviceSpec` overlap rejection; `reconcileRoutesLocked` removal order; readback verification of tampered forward sets; client-LAN conflict skip (`OD-P4-04-2`). | AB-03, AB-10, AB-11, AB-18 |
| Abuse suite (`test/abuse`) | End-to-end `TestAB18_*` (unapproved prefix), `TestAB19_*` (default routes refused), `TestAB03_*` (source spoofing), `TestAB11_*` (client bypass stopped at router), `TestAB15_*` (cross-network IDOR), `TestAB21_*` (no secrets). | AC-21, AC-28 |
| Cross-platform | Non-Linux stub builds (`scripts/build-all.sh`) verify compile only; Windows/macOS routing parity belongs to `P4-06`/`P4-07`/`P4-10`. | AC-22 (later) |

### Required lab scenario with packet capture (`test/lab/subnet.sh`)

Topology using `zhlab-` network namespaces (ADR-027):
- Controller, relay, Client `C`, Subnet Router `R` (with `ip_forward=1`), and LAN host `L` on an isolated LAN segment (`192.0.2.0/24` and `2001:db8:50::/64`, TEST-NET / documentation ranges, no real addresses) attached only to `R`.

Steps and packet-capture assertions:
1. **Unapproved advertisement:** Configure `R` with `advertiseRoutes: ["192.0.2.0/24", "2001:db8:50::/64"]` and send traffic from `C` to `L`. Assert `C` has no route/`AllowedIPs` for `L`, `R`'s `fwd_filter` drops injected packets, and LAN capture on `L` sees **zero** packets (AB-18).
2. **Forbidden prefix attempts:** Have `R` advertise `0.0.0.0/0`, `::/0`, overlay prefix, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `fe80::/10`, `ff00::/8`. Assert all are rejected and none appear in `GET /routes` (AB-19, AB-18).
3. **Approved without ACL:** Admin approves both prefixes on `R`, with no policy rule matching `L`. Assert `C` sends no authorized flow and router capture shows `fwd_filter` drops packets sent past `C`'s filter (default deny, AB-11).
4. **Approved with ACL (direct and relay):** Publish policy allowing `C -> 192.0.2.10` and `C -> 2001:db8:50::10` on TCP `8080`, UDP `5353`, and `echo`. Run over **both** direct UDP and relay paths:
   - Assert allowed TCP/UDP/echo succeed and return traffic arrives at `C` (verifying `OD-P4-04-3` mode).
   - Assert denied port (e.g., TCP `8081`) and denied LAN host (`192.0.2.20`) sent past `C`'s filter are dropped at `R`'s `fwd_filter`, with zero packets captured on `L`.
   - Assert unsolicited initiation from `L -> C` is dropped at `R` (or follows `OD-P4-04-7`).
   - Assert relay-side capture contains ciphertext only, with no plaintext `L` address or payload (AB-09, AB-10).
5. **Source spoofing:** From `C`, inject packets with forged overlay and LAN source IPs. Assert zero forged packets reach `L` (AB-03).
6. **Conflict:** Have a second node `R2` advertise the same and overlapping prefix. Assert approval fails with `409` (`OD-P4-04-1`) and traffic still uses `R` only.
7. **Prefix change:** Change `R`'s `advertiseRoutes` to `192.0.2.0/25`. Assert `192.0.2.0/24` transitions to `withdrawn`, traffic stops, and `192.0.2.0/25` sits in `advertised` until re-approved (`OD-P4-04-5`).
8. **Revocation and removal order:** Re-approve, start an active TCP stream, then revoke the route. Assert `C`'s `AllowedIPs`, `R`'s `fwd_filter`, and `C`'s kernel route are all removed and the stream stops on the next packet. Capture on `L` confirms zero further packets.
9. **Crash recovery:** Kill `zedhubd` with `SIGKILL` on `R` and `C`, restart without controller, confirm gate stays closed and zero forwarded packets cross `R`; restore controller, confirm fresh snapshot restores only approved routes (ADR-057).
10. **Host hygiene:** Assert root namespace links, routes, `ip_forward`, and nftables ruleset are untouched after lab teardown.

## 22 — Delivery, operations, documentation and open decisions

| Area | Plan |
|---|---|
| Phase work | Card `P4-04` depends on Phase 3 exit (ADR-212). `P4-05` (exit nodes) depends on `P4-04`. `P4-03` (console routing screens) depends on `P4-04`/`P4-05`. `P4-06`/`P4-07` carry routing parity tests. |
| Deployment / release | Controller migration `00018_subnet_routes.sql` runs automatically at `serve` start (ADR-080). Operator enables `ip_forward` on subnet-router hosts (`OD-P4-04-4`). No new network ports or certificates. |
| Operation | Fixed `event=route` logs (node ID, family, state, reason — no secrets or packet contents). `zedhub status` shows configured routes, `ipForwarding`, and local LAN conflicts. Audit events stay 365 days (Q-10, ADR-210). Backup/restore (`P5-03`) will include `subnet_routes`. |
| Documentation | After implementation, update `docs/PROTOCOL/00`, `01`, `docs/API/01`, `docs/DATABASE/00`, `docs/ARCHITECTURE/04`, `07`, `docs/AUTHORIZATION/02`, `TASKS/PROGRESS.md`, `TASKS/PHASE-4-CONSOLE-ROUTING-PLATFORMS.md`, and add a `MEMORY/records/` record. Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect (Hard rule 15). |
| Completion record | Record exact commit, lab VM run ID, packet-capture summaries, `make check`, `make test`, `make test-abuse`, and `test/lab/subnet.sh` results in `MEMORY/records/` after implementation (ADR-025). |

### Decisions

ADR-214 accepts the recommendation of every row except `OD-P4-04-8`, where it takes option (a) together with the notice and the revision change of option (b).

| ID | Question (`PG-16`) | Options | Recommendation | Reason | Needed by |
|---|---|---|---|---|---|
| `OD-P4-04-1` | Two routers advertise equal or overlapping prefixes | (a) Refuse approving equal or overlapping prefix on a second router (`409`); (b) Allow equal prefixes with active/standby priority, refuse non-equal overlap; (c) Allow all with LPM, refuse equal only; (d) Client picks | **(a)** | `wg.ValidateDeviceSpec` and `wgctrl` forbid overlapping peer `AllowedIPs` on one interface. Avoids hidden failover state in the first release. | Before `P4-04` store/netmap code |
| `OD-P4-04-2` | Approved route equals or overlaps a client's local LAN interface prefix | (a) Skip installing that route and its `AllowedIPs` entry on that client, keep local LAN untouched, report in `status`; (b) Override local LAN with more specific route; (c) Warn only and install into `RT_TABLE_MAIN` | **(a)** | Prevents blackholing the client's local LAN or cutting off controller/relay reachability; matches ADR-078/155 (never alter unrelated host routes). | Before `P4-04` agent code |
| `OD-P4-04-3` | Return traffic from LAN hosts: SNAT or pure routing | (a) SNAT/masquerade on router by default; (b) Pure routing (no SNAT, LAN gateway needs static return route); (c) Configurable per-router flag, default SNAT; (d) Configurable flag, default no SNAT | **(b)** (with opt-in SNAT deferred to a separate ADR defining its NAT/conntrack boundary) | Preserves real overlay source IPs for LAN logs/ACLs and avoids introducing kernel conntrack and a NAT table inside `zedhub_filter` (ADR-204 point 3). | Before `P4-04` filter/lab code |
| `OD-P4-04-4` | Who turns on `ip_forward` on a subnet router | (a) Operator enables it; agent reads and reports `forwardingDisabled` without modifying sysctls; (b) Agent enables on approval and restores on stop | **(a)** | Matches `docs/ARCHITECTURE/04` ("do not modify host sysctls"). Enabling IPv6 forwarding changes `accept_ra` behavior on unrelated host interfaces. | Before `P4-04` agent code |
| `OD-P4-04-5` | What a prefix change does to an existing approval | (a) Approval binds strictly to `(node_id, canonical_prefix)`; any change withdraws old prefix and creates `advertised` for new prefix; (b) Allow narrowing without re-approval; (c) Edit approved row in place | **(a)** | Simplest auditable rule: nothing unapproved ever takes effect, including changed boundaries (AB-18). | Before `P4-04` store code |
| `OD-P4-04-6` | How ACL policy selects routed destinations, and legacy `echo_grants` mode | (a) Extend `cidr:`/`ip:` in policy v1 to cover approved routed prefixes; forbid subnet routes in `echo_grants` mode; (b) Add new `route:` selector; (c) Match router's `node:` ID for all its routes | **(a)** | Option (c) would widen access whenever a new route is approved (violates default deny). Option (a) keeps rules explicit and least-privilege. | Before `P4-04` policy code |
| `OD-P4-04-7` | Transit initiation direction and ICMP Packet Too Big errors | (a) `overlay -> LAN` only (+ replies by flow state); (b) Bidirectional when policy allows both; (c) Allow matched ICMPv4 `3/4` and ICMPv6 `2/0` for active forwarded flows (amends ADR-204 point 7) | **(a) + (c)** (keep `LAN -> overlay` initiation for explicit later opt-in) | Tunnel MTU is `1280` (ADR-092) while LAN MTU is usually `1500`; dropping Packet Too Big breaks TCP PMTU discovery. Limiting initiation avoids accidental LAN-to-overlay exposure. | Before `P4-04` filter code |
| `OD-P4-04-8` | Effect on old agents (`1.0` to `1.4`) when routed rules exist | (a) Omit routes/routed rules and route-only peers, keep overlay-only rules; (b) Fail closed with empty view + `nodesWithoutSubnetRoutes` notice (like ADR-202/211) + ADR-203 revision bump; (c) Block approval while old agents exist | **(b)** | Directly follows ADR-202 ("empty view, never partial rules") and ADR-211 (non-blocking notice). | Before `P4-04` hub/store code |
| `OD-P4-04-9` | Numeric route bounds (`initial values`) | Choose caps for advertised/node, approved/network, `allowed_ips`/peer, forward rules/direction | `16` adv/node, `64` approved/net, `18` `allowed_ips`/peer, `256` fwd rules/dir, `1,024 B` adv msg | Required by Hard rule 9 and SG-03 before parser/set allocation. | Before `P4-04` proto/filter code |
| `OD-P4-04-10` | Lifecycle of approvals on `disabled`, `expired`, `removed`, `withdrawn` | (a) `disabled`/`expired` keep row `approved` (ineffective until active again); `removed` sets `withdrawn`; agent `withdrawn` requires re-approval if re-advertised; (b) `withdrawn` stays dormant and auto-reactivates; (c) `disabled`/`expired` revoke approval | **(a)** | Matches ADR-205/206/208 (`disabled`/`expired` are temporary; `removed` is terminal). Requiring re-approval after withdrawal prevents silent reactivation (AB-18). | Before `P4-04` store code |
| `OD-P4-04-11` | Allowed unicast prefixes: RFC 1918/ULA only vs any non-forbidden unicast | (a) Any canonical unicast prefix except section 18 forbidden classes (default, overlay, loopback, link-local, multicast, unspecified, 4-in-6, broadcast); (b) RFC 1918 and `fc00::/7` only | **(a)** | Operators route public/PI internal ranges and cloud VPCs too; admin approval and ACL already gate every prefix. | Before `P4-04` validation code |
| `OD-P4-04-12` | Route identifier and reject-vs-revoke API semantics | (a) UUID `route_id` in path, `POST .../approve` & `.../revoke` with `Idempotency-Key` (`revoke` also rejects `advertised`); (b) Address by `(nodeId, prefix)` in body; (c) Add separate `POST .../reject` | **(a)** | Prefixes contain `/`, breaking URL segments. Matches `docs/API/01-MANAGEMENT-API.md` and `authroutes.go` conventions. | Before `P4-04` API code |
| `OD-P4-04-13` | Removal order inside barrier vs lockless teardown | (a) Five-step deny barrier: close gate → replace filter sets → narrow `AllowedIPs` → delete kernel route → verify → reopen gate; (b) Remove kernel route → `AllowedIPs` → filter without closing gate | **(a)** | Prevents any transient window where a wider filter or route stays active across non-atomic kernel subsystems (ADR-055). | Before `P4-04` agent code |
| `OD-P4-04-14` | Digest versions and whether unapproved advertisements bump `policy_revision` or write audit events | (a) Auth `v3` / Env `v7` only when route fields present; unapproved advertisements do NOT bump `policy_revision` or enter netmaps (audit optional); (b) Bump `policy_revision` on every advertisement | **(a)** | Unapproved advertisements change no peer's view or authorization; avoiding churn preserves stable digests and prevents needless `412` on concurrent policy edits. | Before `P4-04` proto/store code |
| `OD-P4-04-15` | Advertisement wire model and disconnect persistence | (a) Full declarative `SetAdvertisedRoutesRequest` replacing the node's list; stream disconnect keeps stored rows; (b) Incremental add/remove RPC messages; (c) Auto-withdraw on disconnect | **(a)** | Matches `PublishCandidatesRequest` (`control.proto`). Preserves approved routes across controller restarts and brief reconnects. | Before `P4-04` proto/hub code |
| `OD-P4-04-16` | Kernel routing table (`RT_TABLE_MAIN` vs dedicated table) and `listRoutes` scope | (a) Keep `RT_TABLE_MAIN` + `zedhubRouteProtocol = 99` (check `rtm.Protocol == 99` or keep strict exact match); (b) Dedicated policy-routing table + `ip rule` | **(a)** for P4-04 | Sufficient for non-overlapping subnet routes (`OD-P4-04-2`). Dedicated policy table will be required in `P4-05` for default exit routes. | Before `P4-04` agent code |

### Contradictions found between documents and code

| Area | Document says | Code currently does |
|---|---|---|
| Policy `CIDR` selectors | `docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md` describes policy compilation over "assigned addresses + approved routes". | `internal/controller/policy/evaluate.go` (`resolver.selector`, `case KindCIDR`) rejects any CIDR outside the network's overlay `IPv4Prefix`/`IPv6Prefix`, and matches only overlay node addresses. |
| IPv6 `Next Header` in `pre_frag`/`out_frag` | `docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md` (table note) still says P1 IPv6 requires Next Header ICMPv6 (`58`) and rejects all other headers. | `internal/agent/filter/plan.go` (`RenderCreateClosedTable`) and `canonical.go` allow `{ tcp, udp, ipv6-icmp }` (updated for ADR-204). |
| `node` API fields | `docs/API/01-MANAGEMENT-API.md` lists `last seen, advertised routes` on `GET /networks/{net}/nodes/{node}` (noting they follow). | `internal/controller/httpapi/networkroutes.go` (`nodeView`, `viewNode`) omits both fields. |
| `dns/settings` PUT permission | `docs/API/01-MANAGEMENT-API.md` and `docs/AUTHORIZATION/01-ADMIN-RBAC.md` say `GET` and `PUT /dns/settings` are `owner` only. | `internal/controller/httpapi/authroutes.go` registers `GET` with `store.PermSystemRead` and `PUT` with `store.PermNetworkUpdate` (`NetworkID: nil`). Both enforce owner-only in `authz.go`, because `anyNetwork` is false for `PermNetworkUpdate`, but the permission constant names differ. |
| `zh.internal` vs `zedhub.internal` | `FR-34` (`docs/PLAN/02`), `C-19`, and `AC-17` (`docs/PLAN/06`) still say `zh.internal` (design intent, Hard rule 15). | `00016_dns.sql`, `dnsconf`, and ADR-209 use `zedhub.internal`. |
| `netlink_linux.go` `listRoutes` scope | `docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md` describes agent-owned routes marked by the agent (`zedhubRouteProtocol = 99`). | `internal/agent/wg/netlink_linux.go` (`listRoutes`) returns *every* non-kernel-address `RT_TABLE_MAIN` unicast route on `ifindex` regardless of `rtm.Protocol` (so foreign routes on `zedhub0` fail `Verify` and get deleted on `reconcileRoutesLocked`/`isolateLinkLocked`). |
| `P3-06` draft vs `control.proto` | `MEMORY/specs/P3-06-policy-compilation-and-peer-view.md` section 9.1 body lists `PolicyFilter` field `1: bool has_policy`. | `proto/zedhub/control/v1/control.proto` defines `1: inbound_rules`, `2: outbound_rules` (no `has_policy` field, matching the P3-06 top differences note and ADR-202). |
| `route:read` / `route:approve` | `docs/API/01-MANAGEMENT-API.md` lists `/networks/{net}/routes`, `approve`, and `revoke` as P4 routes. | `internal/controller/store/authz.go` already defines `PermRouteRead` and `PermRouteApprove`, while `internal/controller/httpapi/authroutes.go` registers none of those paths. |
| `ReadNetworkSnapshotForNode` untimed read | `docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md` and `docs/PROTOCOL/01-NETMAP.md` require expired nodes to be excluded from policy evaluation. | `internal/controller/netmap/hub.go` calls untimed `ReadNetworkSnapshotForNode` (`nowUnix == nil`), so `policyFactsTx` in `repo_policy.go` includes active rows whose key expired before the expiry sweep ran (`hub.go` filters them from sent peers afterwards). |
| `AB-11` / `AB-15` phase labels | `docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md` labels `AB-11` and `AB-15` as Phase `P3`. | `TASKS/PHASE-4-CONSOLE-ROUTING-PLATFORMS.md` (`P4-04`) also requires `AB-11` and `AB-15` evidence for approved routes (expected regression/extension for P4). |
| `overlap` warning scope | `ADR-078` asks for a warning when the overlay prefix overlaps a local host route. | Narrowed by `ADR-155` in P1 to interface prefixes only; static/gateway routes are not checked. |
