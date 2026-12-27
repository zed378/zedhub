# P3-06 — Per-Node Policy Compilation and Peer View

**Status:** Implemented in round 85 (2026-12-27) with the differences below. ADR-202 closes `OD-P3-06-1` to `OD-P3-06-6` with the recommendations. Agents do not offer protocol 1.2 and no TCP or UDP rule can be published before P3-07.

**Differences to the text below:**

- `PolicyFilter` has no field `has_policy`. The presence of the message says it. Its fields are `1: inbound_rules` and `2: outbound_rules`.
- There is no mode `empty`. A network either follows its echo grants or a published policy (ADR-201), and a policy without rules allows nothing.
- There is no cache of compiled networks and no separate package `policycompile`. The compiler is `(*policy.Policy).View` in `internal/controller/policy`. The store applies it in the read transaction of each netmap, so no copy can become stale. One read of the largest tested policy takes about 3 ms, measured once on the laptop.
- The relay check compiles the views of both nodes and needs no list of pairs. A token needs each node in the view of the other one.
- The controller raises the policy revision when a node changes between 1.2 and an older version (ADR-203). This draft missed that agents refuse other content under a known revision.
- A delta above 256 KiB closes the stream, and the agent reconnects for a snapshot. Only filters near all limits reach that size.
- A view that grows beyond the limits after the publication, because nodes joined, is sent empty. The hub does not refuse it, because the agent would then keep its older and wider view.
- No metrics were added.
- Tests have other names than in section 21. The [coverage map](../records/P3-ab-coverage.md) lists them.

Phase 2 exit is accepted (ADR-194). This document specifies card [P3-06](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-06--per-node-compilation-and-peer-visibility): how the controller compiles an accepted network ACL policy into a minimal reciprocal peer view and typed per-node inbound (and optional outbound) filter rules, delivers them safely over versioned netmap streams, and fails closed on older agents or above size bounds.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P3-06 — Per-node compilation and peer visibility](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-06--per-node-compilation-and-peer-visibility). Phase 3: `controller`, `protocol`. Depends on [P3-05](P3-05-acl-policy-language.md). |
| Preceding gate | Phase 2 exit accepted on 2026-12-27 (ADR-194). P3-05 specification drafted on 2026-12-27 (not yet implemented). |
| Baseline and authoring date | Baseline 2026-12-02. Drafted 2026-12-27 using the [feature specification template](../../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md). |
| Decision status | Accepted: ADR-004, ADR-010, ADR-013, ADR-024, ADR-026, ADR-029, ADR-030, ADR-031, ADR-034, ADR-042, ADR-043, ADR-045, ADR-046, ADR-048, ADR-051, ADR-055, ADR-056, ADR-057, ADR-058, ADR-062, ADR-067, ADR-068, ADR-070, ADR-083, ADR-086, ADR-088, ADR-089, ADR-090, ADR-091, ADR-114, ADR-123, ADR-124, ADR-125, ADR-126, ADR-131, ADR-139, ADR-142, ADR-154, ADR-161, ADR-164, ADR-166, ADR-167, ADR-168, ADR-171, ADR-174, ADR-180, ADR-190, ADR-194, ADR-197, ADR-198. Proposed (not accepted): ADR-019 (network lock). Open owner decisions: section 22.2 (`OD-P3-06-1` to `OD-P3-06-6`). |
| Traceability | Functional: [FR-01, FR-05, FR-08, FR-10, FR-12, FR-13, FR-22, FR-29, FR-30, FR-31, FR-32](../../docs/PLAN/02-REQUIREMENTS.md). Non-functional targets: ADR-126 (`≤ 5 s` fan-out, `≤ 256 MiB` controller RSS). Acceptance: [AC-15, AC-16, AC-18, AC-28](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md). Abuse cases: [AB-03, AB-04, AB-05, AB-10, AB-11, AB-12, AB-13, AB-15, AB-21](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md). Open gaps: `SG-01`, `SG-13`, `SG-14`, `SG-16`, `PG-03`, `PG-08`, `PG-09`. |
| Review roles | Controller/netmap maintainer, protocol/protobuf maintainer, agent/filter maintainer, security reviewer, lab operator. No named assignees. |

## 02 — Problem and intended outcome

Today the controller compiles netmaps from pairwise `echo_grants` rows only:

- [repo_grants_netmap.go](../../internal/controller/store/sqlite/repo_grants_netmap.go) joins `echo_grants` in both directions per recipient inside `readNetworkSnapshotForNode`.
- [hub.go](../../internal/controller/netmap/hub.go) calls `ReadNetworkSnapshotForNode` once per subscriber during `dispatchEvents`, compiles `PeerView.may_initiate_echo` and `InboundEchoGrant` entries in `compileSnapshotViewForVersion`, and computes `NetmapDelta` via `compileDelta`.
- [admission.go](../../internal/agent/admission/admission.go) and [filter.go](../../internal/agent/filter/filter.go) accept only `InboundEchoGrant` plus `may_initiate_echo` and drop all non-echo IPv4 and IPv6 packets.
- [repo_relays.go](../../internal/controller/store/sqlite/repo_relays.go) checks `echo_grants` directly inside `LookupRelayTokenEligibility`.

P3-05 defines a version 1 JSON ACL language with `node:`, `user:`, `group:`, `tag:`, `ip:`, and `cidr:` selectors and `tcp`, `udp`, and `echo` rules (ADR-197). The current compiler cannot evaluate those selectors, cannot compile L4 protocol/port rules, cannot encode them on the wire without breaking `1.0`/`1.1` agents, and re-reads SQLite once per subscriber per poll batch.

Intended outcome after P3-06 ships:

1. One pure, deterministic compiler function evaluates a network's resolved policy snapshot once per change, not once per node pair or subscriber.
2. Each node receives only authorized peers (minimal reciprocal disclosure, ADR-029) and typed inbound (and, if `OD-P3-06-2` picks `(b)`, outbound) rules matching exact assigned addresses, families, protocols, and destination port intervals.
3. Unmatched traffic stays default deny. Directional grants never create reverse initiation permission.
4. Protocol `1.2` carries typed ACL rules additively in `zedhub.control.v1` with `buf breaking` passing. Protocol `1.0` and `1.1` agents stay supported for echo-only dual-stack views and fail closed when a policy requires more than they can enforce.
5. `LookupRelayTokenEligibility` and the netmap hub consult the same compiled pair-visibility result for a network, never unioning legacy `echo_grants` with an active policy.
6. All size limits are enforced before transmission; no view is truncated or widened.

P3-06 belongs in Phase 3 between [P3-05](P3-05-acl-policy-language.md) (policy grammar and assertions) and P3-07 (receiving-agent L4 packet filter). Application traffic cannot be activated until P3-07 also ships (ADR-029).

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| Included | Pure compiler input/output types and algorithm; selector-to-peer and selector-to-rule evaluation; directional permission and minimal reciprocal disclosure; protocol `1.2` wire contract for compiled rules; `1.0`/`1.1` fail-closed downgrade handling; size limits and overflow behavior; change-to-delta matrix and narrowing-before-widening ordering; compile-once-per-change network cache; determinism and digest rules (`OD-P3-06-3`); compiler-side handling of `legacy` / `empty` / `active` modes during echo-grant conversion; shared pair-visibility check for relay token eligibility; unit, protocol, abuse, and benchmark test plan. |
| Excluded | Policy JSON parsing, schema validation, REST endpoints, and history storage ([P3-05](P3-05-acl-policy-language.md)); receiving-agent nftables L4 enforcement and TCP/UDP return-state tracking (P3-07, `SG-13`); node ownership assignment, approval workflow, key rotation, and tag assignment (P3-08, `SG-15`); internal DNS and split DNS (P3-09); audit query API (P3-10); console UI (Phase 4); subnet routers and exit nodes (Phase 4); UDP relay forwarding (PG-50, ADR-168); network lock (ADR-019 Proposed, Phase 5). |
| Product boundaries | L3 overlay only; one network per node (ADR-010, Q-06); no L2 bridging, mobile apps, Kubernetes operators, SaaS dependencies, or copied VPN code ([product scope](../../docs/PLAN/01-PRODUCT-SCOPE.md), ADR-020). |
| Prerequisites | [P3-05](P3-05-acl-policy-language.md) supplies validated version 1 policy documents and `policy_heads` / `policy_revisions`. P3-08 supplies authoritative node owner bindings and tag assignments; until P3-08 supplies them, `user:`, `group:`, and `tag:` selectors match no nodes (empty set, not an error on existing active policies; rejected on submission per P3-05 §15.1). |

## 04 — Actors, ownership and permissions

| Actor | Role in compilation and delivery | Authorized access | Denied access |
|---|---|---|---|
| Controller compiler & hub | Policy decision point (ADR-003, ADR-013) | Reads committed network snapshot, active policy, membership, allocations, and keys. Compiles per-node views and caches them in memory. | Never holds node private keys or plaintext user packets. Never compiles from uncommitted request memory. |
| P3-05 validator / publisher | Caller of pure candidate check | Calls the pure compiler on a read-tx snapshot to check assertions and representability before committing. | Cannot publish directly to subscribers; hub reads committed state only. |
| Authenticated active node (`zedhubd`) | Policy enforcement point (ADR-013) | Receives only its own `SelfNode`, authorized `PeerView`s, and its own inbound (and outbound if `OD-P3-06-2` picks `(b)`) rules on its bound `Connect` stream (ADR-067). | Cannot request another node's view, select another network, or widen its own `AllowedIPs` or rules. |
| Relay token service (`LookupRelayTokenEligibility`) | Checks pair visibility before signing a token (ADR-164) | Queries whether `(source, dest)` is mutually visible under the current committed policy mode and both nodes are active past the 5 min expiry margin. | Never infers packet initiation permission from relay eligibility. Never unions `echo_grants` with `active` policy. |
| Non-active node (`pending`, `expired`, `disabled`, `removed`) | Excluded principal (ADR-068) | None. | Never appears in any recipient's peer view or rule set; active stream is revoked on state change. |
| Unauthenticated / foreign-network caller | Untrusted | None. | Receives zero peer metadata, rule metadata, or error details distinguishing missing vs. foreign IDs (AB-12, AB-15). |
| Administrators (`owner`, `network-admin`, `network-auditor`, `member`) | Governed by [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) (ADR-026, ADR-198) | Policy mutation/read permissions stay in P3-05. | No admin role bypasses default deny or receiving-agent packet enforcement. |

## 05 — User flows and state transitions

| Prior state | Event | Actor / source | Compiler action | Resulting view / state | Observable output |
|---|---|---|---|---|---|
| Network in `legacy` mode | Node subscribes or grant changes | Authenticated node / `admin grant` | Compile from `echo_grants` rows only (`policy_heads.mode = 'legacy'`). | Same minimal reciprocal view and `InboundEchoGrant` as P1/P2 on `1.0`, `1.1`, and `1.2`. | Existing echo tests pass unchanged. |
| Network in `empty` mode | Node subscribes | Authenticated node | Compile empty deny-all policy (`allow = []`). | `peers = []`, no inbound grants, no rules. | Zero peer disclosure; default deny. |
| Network in `legacy` mode | Admin publishes exact echo preview | P3-05 conditional PUT (`origin = 'echoImport'`) | Validate equivalence between legacy grants and compiled policy; switch `policy_heads.mode` to `active` at higher `policy_revision`. | Hub compiles from `policy_revisions` only; `echo_grants` rows become inert. | One `policy.updated` outbox event; `1.0`/`1.1` agents keep working with deterministic grant IDs (`OD-P3-06-4`). |
| Network in `active` mode | Policy replaced (same or higher rule set) | P3-05 PUT | Recompile entire network once at new `policy_revision`; diff each subscriber against its `lastView`. | Subscribers with changed views receive one delta (`replace_all = true`) or snapshot on overflow; unchanged subscribers get no delta (ADR-154). | New `policy_revision` on changed views; unchanged views advance floor only. |
| Network in `active` mode, pure dual-stack echo | Admin publishes TCP, UDP, or single-family echo rule | P3-05 PUT | Check agent capability per subscriber: `1.2` gets typed rules; `1.0`/`1.1` cannot enforce. | `1.2` gets full typed rule set; `1.0`/`1.1` receives fail-closed response per `OD-P3-06-1`. | No silent downgrade or partial rule drop. |
| Network in `active` mode | Node disabled, removed, or key expires | P3-08 / admin / clock | Recompile network once; revoke target's own stream immediately; emit delta removing target from all surviving peers and flushing its rules. | Target absent from all peer views and rules; `LookupRelayTokenEligibility` returns `store.ErrNotFound`. | Target disconnected; peers stop seeing target. |
| Network in `active` mode | Candidate view exceeds per-node limit (`> 49` peers, `> MaxInboundRulesPerView`, or `> 256 KiB` delta / `> 1 MiB` snapshot) | P3-05 candidate check or runtime change | P3-05 check rejects publication before commit. At runtime, snapshot-eligible delta overflow closes stream for snapshot; snapshot/peer/rule cap overflow fails closed without sending a partial view. | Zero truncated or widened views ever sent. | Bounded error category logged; `zedhub_*` counter incremented (ADR-124). |
| Any mode | Agent reconnects or hub restarts | Authenticated node / controller restart | New `history_epoch` (ADR-114), full snapshot from committed DB state, `seq = 1`, `base_seq = 0`. | Fresh validated view with lease capped at `24 h` and `not_after - 5 min` (ADR-045). | No replay of prior stream's deltas. |

## 06 — Functional requirements

All `Test*` names in sections 06 and 21 are **planned** unless marked existing.

| Requirement | P3-06 obligation | Observable result | Planned test |
|---|---|---|---|
| FR-01, FR-10 | Evaluate one network per compile call; reject any cross-network node, key, owner, tag, or allocation input. | Zero cross-network peer or rule leakage. | `TestAB15_CompilerNetworkIsolation` |
| FR-05 | Include only `active` nodes with unexpired keys (`expires_at > nowUnix`) and valid dual-stack allocations. | `pending`, `expired`, `disabled`, and `removed` nodes never appear as self, peer, or rule endpoint. | `TestAB13_CompilerExcludesInactiveAndExpired` |
| FR-08, FR-29 | Expose a pure `CompileNetwork` function shared by P3-05 candidate validation/assertion checks and the netmap hub. | Dry-run assertions and published compiled views agree on identical inputs. | `TestCompilerAssertionParity` |
| FR-12, FR-13 | Copy only public keys into views; set `PeerView.allowed_ips` strictly to assigned `/32` and `/128` host addresses. Never copy CIDR selectors into `allowed_ips`. | No private key bytes; `allowed_ips` has at most 2 exact host prefixes. | `TestAB03_CompilerNarrowAllowedIPsOnly` |
| FR-22 | Fail closed on unsupported agent version, overflow, missing policy head, corrupt stored policy, or internal invariant failure. | No plaintext, partial, or downgraded rule set is ever emitted. | `TestAB10_CompilerFailClosedOn10And11`, `TestCompilerLimitOverflowNoPartialView` |
| FR-30, FR-31 | Default deny; evaluate explicit directed allows with exact family, protocol, and destination port intervals; disclose only peers with at least one directed permission in either direction. | Unmatched traffic and unrelated peers are absent from every compiled view. | `TestAB11_CompilerSelectorAndProtocolMatrix`, `TestAB12_CompilerMinimalReciprocalView` |
| FR-32 | Deliver revision-bound, canonical, self-contained filter state so P3-07 can enforce every rule without parsing policy JSON on the agent. | Complete typed rule set bound to `policy_revision` and `AuthorizationDigest`. | `TestCompilerRuleCanonicalizationAndDigest` |

### 6.1 Pure compiler function and types

Proposed package: `internal/controller/policycompile` (pure Go, zero database, network, clock, or randomness imports). Same input struct always produces byte-for-byte identical output.

**Input types (illustrative contract shapes, not product code):**

| Type | Fields | Invariants |
|---|---|---|
| `NetworkPolicyMode` | `ModeLegacy`, `ModeEmpty`, `ModeActive` | Maps directly to `policy_heads.mode` (P3-05 §16.1). Any other value returns `ErrInvalidInput`. |
| `CompileInput` | `NetworkID store.ID`; `IPv4Prefix netip.Prefix`; `IPv6ULAPrefix netip.Prefix`; `PolicyRevision uint64`; `Mode NetworkPolicyMode`; `NowUnix int64`; `Document *policy.Document` (non-nil iff `ModeActive`); `LegacyGrants []store.EchoGrant` (read iff `ModeLegacy`); `Nodes []EligibleNodeFact`; `GroupMembers map[string][]store.ID` (resolved from `Document.Groups` + network-bound enabled users, or derived inside compiler from `Users`); `Users []UserBindingFact`; `TagBindings map[store.ID][]store.ID` (tagID → nodeIDs); `RelayMap *store.RelayMapView` (optional, read-only pass-through for `1.1+`) | Caller supplies one consistent read snapshot. Compiler rejects duplicate node IDs, cross-network nodes, zero UUIDs, duplicate IPv4/IPv6 addresses, duplicate `node_pubkey` or `disco_pubkey`, or `PolicyRevision == 0` when publishing (dry-run candidate check may pass `0`). |
| `EligibleNodeFact` | `NodeID store.ID`; `NetworkID store.ID`; `OwnerUserID *store.ID` (nil until P3-08 or unowned node); `State store.NodeState`; `NodePubKey [32]byte`; `DiscoPubKey *[32]byte`; `IPv4 [4]byte`; `IPv6 [16]byte`; `KeyExpiresAt int64`; `Endpoint string` | Compiler filters to `State == store.NodeStateActive && KeyExpiresAt > NowUnix` before building selector indices. Rejects cross-network `NetworkID != input.NetworkID`. |
| `UserBindingFact` | `UserID store.ID`; `Enabled bool`; `BoundToNetwork bool` | Only `Enabled && BoundToNetwork` users match `user:` or `group:` selectors. |

**Output types:**

| Type | Fields | Guarantees |
|---|---|---|
| `CompiledNetwork` | `NetworkID store.ID`; `PolicyRevision uint64`; `Mode NetworkPolicyMode`; `Nodes map[store.ID]*CompiledNodeView` (every eligible node, including isolated nodes with 0 peers); `EligiblePairs map[NodePair]struct{}` (undirected/ordered mutually visible pairs for `LookupRelayTokenEligibility`); `Warnings []CompileWarning` (targetless selectors and unused bindings, bounded counts/indexes only, no names); `RepresentableV10 bool` (`true` iff every node's view fits `1.0`/`1.1` without loss) | Immutable once returned. Sorted slices everywhere. Never holds private keys or raw JSON. |
| `CompiledNodeView` | `Self store.NodeRecord` (public fields only); `Peers []CompiledPeer` (sorted ascending by `NodeID`); `InboundEcho []CompiledEchoGrant` (sorted by `(SourceNodeID, GrantID)`, populated only when representable in `1.0`/`1.1` echo model); `InboundRules []CompiledRule` (sorted canonically, complete L4+echo rule set for `1.2+`); `OutboundRules []CompiledRule` (if `OD-P3-06-2` picks `(b)`, sorted canonically); `HasNonEchoOrSingleFamily bool` | `Peers` contains a peer `P` iff at least one directed rule permits `Self -> P` or `P -> Self` in IPv4 or IPv6. `AllowedIPs` equals exact `[IPv4/32, IPv6/128]`. |
| `CompiledPeer` | `NodeID store.ID`; `NodePubKey [32]byte`; `DiscoPubKey *[32]byte`; `IPv4 [4]byte`; `IPv6 [16]byte`; `Endpoint string`; `LifecycleState store.NodeState` (always `active`); `KeyExpiresAt int64`; `MayInitiateEcho bool` (`true` iff **both** IPv4 and IPv6 echo initiation `Self -> Peer` are allowed) | No `HomeRelay` or `Candidates` here; those live in hub memory (ADR-180) and are overlaid by `addPaths` after compilation. |
| `CompiledRule` | `PeerNodeID store.ID`; `Family AddressFamily` (`IPv4=1`, `IPv6=2`); `Protocol RuleProtocol` (`Echo=1`, `TCP=2`, `UDP=3`); `Ports []PortRange` (empty for `Echo`; sorted, disjoint, coalesced `[From, To]` with `1 <= From <= To <= 65535` for `TCP`/`UDP`) | One merged entry per `(PeerNodeID, Family, Protocol)`. Source/destination IP is derived directly from the peer's and self's exact assigned address for `Family`. |

**Assertion check entry point (for P3-05):**

`EvaluateAssertion(compiled *CompiledNetwork, assertion AssertionInput) AssertionResult` checks every matching same-family ordered distinct `(srcNode, dstNode, family)` pair against `compiled.Nodes[dstNode].InboundRules` (never against raw rules independently). Every pair must match `expect`; an empty pair set fails with `emptyMatch` (P3-05 §15.2, ADR-197 point 7).

### 6.2 How selectors become peers and inbound rules for one node

Step-by-step evaluation for `CompileNetwork(input)`:

1. **Eligibility filter:** Keep only nodes where `NetworkID == input.NetworkID`, `State == active`, and `KeyExpiresAt > input.NowUnix`. Build indices over these eligible nodes only:
   - `byNodeID[nodeID] -> node`
   - `byUserID[userID] -> []node` (only where `UserBindingFact` has `Enabled && BoundToNetwork` and `node.OwnerUserID == &userID`)
   - `byTagID[tagID] -> []node` (intersected with eligible nodes; unknown tags map to empty slice)
   - `byIPv4[addr] -> node` and `byIPv6[addr] -> node`
   - `groupUsers[groupName] -> set[userID]` (from `Document.Groups`, intersected with enabled network-bound users)
2. **Mode dispatch:**
   - `ModeEmpty`: return empty `Peers`, `InboundEcho`, `InboundRules`, `OutboundRules`, `EligiblePairs` for every eligible node. `RepresentableV10 = true`.
   - `ModeLegacy`: for each row `(src, dst)` in `LegacyGrants` where both `src` and `dst` are eligible and `src != dst`, add dual-stack `Echo` initiation `(src -> dst, IPv4)` and `(src -> dst, IPv6)` preserving the stored `grant_id`.
   - `ModeActive`: iterate `Document.Allow`. For each rule, resolve `sources` and `destinations` into sets of `AddressTarget{NodeID, Family, Addr}`:
     - `node:<uuid>`: eligible node's **both** `(nodeID, IPv4, addr4)` and `(nodeID, IPv6, addr6)`.
     - `user:<uuid>` (source only): union of both addresses for every eligible node owned by that enabled, network-bound user.
     - `group:<name>`: union of `user:` sets for every user listed in that group.
     - `tag:<uuid>`: union of both addresses for every eligible node carrying that controller-approved tag binding.
     - `ip:<addr>`: exact single `(nodeID, family, addr)` if assigned to an eligible node; otherwise empty.
     - `cidr:<prefix>`: all eligible assigned addresses contained in `<prefix>` of matching family (iterate eligible nodes `≤ 50`, never enumerate the prefix address space).
     If a selector resolves to empty (allowed only in `ModeActive` after later membership/tag/user removal per ADR-197 point 5), record a `CompileWarning` with rule index and side count, and treat that selector as matching nothing.
3. **Rule expansion and self-exclusion:** For one rule, form every same-family pair `(src, dst)` where `src.Family == dst.Family` and `src.NodeID != dst.NodeID`. Never combine the source of one rule with the destination or ports of another. Never turn an IPv4 match into an IPv6 match.
4. **Accumulation and interval coalescing:**
   - On `dst.NodeID`, merge `(src.NodeID, family, protocol)` into `dst`'s inbound accumulator, unioning port intervals and coalescing overlapping **and adjacent** intervals (e.g., `[8000, 8002]` + `[8003, 8005]` → `[8000, 8005]`).
   - On `src.NodeID`, record `(dst.NodeID, family, protocol)` in `src`'s outbound accumulator (if `OD-P3-06-2` picks `(b)`) and track per-pair echo initiation per family.
   - Add `(src.NodeID, dst.NodeID)` and `(dst.NodeID, src.NodeID)` to `EligiblePairs` and to each other's visible peer set.
5. **Materializing one node view `V`:**
   - Build `V.Peers` sorted ascending by `NodeID` from all peers in `V`'s visible peer set. Set `MayInitiateEcho = true` iff **both** `(V -> P, IPv4, Echo)` and `(V -> P, IPv6, Echo)` are allowed (in `ModeActive`, or when legacy grant exists).
   - Build `V.InboundRules` sorted by `(PeerNodeID ASC, Family ASC, Protocol ASC)` with coalesced sorted `Ports`.
   - Build `V.OutboundRules` identically (if `OD-P3-06-2` picks `(b)`).
   - Compute `HasNonEchoOrSingleFamily`: `true` if any inbound or outbound rule for `V` has `Protocol != Echo`, OR if for any peer `P` and direction, `IPv4 Echo` differs from `IPv6 Echo`.
   - Populate `V.InboundEcho` only for peers where **both** IPv4 and IPv6 echo are allowed inbound: use `echo_grants.grant_id` in `ModeLegacy`, or deterministic `echo-<first-16-bytes-hex-of-SHA256(networkID || srcNodeID || dstNodeID)>` in `ModeActive` (`OD-P3-06-4`).
6. **Bounds verification:** Check every node view against section 07/09 caps (`MaxPeersPerView`, `MaxInboundRulesPerView`, `MaxPortRangesPerRule`). Return a typed error on overflow; never truncate.
7. **Network representability:** `RepresentableV10 = true` iff no node view has `HasNonEchoOrSingleFamily == true`.

### 6.3 Directional permission and reciprocal disclosure

For a single directed allow rule `A -> B` (for example, `A` may reach `B` on TCP `443`, or `A` may send `echo` to `B`):

- **Peer visibility (reciprocal, ADR-029, SG-14):** Both `A` and `B` receive each other in `PeerView` with `node_id`, `node_public_key`, exact `allowed_ips` (`/32` and `/128`), `lifecycle_state = ACTIVE`, `node_key_expires_unix_s`, admin-configured `endpoint` (if set, ADR-091), and (on `1.1+`) `disco_public_key`, `home_relay_id`, and `candidates` (ADR-180).
- **Packet initiation (strictly directional):**
  - `B` gets the inbound rule allowing `A -> B` on `(family, protocol, ports)`.
  - `A` gets **no** inbound rule from `B`.
  - `B` gets **no** outbound initiation permission toward `A` (`may_initiate_echo = false`, no `B -> A` entry in `outbound_rules`).
  - Replies to `A`'s permitted request are **not** reverse initiation; they are matched locally by stateful return handling (ADR-043/056 for echo; `SG-13` / P3-07 for TCP/UDP).
- **Isolation of unrelated nodes:** Node `C` (no rule with `A` or `B`) receives neither `A` nor `B`, and neither `A` nor `B` receives `C`.
- **Single-family precision:** If a rule matches only `ip:100.64.1.1 -> ip:100.64.1.2`, both `A` and `B` still see each other's WireGuard peer record (with both assigned tunnel addresses in `allowed_ips` so WireGuard source ownership matches the node identity, Hard Rule 6), while `B`'s `inbound_rules` contains **only** `Family = IPv4`. IPv6 traffic from `A` to `B` is denied by `B`'s packet filter.

## 07 — Quality targets and measurement

Scale baseline (Q-02, ADR-126): `5` networks, `50` nodes per network (`250` nodes total, up to `49` peers per node), `20` concurrent relayed sessions (`initial value` workload).

| Metric | Value | Label | Source |
|---|---:|---|---|
| Netmap fan-out to all nodes of one network | `<= 5 s` | `target` | ADR-126 |
| Controller resident memory at Q-02 scale | `<= 256 MiB` | `target` | ADR-126 |
| Outbox poll interval | `1 s` | `initial value` | ADR-070 |
| Max rules per policy document | `1,000` | `initial value` | ADR-131 |
| Max policy JSON bytes | `64 KiB` | `initial value` | ADR-131 |
| Max distinct nodes per network | `50` | `initial value` | P3-05 §6.3, ADR-197 |
| Max peers per recipient view | `49` | `initial value` | ADR-046 |
| Max compiled rules per direction per recipient view | `256` | `initial value` | Proposed, `OD-P3-06-5` |
| Max coalesced port intervals per compiled rule | `64` | `initial value` | Proposed, `OD-P3-06-5` |
| Max cached compiled networks in controller memory | `5` (evict LRU or bounded to active networks, max `4096` per ADR-141) | `initial value` | Proposed here |

### 7.1 Cost at 5 networks with 50 nodes (compile once per change)

Today [hub.go](../../internal/controller/netmap/hub.go) calls `repo.ReadNetworkSnapshotForNode` inside `dispatchEvents` once per subscriber. For a single policy change in one 50-node network:

- Current hub behavior: `50` separate SQLite read transactions, each joining `echo_grants` for one node (`50` reads, `50` allocations of peer slices). If scaled naively to JSON policy evaluation per subscriber, that becomes `50` full policy evaluations per change (`50 × 1,000` rule evaluations).
- Target compile-once-per-change behavior:
  - **One** consistent SQLite read transaction reads the network row, `policy_heads`, active `policy_revisions` (or `echo_grants` in `legacy` mode), `<= 50` active nodes + keys + allocations + owners + tags + bound users, and `relay_map_state` / enabled relays (`<= 16`).
  - **One** `CompileNetwork` call runs in memory for that network and `policy_revision`. Cost is `O(R · N + E log E)` where `R <= 1,000` rules, `N <= 50` nodes, and `E <= 50 × 49 = 2,450` directed node pairs.
  - Each of the `<= 50` connected subscribers takes its precompiled `CompiledNodeView` slice in `O(|Peers_i| + |Rules_i|)` time, overlays in-memory `publishedPaths` (`addPaths`), and computes `compileDelta` against its own `lastView`.
  - A change in network `A` never recompiles networks `B..E`. An installation-global relay-map change (`relay_map_update`) updates only the shared `RelayMap` pass-through and reuses cached compiled node views when `(network_id, policy_revision)` is unchanged.
- **Estimated memory for cache (`estimate`, unmeasured):** At `5` networks × `50` nodes × worst-case `49` peers (`~160 B` each) + `256` rules (`~24 B`–`48 B` each in Go structs), one network view bundle is a few megabytes; `5` networks stay well within the `256 MiB` ADR-126 target. Exact RSS and allocation counts must be measured in P3 benchmarks (section 21) before any capacity claim.

Measurement method follows [performance targets and method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md): record host, Go version, commit, network/node/rule density, compile duration, fan-out commit-to-apply p50/p95/p99, SQLite read count, allocations, and peak RSS.

## 08 — Architecture and trust boundaries

```text
+-------------------------------------------------------------------+
| zedhub-controller (trusted membership & policy authority)         |
|                                                                   |
|  [SQLite WAL: networks, policy_heads, policy_revisions,           |
|   nodes, node_public_keys, address_allocations, users,            |
|   role_bindings, tags*, echo_grants, relays, netmap_outbox]       |
|         |                                                         |
|         | one consistent read tx per (network, commit_pos)        |
|         v                                                         |
|  [internal/controller/policycompile]  (pure, deterministic)       |
|         |                                                         |
|         +--> P3-05 dry-run / PUT assertion check                  |
|         +--> Hub network cache keyed by (network_id, revision)    |
|         +--> Relay LookupRelayTokenEligibility (pair visibility)  |
|         |                                                         |
|  [internal/controller/netmap Hub]                                 |
|         | overlays in-memory paths (ADR-180), builds delta,       |
|         | checks version (1.0 / 1.1 / 1.2) and bounds             |
+---------+---------------------------------------------------------+
          |
          | ControlService.Connect (TLS 1.3; ADR-034 edge caveat)
          v
+---------+---------------------------------------------------------+
| zedhubd (receiving enforcement point; holds node privkeys)        |
|  - validates envelope, version, bounds, digests, revision floor   |
|  - runs ADR-029/055 deny barrier (P3-07 enforces L4 rules)        |
+-------------------------------------------------------------------+
```

`*` Tag tables and node owner column are owned by P3-08.

Trust boundaries:
- Controller is fully trusted for membership and policy until optional network lock (ADR-019 Proposed, AB-24).
- Cloudflare Tunnel edge (ADR-021, ADR-034) can observe and alter control-plane messages, including compiled rules and peer lists, in the tunnel deployment. It never sees node private keys or user packet plaintext.
- No policy JSON interpreter runs on `zedhubd`.
- No private keys, pre-auth keys, passwords, sessions, or tokens enter `CompileInput` or `CompiledNetwork`.

## 09 — Control protocol contract

No new RPC is added to `ControlService.Connect` (ADR-067). Protocol version negotiation continues to use `VersionHelloRequest` / `VersionHelloResponse` (ADR-048, ADR-083, ADR-167):

- Supported minor range widens from `0..1` to `0..2` (`1.0`, `1.1`, `1.2`).
- Highest mutually supported minor version is selected and signed in the challenge transcript (ADR-054).
- All `1.2` fields are **additive** in `proto/zedhub/control/v1/control.proto`, keeping `buf breaking` passing. Unknown fields stay rejected on every version (`1.0`, `1.1`, `1.2`).
- A `1.0` stream carries zero `1.1` or `1.2` fields. A `1.1` stream carries zero `1.2` fields.

### 9.1 Proposed protocol `1.2` wire messages (additive)

Exact field numbers extend [control.proto](../../proto/zedhub/control/v1/control.proto) without reusing or modifying existing fields `1..3` on `NetmapSnapshot` or `1..4` on `NetmapDelta`:

| Message | Additive fields (`number: type name`) | Semantics on `1.2` only |
|---|---|---|
| `enum AddressFamily` | `0: ADDRESS_FAMILY_UNSPECIFIED`, `1: ADDRESS_FAMILY_IPV4`, `2: ADDRESS_FAMILY_IPV6` | Zero always rejected. |
| `enum RuleProtocol` | `0: RULE_PROTOCOL_UNSPECIFIED`, `1: RULE_PROTOCOL_ECHO`, `2: RULE_PROTOCOL_TCP`, `3: RULE_PROTOCOL_UDP` | Zero always rejected. No `any` or generic ICMP. |
| `message PortRange` | `1: uint32 from_port`, `2: uint32 to_port` | Inclusive `[from_port, to_port]`, `1 <= from_port <= to_port <= 65535`. Singleton uses `from_port == to_port`. Ascending, disjoint, coalesced (adjacent intervals rejected or merged; emitter merges). |
| `message PolicyRule` | `1: string peer_node_id`, `2: AddressFamily family`, `3: RuleProtocol protocol`, `4: repeated PortRange destination_ports` | Canonical 36-char UUID (ADR-062). `peer_node_id` must exist in the recipient's peer view, never self. `destination_ports` must be empty for `ECHO`, and `1..64` items for `TCP`/`UDP`. Source/destination IP is the exact assigned address of `peer_node_id` (inbound) or self (outbound) for `family`. |
| `message PolicyFilter` | `1: bool has_policy`, `2: repeated PolicyRule inbound_rules`, `3: repeated PolicyRule outbound_rules` | When `has_policy == true`, this is the **sole** packet-filter authority on a `1.2` agent (replacing `inbound_grants` and `may_initiate_echo` for packet enforcement). `outbound_rules` is populated per `OD-P3-06-2`. When `has_policy == false`, legacy echo fields apply. |
| `NetmapSnapshot` | `5: PolicyFilter policy_filter` | Absent on `1.0`/`1.1`. Present on `1.2` when `policy_heads.mode` is `active` or `empty` (or always present with `has_policy = true` for non-legacy networks). |
| `NetmapDelta` | `6: PolicyFilter policy_filter_update` | Absent means unchanged. Present **replaces the entire** `PolicyFilter` atomically (`replace_all` semantics; empty rule slices mean deny all). |

*(Note: `PeerView.may_initiate_echo` stays populated on `1.2` with `true` iff both IPv4 and IPv6 echo initiation are permitted, for diagnostics and backward compatibility with `AuthorizedPeer`; `1.2` packet enforcement reads `policy_filter` when `has_policy == true`.)*

### 9.2 What a `1.0` or `1.1` agent receives (fail closed)

A `1.0` or `1.1` agent rejects unknown protobuf fields and can enforce only dual-stack `InboundEchoGrant` + `may_initiate_echo`. When compiling a view for a subscriber on minor `0` or `1`:

| Network policy state for recipient | Sent to `1.0` / `1.1` agent |
|---|---|
| `ModeLegacy` | Standard P1/P2 `PeerView` + `InboundEchoGrant` (`v1` auth digest, unchanged). |
| `ModeEmpty` | `peers = []`, `inbound_grants = []` (deny all; `v1` auth digest). |
| `ModeActive`, `RepresentableV10 == true` (dual-stack echo only) | Standard P1/P2 `PeerView` + `InboundEchoGrant` with deterministic `grant_id` (`OD-P3-06-4`). `v1` auth digest. |
| `ModeActive`, `HasNonEchoOrSingleFamily == true` (TCP, UDP, or single-family echo) | **Fail closed** (`OD-P3-06-1` recommends option `(b)`): send an empty deny-all view (`peers = []`, `inbound_grants = []`) at the new `policy_revision`, never downgrading TCP/UDP to echo, never widening single-family echo to dual-stack, never omitting rules silently, and never sending `1.2` fields. |

### 9.3 Digests (`OD-P3-06-3`)

Extend [internal/netmapdigest/digest.go](../../internal/netmapdigest/digest.go):

- When `policy_filter` is absent (or `has_policy == false`), `AuthorizationDigestForVersion` keeps `zedhub.netmap.v1/authorization-digest/v1` unchanged (preserving `TestGoldenVectors_ADR088`, ADR-171, ADR-174).
- When `policy_filter` is present with `has_policy == true` on `1.2`, use a new domain `zedhub.netmap.v1/authorization-digest/v2` covering all `v1` fields plus `PolicyFilter` in canonical `(peer_node_id, family, protocol, ports)` order. Endpoints, `relay_map`, `disco_public_key`, `home_relay_id`, and `candidates` stay excluded (ADR-088, ADR-171, ADR-174, ADR-180).
- Envelope digest adds `EnvelopeDigestDomainV5 = "zedhub.netmap.v1/envelope-digest/v5"` when `policy_filter` / `policy_filter_update` is present on `1.2`.
- Golden vectors for `v2` auth digest and `v5` envelope digest are required before shipping.
- [state/record.go](../../internal/agent/state/record.go) stores opaque 32-byte SHA-256 digests, so its v2 binary layout (`FixedRecordBytes = 354`) needs no format change.

### 9.4 Size limits and behavior above them

| Limit | Initial value | Enforcement point and behavior above limit |
|---|---:|---|
| Outer serialized `ControllerMessage` | `1 MiB` (ADR-046) | Checked before send and before unmarshal. On delta overflow: fall back to full snapshot (new stream/epoch). On snapshot overflow: fail closed (do not send partial view; reject candidate in P3-05). |
| Serialized `NetmapDelta` | `256 KiB` (ADR-046) | Checked before send. Oversize delta closes the stream so reconnect requests a fresh full snapshot (`ErrDeltaTooLarge`). |
| Pending subscriber queue | `8` entries or `512 KiB` (ADR-046) | Overflow closes the slow stream; reconnect gets a fresh snapshot. |
| `peers` / `upsert_peers` / `remove_peer_ids` | `49` (ADR-046, ADR-090) | Rejected at compile time (`FailedPrecondition`). Never truncate peers. |
| `inbound_grants` (legacy echo) | `49` (ADR-090) | Same as P1/P2. |
| `policy_filter.inbound_rules` | `256` (`OD-P3-06-5`, `initial value`) | Merged per `(peer_node_id, family, protocol)`. Above `256`: P3-05 rejects candidate (`422 unrepresentable`); runtime refuses view and fails closed without sending partial rules. |
| `policy_filter.outbound_rules` | `256` (`OD-P3-06-5`, `initial value`) | Same as `inbound_rules` (if `OD-P3-06-2` picks `(b)`). |
| `destination_ports` per `PolicyRule` | `64` (`initial value`, matches P3-05) | After coalescing adjacent/overlapping ranges. Above `64`: reject as unrepresentable; never widen to a covering range. |
| Decoded collection prescan | Exact caps above | `controlproto` prescans wire lengths before allocation (AB-04); fuzz targets cover all new messages (Hard Rule 9). |

*Worst-case delta byte estimate (`estimate`, unmeasured):* one `PolicyRule` with `peer_node_id` (38 B) + enums (4 B) + `64` `PortRange`s (~640 B) ≈ `682 B`. `256` maximal rules ≈ `174 KiB`, fitting inside the `256 KiB` delta limit (`ADR-046`) with headroom for `49` `PeerView`s and `RelayMap` (`~20 KiB`–`50 KiB`). Combined extreme worst case (`256` maximal inbound + `256` maximal outbound ≈ `349 KiB`) exceeds the `256 KiB` delta limit and cleanly triggers the snapshot-resync path (`<= 1 MiB`), confirming why `256` rules and strict pre-send byte checks are both required.

### 9.5 Change-to-delta matrix and narrowing-before-widening order

Per ADR-154, the hub may combine multiple committed outbox events into one delta and emits no delta when a recipient's view is unchanged (while still advancing `sub.policyRevision` to the committed floor). Exception (existing invariant in [hub.go](../../internal/controller/netmap/hub.go)): a revocation of the **subscriber itself** (`node.state.disabled`, `node.state.removed`, `node.state.expired`) is never combined and terminates the stream immediately.

| Change | `policy_revision` bumped? | `NetmapDelta` fields populated for affected node | Unchanged node |
|---|---|---|---|
| Policy rule added (same peers) | Yes | `policy_filter_update` (full replacement) | No delta |
| Policy rule added (new peer `P`) | Yes | `upsert_peers: [P]` + `policy_filter_update` (full replacement); `P` gets `upsert_peers: [self]` | No delta |
| Policy rule removed (peer `P` still visible via another rule/direction) | Yes | `policy_filter_update` (full replacement); `P` gets `upsert_peers` only if `may_initiate_echo` changed | No delta |
| Policy rule removed (peer `P` no longer visible) | Yes | `remove_peer_ids: [P]` + `policy_filter_update`; `P` gets `remove_peer_ids: [self]` | No delta |
| Policy narrowed and widened in one commit | Yes | One atomic delta: `remove_peer_ids` + `upsert_peers` + full `policy_filter_update` (`OD-P3-06-6` option `(a)`) | No delta |
| Port range or protocol edited | Yes | `policy_filter_update` (full replacement) | No delta |
| Group or user binding changed | Yes | Same as rules added/removed for affected nodes | No delta |
| Tag assigned or revoked | Yes | Same as rules added/removed for tagged/peer nodes | No delta |
| Node enrolled / enabled | Yes | Existing peers gaining visibility get `upsert_peers` + `policy_filter_update` | No delta |
| Node disabled / removed / expired | Yes | Target stream closed immediately; surviving peers get `remove_peer_ids: [target]` + `policy_filter_update` | No delta |
| Node key rotated / expiry updated | Yes | Self gets `self_update`; visible peers get `upsert_peers: [node]` | No delta |
| Admin endpoint changed | Yes | Visible peers get `upsert_peers: [node]` (auth digest unchanged, ADR-088) | No delta |
| Disco key registered | Yes | Visible peers on `1.1+` get `upsert_peers: [node]` (auth digest unchanged, ADR-174) | No delta |
| Home relay / candidates changed | No | Visible peers on `1.1+` get `upsert_peers: [node]` (ADR-180) | No delta |
| Relay map changed | Yes | All `1.1+` subscribers get `relay_map_update` (compiled policy cache reused) | `1.0` gets no delta |
| Legacy → `active` echo import | Yes | `1.2` gets `policy_filter_update` (`has_policy = true`); `1.0`/`1.1` gets `filter_update` (`replace_all = true`) if synthetic grant IDs differ | N/A |

**Narrowing-before-widening ordering:**

1. **Inside one envelope (wire and applier):** `remove_peer_ids` is applied before `upsert_peers` (already done in `materializeDeltaForVersion` in [receiver.go](../../internal/agent/netmap/receiver.go)), and `policy_filter_update` replaces the entire rule set atomically. On the agent, the ADR-029/055 deny barrier closes `gate_open`, flushes live sets, replaces all static sets and peers, verifies readback, and only then reopens `gate_open`. No packet passes during the swap, so no transient wide window exists (`OD-P3-06-6` option `(a)`).
2. **Across separate commits:** Revocations and narrowing commits retain strict commit order in `netmap_outbox`. When a subscriber's own revocation event appears in a poll batch, it is processed immediately without waiting behind later widening commits.
3. **Across stream resync:** If a delta exceeds `256 KiB` or hits a sequence mismatch, the hub closes the stream; on reconnect the fresh snapshot installs only the latest committed narrowed state (never replays an intermediate wider snapshot).

## 10 — Data plane and WireGuard

P3-06 changes no WireGuard logic and writes no nftables rules directly. It preserves the [data-plane invariants](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md):

- `PeerView.allowed_ips` stays strictly `[IPv4/32, IPv6/128]` (Hard Rule 6). A `cidr:` selector matches assigned addresses during compilation only; it never becomes an `AllowedIPs` entry.
- Direct and relayed paths use the same compiled `PolicyFilter`. Changing path is never an authorization event (AB-10, AB-11).
- P3-07 consumes `PolicyFilter` inside the existing five-step deny barrier in [barrier.go](../../internal/agent/install/barrier.go).

## 11 — Agent and local host integration

In P3-06, the agent receiver ([internal/agent/netmap/receiver.go](../../internal/agent/netmap/receiver.go)) and `internal/controlproto` are extended to:

- Offer protocol minor range `0..2` only when P3-07 enforcement is wired (until P3-07 ships, agents keep offering `0..1` so they never claim L4 enforcement capability they lack, Hard Rule 19).
- Decode, prescan, validate, and canonicalize `PolicyFilter` on `1.2` streams, rejecting unknown fields, unsorted/overlapping/adjacent port ranges, invalid UUIDs, self-references, or peers missing from the view.
- Refuse `1.2` envelopes on `1.0`/`1.1` streams and refuse `PolicyFilter` updates that violate the revision floor or equal-revision `AuthorizationDigest`.
- No changes to the local control socket (`/run/zedhub/agent.sock`, ADR-044/059) or CLI commands.

## 12 — NAT traversal, roaming and path selection

[Traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md) and [paths.go](../../internal/controller/netmap/paths.go) operate strictly on the compiled `Peers` slice. `addPaths` runs **after** `CompileNetwork`, so home relays and candidates are never disclosed for peers hidden by policy (AB-12). Candidates and endpoints never feed back into policy compilation or create authorization. A peer removed by policy narrowing loses all its paths immediately on the agent (ADR-192).

## 13 — Relay behavior and resource limits

Relays remain ciphertext-only forwarders (ADR-008, ADR-168). No relay wire format or token format changes (ADR-136, ADR-164, ADR-166, ADR-176).

**Required update to `LookupRelayTokenEligibility`:** Today [repo_relays.go](../../internal/controller/store/sqlite/repo_relays.go) queries `echo_grants` directly in SQL. Once `policy_heads.mode` exists (P3-05):

- In `ModeLegacy`, preserve the existing `echo_grants` either-direction check.
- In `ModeEmpty`, always return `store.ErrNotFound`.
- In `ModeActive`, consult the exact same pair-visibility predicate as `CompileNetwork` (active policy allows `source -> dest` OR `dest -> source` in either family, both nodes active, same network, both keys unexpired past the 5 min margin). Never union `echo_grants` with `policy_revisions`.
- Ineligible, cross-network, self, and missing pairs all continue to return `store.ErrNotFound` uniformly (AB-12).

A relay token grants ciphertext transport only, never packet initiation.

## 14 — Keys, enrollment and lifecycle

Machine Ed25519 keys, WireGuard Curve25519 keys, and disco Curve25519 keys remain separate (ADR-006). Private keys never leave the generating node (Hard Rule 1).

- Lifecycle states use ADR-068 wire numbers permanently (`1` pending, `2` active, `3` expired, `4` disabled, `5` removed; `0` rejected).
- P3-06 compiles only `active` nodes with `KeyExpiresAt > NowUnix`. Key expiry forces re-authentication (default `180 days`, `initial value`).
- In [hub.go](../../internal/controller/netmap/hub.go), `ReadNetworkSnapshotForNode` is currently called without a clock; the new network-wide snapshot read MUST take `nowUnix` explicitly so SQLite and the pure compiler evaluate expiry against the same timestamp (ADR-045).
- Offline validity stays capped at `24 h` from the last full snapshot and `not_after - 5 min` (ADR-045, ADR-051). Restart requires a fresh full snapshot (ADR-057).

## 15 — Identity, admin authorization and network ACL

- **Default deny:** empty `allow`, empty resolved selector, or non-matching family/protocol/port produces no rule and no peer visibility.
- **No deny rules:** ADR-131 / ADR-197 allow-only semantics; rule order never alters the compiled output.
- **Network tenancy:** all selector lookups (`node:`, `user:`, `group:`, `tag:`, `ip:`, `cidr:`) are restricted to `input.NetworkID` (ADR-010, AB-15).
- **Authoritative bindings only:** a node cannot gain a tag, owner, or address by advertising it. Only committed controller facts enter `CompileInput`.
- **Re-evaluation on removal (ADR-197 points 5–6):** if a user, node, or tag referenced by an `active` policy disappears, that selector matches nothing, all other rules stay active, `CompileWarning` reports the count and rule index (no names/IDs), and the change commits with its own higher `policy_revision` and outbox event without blocking removal. Reused names never match because policies store IDs.
- **Determinism:**
  - Zero iteration over Go maps when producing output order without sorting.
  - `Peers` sorted ascending by `NodeID` (canonical UUID string order).
  - `InboundRules` and `OutboundRules` sorted by `(PeerNodeID ASC, Family ASC, Protocol ASC)`.
  - `Ports` sorted ascending by `(From ASC, To ASC)` with all overlapping and adjacent intervals merged.
  - `InboundEcho` sorted by `(SourceNodeID ASC, GrantID ASC)`.
  - `RemovePeerIds` and `UpsertPeers` sorted ascending by `NodeID`.
  - Output is independent of SQL row order, `created_at` timestamps, rule array order, and selector array order.
  - `NowUnix` is an explicit input parameter; the compiler never calls `time.Now()`.

## 16 — Data model, transactions and migration

P3-06 adds **no new database tables and no migration** beyond P3-05 (`policy_revisions`, `policy_heads`) and P3-08 (node ownership and tag bindings). Existing migrations in [internal/controller/store/sqlite/migrations/](../../internal/controller/store/sqlite/migrations/) run through migration 10 (`00010_sessions.sql`).

### 16.1 Network-wide snapshot read (repository addition)

Add one read-only method on [store.Repository](../../internal/controller/store/repository.go) to replace the per-subscriber loop in `hub.go`:

`ReadNetworkCompileInput(ctx context.Context, networkID store.ID, nowUnix int64) (*store.NetworkCompileInput, error)`

Inside one `withReadTx` WAL snapshot:
1. Read `networks` row (prefixes, `policy_revision`).
2. Read `policy_heads` row for `networkID`. Missing row or invalid `mode` returns `store.ErrStorage` (never falls back to `legacy`).
3. Read `MAX(commit_pos)` from `netmap_outbox` for `networkID` as `HighWaterCommitPos` (ADR-051).
4. Depending on `mode`:
   - `legacy`: read `echo_grants` for `networkID` (bounded to `MaxLegacyGrantsRead + 1` witness).
   - `empty`: read neither `echo_grants` nor `policy_revisions`.
   - `active`: read the single `policy_revisions` row at `(networkID, document_revision)`, check byte cap `<= 64 KiB`, and strictly parse version 1.
5. Read up to `50 + 1` active, non-expired nodes (`nodes` joined with current `node_public_keys` and `address_allocations`, plus owner/tag bindings once P3-08 lands). Refuse overflow rather than truncate.
6. Read bound enabled `users` (`role_bindings` joined with `users WHERE state = 'active'`).
7. Read `listEnabledRelaysTx` (same snapshot, atomic with policy and revision, ADR-167).

### 16.2 Moving a network from echo grants to a policy

P3-05 §16.3 governs the atomic transaction that flips `policy_heads.mode` from `legacy` to `active` (`origin = 'echoImport'`). Compiler obligations during and after that move:

1. **Single authority:** Never union `echo_grants` rows with `policy_revisions`. `mode` decides exclusively.
2. **Equivalence check:** Before P3-05 commits the import, `CompileNetwork` runs on both `ModeLegacy` and candidate `ModeActive` against the same `EligibleNodeFact` slice and `NowUnix`. Compare the exact sets of `(srcNodeID, dstNodeID, family, protocol)` tuples and `Peers`. Reject on any mismatch (`legacyNotConvertible`).
3. **Post-conversion behavior:** `admin grant create`, `admin grant revoke`, and `admin grant list` ([admin_grants.go](../../internal/controller/admin/admin_grants.go)) refuse to mutate or present stale `echo_grants` once `mode != 'legacy'`. Historical `grant.create` / `grant.revoke` audit rows remain intact.
4. **No rollback to `legacy`:** Even if a later policy becomes empty or fails to read, the controller never falls back to inert `echo_grants` rows.

### 16.3 Hub cache invalidation

The hub stores an in-memory cache `compiled map[store.ID]*cachedNetwork` keyed by `network_id`, storing `{policyRevision uint64, highWaterCommitPos int64, compiled *CompiledNetwork}`:

- Cache hit: outbox event is a `relay.map.updated` event (or path-only change) and `policy_revision` unchanged — wait, `relay.map.updated` bumps `policy_revision` per [repo_relays.go](../../internal/controller/store/sqlite/repo_relays.go)! Therefore compare the network's policy-head revision + membership generation, OR simply recompile on any `policy_revision` bump (`<= 1` compile per network per commit, still compile-once-per-change instead of `50x`).
- Cache miss / invalidation: any `policy_revision` advance, `PollOnce` failure (ADR-103), or clock tick crossing the earliest `KeyExpiresAt` of any node in the cached network (so expiry takes effect even with no outbox row!).
- Bound cache size to active networks (`<= 4096` networks per ADR-141, `initial value`). Clear a network entry when it has zero subscribers and is deleted.

## 17 — REST API, CLI and console

P3-06 adds **no** REST route, CLI subcommand, or console screen. [P3-05 §17](P3-05-acl-policy-language.md#17--rest-api-cli-and-console) owns `/api/v1/networks/{net}/policy` (`GET`, `POST /validate`, `PUT`, `GET /revisions`). P3-06 supplies only the pure `CompileNetwork` and `EvaluateAssertion` functions behind P3-05 and the hub.

## 18 — Addressing, routing and DNS

- Stable per-network IPv4 prefix (`/16` to `/26`, ADR-077) and IPv6 ULA `/48` (host offset `0x10000`, ADR-079). Removed nodes' addresses stay reserved (ADR-031, ADR-142).
- `AllowedIPs` contain assigned `/32` and `/128` addresses only until Phase 4 subnet/exit routes.
- Internal DNS (P3-09) reads only the recipient's compiled `Peers` slice so DNS answers never disclose hidden peers (AB-12, AB-17).

## 19 — Failures, recovery and compatibility

| Failure class | Required behavior |
|---|---|
| Missing / corrupt `policy_heads` or unsupported stored policy version | Fail closed; do not fall back to `echo_grants` or compile partial rules. Refuse subscriptions for that network until repaired. |
| Controller outage or partition | Running agents keep last valid netmap within the `24 h` lease and `not_after - 5 min` bounds (ADR-045). No new authority. |
| Controller restart | New `history_epoch` (ADR-114); cache rebuilt lazily on subscribe from committed state; agents get fresh full snapshots. |
| Agent restart | Gate stays closed until a fresh authenticated full snapshot arrives (ADR-057). `install.state` provides only revision floor and diagnostics (ADR-089). |
| Relay or direct-path loss | Path switch never changes `PolicyFilter` or `Peers` visibility (AB-10). |
| Clock skew | Compiler uses explicit injected `NowUnix`. Node expiry uses controller UTC `not_after` minus `5 min` margin (ADR-045). Fast local clock expires early; backward jump cannot extend. |
| Mixed protocol versions (`1.0`, `1.1`, `1.2`) | Additive `1.2` fields only sent on `1.2`. Older agents get echo-only view if representable, or fail-closed response per `OD-P3-06-1` if not. No unknown fields ever sent. |
| Hub outbox poll failure | Existing ADR-103 behavior: clear cache, close all streams, refuse new subscriptions until a poll succeeds, retry `1 s..30 s` (`initial value`). |
| Database restore (P5-03) | ADR-161 raises `history_epoch` (`+2^20`) and every `policy_revision` (`+2^32`), disables all nodes, and revokes sessions/tokens. Compiler sees no active nodes until re-enabled. |
| `policy_revision` unchanged with different `AuthorizationDigest` | Hub aborts stream (`codes.Aborted`); agent refuses view and keeps gate closed (ADR-051, ADR-088). |

## 20 — Threats, abuse cases, controls and detection

Uses canonical IDs from [SECURITY/02](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [SECURITY/05](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), and [SECURITY/04](../../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md).

| AB case | Exposure in P3-06 | Preventive control | Detection | Planned negative test |
|---|---|---|---|---|
| AB-03 | `cidr:` selector widens WireGuard `AllowedIPs` beyond host `/32`/`/128` | SC-06: `AllowedIPs` built strictly from `EligibleNodeFact` IPv4/IPv6 | DET-03 | `TestAB03_CompilerNarrowAllowedIPsOnly` |
| AB-04 | Oversized or malformed `PolicyFilter` / `PolicyRule` / `PortRange` exhausts parser or queue | SC-08: pre-allocation prescan, rule/port/delta caps, fuzzing | DET-02 | `TestAB04_PolicyFilterWireBounds`, `FuzzDecodePolicyFilter` |
| AB-05 | Reconnect storm or dense policy fan-out causes O(`N^2`) DB reads per change | SC-08: compile once per change, cache per network, ADR-046 queue caps | DET-02 | `TestAB05_CompileOncePerChangeFanOut` |
| AB-10 | Policy needing TCP/UDP or single-family echo downgraded to broader echo or unknown fields on `1.0`/`1.1` | SC-01, SC-05: fail-closed `1.0`/`1.1` handling, strict version gating | DET-04, DET-06 | `TestAB10_CompilerFailClosedOn10And11` |
| AB-11 | Selector expansion, rule merging, family confusion, or direction flip grants unmatched access | SC-05: default deny, same-family distinct-node pairs, no cross-rule union, assertion parity | DET-03, DET-06 | `TestAB11_CompilerSelectorAndProtocolMatrix`, `TestAB11_CompilerDirectionalNoReverse` |
| AB-12 | Unrelated peer ID, key, endpoint, candidate, or relay eligibility leaked outside policy | SC-05: minimal reciprocal visibility, `addPaths` after compile, shared relay check | DET-06 | `TestAB12_CompilerMinimalReciprocalView`, `TestAB12_RelayEligibilityMatchesPolicy` |
| AB-13 | Expired or disabled node remains in compiled view, cache, or relay eligibility | SC-04: clock-aware SQL read + cache expiry cutoff + immediate self-revoke | DET-06 | `TestAB13_CompilerExcludesInactiveAndExpired`, `TestAB13_CacheExpiresWithoutOutboxEvent` |
| AB-15 | Cross-network node, user, tag, or grant leaks into compilation | SC-10: reject mismatched `NetworkID`, scoped repository reads | DET-07 | `TestAB15_CompilerNetworkIsolation` |
| AB-21 | Policy text, user names, node names, or raw keys appear in compile errors, logs, or metrics | SC-11: fixed error sentinels, bounded metric labels (ADR-124), counts/indexes only | DET-08 | `TestAB21_CompilerDiagnosticsRedact` |

## 21 — Test plan, acceptance and evidence

Existing regression anchors (verified present, **not** evidence of P3-06 behavior):
- [TestCompileDirectedGrantAndReplacement, TestCompileSnapshotView_ReciprocalVisibilityAndBounds, TestCompileSnapshotViewAndDelta_Determinism, TestApplyEvent_EpochRolloverRevisionAndExpiryGuards, TestStreamNetmap_RejectsUnnegotiatedOrUnsupportedSessionVersion, TestCompileDelta_DetectsAdditivePeerViewField](../../internal/controller/netmap/hub_test.go)
- [TestGoldenVectors_ADR088](../../internal/netmapdigest/digest_test.go)
- [TestAB03AdmissionExactHosts, TestAB11AdmissionDefaultDeny, TestAB04AdmissionRejectsMalformedViews, TestAB01_AB12_AB13AdmissionRejectsInactiveNodes](../../internal/agent/admission/admission_test.go)
- [TestSQLite_RelayTokenEligibility](../../internal/controller/store/sqlite/relays_test.go)
- [TestSQLite_PolicyRevisionExhaustion, TestSQLite_FaultInjectionAtomicRollback](../../internal/controller/store/sqlite/sqlite_test.go)
- [TestSQLite_AuditFaultMatrixAfterReopen](../../internal/controller/store/sqlite/audit_fault_matrix_test.go)
- [TestAB01_AB21_AdminGrantSurfaceAndAuditRollback](../../internal/controller/admin/admin_surface_test.go)

### 21.1 Planned tests by layer

| Layer / AC | Planned test | Required assertion |
|---|---|---|
| Compiler unit (AC-15) | `TestAB11_CompilerSelectorAndProtocolMatrix` | Every selector (`node:`, `user:`, `group:`, `tag:`, `ip:`, `cidr:`), overlap, self-exclusion, IPv4 vs IPv6 isolation, TCP/UDP/echo, interval coalescing (overlapping & adjacent), and cross-rule non-combining. |
| Compiler unit (AC-15) | `TestAB11_CompilerDirectionalNoReverse` | A→B yields inbound on B and outbound on A only; B cannot initiate toward A; no reverse rule created. |
| Compiler unit (AC-15) | `TestAB12_CompilerMinimalReciprocalView` | A→B discloses A↔B only (keys, exact `/32`/`/128`, endpoint); C sees neither; C is absent from A, B, and `addPaths`. |
| Compiler unit (AC-15) | `TestCompilerAssertionParity` | For every fixture in P3-05, `EvaluateAssertion` on compiled output matches rule semantics on every matching pair in both families. |
| Determinism (AC-15) | `TestCompilerDeterminismPermutedInputs` | Shuffling nodes, rules, selectors, groups, legacy grants, and tag slices produces byte-for-byte identical `CompiledNetwork` and digests. |
| Narrowing/bounds (AC-15, AC-28) | `TestAB03_CompilerNarrowAllowedIPsOnly` | Wide `cidr:` rule never widens `PeerView.allowed_ips` past `/32` and `/128`. |
| Wire & fuzz (AC-28) | `TestAB04_PolicyFilterWireBounds`, `FuzzDecodePolicyFilter` | Rejects unknown fields, unsorted/overlapping/adjacent ports, port 0, self-peer, absent peer, `> 256` rules, `> 64` port items, `> 256 KiB` delta, `> 1 MiB` snapshot. Corpus replay + `60 s` fuzz (ADR-082). |
| Mixed versions (AC-15, AC-16) | `TestAB10_CompilerFailClosedOn10And11` | `1.0`/`1.1` gets exact echo view when dual-stack echo-only; gets fail-closed result (`OD-P3-06-1`) on TCP, UDP, or single-family echo. Zero `1.2` fields on `1.0`/`1.1` streams. |
| Digest & compat (AC-15) | `TestCompilerRuleCanonicalizationAndDigest` | `v1` golden vectors unchanged without `policy_filter`; `v2` auth digest and `v5` envelope digest vectors pass; same revision with altered rule fails closed. |
| Cache & expiry (AC-16) | `TestAB13_CompilerExcludesInactiveAndExpired`, `TestAB13_CacheExpiresWithoutOutboxEvent` | Node expiring at `nowUnix` disappears from view and cache without an outbox row. |
| Network isolation (AC-15, AC-18) | `TestAB15_CompilerNetworkIsolation` | Cross-network node, owner, tag, and grant inputs rejected with no partial output. |
| Relay parity (AC-15) | `TestAB12_RelayEligibilityMatchesPolicy` | In `legacy`, `empty`, and `active` modes, `LookupRelayTokenEligibility` matches compiled `EligiblePairs` exactly and never unions inert `echo_grants`. |
| Conversion (AC-15) | `TestCompilerLegacyImportEquivalence` | Empty, one-way, two-way, multi-pair, and stale-endpoint `echo_grants` match compiled `ModeActive` preview exactly; deterministic grant IDs match on `1.0`/`1.1`. |
| Fan-out cost (AC-29 prep) | `TestAB05_CompileOncePerChangeFanOut`, `BenchmarkCompile5x50` | 1 change in a 50-node network performs **1** `ReadNetworkCompileInput` call and **1** `CompileNetwork` call (not 50). Report allocs, compile time, fan-out latency, and RSS. |
| Delta ordering (AC-15) | `TestCompilerDeltaMatrixAndNarrowing` | Covers every row of section 9.5; combined narrow+widen emits atomic `replace_all` delta; self-revocation bypasses coalescing; delta overflow triggers snapshot resync. |
| Redaction (AC-18) | `TestAB21_CompilerDiagnosticsRedact` | Synthetic sentinel names/IDs/keys never appear in errors, warnings, logs, or metric labels. |

### 21.2 Failure cases that must leave no partial change

| Failure scenario | Planned test | Required invariant |
|---|---|---|
| Cross-network node or owner in `CompileInput` | `TestAB15_CompilerNetworkIsolation` | Returns error and nil `CompiledNetwork`. |
| `> 49` peers or `> 256` rules or `> 64` port ranges | `TestCompilerLimitOverflowNoPartialView` | Returns typed limit error; hub sends no partial/truncated view; previous installed view is not silently widened. |
| Corrupt/missing `policy_heads` or invalid stored policy JSON | `TestCompilerMissingHeadFailsClosed` | No fallback to `echo_grants`; network refuses subscriptions until fixed. |
| `ReadNetworkCompileInput` fails mid-read or context canceled | `TestCompilerReadFailureNoCacheAdvance` | Cache and subscriber `highWaterCommitPos` do not advance; no delta sent. |
| Delta exceeds `256 KiB` | `TestCompilerDeltaOverflowResyncsSnapshot` | Stream closed cleanly; reconnect delivers fresh full snapshot; no partial delta sent. |
| `policy_revision` unchanged with different `AuthorizationDigest` | `TestCompilerSameRevisionDigestMismatchAborts` | Stream aborted with `codes.Aborted`; agent keeps gate closed (ADR-051). |
| `echo_grants` import equivalence mismatch | `TestCompilerLegacyImportEquivalence/Mismatch` | Rejects conversion; network stays in `legacy` mode. |

At implementation time, run `make check`, `make test`, `make test-abuse`, `make build-all`, `buf breaking`, and `FuzzDecodePolicyFilter`. Full L4 packet-level `make test-lab` evidence lands with P3-07. No tests were run for this specification draft.

## 22 — Delivery, operations, documentation and open decisions

Implementation waits on [P3-05](P3-05-acl-policy-language.md) and the P3-08 identity inputs (owner/tag columns) for full selector resolution. Until P3-07 ships, agents continue offering protocol `0..1` and TCP/UDP rules cannot be activated (ADR-029).

Operations: emit bounded `zedhub_*` counters only (ADR-124) for compile count, compile duration, compile failures, rule-cap rejections, incompatible `1.0`/`1.1` fail-closed events, and cache hits/misses. Never label metrics with network IDs, node IDs, policy names, or rule selectors (AB-21). Log structured events to `stderr` via `slog` with fixed categories (ADR-125). No new listeners, certificates, packaging, or signing changes.

At implementation, update `docs/PROTOCOL/01-NETMAP.md`, `docs/PROTOCOL/00-CONTROL-PROTOCOL.md`, `docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md`, `TASKS/PROGRESS.md`, `TASKS/PHASE-3-POLICY-IDENTITY-DNS.md`, and add a completion record under `MEMORY/records/`.

### 22.1 Contradictions and drift between sources

| Sources | Discrepancy found |
|---|---|
| Task prompt vs. [DECISIONS.md](../DECISIONS.md) | The prompt refers to `ADR-170 (version negotiation)`. In `MEMORY/DECISIONS.md`, **ADR-170** is *"A stable direct path replaces the relay without a speed test"*. Protocol version negotiation is in **ADR-048**, **ADR-083**, and **ADR-167**. |
| [01-NETMAP.md](../../docs/PROTOCOL/01-NETMAP.md) vs. [hub.go](../../internal/controller/netmap/hub.go) | `repo_grants_netmap.go` exposes the clock-aware `ReadNetworkSnapshotForNodeAt` (filters expiry before `LIMIT`), but `hub.go` still calls the untimed `ReadNetworkSnapshotForNode` and filters expiry in Go memory. |
| [P3-05 §16.1](P3-05-acl-policy-language.md) vs. [migrations.go](../../internal/controller/store/sqlite/migrations.go) | P3-05 says migration 8 is the latest present. `migrations.go`, `00009_accounts.sql`, and `00010_sessions.sql` already include migrations 9 and 10. |
| [00-DATA-MODEL.md](../../docs/DATABASE/00-DATA-MODEL.md) header vs. body and migrations | The status line says migrations 1–7 are implemented, while the body documents migration 8 and the repo contains migrations 9 and 10. |
| [02-NETWORK-ACL-POLICY.md](../../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md) vs. ADR-026 and ADR-197 | The ACL doc still marks validation/tag authority as open under PG-02 (closed by ADR-026) and grammar details as open under PG-03 (settled by ADR-197, subject to owner reopening). |
| [01-NETMAP.md](../../docs/PROTOCOL/01-NETMAP.md) vs. [control.proto](../../proto/zedhub/control/v1/control.proto) and [digest.go](../../internal/netmapdigest/digest.go) | The netmap field table lists only P1 fields and `v1` digest domains, while `control.proto` has `1.1` relay/disco/path fields (`relay_map`, `relay_map_update`, `disco_public_key`, `home_relay_id`, `candidates`) and `digest.go` implements `EnvelopeDigestDomainV2`, `V3`, and `V4`. |
| [Template §16](../../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md) vs. ADR-004 | The template calls ADR-004 Proposed; `MEMORY/DECISIONS.md` marks ADR-004 Accepted (2026-12-02, Q-04). |
| [ADR-051](../DECISIONS.md) vs. [ADR-154](../DECISIONS.md) | ADR-051 asks for one delta per commit and snapshot/lease timestamps in `install.state`. ADR-154 accepts combined/omitted unchanged deltas and the smaller v2 record (`FixedRecordBytes = 354`). |
| [ADR-134](../DECISIONS.md) vs. FR-34 / P3-09 | ADR-134 uses `<name>.<network>.zedhub.internal`, whereas FR-34 and P3-09 use `<node>.<network>.<base-domain>` with default `zh.internal`. (Out of scope here; P3-09 resolves.) |
| ADR-194 to ADR-198 delegation | These ADRs were recorded by coordinator delegation on 2026-12-27 without prior owner review and may be reopened by the owner. |

### 22.2 Open decisions

- **`OD-P3-06-1` — What does a `1.0` or `1.1` agent receive when an active policy requires TCP, UDP, or single-family echo?**
  - `(a)` Refuse/close the stream with `FailedPrecondition`. *Cost:* a running `1.0`/`1.1` agent keeps its older (possibly wider) netmap until its `24 h` lease expires (ADR-045).
  - `(b)` Send an empty deny-all view (`peers = []`, `inbound_grants = []`) at the new `policy_revision` with no `1.2` fields. *Cost:* immediately stops existing echo traffic on un-upgraded agents, but guarantees fail-closed narrowing right away without waiting for lease expiry.
  - `(c)` Send only the dual-stack echo subset and drop TCP/UDP or single-family rules. *Cost:* violates fail-closed consistency and risks partial policy enforcement.
  - **Recommendation:** `(b)`.

- **`OD-P3-06-2` — Should protocol `1.2` `PolicyFilter` carry outbound initiation rules as well as inbound rules?**
  - `(a)` Inbound rules only (plus `may_initiate_echo` for echo). *Cost:* smaller wire size; receiving agent still enforces ACL (Hard Rule 5), but sender cannot restrict outbound SYN/UDP packets or strictly gate outbound state creation for return packets (`SG-13`).
  - `(b)` Both `inbound_rules` and `outbound_rules` in `PolicyFilter`. *Cost:* roughly doubles worst-case rule bytes (can trigger snapshot resync near the `256 KiB` delta cap); lets P3-07 populate outbound stateful-return entries strictly for permitted initiations, matching ADR-055's `grant_out4/6` model.
  - `(c)` Compact symmetric flag when outbound equals inbound. *Cost:* adds wire and parser branches for modest byte savings.
  - **Recommendation:** `(b)`.

- **`OD-P3-06-3` — How does `AuthorizationDigest` cover `PolicyFilter` on protocol `1.2`?**
  - `(a)` New domain `zedhub.netmap.v1/authorization-digest/v2` used **only** when `policy_filter.has_policy == true` (plus `EnvelopeDigestDomainV5`); echo-only/legacy views keep `v1` unchanged. *Cost:* one new digest domain and golden vector set; preserves P1/P2 golden vectors and avoids PG-51 upgrade/downgrade conflicts.
  - `(b)` Always use `v2` on `1.2` even when `has_policy == false`. *Cost:* recreates the PG-51 version-transition conflict fixed by ADR-171.
  - `(c)` Exclude `PolicyFilter` from `AuthorizationDigest` and track it in memory only. *Cost:* unsafe; breaks ADR-051/088 same-revision authorization tamper detection across restarts.
  - **Recommendation:** `(a)`.

- **`OD-P3-06-4` — Where do `InboundEchoGrant.grant_id` values come from for `1.0`/`1.1` views after a network converts to `active` policy mode?**
  - `(a)` Compute deterministically from `(network_id, source_node_id, dest_node_id)` via truncated SHA-256 (`echo-<hex>`). *Cost:* one `filter_update` replacement at conversion time; keeps compilation pure and strictly single-authority (never touches `echo_grants` after conversion).
  - `(b)` Continue reading inert `echo_grants.grant_id` rows after conversion. *Cost:* breaks single-authority isolation (P3-05 §16.3), breaks determinism after tombstone pruning, and has no ID for newly authored echo rules.
  - **Recommendation:** `(a)`.

- **`OD-P3-06-5` — What initial per-view compiled rule cap bounds `PolicyFilter` on the wire?**
  - `(a)` `256` rules per direction per view (`initial value`), merged per `(peer_node_id, family, protocol)`, with at most `64` coalesced port intervals per rule. *Cost:* rejects policies producing `> 256` distinct entries for one node; fits comfortably in the `1 MiB` snapshot limit and typically inside the `256 KiB` delta limit.
  - `(b)` `1,000` rules per direction per view (matching P3-05 document rule count). *Cost:* worst-case delta easily exceeds `256 KiB` (ADR-046) and increases memory and nftables set size.
  - **Recommendation:** `(a)`.

- **`OD-P3-06-6` — How should narrowing and widening inside one committed change be delivered?**
  - `(a)` One atomic `NetmapDelta` (`remove_peer_ids` applied before `upsert_peers`, full `policy_filter_update` replacement) installed under the ADR-029/055 deny barrier. *Cost:* one queue slot and one brief barrier pause; zero transient wide window on compliant agents.
  - `(b)` Two consecutive deltas (narrowing first, widening second) at the same `policy_revision`. *Cost:* doubles queue usage (against `MaxSubscriberQueueEntries = 8`, ADR-046) and barrier pauses, and conflicts with ADR-051's rule that one `policy_revision` maps to one `AuthorizationDigest`.
  - **Recommendation:** `(a)`.
