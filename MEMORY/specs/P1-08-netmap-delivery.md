# P1-08 — Netmap Snapshots, Deltas, and Reconnect Control

**Status:** Specified — needs owner decision (blocked on PG-09, PG-08, SG-01, SG-03, SG-13, SG-16, PG-14, PG-12, and SG-17 before implementation).

This feature specification defines the target contract for `P1-08` (netmap snapshots, deltas, and reconnect control) in the Zedhub baseline dated 2026-12-02. It connects the [P1-08 task card](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-08--netmap-snapshots-deltas-and-reconnect-control) to the [netmap specification](../../docs/PROTOCOL/01-NETMAP.md), [control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [controller architecture](../../docs/ARCHITECTURE/02-CONTROLLER.md), [reliability and failure modes](../../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md), [ADR-029](../DECISIONS.md#adr-029--early-policy-reciprocal-visibility-and-consistent-installation), and [ADR-030](../DECISIONS.md#adr-030--netmap-delivery-snapshots-plus-deltas). This specification describes target behavior only; no runtime netmap streaming code exists in the repository, and no test is claimed to have run or passed.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | `P1-08` — Netmap snapshots, deltas, and reconnect control; Phase 1 (Core Overlay). Surfaces: `controller`, `agent`, `protocol`. Depends on `P1-04` (IP allocation), `P1-07` (machine-key challenge authentication), `P1-09` authorization rules (peer visibility and inbound filter before peer distribution), and the Phase 0 foundation exit (`P0-10`). |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-02. |
| Decision status | Accepted specifications: ADR-003, ADR-004 (SQLite WAL default; Q-04), ADR-005, ADR-006, ADR-009, ADR-010, ADR-013, ADR-021, ADR-024 (single controller, no HA for 1.0; Q-11), ADR-025 (no CI for now; Q-12), ADR-029 (PG-04 early ping-only grants, SG-14 minimal reciprocal view, SG-16 deny barrier), ADR-030 (PG-09 snapshots plus deltas, transactional outbox, history epoch, 64-bit per-view sequence, no P1 resumable replay), ADR-031, ADR-032, ADR-034 (Cloudflare accepted trusted control edge). Proposed ADR dependency: ADR-019 (network lock deferred to P5; controller remains trusted for membership until enabled). Open owner decisions blocking P1-08 implementation: `PG-09` (exact wire fields, queue limits), `PG-08` (RPC service/method names, session binding, version negotiation), `SG-01` (cached-netmap validity, offline expiry, clock skew, agent restart cache persistence, revocation propagation), `SG-03` (numeric bounds for messages, collections, queues, subscriptions, deadlines, reconnect backoff), `SG-16` (wire revision fields and restart recovery details), `PG-14` (deny-barrier enforcement hook), `SG-13` (P1 ICMP/ICMPv6 classes and return-traffic semantics), `PG-12` (outbox physical schema and isolation), `SG-17` (origin authentication and tunnel stream testing), `PG-05` (NFR-03 fan-out target). |
| Traceability | Functional: `FR-01`, `FR-05`, `FR-06`, `FR-07`, `FR-08`, `FR-09`, `FR-10`, `FR-12`, `FR-13`, `FR-22`, `FR-31` (P3 full compiler; P1 subset via `P1-09`/ADR-029), `FR-32` (P3 full filter; P1 subset via `P1-09`/ADR-029), `FR-36`. Non-functional: `NFR-03`, `NFR-05`, `NFR-08`, `NFR-10`, `NFR-11`, `NFR-12`, `NFR-13`, `NFR-16`, `NFR-18`, `NFR-20`, `NFR-21`, `NFR-27`. Constraints: `C-04`..`C-09`, `C-14`, `C-15`, `C-18`, `C-25`..`C-28`, `C-31`..`C-34`, `C-37`. Acceptance: `AC-05`, `AC-07`, `AC-18` (and early alignment with `AC-06`, `AC-15`). Abuse cases: `AB-03`, `AB-04`, `AB-05`, `AB-10`, `AB-12` (early P1 visibility regression), `AB-13` (boundary alignment; P3 gate), `AB-21`, `AB-24` (baseline trust disclosure). |
| Review roles | Protocol/controller implementation review, agent/data-plane implementation review, security architecture review, and operator/reliability review (no named assignees). |

## 02 — Problem and intended outcome

Enrolled `zedhubd` agents need an up-to-date, node-specific view of their network membership, peer WireGuard public keys, assigned tunnel addresses, and inbound packet policy without polling continuously or receiving unauthorized peer inventories. At the same time, controller restarts, network interruptions, slow consumers, and reconnect floods must neither drop established WireGuard tunnels prematurely nor widen access during partial updates or stale-cache operation.

Current repository state: `proto/zedhub/control/v1/control.proto` defines only a placeholder `ControlEnvelope` (`protocol_major`, `protocol_minor`); no netmap RPCs, outbox tables, fan-out hub, sequence tracker, or agent netmap applier exist in `cmd/` or `internal/`.

Intended P1-08 outcome:
1. After TLS 1.3 connection and `P1-07` Ed25519 machine-key authentication, the controller streams an initial authorized `NetmapSnapshot` followed by strictly ordered `NetmapDelta` messages over a long-lived gRPC server-streaming RPC.
2. Each netmap view is compiled per authenticated recipient under `P1-09` and ADR-029 rules so no peer is disclosed before authorization.
3. State mutations and their outbox publication records commit atomically with required admin audit events (`ADR-030`), preventing uncommitted or rolled-back changes from reaching subscribers.
4. Agents validate recipient binding, versions, epochs, sequence continuity, and bounds before atomically installing views behind the ADR-029 deny barrier (`SG-16`), and reconnect with bounded backoff and jitter (`SG-03`) on stream loss or sequence divergence.
5. Success is demonstrated by unit, storage-outbox, protocol/fuzz, component integration, and Linux NAT-lab controller-restart tests under `AC-05`, `AC-07`, `AB-04`, `AB-05`, `AB-21`, and early `AB-12`, without unmeasured capacity claims.

This work belongs in Phase 1 because overlay connectivity (`P1-10`) and authorized peer admission (`P1-09`) depend on authenticated, sequenced distribution of addresses (`P1-04`) and peer public keys (`P1-02`/`P1-05`).

## 03 — Scope, exclusions and dependencies

**Included in P1-08:**
- Versioned netmap protobuf envelope design (draft pending `PG-09`/`PG-08`) within `zedhub.control.v1`, preserving `ControlEnvelope` compatibility.
- Transactional outbox publication from committed controller database state and serialized snapshot-cutover vs. delta fan-out (`ADR-030`).
- Per-subscriber bounded outbound queues, slow-consumer eviction/resync, connection/subscription limits, and bounded reconnect backoff with jitter (`SG-03`).
- Agent validation of recipient, network, epoch, `seq`, `base_seq`, bounds, and atomic view installation via the ADR-029 deny barrier (`SG-16`).
- Continuity of established tunnels on the last valid netmap across controller restarts within the `SG-01` offline validity contract.

**Excluded from P1-08 (later phases or out of baseline scope):**
- Resumable delta replay across reconnects (`ADR-030`: reconnects always obtain a fresh snapshot in P1).
- Relay maps, STUN/reflexive candidates, disco public keys, and NAT-traversal endpoint hints (`P2`, `PG-10`, `PG-11`).
- Full JSON ACL policy compiler, tags, groups, interactive approval transitions, node-key rotation/re-auth flows, and local DNS configuration (`P3`, `PG-03`, `PG-17`, `PG-18`).
- Subnet router (`!= /32` or `/128`) and exit-node (`0.0.0.0/0`, `::/0`) route distribution (`P4`, `ADR-015`, `PG-16`).
- Multi-network node membership (`Q-06` deferred), HA multi-controller stream ownership (`ADR-024`, `PG-20` closed), L2 bridging, mobile clients, Kubernetes operators, third-party VPN compatibility, and SaaS dependencies (`docs/PLAN/01-PRODUCT-SCOPE.md`).
- Network lock signature verification on netmap peers (`ADR-019` Proposed, P5 option).

**Dependencies:**
- `P0-10` (Phase 0 exit), `P1-01` (SQLite WAL repository & atomic audit), `P1-04` (stable IP allocation), `P1-05` (enrolled node state), `P1-06` (TLS 1.3 gRPC transport & parser bounds), `P1-07` (authenticated session from Ed25519 machine-key challenge), and `P1-09` (P1 peer-grant authorization & receiving-agent filter rules).

## 04 — Actors, ownership and permissions

| Actor / Principal | Trust & Scope | Permitted Actions | Prohibited Actions / Boundary |
|---|---|---|---|
| `zedhub-controller` | Trusted coordination & membership authority (`ADR-003`; until optional `ADR-019` network lock). | Compiles per-node netmaps from committed DB state; assigns `history_epoch`, `seq`, `base_seq`, and revision; enforces subscription/queue limits; closes unauthorized or slow streams. | Never holds or distributes node private keys; never sees plaintext user traffic; never emits uncommitted state; never sends peers outside `P1-09` grants. |
| Authenticated `zedhubd` agent | Untrusted network peer holding its own private keys; scoped to one node in one network (`ADR-010`). | Opens outbound TLS 1.3 gRPC stream after `P1-07` machine-key auth; receives only its own compiled netmap view; applies view via deny barrier; reconnects with backoff. | Cannot subscribe to another node's or another network's view (`01-NETMAP.md`); cannot select a network by request payload alone; cannot widen `AllowedIPs` or bypass local filter. |
| Unauthenticated / revoked / disabled / expired caller | Untrusted external or stale principal. | May attempt `P1-07` handshake (rate-bounded). | Never receives a netmap stream or peer list; active stream is terminated or updated to remove/revoke access upon `disabled`/`removed`/`expired` transition (`09-ENROLLMENT-AND-NODE-LIFECYCLE.md`). |
| Bootstrap / future RBAC admin (`owner`, `network-admin`) | Global (`owner`) or single-network (`network-admin`) per `ADR-026` and [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md). | Mutates network membership, node lifecycle, or P1-09 peer grants via authorized `P1-03` admin CLI (and P3/P4 `/api/v1` API), triggering atomic outbox records. | `network-auditor` and `member` cannot mutate membership or grants; UI hiding never substitutes for authorization. |
| Cloudflare Tunnel edge (`ADR-021`, `ADR-034`) | Accepted trusted control-plane edge in tunnel deployments. | Terminates client TLS and proxies gRPC to `cloudflared` -> controller over authenticated/encrypted origin path (`SG-17`). | Reads/may alter control-plane traffic (`SG-17`), so operators requiring edge untrustworthiness must use direct public-address controller deployment (`ADR-034`). Never sees node private keys or WireGuard user traffic. |

## 05 — User flows and state transitions

| Initiator | Prior State | Authorization | Event | Resulting State | Observable Output |
|---|---|---|---|---|---|
| Authenticated `zedhubd` | `active` node, `P1-07` auth complete, no stream | Valid controller session for `(network_id, node_id)` | Subscribe to netmap RPC | Stream registered; consistent committed read taken; snapshot cutover serialized with outbox (`ADR-030`) | Initial `NetmapSnapshot` (`seq = 1` or cutover `seq`, `base_seq = 0`) sent and installed behind deny barrier; overlay gate opens on verify. |
| Unauthenticated / `disabled` / `removed` / `expired` caller | Non-active or unverified session | Rejected by `P1-07` / lifecycle check | Attempt netmap subscribe | No subscription created; existing session terminated | Explicit gRPC auth/permission failure (`Unauthenticated` / `PermissionDenied`); `DET-01`/`DET-06` safe event; zero peer disclosure. |
| Controller outbox worker | Active subscriber at `seq = N` | Committed DB mutation + audit + outbox row | Outbox dispatches view change for affected recipient | Enqueued delta `seq = N+1, base_seq = N` (or per-recipient compiled delta) | Agent validates `epoch` and `base_seq == installed_seq`, runs deny barrier, advances `installed_seq = N+1`. |
| Controller / Agent | Active subscriber at `(epoch, seq = N)` | Valid stream | Duplicate delivery (`seq == N` with identical content/hash) | Installed view unchanged | No-op; no deny-barrier churn; diagnostic counter only. |
| Agent | Active subscriber at `(epoch, seq = N)` | Valid stream | Gap (`seq > N+1`), stale/reordered (`seq < N`), wrong `base_seq != N`, or epoch change | Local delta rejected; stream closed/cancelled by agent | Agent does **not** apply delta speculatively; resubscribes with backoff (`SG-03`) for a fresh `NetmapSnapshot`; keeps last valid map only if within `SG-01` limits. |
| Controller hub | Slow subscriber queue full (`SG-03` limit reached) | Authenticated stream exceeding outbound queue bound | New outbox update overflows queue | Controller drops/cancels slow stream (`ResourceExhausted` / `Aborted` + reset) | Slow consumer evicted without blocking healthy peers (`AB-05`); agent reconnects with backoff for fresh snapshot. |
| Agent (deny-barrier failure) | Candidate view valid on wire, gate closed | Valid stream | Kernel/wireguard-go/filter install returns error | Gate remains **closed** (`ADR-029`, `SG-16`); failed view not marked active | Overlay traffic blocked (fail closed); error logged without secrets (`AB-21`); recovery via fresh higher-revision view or operator intervention (`SG-16`). |
| Controller restart / outage | Agent has valid installed netmap at `(E1, N)` | Previously authorized netmap | Stream disconnects; controller restarts with new `history_epoch = E2` | Tunnels stay up on last netmap within `SG-01` validity; stream reconnects with jittered backoff | On reconnect, agent receives new `NetmapSnapshot` in `E2`, reconciles state via deny barrier; if `disabled`/`removed`/`expired`, access is revoked. |
| Admin (`P1-03`/`P1-09`) | Active peer grant A -> B | Authorized admin + atomic audit tx | Node B `disabled`/`removed` or A->B grant revoked | Outbox emits delta removing peer/filter; flows cleared behind deny barrier | Agent closes gate, clears disallowed flows, removes peer/filter, reopens gate; B can no longer communicate. |
| Controller sequence exhaustion | `seq` approaches `uint64` ceiling | Internal controller invariant | History epoch rollover (`ADR-030` accepted PG-09 option A) | Controller starts fresh `history_epoch`, resets streams or forces fresh snapshot | No `seq` wraparound in place; agents resubscribe and install fresh snapshot. |

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| `FR-01`, `FR-06` | Bind every netmap envelope and compiled view to the node's single network and controller-allocated stable IPv4/IPv6 addresses. | Envelope contains `network_id` and `recipient_node_id`; cross-network peer injection or address mismatch fails validation. | `P1-08` unit & integration view-isolation tests (`AB-03`, `AB-12`). |
| `FR-05`, `FR-09` | Respect `active`, `expired`, `disabled`, and `removed` lifecycle states on subscribe and delta updates; keep established tunnels operating across controller restart within `SG-01` validity. | Non-active nodes cannot open ordinary streams; controller restart preserves established ping traffic in lab without dropping valid tunnels, then reconciles on reconnect. | `P1-08` / `P1-10` Linux lab restart test (`AC-07`, `AB-13` boundary). |
| `FR-07`, `FR-08` | Deliver authorized netmap updates over outbound TLS 1.3 gRPC server-streaming after `P1-07` authentication; reconnect with bounded jittered backoff. | Initial `NetmapSnapshot` precedes any `NetmapDelta`; disconnects trigger bounded backoff reconnect without competing concurrent streams per node. | `P1-08` stream lifecycle & backoff tests (`AC-05`, `AB-05`). |
| `FR-10`, `FR-12` | Never include machine, node, or disco private keys, pre-auth keys, passwords, sessions, or API tokens in netmaps, outbox payloads, or diagnostics. | Protobuf schema has public keys only; secret-redaction tests pass with synthetic canaries across success and failure paths. | `P1-08` schema check & `AB-21` canary suite. |
| `FR-13`, `FR-31`, `FR-32` (`ADR-029`) | Distribute only `P1-09`-authorized peers (minimal reciprocal view for audited A->B ICMP/ICMPv6 echo grants) with exact `AllowedIPs`; apply atomically behind the deny barrier (`SG-16`). | Unauthorized peers are absent from snapshots and deltas; failed filter/peer install keeps overlay packet gate closed; no old-view replay rollback. | `P1-08`/`P1-09` visibility & deny-barrier tests (`AB-03`, `AB-12`, `SG-16`). |
| `FR-22` | Fail closed on TLS, authentication, envelope validation, sequence divergence, or filter installation errors; never open an unfiltered or plaintext path. | Rejected deltas trigger resync without partial application; failed install keeps packet gate closed. | `P1-08` negative validation & failure-injection tests (`AB-04`, `AB-10`). |
| `FR-36` (`ADR-030`) | Persist outbox publication records in the same database transaction as the state mutation and required audit event; build snapshots from one consistent committed read serialized against outbox cutover. | Rolled-back DB transactions never emit deltas; concurrent mutations during snapshot cutover are neither lost nor duplicated out of order. | `P1-08` SQLite transaction/cutover concurrency tests (`AC-18`). |

No existing functional requirement is weakened or silently modified. `FR-31`/`FR-32` full ACL compiler behavior remains P3; P1-08 enforces the `ADR-029` P1 grant subset.

## 07 — Quality targets and measurement

Applicable quality requirements: `NFR-03` (netmap fan-out latency), `NFR-05` (nodes per controller), `NFR-08`, `NFR-10`, `NFR-11`, `NFR-12`, `NFR-13`, `NFR-16`, `NFR-18`, `NFR-20`, `NFR-21`, `NFR-27`.

Per `Q-02`, the first-deployment scale is an `initial target` of up to **5 networks**, **50 nodes per network**, and **20 concurrent relayed sessions** (P2). Per `PG-05` and [Performance Targets and Method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md), the concrete numerical acceptance thresholds for `NFR-03` (netmap fan-out latency) and `NFR-05` (sustained node population under churn) are **unresolved (`PG-05`)**. No unmeasured latency, throughput, memory, or capacity threshold is claimed or invented here.

When measured in P1-13 / P5 under [00-TARGETS-AND-METHOD.md](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md):
- **Measurement boundary:** elapsed time from database commit of a membership or grant mutation (controller clock / harness monotonic observation) to completion of deny-barrier verification at each connected eligible agent, recorded across all eligible recipients including disconnected or timed-out streams (never reporting only fast recipients).
- **Required metadata:** source commit, Go toolchain (`go1.26.9`), host OS/kernel/CPU/RAM, SQLite WAL configuration, agent WireGuard backend (`wireguard-go` vs. Linux kernel), network topology/delay, visibility density, and distributions (median, p95, p99, max, failure counts).
- **Label discipline:** any numerical bound proposed under `SG-03` before measurement is labelled `initial value` and gates overload protection (`AB-04`/`AB-05`), not a performance guarantee.

## 08 — Architecture and trust boundaries

```text
+-------------------------------------------------------------------------------+
| zedhub-controller (Linux)                                                    |
|  [Authorized Mutation + Audit + Outbox Tx] ---> SQLite WAL                    |
|                     |                                                         |
|                     v (committed reads only)                                  |
|  [Outbox Dispatcher] ---> [Per-Node View Compiler (P1-09 / ADR-029)]          |
|                     |                                                         |
|                     v (serialized cutover + bounded per-subscriber queue)     |
|  [gRPC Netmap Stream Server]                                                  |
+-------------------------------------+-----------------------------------------+
                                      | Outbound TLS 1.3 (TCP 443)
                                      | (via Cloudflare Tunnel in ADR-021/034,
                                      |  or direct public controller TLS)
                                      v
+-------------------------------------------------------------------------------+
| zedhubd (Linux P1 agent)                                                     |
|  [Bounded Protobuf Parser] -> [Envelope/Epoch/Seq Validator]                  |
|                     |                                                         |
|                     v (complete candidate view validated)                     |
|  [SG-16 Deny Barrier: close gate -> clear stale flows -> install WG/filter    |
|                       -> verify -> reopen gate]                               |
|                     |                                                         |
|                     v                                                         |
|  [WireGuard (wireguard-go / kernel) + Inbound Packet Filter]                  |
+-------------------------------------------------------------------------------+
```

**Trust boundaries and custody:**
- **Membership and policy authority:** `zedhub-controller` is fully trusted for membership and netmap compilation until optional Phase 5 network lock (`ADR-019` Proposed; `AB-24`).
- **Control-plane edge (`ADR-021`, `ADR-034`):** When deployed behind Cloudflare Tunnel, Cloudflare terminates client TLS and can read/alter netmap envelopes (peer identities, public keys, tunnel addresses, endpoint hints). The origin link from `cloudflared` to the controller must be authenticated and encrypted (`SG-17`). Operators who cannot accept this trust boundary must deploy the controller on its own public IP (`ADR-034`).
- **Private keys and user plaintext:** Node private keys never leave `zedhubd`; controller and Cloudflare never hold node private keys and never see plaintext user traffic (`C-08`, `C-25`).
- **Receiving-agent enforcement:** Even though the controller filters peer visibility (`AB-12`), `zedhubd` still enforces exact `AllowedIPs` (`AB-03`) and inbound packet filtering (`ADR-029`) on every received packet.

## 09 — Control protocol contract

Per [Control Protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) and [Netmap](../../docs/PROTOCOL/01-NETMAP.md):
- **Transport:** Outbound `zedhubd` gRPC over TLS 1.3 on TCP port 443; server identity and certificate verified; no plaintext, anonymous, or TLS < 1.3 fallback (`FR-07`, `FR-22`).
- **Authentication binding:** Netmap subscription requires an active authenticated session established via `P1-07` Ed25519 machine-key challenge signature bound to a controller-created attempt/session identifier (`ADR-034`; exact transcript and session representation remain open in `PG-08`/`SG-02`). Unauthenticated streams are rejected immediately.
- **Version compatibility (`NFR-21`, `C-34`):** Current committed `proto/zedhub/control/v1/control.proto` defines `ControlEnvelope` (`protocol_major = 1`, `protocol_minor = 2`). All new messages belong in `zedhub.control.v1` and must pass `buf lint` and `buf breaking` (`FILE` mode in `proto/buf.yaml`) against committed `main`. Removed field numbers and names must never be reused; incompatible major versions fail explicitly (`PG-08`).

**DRAFT Protobuf Proposal — PENDING `PG-09` and `PG-08` Owner Approval (do not implement or copy into `.proto` before approval):**

```protobuf
// DRAFT — PENDING PG-09 / PG-08 APPROVAL. Field numbers and names are provisional.
service ControlService {
  // Server-streaming RPC opened only after P1-07 machine-key session auth.
  // Exact RPC factoring (auth RPCs vs stream metadata) remains PG-08.
  rpc SubscribeNetmap(SubscribeNetmapRequest) returns (stream NetmapEnvelope);
}

message SubscribeNetmapRequest {
  uint32 protocol_major = 1;
  uint32 protocol_minor = 2;
  // Optional last-observed state for diagnostics/telemetry only; P1 always returns
  // a full NetmapSnapshot (no resumable replay in P1 per ADR-030).
  uint64 last_history_epoch = 3;
  uint64 last_seq = 4;
}

message NetmapEnvelope {
  uint32 protocol_major = 1;
  uint32 protocol_minor = 2;
  string network_id = 3;         // Tenant binding (ADR-010, ADR-030)
  string recipient_node_id = 4;  // Authenticated node binding (ADR-030)
  uint64 history_epoch = 5;      // Distinguishes controller restarts & seq exhaustion (ADR-030)
  uint64 seq = 6;                // Unsigned 64-bit per-view sequence, >= 1 (ADR-030)
  uint64 base_seq = 7;           // 0 for snapshot; must equal installed seq for delta (ADR-030)
  uint64 policy_revision = 8;    // Monotonic revision for SG-16 deny-barrier & higher-rev rollback
  int64 generated_unix_ns = 9;   // Informational only; never used for ordering or expiry trust

  oneof payload {
    NetmapSnapshot snapshot = 10;
    NetmapDelta delta = 11;
    // Future: ResyncNotice if graceful server-side reset signal is selected in PG-09
  }
}

message NetmapSnapshot {
  SelfNode self = 1;
  repeated PeerView peers = 2;
  repeated InboundEchoGrant inbound_grants = 3; // P1 ADR-029/PG-04 subset; P3 adds compiled ACL
  // Reserved for P2 relay_map and P3 dns_config
}

message NetmapDelta {
  optional SelfNode self_update = 1;
  repeated PeerView upsert_peers = 2;
  repeated string remove_peer_ids = 3;         // Removes peer keys, addresses, endpoints, grants together
  optional InboundFilterUpdate filter_update = 4; // Explicit full replacement or rule delta (pending PG-09/SG-16)
}

message SelfNode {
  string node_id = 1;
  string network_id = 2;
  NodeLifecycleState lifecycle_state = 3;
  bytes node_public_key = 4;     // 32-byte Curve25519 WireGuard public key
  repeated string addresses = 5; // Stable CIDR/IPs allocated by P1-04
  int64 node_key_expires_unix_s = 6; // Validity metadata; offline enforcement remains SG-01
}

message PeerView {
  string node_id = 1;
  bytes node_public_key = 2;     // 32-byte Curve25519 WireGuard public key
  repeated string allowed_ips = 3; // Exact assigned addresses (+ P4 approved routes only)
  repeated string endpoints = 4;   // P1 direct reachable endpoint (if any); P2 candidates
  NodeLifecycleState lifecycle_state = 5;
  int64 node_key_expires_unix_s = 6;
}

message InboundEchoGrant {
  string grant_id = 1;
  string source_node_id = 2;     // Initiator permitted to send ICMP/ICMPv6 echo request
  repeated string source_ips = 3;
  // Exact ICMP/ICMPv6 classes and return-traffic semantics remain open in SG-13
}

message InboundFilterUpdate {
  bool replace_all = 1;
  repeated InboundEchoGrant grants = 2;
  repeated string remove_grant_ids = 3;
}

enum NodeLifecycleState {
  NODE_LIFECYCLE_STATE_UNSPECIFIED = 0;
  NODE_LIFECYCLE_STATE_PENDING = 1;
  NODE_LIFECYCLE_STATE_ACTIVE = 2;
  NODE_LIFECYCLE_STATE_EXPIRED = 3;
  NODE_LIFECYCLE_STATE_DISABLED = 4;
  NODE_LIFECYCLE_STATE_REMOVED = 5;
}
```

**Sequencing, serialization, and bounds rules:**
1. **Consistent snapshot cutover (`ADR-030` accepted PG-09 option A):** On subscribe, the controller reads the node's authorized state in one consistent committed database snapshot (`READ`/`SNAPSHOT` transaction) while holding/coordinating with the per-node hub cutover lock/sequence counter so any commit serialized *before* the read is reflected in the snapshot and any commit serialized *after* the read is queued as a consecutive delta starting at `base_seq = snapshot.seq`, never lost and never duplicated out of order.
2. **Delta validation on agent:**
   - Reject if `network_id` or `recipient_node_id` does not match the agent's authenticated identity.
   - Reject if `protocol_major` is unsupported.
   - Snapshot: must have `base_seq == 0` and `seq >= 1`. Replaces current installed base (even across `history_epoch` change).
   - Delta: must match active `history_epoch`, have `base_seq == installed_seq`, and `seq == installed_seq + 1` (and `policy_revision >= installed_policy_revision`).
   - Exact duplicate (`epoch == installed_epoch && seq == installed_seq` with identical canonical payload digest): treat as no-op (`01-NETMAP.md`).
   - Conflicting duplicate (same `(epoch, seq)` with different digest), gap (`seq > installed_seq + 1`), stale (`seq < installed_seq`), wrong `base_seq`, or epoch mismatch on a delta: **do not apply speculatively**; close stream and resubscribe with backoff for a fresh snapshot (`ADR-030`).
3. **Bounds (`SG-03`, `AB-04`, `AB-05`) — ALL NUMERIC VALUES OPEN IN `SG-03`:**
   - Maximum encoded gRPC message size (agent receive & controller send), maximum `peers` count per snapshot/delta, maximum `addresses`/`allowed_ips`/`endpoints` per peer, maximum `inbound_grants` per view, maximum active subscriptions per node (target: 1 active stream, replacing or rejecting duplicates), maximum concurrent handshakes/subscribes, per-subscriber outbound queue depth, send/write deadlines, keepalive intervals, and reconnect backoff (`initial`, `max`, `multiplier`, `jitter`) are **open in `SG-03`** and block implementation until approved.
   - Every decoder must enforce gRPC/protobuf size and collection limits before allocating slices or maps and have a dedicated `go test -fuzz` target (`C-28`, `AB-04`).

## 10 — Data plane and WireGuard

Netmap delivery (`P1-08`) supplies the authenticated inputs consumed by `P1-09` and `P1-10`:
- **Encryption boundary:** User packets are encrypted end-to-end by WireGuard (`wireguard-go` default on Linux; Linux kernel WireGuard when available per `ADR-002`). The controller and netmap stream never touch user traffic.
- **Exact `AllowedIPs` (`C-26`, `AB-03`):** For every peer in `NetmapSnapshot` / `NetmapDelta`, `allowed_ips` is strictly the peer's `P1-04`-assigned overlay IPv4/IPv6 host addresses (`/32` and `/128` in P1; subnet/exit routes remain P4). Agent validation rejects any peer entry containing `0.0.0.0/0`, `::/0`, or any unapproved prefix in P1.
- **Minimal reciprocal visibility (`ADR-029`, `SG-14`):** If an audited A->B ping grant exists, both A and B receive a `PeerView` for the other containing only identity, WireGuard public key, and tunnel addresses (plus reachable P1 endpoint if any); B receives **no** `InboundEchoGrant` permitting A-directed initiation, and unrelated node C receives neither A nor B.
- **SG-16 Deny barrier (`ADR-029`):** Every accepted snapshot or delta transitions the local data plane through the atomic barrier:
  1. Parse and fully validate the candidate view (`SelfNode`, `PeerView`s, `AllowedIPs`, bounds, grants, monotonic `policy_revision`). If invalid, reject and resubscribe without opening or altering the active gate.
  2. Close the overlay packet gate (drop all inbound and outbound overlay traffic except already-authenticated control-plane traffic outside the tunnel).
  3. Clear tracked flows / conntrack entries that are no longer allowed by the candidate view.
  4. Apply WireGuard peer keys, `AllowedIPs`, endpoints, local addresses/routes, and receiving-agent inbound filter rules.
  5. Verify that peers, `AllowedIPs`, routes, and inbound filter rules match the candidate view.
  6. Reopen the overlay packet gate.
  - **Failure:** If step 3, 4, or 5 fails, keep the packet gate **closed** (`fail closed`, `FR-22`) and mark the local view dirty/unapplied until reconciled by a higher-revision valid view (`SG-16`). Rollback never replays an old `seq` or lower `policy_revision`.
  - **Open dependency:** The exact Linux enforcement hook (`wireguard-go` tun/device wrapper vs. agent-owned `nftables` table) remains open in `PG-14`; exact P1 ICMP/ICMPv6 classes remain open in `SG-13`.

## 11 — Agent and local host integration

Within `zedhubd`:
- **Stream lifecycle ownership:** One controller-stream coordinator goroutine (owned by the `zedhubd` daemon lifecycle `context.Context`) manages TLS dial, `P1-07` authentication, `SubscribeNetmap` read loop, heartbeat/keepalive timeouts, and backoff timer (`00-GO-STANDARDS.md`). `zedhub down` or daemon shutdown cancels the context, closes the stream cleanly, and joins all goroutines before interface teardown (`P1-10`).
- **Separation from WireGuard data plane (`FR-09`):** Cancelling or disconnecting the control stream **must not** tear down the WireGuard interface or drop established peer tunnels when a valid cached/installed netmap remains within `SG-01` validity rules.
- **Local control socket (`P1-11`, `SG-06`, `AB-20`):** `zedhub status` reads a sanitized summary of control-stream state (connected/reconnecting/offline, `history_epoch`, `seq`, `policy_revision`, authorized peer summaries) over the privileged local socket (root + explicitly configured operator group only). Raw netmap envelopes, peer inventories outside `P1-09` visibility, private keys, and credentials are never exposed.
- **Agent-restart netmap persistence:** Whether `zedhubd` persists the last valid netmap on disk across an agent process restart during a controller outage (and how integrity/expiry are checked at startup) is **open in `SG-01`**. Until `SG-01` is resolved, no unauthenticated or expired persistent cache may be assumed.

## 12 — NAT traversal, roaming and path selection

Not applicable in Phase 1 (`P2` scope): `P1-08` does not distribute STUN reflexive candidates, disco public keys, UPnP/NAT-PMP/PCP hints, or roaming probe schedules (`PG-10`, `PG-13`, `SG-11`).
- **Boundary proving no effect in P1:** In P1 (`P1-10`), peer endpoints in `PeerView` are limited to statically configured/reported reachable addresses needed for the P1 reachable-peer-to-NATed-peer lab topology (`TASKS/PHASE-1-CORE-OVERLAY.md`), and no disco probing runs.
- **Forward compatibility (`NFR-21`):** `PeerView` and `NetmapDelta` in `zedhub.control.v1` reserve extensibility for P2 candidate updates without breaking P1 fields (`buf breaking` compatible).

## 13 — Relay behavior and resource limits

Not applicable in Phase 1 (`P2` scope): `P1-08` does not populate `relay_map`, distribute controller-signed relay tokens, or trigger home-relay latency selection (`PG-11`, `SG-04`).
- **Boundary proving no effect in P1:** No relay service (`zedhub-relay`) runs in P1; `NetmapSnapshot` carries no relay endpoints or relay credentials (`01-NETMAP.md` notes relay-token placement in netmap vs. separate RPC remains open in `PG-11`).

## 14 — Keys, enrollment and lifecycle

- **Key separation (`ADR-006`, `03-KEY-MANAGEMENT.md`):**
  - Ed25519 **machine key** authenticates the control connection (`P1-07`) before `SubscribeNetmap` is permitted.
  - Curve25519 **node key** public key is distributed in `SelfNode` and `PeerView` for WireGuard peer configuration. Private keys remain strictly on the generating node (`C-08`).
- **Lifecycle state enforcement (`09-ENROLLMENT-AND-NODE-LIFECYCLE.md`):**
  - Only `active` nodes may hold an ordinary active netmap subscription.
  - Transition to `disabled` or `removed` (`ADR-032` P1 transitions) commits with an audit event and outbox record: the controller terminates the target node's active netmap stream (if connected) and emits deltas removing the target node from all authorized peers' `PeerView`s and `InboundEchoGrant`s.
  - Re-enabling a `disabled` node (`disabled -> active` with unexpired node key per `ADR-032`) allows new subscription and emits deltas restoring authorized peer views.
  - `pending` nodes are not activated in P1 (`ADR-032` fails closed on approval-required networks in P1).
- **Node-key expiry (`ADR-006`, `SG-01`, `AB-13`):**
  - Default node-key lifetime is **180 days (`initial value`)**. `SelfNode` and `PeerView` carry `node_key_expires_unix_s` (pending `PG-09`).
  - How an offline agent judges expiry under clock skew, and whether/when cached-netmap validity expires independently during controller outage, remain **open in `SG-01`**. P1-08 preserves expiry metadata in the contract and must not invent offline grace windows.

## 15 — Identity, admin authorization and network ACL

- **Subscription authorization:** Controller verifies the `P1-07` authenticated `(network_id, node_id)` and checks current `active` lifecycle state before starting the stream and before each delivered update. Request parameters in `SubscribeNetmapRequest` cannot select another node or network (`00-CONTROL-PROTOCOL.md`).
- **Peer visibility and ACL compilation (`P1-09`, `ADR-029`):**
  - Controller filters every snapshot and delta through `P1-09` peer-grant compilation before serialization.
  - For an A->B grant, A receives `PeerView(B)` and B receives `PeerView(A)` (minimal reciprocal view), while only B receives `InboundEchoGrant(A -> B)` for receiving-agent enforcement (`SG-14`). Node C receives neither A nor B.
  - Grant removal or node disable/removal compiles a delta removing both the `PeerView` and `InboundEchoGrant` so neither endpoint retains stale tunnel keys or filter rules.
- **No UI/client bypass:** Filtering happens server-side before transmission (minimizing inventory disclosure per `AB-12`) AND packet filtering happens on the receiving agent per packet (`AB-03`, `AB-11` early subset).

## 16 — Data model, transactions and migration

Per [Data Model](../../docs/DATABASE/00-DATA-MODEL.md) and `ADR-030`:
- **Transactional outbox (`ADR-030`):** Every administrative mutation affecting netmap state (node enrollment `P1-05`, node `disabled`/`removed`/`active` transition `P1-03`, IP allocation `P1-04`, or P1-09 A->B peer-grant create/revoke) must write:
  1. the domain row mutation,
  2. the required audit event (`FR-36`, `C-27`), and
  3. an outbox notification record (carrying monotonic commit sequence / affected network and node scope, never private keys or raw secrets)
  inside **one SQLite WAL database transaction**.
- **Rollback safety:** If any of the three writes fails, the transaction rolls back and no outbox event is published (`AB-01`, `AC-18`).
- **Transient vs. durable state:** Active gRPC stream handles, per-subscriber outbound queues, and ephemeral per-view `(history_epoch, seq)` delivery state are in-memory controller runtime state unless `PG-12` explicitly specifies durable outbox retention/checkpointing. Netmap payloads themselves need not be duplicated as long-term archives (`00-DATA-MODEL.md`).
- **Open physical schema (`PG-12`):** Exact SQLite outbox table columns, primary keys, indexes, retention/pruning, and WAL isolation/busy-timeout configuration remain **open in `PG-12`** and must be settled before P1-01/P1-08 DB implementation.

## 17 — REST API, CLI and console

- **REST API (`/api/v1`) and Console (`P4`):** `P1-08` adds no REST endpoint or console UI. Administrative mutations that trigger netmap updates are invoked via `P1-03` (`zedhub-controller admin ...`); any future `/api/v1` endpoints in P3/P4 share the same domain service and transactional outbox (`C-23`, `FR-37`).
- **CLI (`P1-12`):** `zedhub status` surfaces local netmap synchronization state (stream status, last `history_epoch`/`seq`/`policy_revision`, authorized peer list within `P1-09` visibility) via `P1-11` local socket, without exposing raw netmap dumps or credentials (`01-NETMAP.md`, `AB-21`).

## 18 — Addressing, routing and DNS

- **Addressing (`P1-04`, `ADR-009`, `ADR-031`):** `SelfNode.addresses` and `PeerView.allowed_ips` carry only controller-allocated stable per-network IPv4 (configurable prefix, default from `100.64.0.0/10`) and IPv6 ULA (`/48` per network) host addresses. Removed nodes' addresses are never reused in P1 (`ADR-031`), preventing stale cached netmaps from misdirecting traffic to a newly enrolled node at an old IP.
- **Routing (`P4`):** Subnet routes and exit routes (`0.0.0.0/0`, `::/0`) are excluded in P1 (`ADR-015`, `PG-16`).
- **DNS (`P3`):** Local internal DNS (`zh.internal`, `ADR-014`) and split-DNS configuration are excluded in P1 (`PG-17`).

## 19 — Failures, recovery and compatibility

| Failure class | Required behavior and open gaps |
|---|---|
| Controller loss or partition | Established WireGuard tunnels continue using the last valid installed netmap (`FR-09`, `NFR-16`). New grants, enrollments, and revocations cannot arrive during the outage (`10-RELIABILITY-AND-FAILURE-MODES.md`). Cached-netmap max lifetime, offline revocation exposure bounds, and whether an agent restart preserves cached state across an outage remain **open in `SG-01`**. |
| Controller process restart | On restart, the controller initializes a new `history_epoch` (`ADR-030`) so stale deltas from pre-restart sessions are never misapplied. Reconnecting agents receive a fresh `NetmapSnapshot` compiled from committed SQLite WAL state and reconcile via the deny barrier (`SG-16` restart recovery details remain open). |
| Agent disconnect / reconnect storm | Agent cancels stale stream, closes no active valid tunnel, and reconnects with bounded exponential backoff + jitter (`SG-03`). Controller enforces per-node stream uniqueness (replacing or rejecting duplicate streams) and global admission/handshake rate bounds (`AB-05`, `SG-03`). |
| Slow consumer / queue overflow | Controller maintains a bounded per-subscriber queue (`SG-03`). When full, controller drops the slow subscriber's stream explicitly rather than blocking the outbox dispatcher or growing unbounded memory (`AB-05`). Agent reconnects with backoff for a fresh snapshot. |
| Host interruption / failed install | If the agent fails mid-install during the ADR-029 deny barrier, the overlay packet gate stays **closed** (`SG-16`); no partial or permissive state is left active. On agent shutdown (`zedhub down`), owned interface/routes are cleaned up cleanly (`P1-10`, `SG-06`). |
| Clock skew | Sequence numbers (`seq`, `base_seq`) and `history_epoch` govern update ordering; wall-clock timestamps (`generated_unix_ns`) are never used for ordering (`01-NETMAP.md`). How node-key expiry and cached-netmap validity behave under forward/backward host clock skew remains **open in `SG-01`**. |
| Mixed versions | Schema stays within `zedhub.control.v1` and passes `buf breaking` (`NFR-21`). Unsupported `protocol_major` or unknown incompatible fields fail closed with an explicit protocol error; no downgrade to unauthenticated or unfiltered mode (`AB-10`). Exact version negotiation rules remain **open in `PG-08`**. |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| `AB-03` | Tunnel source-IP spoofing via wide `AllowedIPs` in netmap | Controller emits exact `P1-04` host addresses only; agent rejects wider prefixes before WireGuard config (`SC-05`, `SC-06`). | `DET-03`: source-validation/filter drops and rejected netmap config (no payload logging). | Inject netmap with `/24` or `0.0.0.0/0` `allowed_ips` in P1; agent rejects update and closes/keeps gate closed (`P1-08`/`P1-09`). |
| `AB-04` | Malformed, truncated, deeply nested, or oversized `NetmapEnvelope` / collections | Protobuf/gRPC size limits before allocation; bounded peer/address/grant slice counts; fuzzed decoders (`SC-08`, `C-28`). | `DET-02`: parser rejection class, message-size class, stream reset count. | Fuzz netmap decoder (`go test -fuzz`); test over-limit messages and huge repeated fields fail without panic or OOM (`P1-08`, `P5` campaign). |
| `AB-05` | Reconnect storm, duplicate subscriptions, or slow-consumer memory exhaustion | Bounded per-subscriber queues, max 1 active stream per node, admission rate limits, agent jittered backoff (`SC-08`, `NFR-20`). | `DET-02`: active subscription gauge, reconnect rate, queue-eviction counter. | Flood concurrent subscriptions and stall a consumer reader while emitting updates; controller memory stays bounded and healthy peers still receive updates (`P1-08`). |
| `AB-10` | Downgrade or fail-open on stream error or deny-barrier failure | TLS 1.3 required; failed view validation or install keeps packet gate closed; no plaintext fallback (`SC-01`, `SC-02`). | `DET-02`, `DET-03`: stream failure and gate-closed error signals. | Inject install failure inside deny barrier and invalid TLS/version; verify zero packets pass gate (`P1-08`/`P1-09`/`P1-10`). |
| `AB-12` | Unauthorized peer-list disclosure via snapshot, delta, or reconnect | Per-node `P1-09`/`ADR-029` view compilation before serialization; recipient binding check on agent (`SC-05`). | `DET-06`: unexpected view-mismatch or cross-scope rejection events. | Early P1 visibility regression: nodes A, B (granted A->B), and unrelated C; verify C's snapshots and deltas never contain A or B (`P1-08`, full gate `P3`). |
| `AB-13` | Expired/disabled/removed node retains access via cached netmap or reconnect | Lifecycle check on subscribe; revocation delta on `disabled`/`removed`; `node_key_expires_unix_s` enforced per `SG-01` (`SC-04`). | `DET-06`: lifecycle state transitions, expiry rejections, revision updates. | P1 boundary tests for `disabled`/`removed` stream termination and peer removal; full expiry/clock-skew matrix on `SG-01` resolution and `P3` gate. |
| `AB-21` | Secrets or raw netmaps leaked in logs, errors, metrics, or test fixtures | Structured redaction; no private keys or tokens in netmaps; no raw netmap dumps in logs/metrics (`SC-11`, `SC-20`). | `DET-08`: synthetic canary scans across captured logs, errors, and metrics. | Run synthetic canary values through stream errors, slow-consumer evictions, and deny-barrier failures; assert zero canary/raw-netmap leaks (`P1-08`). |
| `AB-24` | Compromised controller invents rogue peer in netmap | Baseline trust limit explicitly documented (`SC-17`); optional P5 network lock (`ADR-019` Proposed) not yet active. | `DET-06`, `DET-10`: audit/revision inspection (untrusted if controller host compromised). | Document baseline trust boundary in P1; rogue-peer rejection tests deferred to P5 if `ADR-019` is approved (`SG-08`). |

## 21 — Test plan, acceptance and evidence

Every `P1-08` test uses synthetic identities and isolated fixtures (`C-30`). No test is claimed to have run or passed in this specification.

| Layer | Planned test cases | AC / AB mapping | Evidence to retain |
|---|---|---|---|
| Unit / property | Envelope validation (recipient/network mismatch, version check); sequence state machine (`snapshot`, consecutive `delta`, exact duplicate no-op, gap, stale `seq`, wrong `base_seq`, epoch change, `uint64` epoch rollover); backoff + jitter bounds; narrow `AllowedIPs` rejection. | `AC-05`, `AC-07`, `AB-03`, `AB-04`, `AB-10` | `go test -race` output, table-driven test matrix. |
| Contract & fuzz | `buf lint`, `buf breaking` against committed `main`, reproducible `go generate` / proto generation check; Go fuzz target (`FuzzDecodeNetmapEnvelope`) covering malformed, truncated, and oversized inputs. | `NFR-21`, `NFR-13`, `AB-04` | Exact `buf` tool versions, commit hash, fuzz seed/corpus and crash-free run log. |
| Storage integration | Real SQLite WAL tests for transactional commit of `(mutation + audit + outbox)`, rollback on audit/outbox failure, and serialized snapshot cutover vs. concurrent commits (no lost or duplicated updates). | `AC-18`, `FR-36` | `go test -race` against SQLite WAL with fault injection. |
| Component integration | Authenticated vs. unauthenticated subscribe; `disabled`/`removed` stream termination and peer removal delta; slow consumer eviction under queue limit (`AB-05`); reconnect storm bounded load (`AB-05`); `A->B` vs. `C` visibility isolation (`AB-12`); deny-barrier close/clear/install/verify/reopen and fail-closed on simulated install error (`SG-16`); synthetic secret canary scan (`AB-21`). | `AC-05`, `AC-07`, `AB-04`, `AB-05`, `AB-12`, `AB-21` | Sanitized test logs, assertion summaries, canary check output. |
| Linux NAT lab (`P1-10` / `P1-13`) | Reachable peer + NATed peer exchange WireGuard ICMP echo under `P1-09` grant; restart `zedhub-controller` mid-traffic, verify established tunnel continues on last netmap, then verify reconnect receives new `history_epoch` snapshot and reconciles without widening access; verify revoking grant/disabling peer tears down access. | `AC-06`, `AC-07`, `AB-03`, `AB-10` | Lab host/kernel record, `make test-lab` output, sanitized packet proof (no payloads/secrets). |
| Performance (deferred / `PG-05`) | Measure `NFR-03` fan-out latency under `Q-02` scale (up to 5 networks, 50 nodes/network) once `PG-05` targets are owner-approved. | `NFR-03`, `NFR-05` | Lab benchmark report per [00-TARGETS-AND-METHOD.md](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md). |

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| Phase work | `P1-08` is Phase 1 work depending on `P0-10` exit and `P1-04`, `P1-07`, `P1-09`. Do not begin `P1-08` implementation until `P0-10` passes and all blocking open decisions below are resolved. Do not start Phase 2 work (`disco`, `relay`) before `P1-14` exit review passes (`C-32`). |
| Deployment / release | Controller runs as a static Linux binary/container (`ADR-017`) behind Cloudflare Tunnel (`ADR-021`) or on its own public IP (`ADR-034`). Long-lived gRPC streaming through Cloudflare Tunnel requires explicit verification under `SG-17` (`make` / lab / tunnel tests). No new inbound ports on agents (`C-05`). |
| Operation | Emit bounded, secret-free structured logs and metrics (`DET-02`, `DET-06`, `DET-08`) covering active streams, outbox lag, queue evictions, reconnect rates, and deny-barrier failures. Exact metric names/buckets (`PG-27`), alert thresholds (`PG-28`), and log retention/rotation (`PG-29`, `Q-10`) remain open. |
| Documentation | This file specifies `P1-08` only. Do not modify `docs/PLAN/` or `docs/SECURITY/` as a side effect (`C-33`). Update `proto/` only after `PG-08`/`PG-09` approval and record `buf breaking` checks. |
| Open decisions | **Blocking `P1-08` implementation:** `PG-09` (exact protobuf message/field schema, outbox cutover details, queue limits); `PG-08` (RPC names, session binding, version negotiation); `SG-01` (offline cached-netmap validity lifetime, offline node-key expiry vs. clock skew, agent restart cache persistence, revocation convergence bounds); `SG-03` (numeric bounds for message size, collection counts, per-subscriber queue depth, active stream limits, write deadlines, reconnect backoff/jitter); `SG-16` (wire `policy_revision` semantics and restart recovery); `PG-14` (deny-barrier packet-filter hook on Linux); `SG-13` (P1 ICMP/ICMPv6 classes and return-traffic matching); `PG-12` (physical SQLite outbox table schema and isolation); `SG-17` (Cloudflare origin authentication and long-lived gRPC stream test evidence). **Non-blocking for P1-08 design but tracked:** `PG-05` (`NFR-03` fan-out numerical target), `PG-27`/`PG-28`/`PG-29` (observability catalog/thresholds/retention). |
| Completion record | Upon `P1-08` implementation and verification, record observed commands, host/toolchain (`go1.26.9`, Linux lab kernel), commit hash, and AB-nn evidence in `MEMORY/records/` and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md` per [task conventions](../../TASKS/00-TASK-CONVENTIONS.md) (no CI claims per `ADR-025`). |
