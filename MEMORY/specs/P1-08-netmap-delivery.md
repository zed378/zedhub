# P1-08 — Netmap Snapshots, Deltas, and Reconnect Control

**Status:** `WIP` — `ADR-051`, `ADR-055`, `ADR-057`, `ADR-058`, `ADR-046`, `ADR-067`, `ADR-068`, `ADR-070`, `ADR-088`, `ADR-090`, `ADR-091`, `ADR-103`, and `ADR-114` settle the typed netmap family, `may_initiate_echo`, policy revision semantics, outbox cutover and `1 s` polling, outbox poll-failure stream closure and `1 s`–`30 s` retry backoff, snapshot lease fields, canonical digests, strict P1 content bounds, admin-set numeric UDP endpoints, durable non-zero strictly increasing `history_epoch` on `serve` start, and P1 restart behavior. Per Round 24 (`MEMORY/records/2026-12-04-P1-round24-bootstrap-parts.md`) and Round 27 (`MEMORY/records/2026-12-06-P1-round27-bootstrap-wiring-parts.md`), `ADR-103` recovery has unit tests only, `internal/agent/netmap` enforces `history_epoch` monotonicity (`AB-10`), while on `main` (`e3c52ba`) `internal/controller/admin/admin.go` still constructs `Hub` with `HistoryEpoch: 0` (random fallback in `NewHub`); the `ADR-114` durable epoch migration and `serve` wiring are planned (not yet verified in lab `S6`), and `PG-36` (controller serve limits), `SG-01` revocation convergence, `SG-17` Cloudflare tunnel test, and `PG-05` measured targets remain open.

This feature specification defines the target contract for `P1-08` (netmap snapshots, deltas, and reconnect control) in the Zedhub baseline dated 2026-12-02 (updated 2026-12-06 for `ADR-101`..`ADR-103`, `ADR-114`, and Rounds 24–27). It connects the [P1-08 task card](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-08--netmap-snapshots-deltas-and-reconnect-control) to the [netmap specification](../../docs/PROTOCOL/01-NETMAP.md), [control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [controller architecture](../../docs/ARCHITECTURE/02-CONTROLLER.md), [reliability and failure modes](../../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md), [ADR-029](../DECISIONS.md#adr-029--early-policy-reciprocal-visibility-and-consistent-installation), [ADR-030](../DECISIONS.md#adr-030--netmap-delivery-snapshots-plus-deltas), and [ADR-114](../DECISIONS.md#adr-114--the-controller-takes-history_epoch-from-a-durable-counter). Evidence is limited strictly to what is recorded in `MEMORY/records/`; no CI runs (`ADR-025`).

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | `P1-08` — Netmap snapshots, deltas, and reconnect control; Phase 1 (Core Overlay). Surfaces: `controller`, `agent`, `protocol`. Depends on `P1-04` (IP allocation), `P1-07` (machine-key challenge authentication), `P1-09` authorization rules (peer visibility and inbound filter before peer distribution), and the Phase 0 foundation exit (`P0-10`). |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-02; updated 2026-12-06 for `ADR-101`..`ADR-103`, `ADR-114`, and Rounds 24–27 (`MEMORY/records/2026-12-04-P1-round24-bootstrap-parts.md`, `MEMORY/records/2026-12-06-P1-round27-bootstrap-wiring-parts.md`). |
| Decision status | Accepted specifications: ADR-003, ADR-004 (SQLite WAL default; Q-04), ADR-005, ADR-006, ADR-009, ADR-010, ADR-013, ADR-021, ADR-024 (single controller, no HA for 1.0; Q-11), ADR-025 (no CI for now; Q-12), ADR-029 (PG-04 early ping-only grants, SG-14 minimal reciprocal view, SG-16 deny barrier), ADR-030 (PG-09 snapshots plus deltas, transactional outbox, history epoch, 64-bit per-view sequence, no P1 resumable replay), ADR-031, ADR-032, ADR-034 (Cloudflare accepted trusted control edge), ADR-053 (`go1.27.4`), ADR-101 (`identity.json` strict JSON enrollment state), ADR-102 (`caFile` PEM bundle), ADR-103 (failed netmap outbox poll closes streams, refuses new subscriptions until poll succeeds, retries with `1 s`–`30 s` `initial value` backoff; API and enrollment stay available), ADR-114 (controller keeps a durable `history_epoch` counter in SQLite, incremented in one transaction every time `serve` starts and used for every netmap until the next start; never decreases, repeats, or returns `0`, independent of wall clock; agents keep refusing lower epochs; restoring an old backup requires starting the controller once before agents reconnect or raising the counter). Proposed ADR dependency: ADR-019 (network lock deferred to P5; controller remains trusted for membership until enabled). Decided by `ADR-046` and `ADR-051`: typed envelope/snapshot/delta/peer-view family; durable network `policy_revision`; sequencer cutover; full-snapshot lease timestamps; and initial netmap bounds. Still open: `PG-36` (controller serve limits), remaining `SG-01` revocation-convergence evidence, `PG-08`/`PG-09` remaining details, `SG-16` crash/integration evidence, `PG-14`, `SG-13`, `PG-12`, and `SG-17` follow-up evidence; `PG-05` target remains tracked. |
| Traceability | Functional: `FR-01`, `FR-05`, `FR-06`, `FR-07`, `FR-08`, `FR-09`, `FR-10`, `FR-12`, `FR-13`, `FR-22`, `FR-31` (P3 full compiler; P1 subset via `P1-09`/ADR-029), `FR-32` (P3 full filter; P1 subset via `P1-09`/ADR-029), `FR-36`. Non-functional: `NFR-03`, `NFR-05`, `NFR-08`, `NFR-10`, `NFR-11`, `NFR-12`, `NFR-13`, `NFR-16`, `NFR-18`, `NFR-20`, `NFR-21`, `NFR-27`. Constraints: `C-04`..`C-09`, `C-14`, `C-15`, `C-18`, `C-25`..`C-28`, `C-31`..`C-34`, `C-37`. Acceptance: `AC-05`, `AC-07`, `AC-18` (and early alignment with `AC-06`, `AC-15`). Abuse cases: `AB-03`, `AB-04`, `AB-05`, `AB-10`, `AB-12` (early P1 visibility regression), `AB-13` (boundary alignment; P3 gate), `AB-21`, `AB-24` (baseline trust disclosure). |
| Review roles | Protocol/controller implementation review, agent/data-plane implementation review, security architecture review, and operator/reliability review (no named assignees). |

## 02 — Problem and intended outcome

Enrolled `zedhubd` agents need an up-to-date, node-specific view of their network membership, peer WireGuard public keys, assigned tunnel addresses, and inbound packet policy without polling continuously or receiving unauthorized peer inventories. At the same time, controller restarts, network interruptions, slow consumers, and reconnect floods must neither drop established WireGuard tunnels prematurely nor widen access during partial updates or stale-cache operation.

Current repository state (Round 24–29, `MEMORY/records/2026-12-04-P1-round24-bootstrap-parts.md`, `MEMORY/records/2026-12-06-P1-round27-bootstrap-wiring-parts.md`): `proto/zedhub/control/v1` defines the typed `ControlService.Connect` stream and netmap messages (`NetmapEnvelope`, `NetmapSnapshot`, `NetmapDelta`, `SelfNode`, `PeerView`, `InboundEchoGrant`, `InboundFilterUpdate`); `internal/netmapdigest` computes canonical `AuthorizationDigest` and `EnvelopeDigest`; `internal/controller/netmap` implements `Hub` compilation, sequencer cutover, and `ADR-103` outbox poll recovery; `internal/controller/transport` implements `Connect` streaming; and `internal/agent/netmap` (including the Round 27 lower-`history_epoch` refusal fix), `internal/agent/control`, `internal/agent/state`, `internal/agent/identity` (`ADR-101`), and `internal/agent/cafile` (`ADR-102`) implement agent-side parts. However, `P1-08` remains `WIP`: `ADR-103` recovery has unit tests only (no integrated store+transport recovery test yet), on `main` (`e3c52ba`) `internal/controller/admin/admin.go` still constructs `Hub` with `HistoryEpoch: 0` (random fallback rather than the `ADR-114` durable counter), `ADR-114` migration/startup wiring and lab restart scenario `S6` are planned/not yet verified, and `PG-36` (controller serve limits) remains open.

Intended P1-08 outcome:
1. After TLS 1.3 connection and `P1-07` Ed25519 machine-key authentication, the controller streams an initial authorized `NetmapSnapshot` followed by strictly ordered `NetmapDelta` messages over a long-lived gRPC bidirectional-streaming RPC.
2. Each netmap view is compiled per authenticated recipient under `P1-09` and ADR-029 rules so no peer is disclosed before authorization.
3. State mutations and their outbox publication records commit atomically with required admin audit events (`ADR-030`), preventing uncommitted or rolled-back changes from reaching subscribers.
4. Agents validate recipient binding, versions, epochs, sequence continuity, and bounds before atomically installing views behind the ADR-029 deny barrier (`SG-16`), and reconnect with bounded backoff and jitter (`SG-03`) on stream loss or sequence divergence.
5. Success is demonstrated by unit, storage-outbox, protocol/fuzz, component integration, and Linux NAT-lab controller-restart tests under `AC-05`, `AC-07`, `AB-04`, `AB-05`, `AB-21`, and early `AB-12`, without unmeasured capacity claims.

This work belongs in Phase 1 because overlay connectivity (`P1-10`) and authorized peer admission (`P1-09`) depend on authenticated, sequenced distribution of addresses (`P1-04`) and peer public keys (`P1-02`/`P1-05`).

## 03 — Scope, exclusions and dependencies

**Included in P1-08:**
- Typed envelope/snapshot/delta/peer-view family accepted by `ADR-051`, within `zedhub.control.v1`; write the field table to `proto/` and review compatibility with `buf breaking`. Persisted-cache format/integrity remain `SG-01`/`PG-09` work.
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
| Controller restart / outage | Agent has valid installed netmap at `(E1, N)` | Previously authorized netmap | Stream disconnects; controller restarts and increments durable `history_epoch` to `E2 > E1 >= 1` (`ADR-114`) | Tunnels stay up on last netmap within `SG-01` validity; stream reconnects with jittered backoff | On reconnect, agent receives new `NetmapSnapshot` in `E2`, validates `E2 >= E1`, reconciles state via deny barrier, and keeps refusing any lower epoch (`AB-10`); if `disabled`/`removed`/`expired`, access is revoked. |
| Admin (`P1-03`/`P1-09`) | Active peer grant A -> B | Authorized admin + atomic audit tx | Node B `disabled`/`removed` or A->B grant revoked | Outbox emits delta removing peer/filter; flows cleared behind deny barrier | Agent closes gate, clears disallowed flows, removes peer/filter, reopens gate; B can no longer communicate. |
| Controller sequence exhaustion | `seq` approaches `uint64` ceiling | Internal controller invariant | History epoch rollover (`ADR-030` accepted PG-09 option A) | Controller starts fresh `history_epoch`, resets streams or forces fresh snapshot | No `seq` wraparound in place; agents resubscribe and install fresh snapshot. |
| Controller outbox poll failure (`ADR-103`) | Controller `Hub` running with active subscribers | Repository outbox poll fails | `PollOnce` returns error | `pollUnavailable` set `true`; all active netmap streams closed and removed; new subscriptions refused (`codes.Unavailable`); controller retries with backoff `1 s` to `30 s` (`initial values`) | API and enrollment remain available; agents keep last valid netmap until `ADR-045` lease expires and reconnect with `ADR-046` backoff. |
| Controller outbox poll recovery (`ADR-103`) | `pollUnavailable == true` | Repository outbox poll succeeds | Subsequent `PollOnce` succeeds | `pollUnavailable` cleared; normal `1 s` (`initial value`, `ADR-070`) polling resumes | New `Connect` subscriptions accepted and receive fresh `NetmapSnapshot` compiled from committed DB state. |

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| `FR-01`, `FR-06` | Bind every netmap envelope and compiled view to the node's single network and controller-allocated stable IPv4/IPv6 addresses. | Envelope contains `network_id` and `recipient_node_id`; cross-network peer injection or address mismatch fails validation. | `P1-08` unit & integration view-isolation tests (`AB-03`, `AB-12`). |
| `FR-05`, `FR-09` | Respect `active`, `expired`, `disabled`, and `removed` lifecycle states on subscribe and delta updates; keep established tunnels operating across controller restart within `SG-01` validity. | Non-active nodes cannot open ordinary streams; controller restart preserves established ping traffic in lab without dropping valid tunnels, then reconciles on reconnect. | `P1-08` / `P1-10` Linux lab restart test (`AC-07`, `AB-13` boundary). |
| `FR-07`, `FR-08` | Deliver authorized netmap updates over outbound TLS 1.3 gRPC bidirectional-streaming after `P1-07` authentication; reconnect with bounded jittered backoff. | Initial `NetmapSnapshot` precedes any `NetmapDelta`; disconnects trigger bounded backoff reconnect without competing concurrent streams per node. | `P1-08` stream lifecycle & backoff tests (`AC-05`, `AB-05`). |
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
- **Required metadata:** source commit, Go toolchain (`go1.27.4` per `ADR-053`), host OS/kernel/CPU/RAM, SQLite WAL configuration, agent WireGuard backend (`wireguard-go` vs. Linux kernel), network topology/delay, visibility density, and distributions (median, p95, p99, max, failure counts).
- **Label discipline:** any numerical bound proposed under `SG-03` or `ADR-103` (`1 s` to `30 s` outbox retry backoff) before measurement is labelled `initial value` and gates overload protection (`AB-04`/`AB-05`), not a performance guarantee.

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


**Lifecycle wire numbers (ADR-068):** `UNSPECIFIED=0` (always rejected), `PENDING=1`, `ACTIVE=2`, `EXPIRED=3`, `DISABLED=4`, `REMOVED=5`. Never renumber/reuse these values; P1 netmaps carry only active peers, with other states for P3.

### Single-stream ordering and authority (ADR-067)

ADR-067 supersedes earlier connection-scoped/session-handoff wording. ADR-068 fixes lifecycle enum numbers; neither changes the ADR-054 signed transcript bytes.

The sole P1 control RPC is `ControlService.Connect(stream AgentMessage) returns (stream ControllerMessage)`. The session is this individual RPC stream, not its underlying TLS or HTTP/2 connection: concurrent streams on a shared cloudflared origin connection share no authentication authority. No unary hello, challenge, proof, enrollment or separate netmap RPC exists in P1. No session identifier in metadata, a request body or another call is accepted as authority; `attempt_id` identifies only a pending proof on its issuing stream. No bearer session token is returned.

| Stream state | Accepted agent message | Controller action / next state |
|---|---|---|
| New | Exactly one `AgentMessage.hello` (`VersionHelloRequest`) | Send `ControllerMessage.hello`; bind selected version to this stream. |
| Hello accepted | Exactly one `AgentMessage.challenge_request` (`IssueMachineChallengeRequest`) | Admit under ADR-040/060, bind immutable attempt and operation to this stream, send `ControllerMessage.challenge`. |
| Challenge issued, AUTHENTICATE | Exactly one `AgentMessage.proof` (`ProveMachineChallengeRequest`) | Consume and verify the stream's attempt, selected version and identity; check active membership and key expiry; send empty `ControllerMessage.proof_result` only on success. |
| Challenge issued, ENROLL | Exactly one `AgentMessage.enroll` (`EnrollRequest` containing the ENROLL proof) | Verify and consume proof first; then perform ADR-032/061 atomic credential redemption or identical retry. Send `ControllerMessage.enroll_result` and grant stream authority only after commit. |
| Authorized | `AgentMessage.netmap_request` (`SubscribeNetmapRequest`, retained as an in-stream payload only) | Check current recipient/network authority; deliver `ControllerMessage.netmap` with a full snapshot, then consecutive deltas on this same stream. Last-seen counters are diagnostic, never a replay/session credential. |

Before accepted proof (and committed ENROLL redemption), only the next message in this sequence is allowed. An early netmap request, a second hello, a repeated challenge request, a proof/ENROLL operation mismatch, an empty or unknown-only wrapper, or any other out-of-order message closes the stream without netmap disclosure or enrollment mutation. A proof for an attempt issued on another stream is rejected even on the same HTTP/2 connection, with identical identity and valid signature; neither stream gains authority from that submission. Apply ADR-040's atomic consumption rules to an eligible same-stream well-formed proof; no failure restores a consumed attempt.

Measure the ADR-046 **15 s authentication deadline (`initial value`) from stream start to accepted proof**; hello, challenge, proof verification and any required enrollment commit must complete within that budget. Receiving another message never resets it. The separate `< 60 s` attempt TTL does not extend the handshake. The `10 s` unary limit remains an ADR-046 bound for any separately specified unary surface; it is not a per-message timer or a deadline for the long-lived `Connect` RPC. Apply the `1 MiB` serialized limit to the complete outer wrapper; netmap delta and queue accounting include wrapper overhead conservatively. Retain the `5 s` send deadline, stream/queue caps and `1?60 s` full-jitter reconnect backoff (all `initial values`).

Transport failure, cancellation, client stream closure, handshake deadline, malformed/out-of-order/failed proof, failed enrollment, membership disable/remove, queue overflow or send timeout closes the affected stream and ends its authority. A normal authenticated stream remains open for netmap delivery. Snapshot resynchronization/rotation closes the old stream and opens a new `Connect` with fresh hello, challenge and proof; it never transfers a session or authenticates a sibling stream. Established overlay traffic remains subject to the independent snapshot lease rules.

Errors terminate `Connect` with gRPC status codes under the existing failure/admission semantics (including resource-exhausted for exhausted admission); there is no typed rejection message because the documents do not fix a complete rejection payload/code table. Never put credentials, proofs or raw netmaps in status details. Exact hello range validation, multi-major selection and support windows remain PG-08; tunnel stability and deployment evidence remain SG-17/PG-07. This contract is specified behavior, not runtime evidence.

### Defined ENROLL payload and remaining bounds (ADR-032, ADR-054, ADR-061, ADR-067)

`EnrollRequest.proof` reuses `ProveMachineChallengeRequest` (operation ENROLL, requested network and empty node ID); `preauth_key` carries the opaque credential bytes outside the signature transcript; `node_public_key` is the 32-byte WireGuard public key; `disco_public_key` is the optional 32-byte P2 slot; `client_op_id` carries the stable opaque retry bytes (1?128 bytes in the ADR-061 P1-01 DDL). No tag, approval, rotation, private-key or session-token field is added. Tags remain forbidden in P1, not silently accepted by ignoring unrecognized fields. `EnrollResponse.self` reuses `SelfNode` for the committed node ID, network, assigned addresses, public key, active state and key validity; it returns no secret or session handle. The subsequent authenticated snapshot supplies netmap lease metadata separately.

Credential presentation/encoding and its exact byte cap, optional disco handling in P1, treatment of attempted tag extensions and other unknown fields, and remaining enrollment field validation stay PG-08/SG-03; the draft fields do not settle these gaps or authorize shipping an incomplete parser. Identical ADR-032 retry on a new stream still needs a fresh ENROLL challenge and returns the same committed non-secret identity/result only after tuple and current membership checks. ENROLL request/response field numbers are draft contract additions for review, not additional RPCs.


Per [Control Protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) and [Netmap](../../docs/PROTOCOL/01-NETMAP.md):
- **Transport:** Outbound `zedhubd` gRPC over TLS 1.3 on TCP port 443; server identity and certificate verified; no plaintext, anonymous, or TLS < 1.3 fallback (`FR-07`, `FR-22`).
- **Authentication binding (`ADR-048`):** Netmap subscription requires `P1-07` proof and membership checks. The attempt identifier becomes a session identifier bound server-side to the Connect stream, machine, node, network and negotiated version; no portable bearer session exists. Stream loss ends authority (ADR-067) and reconnect requires a fresh challenge. Disable/remove immediately ends the node's streams. ADR-054 fixes transcript bytes/vectors and operation values; ADR-067 fixes the single-stream binding. Remaining PG-08 work is hello validation, multi-major selection, support windows, enrollment field validation and P3 rotation.
- **Version compatibility (`NFR-21`, `C-34`):** Current committed `proto/zedhub/control/v1/control.proto` defines `ControlEnvelope` (`protocol_major = 1`, `protocol_minor = 2`). All new messages belong in `zedhub.control.v1` and must pass `buf lint` and `buf breaking` (`FILE` mode in `proto/buf.yaml`) against committed `main`. Removed field numbers and names must never be reused; incompatible major versions fail explicitly (`PG-08`).

**Proposed protobuf field table — contract decided by `ADR-051`; to be written to `proto/` in P1-08 and reviewed with `buf breaking`.**

```protobuf
// ADR-051 payloads, ADR-067 stream; wrappers are defined in control.proto.
service ControlService {
  // ADR-067: hello, challenge, proof/ENROLL and netmaps use one stream.
  // ADR-067: wrappers and ordered pre-proof state machine are defined below.
  rpc Connect(stream AgentMessage) returns (stream ControllerMessage);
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
  uint64 policy_revision = 8;    // Durable network revision; same revision with changed effective policy is an integrity error (ADR-051)
  int64 generated_unix_ns = 9;   // Informational only; never used for ordering or expiry trust

  oneof payload {
    NetmapSnapshot snapshot = 10;
    NetmapDelta delta = 11;
  }
  // ADR-051 / U42 PG-09d field table: populated only for a full snapshot.
  int64 lease_issued_unix_s = 12;
  int64 lease_expires_unix_s = 13; // <= issue + 24 h and node-key not_after - 5 min (initial values)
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
  optional InboundFilterUpdate filter_update = 4; // Absent: unchanged; present: full grant replacement (ADR-051)
}

message SelfNode {
  string node_id = 1;
  string network_id = 2;
  NodeLifecycleState lifecycle_state = 3;
  bytes node_public_key = 4;     // 32-byte Curve25519 WireGuard public key
  repeated string addresses = 5; // Stable CIDR/IPs allocated by P1-04
  int64 node_key_expires_unix_s = 6; // Authoritative not_after; early stop per ADR-045/ADR-051
}

message PeerView {
  string node_id = 1;
  bytes node_public_key = 2;     // 32-byte Curve25519 WireGuard public key
  repeated string allowed_ips = 3; // Exact assigned addresses (+ P4 approved routes only)
  repeated string endpoints = 4;   // P1 direct reachable endpoint (if any); P2 candidates
  NodeLifecycleState lifecycle_state = 5;
  int64 node_key_expires_unix_s = 6;
  bool may_initiate_echo = 7;    // ADR-055 amendment to ADR-051; P1 initiation permission
}

message InboundEchoGrant {
  string grant_id = 1;
  string source_node_id = 2;     // Initiator permitted to send ICMP/ICMPv6 echo request
  repeated string source_ips = 3;
  // ADR-043: echo-request initiation only; replies must match a live request.
}

message InboundFilterUpdate {
  bool replace_all = 1; // MUST be true in P1 (ADR-051 / U42 PG-09a)
  repeated InboundEchoGrant grants = 2;
}

// ADR-068: permanent wire numbers; unspecified is always rejected.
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
1. **Per-view sequencer cutover (`ADR-030`, `ADR-051`):** Every committed outbox event has a monotonic commit position. A subscription takes a consistent committed database snapshot and its high-water position under the recipient's sequencer, then queues every later relevant commit as consecutive deltas before releasing the cutover. The dispatcher reads committed state only. This prevents a lost or duplicated update across snapshot-to-delta handoff.
2. **Delta validation on agent:**
   - Reject if `network_id` or `recipient_node_id` does not match the agent's authenticated identity.
   - Reject if `protocol_major` is unsupported.
   - Snapshot: must have `base_seq == 0` and `seq >= 1`. Replaces the full view including grants, even across `history_epoch` change. Its envelope carries `lease_issued_unix_s` and `lease_expires_unix_s` at fields 12/13, following the field table referenced by `ADR-051`; expiry is no later than issue plus `24 h` and node-key `not_after - 5 min` (`initial values`). `generated_unix_ns` is not lease authority.
   - Delta: must match active `history_epoch`, have `base_seq == installed_seq`, and `seq == installed_seq + 1`; it cannot extend the snapshot lease.
   - Every envelope carries `uint64 policy_revision` from a durable per-network counter that never decreases or repeats and increments on every committed change that can affect a compiled view. A delta must be at or above the installed revision; a snapshot may establish a higher revision after an epoch change. Same revision with different effective policy is an integrity error: resynchronize and fail closed.
   - A delta's absent `self_update` / `filter_update` means unchanged. Present `filter_update` replaces the complete grant set with `replace_all = true` in P1, rather than applying partial rule removals (`ADR-051`, U42 PG-09a). Validate the resulting complete view, including the 49-peer limit, before installation.
   - Exact duplicate (`epoch == installed_epoch && seq == installed_seq` with identical canonical payload digest): treat as no-op (`01-NETMAP.md`).
   - Conflicting duplicate (same `(epoch, seq)` with different digest), gap (`seq > installed_seq + 1`), stale (`seq < installed_seq`), wrong `base_seq`, or epoch mismatch on a delta: **do not apply speculatively**; close stream and resubscribe with backoff for a fresh snapshot (`ADR-030`).
3. **Bounds (`SG-03`, `AB-04`, `AB-05`) — limits from `ADR-046`:**
   - Control message <= 1 MiB; <= 49 peers per recipient view; delta <= 256 KiB (oversize requires snapshot resubscription); per-subscriber queue <= 8 entries or 512 KiB, whichever first (close slow stream on overflow); 1 subscription per authenticated node and 250 controller streams total; unary deadline 10 s, handshake 15 s, stream write 5 s per send; reconnect backoff 1 to 60 s with full jitter. All are `initial value` per `ADR-046`.
   - Every decoder must enforce gRPC/protobuf size and collection limits before allocating slices or maps and have a dedicated `go test -fuzz` target (`C-28`, `AB-04`).
   - `ADR-046` bounds the message, peer, delta, queue, stream, deadline, and backoff parameters (`initial values`). Per-field text caps and P1 strict content bounds are fixed below per `ADR-090`.

### Strict P1 content bounds and text-field caps (ADR-090)

Every P1 `NetmapEnvelope` decoded or accepted by `zedhub-controller` and `zedhubd` enforces the following strict `initial value` bounds before installation; unknown protobuf fields, repeated singular protobuf wire tags, or duplicate logical elements are rejected without normalization:

| Field / collection | P1 strict bound (`initial value`) | Validation rule |
|---|---|---|
| `network_id`, `recipient_node_id`, `SelfNode.node_id`, `SelfNode.network_id`, `PeerView.node_id`, `NetmapDelta.remove_peer_ids[]`, `InboundEchoGrant.source_node_id` | Exact `36` bytes | Lowercase hyphenated RFC 9562 UUID (`ADR-062`); reject any other form without normalization. |
| `InboundEchoGrant.grant_id` | `1..64` bytes | Non-empty valid UTF-8 with zero control characters. |
| `SelfNode.addresses[]`, `PeerView.allowed_ips[]`, `InboundEchoGrant.source_ips[]` | `1..64` bytes per CIDR string; `1..2` entries (`1` IPv4 `/32` and `1` IPv6 `/128` in strict P1 views; max `2`) | Host prefixes only (`/32` IPv4, `/128` IPv6); at most one IPv4 and one IPv6 per node/grant; zero subnet/default routes (`AB-03`). |
| `PeerView.endpoints[]` | `1..64` bytes per endpoint; `0..1` entry (`ADR-090`) | Numeric UDP `ip:port` or `[ipv6]:port` (`netip.ParseAddrPort`) with port `1..65535`, no zone ID, non-unspecified, non-multicast. |
| `NetmapSnapshot.peers`, `NetmapDelta.upsert_peers`, `NetmapDelta.remove_peer_ids` | `0..49` entries (`ADR-046`, `ADR-090`) | Unique `node_id` per list; never includes `recipient_node_id`; in `NetmapDelta`, `upsert_peers` and `remove_peer_ids` are disjoint; `LifecycleState == ACTIVE` on all P1 peers. |
| `NetmapSnapshot.inbound_grants`, `InboundFilterUpdate.grants` | `0..49` entries (`ADR-046`, `ADR-090`) | Unique `grant_id` and unique `source_node_id`; every `source_node_id` must be an active peer in the resulting view; `replace_all == true` required on `InboundFilterUpdate`. |
| `SelfNode.node_public_key`, `PeerView.node_public_key` | Exact `32` bytes | Curve25519 WireGuard public key. |

### Canonical netmap digests (ADR-088)

`internal/netmapdigest` computes two deterministic SHA-256 digests using versioned, domain-separated, length-prefixed canonical binary encodings. All integers are big-endian (`int64` uses two's complement); strings and byte slices are prefixed with `uint32` byte lengths; repeated lists are prefixed with `uint32` element counts and canonically sorted before encoding (`strings` sorted lexicographically by UTF-8 bytes; `PeerView` / `upsert_peers` sorted by `node_id`; `InboundEchoGrant` sorted by `(source_node_id, grant_id)`):

1. **Helper sub-encodings:**
   - `Str(s)` = `uint32(len(s)) || utf8(s)`
   - `Bytes(b)` = `uint32(len(b)) || b`
   - `SortedStrList(xs)` = `uint32(len(xs)) || Str(sorted_xs[0]) || ...`
   - `EncSelf(s)` = `Str(s.node_id) || Str(s.network_id) || uint32(s.lifecycle_state) || Bytes(s.node_public_key) || SortedStrList(s.addresses) || int64(s.node_key_expires_unix_s)`
   - `EncPeer(p, includeEndpoints)` = `Str(p.node_id) || Bytes(p.node_public_key) || SortedStrList(p.allowed_ips) || [if includeEndpoints: SortedStrList(p.endpoints)] || uint32(p.lifecycle_state) || int64(p.node_key_expires_unix_s) || uint8(p.may_initiate_echo ? 1 : 0)`
   - `EncGrant(g)` = `Str(g.grant_id) || Str(g.source_node_id) || SortedStrList(g.source_ips)`

2. **Authorization digest (`AuthorizationDigest(NetmapSnapshot) -> [32]byte`):** Covers identity, keys, addresses, grants, `may_initiate_echo`, and node-key expiry, **excluding** `PeerView.endpoints`, `generated_unix_ns`, and snapshot lease timestamps so endpoint-only updates or reconnect snapshots at the same `policy_revision` do not trigger false integrity conflicts (`ADR-088`):
   - Preimage: `ASCII("zedhub.netmap.v1/authorization-digest/v1")` (40 bytes) `|| EncSelf(snap.self) || uint32(len(sortedPeers)) || EncPeer(p_i, false)... || uint32(len(sortedGrants)) || EncGrant(g_j)...`
   - Digest: `SHA-256(preimage)`.

3. **Envelope digest (`EnvelopeDigest(NetmapEnvelope) -> [32]byte`):** Covers every field of `NetmapEnvelope` (including `endpoints` and timestamps) for exact-duplicate `(history_epoch, seq)` detection (`ADR-030`, `ADR-088`):
   - Preimage: `ASCII("zedhub.netmap.v1/envelope-digest/v1")` (35 bytes) `|| uint32(protocol_major) || uint32(protocol_minor) || Str(network_id) || Str(recipient_node_id) || uint64(history_epoch) || uint64(seq) || uint64(base_seq) || uint64(policy_revision) || int64(generated_unix_ns) || int64(lease_issued_unix_s) || int64(lease_expires_unix_s) || uint8(payload_kind)` (`1` = snapshot, `2` = delta)
   - If `payload_kind == 1` (snapshot): `|| EncSelf(snap.self) || uint32(len(sortedPeers)) || EncPeer(p_i, true)... || uint32(len(sortedGrants)) || EncGrant(g_j)...`
   - If `payload_kind == 2` (delta): `|| uint8(has_self_update) || [EncSelf(delta.self_update)] || uint32(len(sortedUpsertPeers)) || EncPeer(p_i, true)... || SortedStrList(delta.remove_peer_ids) || uint8(has_filter_update) || [uint8(replace_all) || uint32(len(sortedGrants)) || EncGrant(g_j)...]`
   - Digest: `SHA-256(preimage)`.

4. **Golden vectors (synthetic public test values):**
   - Inputs: `network_id = "11111111-1111-4111-8111-111111111111"`, `self.node_id = "22222222-2222-4222-8222-222222222222"`, `self.node_public_key = 32 * 0x01`, `self.addresses = ["fd12:3456:1::1/128", "100.64.0.1/32"]` (unsorted input), `self.node_key_expires_unix_s = 1780000000`, `peer_b = "33333333-3333-4333-8333-333333333333"`, `peer_b.node_public_key = 32 * 0x02`, `peer_b.allowed_ips = ["fd12:3456:1::2/128", "100.64.0.2/32"]`, `peer_b.endpoints = ["198.51.100.2:51820"]`, `peer_b.lifecycle_state = ACTIVE (2)`, `peer_b.node_key_expires_unix_s = 1780000000`, `peer_b.may_initiate_echo = true`, `grant_1 = "44444444-4444-4444-8444-444444444444"` from `peer_b` with `source_ips = ["100.64.0.2/32", "fd12:3456:1::2/128"]`.
   - **Vector 1 (`AuthorizationDigest`):** preimage `474` bytes; SHA-256 = `0c7537f90a78829ad4fee71f77b0a309a536afbd1f3f3b094322379879c7bdf6` (unchanged if `peer_b.endpoints` changes or is cleared).
   - **Vector 2 (`EnvelopeDigest` snapshot):** `protocol = 1.0`, `history_epoch = 7`, `seq = 1`, `base_seq = 0`, `policy_revision = 5`, `generated_unix_ns = 1770000000000000000`, `lease_issued_unix_s = 1770000000`, `lease_expires_unix_s = 1770086400`; preimage `640` bytes; SHA-256 = `95b3347fd1bd50131e5cd20d4da5a703ab871425b89b32cbefbf0d9a2a000b0b`.
   - **Vector 3 (`EnvelopeDigest` delta):** `protocol = 1.0`, `history_epoch = 7`, `seq = 2`, `base_seq = 1`, `policy_revision = 6`, `generated_unix_ns = 1770000010000000000`, `self_update = nil`, `upsert_peers = []`, `remove_peer_ids = [peer_b]`, `filter_update = {replace_all: true, grants: []}`; preimage `235` bytes; SHA-256 = `ecf1e3f7827b8b1d10e47ed492ae843dcfd5409d47099a7eafd368d9354c20b8`.

The golden preimages have the following exact byte layout (offsets are zero-based,
end-exclusive; all lengths include their prefixes). The domain contains no NUL
terminator or length prefix. `ACTIVE` is encoded as big-endian `uint32(2)`.

| Vector | Field | Offset | Bytes |
|---|---|---:|---:|
| Authorization | Domain | 0 | 40 |
| Authorization | `EncSelf` | 40 | 171 |
| Authorization | Peer count | 211 | 4 |
| Authorization | `EncPeer(false)` | 215 | 132 |
| Authorization | Grant count | 347 | 4 |
| Authorization | `EncGrant` | 351 | 123 |
| Snapshot envelope | Domain | 0 | 35 |
| Snapshot envelope | Protocol major/minor | 35 | 8 |
| Snapshot envelope | Network/recipient strings | 43 | 80 |
| Snapshot envelope | Seven 64-bit fields, epoch through lease expiry | 123 | 56 |
| Snapshot envelope | Payload kind | 179 | 1 |
| Snapshot envelope | `EncSelf` | 180 | 171 |
| Snapshot envelope | Peer count | 351 | 4 |
| Snapshot envelope | `EncPeer(true)` | 355 | 158 |
| Snapshot envelope | Grant count | 513 | 4 |
| Snapshot envelope | `EncGrant` | 517 | 123 |
| Delta envelope | Header including payload kind | 0 | 180 |
| Delta envelope | Self-update presence (0) | 180 | 1 |
| Delta envelope | Upsert count (0) | 181 | 4 |
| Delta envelope | Removal count (1) | 185 | 4 |
| Delta envelope | Removed peer ID string | 189 | 40 |
| Delta envelope | Filter presence (1) | 229 | 1 |
| Delta envelope | Replace-all (1) | 230 | 1 |
| Delta envelope | Grant count (0) | 231 | 4 |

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
  - **Remaining dependencies:** `ADR-042` selects the agent-owned `inet` nftables input/forward filter on the managed tunnel interface; exact rule layout and fail-closed evidence remain `PG-14`. `ADR-043` settles echo-request-only initiation with matched replies; live-request state bounds/timeout and evidence remain `SG-13`/`SG-03`.

## 11 — Agent and local host integration

Within `zedhubd`:
- **Stream lifecycle ownership:** One controller-stream coordinator goroutine (owned by the `zedhubd` daemon lifecycle `context.Context`) manages TLS dial, `P1-07` authentication, `Connect` receive loop, heartbeat/keepalive timeouts, and backoff timer (`00-GO-STANDARDS.md`). `zedhub down` or daemon shutdown cancels the context, closes the stream cleanly, and joins all goroutines before interface teardown (`P1-10`).
- **Controller stream end (`ADR-144`, `ADR-148`):** when a netmap stream ends, the controller joins its send and receive workers within `5 s` (`initial value`), starting as `Connect` returns so the client keeps the handler's status code; a worker still running at the bound is counted in `StreamJoinTimeout` and logged as `transport_error`. Revoking a node closes every stream of that node; `RevokeStream` closes only the named stream, so stale work for a replaced stream never closes its replacement.
- **Separation from WireGuard data plane (`FR-09`):** Cancelling or disconnecting the control stream **must not** tear down the WireGuard interface or drop established peer tunnels when a valid cached/installed netmap remains within `SG-01` validity rules.
- **Local control socket (`P1-11`, `SG-06`, `AB-20`):** `zedhub status` reads a sanitized summary of control-stream state (connected/reconnecting/offline, `history_epoch`, `seq`, `policy_revision`, authorized peer summaries) over the privileged local socket (root + explicitly configured operator group only). Raw netmap envelopes, peer inventories outside `P1-09` visibility, private keys, and credentials are never exposed.
  - **Agent-restart netmap persistence (ADR-057/058):** Persist a versioned record under root-owned `0700`/`0600` storage (ADR-038), distinct from the non-secret `ADR-101` `identity.json` enrollment binding (`internal/agent/identity`, root-only `0600` strict JSON `<= 4 KiB` holding `version`, `controller_id`, `network_id`, `node_id`, `client_op_id` with no integrity protection beyond ownership/permissions). It contains the exact authenticated source snapshot, complete materialized effective view, controller origin, local machine public key, lease/clock data, `history_epoch`, `seq`, and `policy_revision`. Protect it with HMAC-SHA-256 under a separate random 32-byte node-local key drawn from the OS CSPRNG; the key is neither the machine key nor the WireGuard key, is never sent to the controller or logged, and is directory-synced before any cache that uses it. Do not overwrite an existing key during initial key creation. On **every** daemon restart, take exclusive ownership, close and verify the gate, clear both live request sets, then require a fresh authenticated full snapshot before reopening traffic; the record supplies only the revision floor and diagnostics. A corrupt, tampered, foreign-node/network, wrong-identity, or future-version record is rejected, and the agent waits for a fresh snapshot. No older record is used as fallback authority.

    The v1 layout below is historical; ADR-089 replaced it with version 2 (`internal/agent/state/record.go`). The v1 record is one uncompressed binary sequence, no padding, terminator, optional fields, or trailing bytes; integers are unsigned big-endian unless specified, and signed integers use two's complement:

    | Field | Bytes / encoding |
    |---|---|
    | `magic` | 8 bytes, hex `5a 48 4e 4d 41 50 00 00` |
    | `format_version` | `uint16` value `1` |
    | `state` | `uint8`: `0` invalid/reserved; `1` `IN_USE`; `2` `READY`; `3` `BLOCKED`; other values invalid |
    | `reserved` | `uint8` value `0` |
    | `record_len` | `uint32`, total bytes including MAC and equal to file size |
    | `boot_id` | 16 bytes, Linux boot UUID with hyphens removed |
    | `machine_public_key` | 32-byte local Ed25519 public identity |
    | `snapshot_received_boottime_ns` | `uint64` |
    | `deadline_boottime_ns` | `uint64`, conservative and never increased |
    | `last_observed_boottime_ns` | `uint64` |
    | `last_observed_wall_unix_ns` | `int64`, highest retained observation |
    | `latest_history_epoch` | `uint64` |
    | `latest_seq` | `uint64` |
    | `latest_policy_revision` | `uint64` |
    | `controller_origin_len` | `uint16`, UTF-8 length 1..2048 bytes (`initial value`) |
    | `controller_origin` | Normalized configured HTTPS origin: lowercase ASCII DNS host or bracketed IPv6, explicit effective port, no userinfo/path/query/fragment; enrollment uses the same normalization |
    | `source_snapshot_len` | `uint32`, 1..1,048,576 bytes (`initial value`) |
    | `source_snapshot` | Exact serialized authenticated `NetmapEnvelope` snapshot, no gRPC framing |
    | `effective_view_len` | `uint32`, 1..1,048,576 bytes (`initial value`) |
    | `effective_view` | Serialized complete validated `NetmapSnapshot` after accepted deltas |
    | `tag` | 32-byte HMAC-SHA-256 |

    Fixed bytes including the length prefixes and tag total 162, so `record_len = 162 + controller_origin_len + source_snapshot_len + effective_view_len`; maximum `2,099,362` bytes (`initial value`). Check integer overflow and the length equation before allocation. The materialized view is local and is not controller-issued authority; its serialization need not be canonical because the MAC authenticates exact bytes, while semantic validation still applies. MAC input is ASCII `zedhub.agent/netmap-cache/v1`, one zero byte, then every byte before `tag`; verify in constant time before protobuf decoding. Bounded header parsing before verification grants no authority. No encryption is claimed; file permissions protect peer inventory.

    Validate the source envelope's negotiated version, network and recipient identity, source epoch/sequence/revision, lease timestamps, and authoritative self-key expiry even where duplicated in local metadata. Bind network, recipient, machine public key, controller origin, and self node public key to separately loaded enrollment/configuration and current keys. Latest epoch must equal source epoch; latest sequence/revision must not precede source sequence/revision. With no deltas, the effective view must equal the source snapshot semantically. With deltas, preserve original source bytes and serialize the entire current effective view; never restore original grants as a shortcut. No pre-auth key, session, proof, private key, relay credential, packet, or echo-request tracking state is cached.

    Writes serialize one bounded record in memory, create a random temporary basename `.netmap-cache-<128-bit-random-hex>.tmp` in the same protected directory with exclusive creation, no-follow semantics, and mode `0600` under umask `0077`, and verify ownership and file type on its descriptor. Write fully, sync the file, atomically rename over `netmap.cache` on the same filesystem, then sync the directory. Verify destination metadata before later use. Any write, sync, or rename error means persistence failed; do not report the record durable or use an older cache as fallback authority. Remove only owned temporary regular files after descriptor checks; never follow or adopt stale temporary files. Apply the same sequence to initial key creation, with no overwrite of an existing key. Missing/corrupt/wrong-mode key plus an existing cache invalidates that cache; do not generate a replacement key and treat the old cache as trusted. New enrollment, controller-identity change, or local node-key replacement invalidates the old cache first; rotate the local MAC key only after invalidation is durable, then require fresh authenticated state.

## 12 — NAT traversal, roaming and path selection

Not applicable in Phase 1 (`P2` scope): `P1-08` does not distribute STUN reflexive candidates, disco public keys, UPnP/NAT-PMP/PCP hints, or roaming probe schedules (`PG-10`, `PG-13`, `SG-11`).
- **Boundary proving no effect in P1:** In P1 (`P1-10`, `ADR-091`), peer endpoints in `PeerView` are set only by the host administrator (`zedhub-controller admin node set-endpoint`) as at most one numeric UDP `ip:port` per peer, disclosed only under existing grants, never inferred from control connections, and granting no authorization (`ADR-091`). No disco probing runs.
- **Forward compatibility (`NFR-21`):** `PeerView` and `NetmapDelta` in `zedhub.control.v1` reserve extensibility for P2 candidate updates without breaking P1 fields (`buf breaking` compatible).

## 13 — Relay behavior and resource limits

Not applicable in Phase 1 (`P2` scope): `P1-08` does not populate `relay_map`, distribute controller-signed relay tokens, or trigger home-relay latency selection (`PG-11`, `SG-04`).
- **Boundary proving no effect in P1:** No relay service (`zedhub-relay`) runs in P1; `NetmapSnapshot` carries no relay endpoints or relay credentials (`01-NETMAP.md` notes relay-token placement in netmap vs. separate RPC remains open in `PG-11`).

## 14 — Keys, enrollment and lifecycle

- **Key separation (`ADR-006`, `03-KEY-MANAGEMENT.md`):**
  - Ed25519 **machine key** authenticates the control connection (`P1-07`) before netmap delivery on `Connect` is permitted.
  - Curve25519 **node key** public key is distributed in `SelfNode` and `PeerView` for WireGuard peer configuration. Private keys remain strictly on the generating node (`C-08`).
- **Lifecycle state enforcement (`09-ENROLLMENT-AND-NODE-LIFECYCLE.md`):**
  - Only `active` nodes may hold an ordinary active netmap subscription.
  - Transition to `disabled` or `removed` (`ADR-032` P1 transitions) commits with an audit event and outbox record: the controller terminates the target node's active netmap stream (if connected) and emits deltas removing the target node from all authorized peers' `PeerView`s and `InboundEchoGrant`s.
  - Re-enabling a `disabled` node (`disabled -> active` with unexpired node key per `ADR-032`) allows new subscription and emits deltas restoring authorized peer views.
  - `pending` nodes are not activated in P1 (`ADR-032` fails closed on approval-required networks in P1).
- **Node-key expiry (`ADR-006`, `SG-01`, `AB-13`):**
  - Default node-key lifetime is **180 days (`initial value`)**. `SelfNode` and `PeerView` carry `node_key_expires_unix_s` in the typed contract accepted by `ADR-051`.
  - Each authenticated full snapshot grants at most `24 h` offline use and expires no later than controller-issued node-key `not_after - 5 min` (`initial values`, `ADR-045`, `ADR-051`). Close the overlay gate at lease/key expiry. Deltas cannot extend the snapshot lease, including through a changed key-expiry field. In-process elapsed time is monotonic; restart uses the persisted observation/rollback rule in section 11. Persisted-cache format and integrity remain open in `SG-01`/`PG-09`, along with required revocation-convergence evidence.

## 15 — Identity, admin authorization and network ACL

- **Subscription authorization:** Controller verifies the `P1-07` authenticated `(network_id, node_id)` and checks current `active` lifecycle state before starting netmap delivery on the already-open Connect stream and before each delivered update (ADR-067). Request parameters in `SubscribeNetmapRequest` cannot select another node or network (`00-CONTROL-PROTOCOL.md`).
- **Peer visibility and ACL compilation (`P1-09`, `ADR-029`):**
  - Controller filters every snapshot and delta through `P1-09` peer-grant compilation before serialization.
  - For an A->B grant, A receives `PeerView(B)` and B receives `PeerView(A)` (minimal reciprocal view), while only B receives `InboundEchoGrant(A -> B)` for receiving-agent enforcement (`SG-14`). Node C receives neither A nor B.
  - Grant removal or node disable/removal compiles a delta removing both the `PeerView` and `InboundEchoGrant` so neither endpoint retains stale tunnel keys or filter rules.
- **No UI/client bypass:** Filtering happens server-side before transmission (minimizing inventory disclosure per `AB-12`) AND packet filtering happens on the receiving agent per packet (`AB-03`, `AB-11` early subset).

## 16 — Data model, transactions and migration

Per [Data Model](../../docs/DATABASE/00-DATA-MODEL.md), `ADR-030` and `ADR-051`:
- **Transactional outbox (`ADR-030`):** Every administrative mutation affecting netmap state (node enrollment `P1-05`, node `disabled`/`removed`/`active` transition `P1-03`, IP allocation `P1-04`, or P1-09 A->B peer-grant create/revoke) must write:
  1. the domain row mutation,
  2. the required audit event (`FR-36`, `C-27`), and
  3. an outbox notification record (carrying monotonic commit sequence / affected network and node scope, never private keys or raw secrets)
  inside **one SQLite WAL database transaction**.
- **Rollback safety:** If any of the three writes fails, the transaction rolls back and no outbox event is published (`AB-01`, `AC-18`).
- **Durable revision and cutover (`ADR-051`):** Increment the durable per-network `uint64 policy_revision` on every committed change that can affect a compiled view; never decrease or reuse counter values across controller restart/epoch rollover. Outbox events have monotonic commit positions. Under the recipient sequencer, capture one consistent committed snapshot and its high-water position, then queue every later relevant commit as consecutive deltas before releasing cutover. Dispatcher reads committed state only. Neither this counter nor the commit position is the ephemeral per-view `seq`; physical schema/isolation remains `PG-12`.
- **Transient vs. durable state:** Active gRPC stream handles, per-subscriber outbound queues, and ephemeral per-view `seq` delivery state are in-memory controller runtime state unless `PG-12` explicitly specifies durable outbox retention/checkpointing. Netmap payloads themselves need not be duplicated as long-term archives (`00-DATA-MODEL.md`).
- **Durable `history_epoch` counter (`ADR-114`, planned):** Unlike per-view `seq`, `history_epoch` is persisted in the controller SQLite database (added by a planned migration beyond migration 5, not yet merged on `main`). Every time `zedhub-controller serve` starts, it increments this counter in one immediate database transaction (`NextHistoryEpoch`) and supplies the returned non-zero `uint64` (`>= 1`) to `netmap.Hub` as the `history_epoch` of every netmap envelope until the next `serve` start. The counter never decreases, repeats, or returns `0`, independent of wall-clock skew; agents continue refusing snapshots from a lower `history_epoch` (`AB-10`). **Backup/restore note (`ADR-114`):** restoring an older database backup can lower the stored counter, so the backup/restore procedure must start the controller once before agents reconnect or raise the counter during restore; agents that already installed a higher epoch will refuse the restored controller until the counter is raised.
- **Outbox poll failure (`ADR-103`):** If the controller outbox poll fails, the controller closes all active netmap streams, refuses new netmap subscriptions (`codes.Unavailable`) until a subsequent poll succeeds, and retries polling with `1 s` to `30 s` (`initial values`) exponential backoff. Controller management API and enrollment remain available during the outbox failure, and running agents keep their last valid netmap until its `ADR-045` lease expires.
- **Open physical schema (`PG-12`):** Exact SQLite outbox table columns, primary keys, indexes, retention/pruning, and WAL isolation/busy-timeout configuration remain **open in `PG-12`** and must be settled before P1-01/P1-08 DB implementation.

## 17 — REST API, CLI and console

- **REST API (`/api/v1`) and Console (`P4`):** `P1-08` adds no REST endpoint or console UI. Administrative mutations that trigger netmap updates (node enrollment `P1-05`, node lifecycle/endpoint transitions `admin node ...`, and P1 echo grants `admin grant create / list / revoke`) commit with their audit event, `policy_revision++`, and outbox record (`ADR-070`, `ADR-091`); the daemon polls the outbox every `1 second` (`initial value`, `ADR-070`). Any future `/api/v1` endpoints in P3/P4 share the same domain service and transactional outbox (`C-23`, `FR-37`).
- **CLI (`P1-12`):** `zedhub status` surfaces local netmap synchronization state (stream status, last `history_epoch`/`seq`/`policy_revision`, authorized peer list within `P1-09` visibility) via `P1-11` local socket, without exposing raw netmap dumps or credentials (`01-NETMAP.md`, `AB-21`).

## 18 — Addressing, routing and DNS

- **Addressing (`P1-04`, `ADR-009`, `ADR-031`):** `SelfNode.addresses` and `PeerView.allowed_ips` carry only controller-allocated stable per-network IPv4 (configurable prefix, default from `100.64.0.0/10`) and IPv6 ULA (`/48` per network) host addresses. Removed nodes' addresses are never reused in P1 (`ADR-031`), preventing stale cached netmaps from misdirecting traffic to a newly enrolled node at an old IP.
- **Routing (`P4`):** Subnet routes and exit routes (`0.0.0.0/0`, `::/0`) are excluded in P1 (`ADR-015`, `PG-16`).
- **DNS (`P3`):** Local internal DNS (`zh.internal`, `ADR-014`) and split-DNS configuration are excluded in P1 (`PG-17`).

## 19 — Failures, recovery and compatibility

| Failure class | Required behavior and open gaps |
|---|---|
| Controller loss or partition | Established tunnels continue only within the authenticated snapshot lease: at most `24 h`, further bounded by node-key `not_after - 5 min` (`initial values`, `ADR-045`, `ADR-051`). At expiry close the overlay gate; deltas cannot renew the lease. Offline revocation exposure is bounded by the remaining lease; SG-01 convergence evidence is still required. |
| Controller outbox poll failure (`ADR-103`) | Controller closes all netmap streams, refuses new subscriptions (`Unavailable`) until a poll succeeds, and retries with `1 s`–`30 s` (`initial values`) backoff. Controller API and enrollment remain available; running agents keep their last netmap until its `ADR-045` lease expires and reconnect with `ADR-046` backoff. |
| Controller process restart | On `serve` start, the controller increments its durable `history_epoch` counter in one immediate transaction (`ADR-114`, planned beyond `main`'s current `HistoryEpoch: 0` random fallback) and supplies that strictly increasing, non-zero, clock-independent epoch to `Hub` until the next start, so stale deltas and lower-epoch snapshots are never accepted (`AB-10`). Reconnecting agents receive a fresh `NetmapSnapshot` compiled from committed SQLite WAL state and reconcile via the deny barrier (`SG-16`). Restoring an older backup can lower the counter, so the controller must be started once before agents reconnect or the counter raised during restore (`ADR-114`). |
| Agent process restart | Under ADR-057, close and verify the packet gate, clear live request state, and never reopen from disk. A fresh authenticated full snapshot is mandatory; while the controller is down the gate remains closed. The persisted record supplies only revision-floor and diagnostic data. |
| Agent disconnect / reconnect storm | Cancel stale stream; preserve tunnels only within the valid snapshot lease. Reconnect uses fresh hello/challenge (`ADR-048`) and `1 s` initial / `60 s` maximum backoff with full jitter (`initial value`). Enforce `1` subscription per authenticated node and `250` total controller streams, `15 s` handshake and `10 s` unary deadlines (`initial values`, `ADR-046`); remaining CPU budgets stay `SG-03`. |
| Slow consumer / queue overflow | `ADR-046`: at most `8` queued entries or `512 KiB`, whichever first, and `5 s` per stream send (`initial values`). Close the slow stream on overflow/deadline rather than blocking the dispatcher; reconnect obtains a fresh snapshot. Deltas above `256 KiB` (`initial value`) require snapshot resubscription. |
| Host interruption / failed install | If the agent fails mid-install during the ADR-029 deny barrier, the overlay packet gate stays **closed** (`SG-16`); no partial or permissive state is left active. On agent shutdown (`zedhub down`), owned interface/routes are cleaned up cleanly (`P1-10`, `SG-06`). |
| Clock skew | `seq`, `base_seq` and `history_epoch` govern ordering; `generated_unix_ns` is diagnostic only. Enforce explicit snapshot lease timestamps and authoritative key `not_after - 5 min` (`initial value`), using monotonic elapsed time within a process. After restart, the gate is closed regardless of cache contents until fresh authenticated state arrives (`ADR-057`); a fast clock can expire early but cannot extend authority. |
| Mixed versions | Schema stays within `zedhub.control.v1` and passes `buf breaking` (`NFR-21`). Unsupported `protocol_major` or unknown incompatible fields fail closed with an explicit protocol error; no downgrade to unauthenticated or unfiltered mode (`AB-10`). `ADR-048` requires an explicit version hello before authentication; select highest common minor within a common major and fail explicitly if no major matches. The selection is bound into transcript and session. |

## 20 — Threats, abuse cases, controls and detection

### Single-stream abuse acceptance cases (ADR-067)

These are required runtime tests to implement with the P1-06/07/08 handlers; no executable runtime test or passing evidence is asserted here.

- `TestAB10_ControlStream_PreProofOrdering`: on fresh streams inject a netmap request, enrollment/proof before challenge, challenge before hello, empty/unknown-only wrapper and repeated challenge; assert stream closure, no snapshot, no authority, no enrollment transaction.
- `TestAB10_ControlStream_SecondHello`: send hello twice before proof and again after authentication; each second hello closes its stream and cannot renegotiate version or reset its deadline.
- `TestAB02_ControlStream_ForeignAttempt`: open two streams on one HTTP/2 connection and two on different connections; submit a correctly signed A-attempt proof on B (including ENROLL); reject B without granting authority, leaking a netmap or redeeming a key. Also replay a consumed attempt after reconnect; require a fresh challenge.
- `TestAB10_ControlStream_HandshakeDeadline`: advance a controlled clock across 15 s from stream start while delaying hello/challenge/proof/ENROLL commit; assert closure at the boundary, no deadline reset and no late authority, even with an unexpired 60 s attempt TTL (initial values).
- `TestAB01_ControlStream_EnrollCommitGate`: invalid ENROLL proof never redeems a credential; transaction rollback yields no enroll result, authority or snapshot; an ambiguous committed response retries only with fresh stream/hello/challenge and the identical ADR-032 tuple.
- `TestAB13_ControlStream_AuthorityEnds`: close/cancel the stream, disable/remove its node or restart the controller; reject copied attempt/session metadata on siblings/new streams, and require fresh authentication and a full snapshot before new authority.
- `TestAB04_ControlStream_WrapperBounds`: fuzz both outer oneof wrappers and nested messages; bound the complete serialized wrapper at 1 MiB and enforce ADR-046 send/queue limits (initial values), rejecting oversized, truncated and unknown-only inputs without unbounded allocation or disclosure.


| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| `AB-03` | Tunnel source-IP spoofing via wide `AllowedIPs` in netmap | Controller emits exact `P1-04` host addresses only; agent rejects wider prefixes before WireGuard config (`SC-05`, `SC-06`). | `DET-03`: source-validation/filter drops and rejected netmap config (no payload logging). | Inject netmap with `/24` or `0.0.0.0/0` `allowed_ips` in P1; agent rejects update and closes/keeps gate closed (`P1-08`/`P1-09`). |
| `AB-04` | Malformed, truncated, deeply nested, or oversized `NetmapEnvelope` / collections | Protobuf/gRPC size limits before allocation; bounded peer/address/grant slice counts; fuzzed decoders (`SC-08`, `C-28`). | `DET-02`: parser rejection class, message-size class, stream reset count. | Fuzz netmap decoder (`go test -fuzz`); test over-limit messages and huge repeated fields fail without panic or OOM (`P1-08`, `P5` campaign). |
| `AB-05` | Reconnect storm, duplicate subscriptions, or slow-consumer memory exhaustion | Bounded per-subscriber queues, max 1 active stream per node, admission rate limits, agent jittered backoff (`SC-08`, `NFR-20`). | `DET-02`: active subscription gauge, reconnect rate, queue-eviction counter. | Flood concurrent subscriptions and stall a consumer reader while emitting updates; controller memory stays bounded and healthy peers still receive updates (`P1-08`). |
| `AB-10` | Downgrade or fail-open on stream error or deny-barrier failure | TLS 1.3 required; failed view validation or install keeps packet gate closed; no plaintext fallback (`SC-01`, `SC-02`). | `DET-02`, `DET-03`: stream failure and gate-closed error signals. | Inject install failure inside deny barrier and invalid TLS/version; verify zero packets pass gate (`P1-08`/`P1-09`/`P1-10`). |
| `AB-12` | Unauthorized peer-list disclosure via snapshot, delta, or reconnect | Per-node `P1-09`/`ADR-029` view compilation before serialization; recipient binding check on agent (`SC-05`). | `DET-06`: unexpected view-mismatch or cross-scope rejection events. | Early P1 visibility regression: nodes A, B (granted A->B), and unrelated C; verify C's snapshots and deltas never contain A or B (`P1-08`, full gate `P3`). |
| `AB-13` | Expired/disabled/removed node retains access via cached netmap or reconnect | Lifecycle check on subscribe; revocation delta on `disabled`/`removed`; `node_key_expires_unix_s` enforced; every restart requires a fresh snapshot and never restores traffic from disk (`ADR-057`, `SC-04`). | `DET-06`: lifecycle transitions, expiry/restart rejections, revision updates. | P1 boundary tests for `disabled`/`removed` stream termination and peer removal; restart during outage keeps gate closed and live sets empty; SG-01 revocation-convergence evidence remains open. |
| `AB-21` | Secrets or raw netmaps leaked in logs, errors, metrics, or test fixtures | Structured redaction; no private keys or tokens in netmaps; no raw netmap dumps in logs/metrics (`SC-11`, `SC-20`). | `DET-08`: synthetic canary scans across captured logs, errors, and metrics. | Run synthetic canary values through stream errors, slow-consumer evictions, and deny-barrier failures; assert zero canary/raw-netmap leaks (`P1-08`). |
| `AB-24` | Compromised controller invents rogue peer in netmap | Baseline trust limit explicitly documented (`SC-17`); optional P5 network lock (`ADR-019` Proposed) not yet active. | `DET-06`, `DET-10`: audit/revision inspection (untrusted if controller host compromised). | Document baseline trust boundary in P1; rogue-peer rejection tests deferred to P5 if `ADR-019` is approved (`SG-08`). |

### Mandatory decision-derived abuse tests (`ADR-046`, `ADR-048`, `ADR-051`)

These are planned acceptance tests, not implemented or executed evidence:

1. **`TestAB10_Netmap_DeltaCannotExtendLease`** — Submit otherwise consecutive deltas that supply later snapshot-only lease metadata or increase key expiry. Reject lease renewal from a delta and prove the gate still closes at the original snapshot deadline; only a new authenticated full snapshot grants a new lease (`AB-13`, `ADR-051`).
2. **`TestAB10_Netmap_PolicyRevisionIntegrity`** — Reject a consecutive delta below installed `policy_revision`, a snapshot that rolls revision back across an epoch change, and different effective policy under the same revision. Keep the gate closed on the integrity error and resynchronize; identical duplicates remain no-ops. Restart the controller and verify the durable network counter never decreases/reuses revisions (`ADR-051`).
3. **`TestAB10_Netmap_DurableHistoryEpochAcrossRestarts`** *(planned under `ADR-114`)* — Simulate two `serve` restarts against real SQLite WAL and verify `NextHistoryEpoch` produces strictly increasing non-zero epochs (`>= 1`) independent of clock skew; verify the real agent receiver accepts the post-restart higher-epoch snapshot while still refusing a replayed or restored lower-epoch snapshot (`AB-10`), and retains the gate across an in-process hub restart within the lease.
3. **`TestAB05_Netmap_InitialBounds`** — Test the `1 MiB` control message, `256 KiB` delta, `49` resulting peers, `8` queued entries or `512 KiB` queue bytes, `1` subscription per node and `250` controller-stream boundaries (`initial values`, `ADR-046`). Oversize delta requires snapshot resubscription; queue overflow closes only the slow stream. Exercise `5 s` per-send deadline, `15 s` total handshake, `10 s` unary deadline and `1–60 s` full-jitter reconnect backoff; verify bounded rejection/allocation (`AB-04`).
4. **`TestAB10_Netmap_HelloAndStreamBinding`** — Reject hello with no common major before authentication; reject changed negotiated version or a valid session identifier copied to another connection/node/network. Reconnect requires fresh hello/challenge and a snapshot; disable/remove immediately ends active streams (`ADR-048`, `AB-12`, `AB-13`).
5. **`TestAB13_Netmap_LeaseAndRestartClock`** — Enforce both snapshot lease timestamps, the `24 h` maximum and authoritative key `not_after - 5 min` (`initial values`). Expiry closes the gate. With a synthetic protected-cache fixture, verify all section 11 fields are retained for revision-floor/diagnostic use, but every restart closes the gate, clears live request state, and requires a fresh authenticated full snapshot (`ADR-045`, `ADR-057`).
6. **`TestAB13_Netmap_PersistedRecordIntegrity`** — Verify the exact v1 encoding and length equation, constant-time HMAC-SHA-256 verification, atomic temp-write/rename/directory-sync behavior, and rejection of truncated/oversized, tampered-MAC, foreign-node/network, wrong-controller, and unknown-future-version records. A rejected record never opens traffic or falls back to an older record (`ADR-058`).
7. **`TestAB13_Netmap_RestartDuringOutage`** — Start with a valid installed view, stop the agent while the controller is unreachable, restart it, and prove the packet gate remains closed and both live request sets are empty until a fresh authenticated full snapshot is installed (`ADR-057`).
6. **`TestAB12_Netmap_TypedGrantReplacement`** — Verify absent filter update leaves grants unchanged, present P1 update replaces the full set with `replace_all = true`, and removed grants cannot survive in the installed view. Reject partial-update semantics (`ADR-051`, U42 PG-09a).

## 21 — Test plan, acceptance and evidence

Every `P1-08` test uses synthetic identities and isolated fixtures (`C-30`). As of Round 24 (`MEMORY/records/2026-12-04-P1-round24-bootstrap-parts.md`, shared Lab VM, `Go 1.27.4`, no CI per `ADR-025`), `make check` and `make build-all` exit `0`, `make test` (`-race`) exits `0` (`1206` `--- PASS`, `26` skips), `sudo make test-abuse` exits `0` (`206` `--- PASS`, `0` skips), `sudo make test-lab` exits `0` (`42` `=passed` lines), and `27` fuzz targets (`60 s` each, including `FuzzNetmapDigests`, `FuzzDecodeNetmapEnvelope`, `FuzzNetmapReceiverInput`, `FuzzServeConfiguration`, `FuzzParseControllerURL`) exit `0`. Round 24 also fixed agent control client bugs (backoff not reset after a healthy stream, two concurrent streams allowed, caller metadata reaching the controller, unsanitized transport errors), IPv6 zone identifier acceptance in controller URLs, and controller serve publisher/shutdown/empty-identity handling. However, `ADR-103` outbox poll recovery currently has unit tests only (integrated store+transport recovery tests and `zedhubd` process bootstrap remain unfinished, and `PG-36` controller serve limits stay open).

| Layer | Planned test cases | AC / AB mapping | Evidence to retain |
|---|---|---|---|
| Unit / property | Envelope validation (recipient/network mismatch, version check); sequence state machine (`snapshot`, consecutive `delta`, exact duplicate no-op, gap, stale `seq`, wrong `base_seq`, epoch change, `uint64` epoch rollover); `may_initiate_echo` field validation; backoff + jitter bounds; narrow `AllowedIPs` rejection. | `AC-05`, `AC-07`, `AB-03`, `AB-04`, `AB-10` | `go test -race` output, table-driven test matrix. |
| Contract & fuzz | `buf lint`, `buf breaking` against committed `main`, reproducible `go generate` / proto generation check; Go fuzz target (`FuzzDecodeNetmapEnvelope`) covering malformed, truncated, and oversized inputs. | `NFR-21`, `NFR-13`, `AB-04` | Exact `buf` tool versions, commit hash, fuzz seed/corpus and crash-free run log. |
| Storage integration | Real SQLite WAL tests for atomic `(mutation + audit + outbox)` and durable network revision increment, rollback on failure, monotonic commit positions, and recipient-sequencer cutover vs. concurrent commits before/at/after the high-water position (no lost/duplicated updates, committed reads only). Restart/epoch change never resets the durable policy counter (`ADR-051`). HMAC-cache tests cover tampered MAC, foreign node/network, future version, bounded lengths, atomic replace failures, and diagnostic-only restart behavior (`ADR-057`, `ADR-058`). | `AC-18`, `FR-36`, `AB-10`, `AB-13` | `go test -race` against SQLite WAL with fault injection. |
| Component integration | Authenticated vs. unauthenticated subscribe; `disabled`/`removed` stream termination and peer removal delta; slow consumer eviction under queue limit (`AB-05`); reconnect storm bounded load (`AB-05`); `A->B` vs. `C` visibility isolation (`AB-12`); deny-barrier close/clear/install/verify/reopen and fail-closed on simulated install error (`SG-16`); synthetic secret canary scan (`AB-21`). | `AC-05`, `AC-07`, `AB-04`, `AB-05`, `AB-12`, `AB-21` | Sanitized test logs, assertion summaries, canary check output. |
| Linux NAT lab (`P1-10` / `P1-13`) | Reachable peer + NATed peer exchange WireGuard ICMP echo under `P1-09` grant; restart `zedhub-controller` mid-traffic, verify established tunnel continues on last netmap, then verify reconnect receives new `history_epoch` snapshot and reconciles without widening access; restart the agent while the controller is down and verify the gate stays closed until a fresh snapshot; verify revoking grant/disabling peer tears down access. | `AC-06`, `AC-07`, `AB-03`, `AB-10`, `AB-13` | Lab host/kernel record, `make test-lab` output, sanitized packet proof (no payloads/secrets). |
| Performance (deferred / `PG-05`) | Measure `NFR-03` fan-out latency under `Q-02` scale (up to 5 networks, 50 nodes/network) once `PG-05` targets are owner-approved. | `NFR-03`, `NFR-05` | Lab benchmark report per [00-TARGETS-AND-METHOD.md](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md). |

Acceptance additionally requires every mandatory decision-derived case in section 20: typed full-grant replacement, policy-revision integrity, non-renewable delta leases, protected-cache metadata/clock handling, connection/version binding, and every `ADR-046` boundary. Preserve the full local suite and Linux lab evidence required by `AGENTS.md`; specification review alone does not satisfy runtime acceptance.

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| Phase work | `P1-08` is Phase 1 work depending on `P0-10` exit and `P1-04`, `P1-07`, `P1-09`. Do not begin `P1-08` implementation until `P0-10` passes and all blocking open decisions below are resolved. Do not start Phase 2 work (`disco`, `relay`) before `P1-14` exit review passes (`C-32`). |
| Deployment / release | Controller runs as a static Linux binary/container (`ADR-017`) behind Cloudflare Tunnel (`ADR-021`) or on its own public IP (`ADR-034`). Long-lived gRPC streaming through Cloudflare Tunnel requires explicit verification under `SG-17` (`make` / lab / tunnel tests). No new inbound ports on agents (`C-05`). |
| Operation | Emit bounded, secret-free structured logs and metrics (`DET-02`, `DET-06`, `DET-08`) covering active streams, outbox lag, queue evictions, reconnect rates, and deny-barrier failures. Exact metric names/buckets (`PG-27`), alert thresholds (`PG-28`), and log retention/rotation (`PG-29`, `Q-10`) remain open. |
| Documentation | This file specifies `P1-08` only. Do not modify `docs/PLAN/` or `docs/SECURITY/` as a side effect (`C-33`). Write the decided typed field table (including `PeerView.may_initiate_echo`) to `proto/` in P1-08 and review with `buf breaking`; remaining `PG-08` hello validation, multi-major selection, support windows, enrollment field validation and P3 rotation stay open (ADR-054/067 settle transcript/enum/stream). |
| Open decisions | **Remaining P1 dependencies:** `PG-08` (hello validation, multi-major selection, support windows, enrollment field validation and P3 rotation; ADR-054/067 settle transcript/enum/stream); `PG-36` (controller serve limits: shutdown timeout, cert/CA bounds, `cloudflared` client cert identity check); `SG-01` revocation-convergence evidence; `SG-03` (unprovided per-field collection/string maxima and unauthenticated CPU budgets); `PG-12` (physical SQLite outbox schema and isolation); remaining `PG-14`/`SG-13` implementation/evidence and `SG-17` deployment/tunnel evidence; `ADR-114` durable `history_epoch` migration, `serve` startup increment, and lab `S6` controller-restart evidence (`Hub` on `main` currently passes `0` -> random fallback); and integrated `ADR-103` outbox-recovery and `zedhubd` bootstrap evidence (`ADR-103` has unit tests only as of Round 24). `ADR-051`/`ADR-055` settle typed messages, `may_initiate_echo`, durable network revision/integrity, sequencer cutover and lease metadata; writing the field table to `proto/` and reviewing it with `buf breaking` are implementation/verification work, not undecided design. `ADR-057` settles diagnostic-only persisted state and fresh-snapshot restart recovery; `ADR-058` settles the HMAC record and atomic write. `ADR-048` settles enrollment/session/version behavior, and `ADR-046` settles P1 message/peer/delta/queue/stream/deadline/backoff bounds. `ADR-101` (`identity.json`), `ADR-102` (`caFile` PEM bundle), `ADR-103` (outbox poll failure stream closure and `1 s`–`30 s` retry backoff), `ADR-105` (`enrollment-pending.json`), and `ADR-114` (durable `history_epoch` counter) are accepted. **Later/non-blocking scope:** `SG-03` P2 candidate/probe/relay budgets; `PG-05` fan-out numerical target; `PG-27`/`PG-28`/`PG-29` observability catalog/thresholds/retention. |
| Completion record | Upon `P1-08` implementation and verification, record observed commands, host/toolchain (`go1.27.4`, Linux lab kernel), commit hash, and AB-nn evidence in `MEMORY/records/` and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md` per [task conventions](../../TASKS/00-TASK-CONVENTIONS.md) (no CI claims per `ADR-025`). |
