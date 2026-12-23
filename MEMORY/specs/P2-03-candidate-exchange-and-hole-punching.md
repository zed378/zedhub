# P2-03 — Authorized Candidate Exchange and Concurrent Hole Punching

**Status:** Specified — ready for implementation. The product owner chose option (a) for every decision below on 2026-12-23 (ADR-180, ADR-182 and ADR-183). Nothing in this specification is implemented yet.

This specification defines the target contract for Phase 2 card [`P2-03`](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md#p2-03--authorized-candidate-exchange-and-concurrent-hole-punching): publishing local and reflexive candidates over protocol `1.1`, storing them ephemerally in controller memory, distributing them only to authorized peers without polluting `AuthorizationDigest`, validating and bounding candidate addresses on both sides to prevent reflection (`AB-07`), running a bounded concurrent disco prober with `call-me-maybe` coordination and no port guessing, exposing confirmed direct paths to `P2-07`, and verifying behavior in a two-member-per-NAT-pair lab with a third-party sink namespace. It connects the card to [NAT traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), [netmap](../../docs/PROTOCOL/01-NETMAP.md), [disco messages](../../docs/PROTOCOL/02-DISCO-MESSAGES.md), [security controls baseline](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), [attack catalog](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [NAT lab](../../docs/TESTING/01-NAT-LAB.md), [`P2-02`](P2-02-disco-keys-and-probes.md), [`P2-04`](P2-04-relay-tokens-and-map.md), [`P2-05` §10.1](P2-05-relay-forwarding-tcp-tls.md#101-how-a-relayed-packet-reaches-wireguard-through-muxbind), and accepted decisions `ADR-007`, `ADR-029`, `ADR-030`, `ADR-046`, `ADR-051`, `ADR-062`, `ADR-067`, `ADR-082`, `ADR-086`, `ADR-088`, `ADR-090`, `ADR-091`, `ADR-124` to `ADR-127`, `ADR-135`, and `ADR-164` to `ADR-179`. Nothing in this document describes working capability (Hard rule 19).

No new Go module dependency is required by this draft.

## Collision boundary with parallel P2-06 work

`P2-06` (home relay selection and relay-first delivery) is drafted in parallel. To avoid wire and package collisions:

| Resource | Owned by `P2-06` | Owned by `P2-03` (this spec) |
|---|---|---|
| `PeerView` protobuf field | `9` (`home_relay_id`) | **`10`** (`repeated string candidates = 10`) |
| `AgentMessage` oneof field | `9` | **`10`** (`PublishCandidatesRequest publish_candidates = 10`) |
| `ControllerMessage` oneof field | `11` | **`12`** (`PublishCandidatesResponse publish_candidates_response = 12`) |
| Agent package | `internal/agent/path` (calls `MuxBind.SetPeerPath`) | **`internal/agent/prober`** (read-only confirmed-path output; never calls `MuxBind.SetPeerPath`) |

Shared touchpoints that require coordination before merge: `internal/controlproto/prescan.go`, `internal/controlproto/validate.go`, `internal/netmapdigest/digest.go` (`EnvelopeDigest` domain bump — see `OD-P203-4`), `internal/controller/transport/stream.go` (`replyCh` slot capacity and reader switch), and `internal/controller/netmap/hub.go`.

## Owner decisions (all decided: option (a))

| ID | Question | Options | Recommendation and reason | Cost to change later |
|---|---|---|---|---|
| `OD-P203-1` | **Should published candidates be stored only in controller memory or in SQLite?** Candidates are ephemeral runtime state (not an administrative action, `docs/PROTOCOL/01-NETMAP.md:179`). | **(a)** Controller RAM only, bound to the active `Connect` stream, cleared on stream close and controller restart. No SQLite table, no migration, no audit event.<br>**(b)** Persist in SQLite without audit events.<br>**(c)** Persist in SQLite with audit events. | **(a)** Avoids write amplification under SQLite's 4-connection pool and `BEGIN IMMEDIATE` serialization (`ADR-069`), avoids polluting the 1-year audit log (`Q-10`), and matches the volatile lifecycle of `disco` / NAT mappings: after a controller restart every agent reconnects and re-publishes fresh candidates. | **Low–medium.** Adding a DB table later is internal to the controller if persistence is ever justified; it changes no wire contract. |
| `OD-P203-2` | **Which local interface address classes may an agent publish?** (`docs/PROTOCOL/02-DISCO-MESSAGES.md:83` warns that filtering every private address prevents legitimate LAN candidates.) | **(a)** Publish global unicast IPv4/IPv6, RFC 1918 IPv4, non-overlay IPv6 ULA (`fc00::/7`), and non-overlay `100.64.0.0/10` (matching existing `internal/agent/candidate/candidate.go` `localPriority`), excluding all forbidden ranges in section 12.2.<br>**(b)** Omit `100.64.0.0/10` from local candidates (still allows RFC 1918 and non-overlay ULA).<br>**(c)** Omit all RFC 1918 and ULA addresses by default; require an opt-in config flag for LAN discovery. | **(a)** Preserves same-LAN and CGNAT-local direct connectivity without adding config fields. However, if privacy of LAN subnets from peers in the same network matters more than LAN direct paths, **(c)** is the safer privacy default. | **Low.** Filter policy sits in `internal/candidateaddr` and `internal/agent/candidate`; changing defaults needs no proto change. |
| `OD-P203-3` | **How does the receiving agent learn the network's overlay prefixes to reject hostile overlay-prefix candidates?** Today `SelfNode.addresses` (`proto/zedhub/control/v1/control.proto:186-193`) carries only `/32` and `/128`, not the network's `ipv4_prefix` (`/16`..`/26`) or `ipv6_prefix` (`/48`). | **(a)** Controller validates against exact DB `ipv4_prefix` and `ipv6_prefix` (refusing matches). Agent checks its own `/32`/`/128`, every visible peer's `AllowedIPs`, and its own IPv6 `/48` (always `/48` per `ADR-009`/`ADR-079`). No new `SelfNode` field.<br>**(b)** Add `repeated string network_prefixes` to `SelfNode` on protocol `1.1` so the agent enforces the exact IPv4 and IPv6 prefixes independently of controller trust.<br>**(c)** Agent unconditionally refuses all of `100.64.0.0/10` and `fc00::/7` as received peer candidates. | **(a)** Keeps `P2-03` strictly inside `PeerView` `10`, `AgentMessage` `10`, and `ControllerMessage` `12` while still blocking own/peer tunnel IPs on the agent and exact network prefixes on the controller (`AB-24` already trusts the controller for membership). Choose **(b)** if defense-in-depth against a misconfigured controller matters more than keeping `SelfNode` untouched. **(c)** breaks same-LAN ULA and shared-CGNAT direct paths. | **Low** from (a) to (b) (additive optional `SelfNode` field on `1.1`). |
| `OD-P203-4` | **How should `EnvelopeDigest` handle `P2-03` (`PeerView.candidates`, field 10) and parallel `P2-06` (`PeerView.home_relay_id`, field 9)?** `AuthorizationDigest` leaves candidates out (`ADR-088`, `ADR-171`, `ADR-174`). | **(a)** Coordinate one new domain `zedhub.netmap.v1/envelope-digest/v4` shared by `P2-03` and `P2-06`, with explicit 1-byte presence flags for `disco_public_key`, `home_relay_id`, `candidates`, and `relay_map`. Keep `v1`, `v2`, and `v3` byte-identical when newer fields are absent.<br>**(b)** `P2-03` defines `v4` for `candidates` only; whichever of `P2-03`/`P2-06` merges second bumps to `v5`.<br>**(c)** Omit `candidates` from `EnvelopeDigest` (contradicts `ADR-088`, which puts all fields including endpoints into `EnvelopeDigest`). | **(a)** Avoids a double domain bump and lets `P2-03` and `P2-06` share one golden-vector transition while preserving `v1`, `v2`, and `v3` golden vectors for existing envelopes. | **Medium.** Changing digest domain after release invalidates duplicate detection across mixed builds during upgrade. |
| `OD-P203-5` | **How strictly should `AB-07` rate-limit outbound probes to arbitrary valid-range destination IPs?** A compromised peer could publish 7 public third-party IP:ports to try to focus probes from up to 49 peers onto one victim. | **(a)** Enforce both per-peer caps (`<= 8` candidates incl. admin endpoint, `<= 4` concurrent probes, `250 ms`–`4 s` backoff, `<= 4 pkt/s` burst `4` per peer) **and** per-host caps (`<= 32` concurrent probes, `<= 32 pkt/s` burst `32` total, `<= 2 pkt/s` burst `2` per destination IP `/32` or `/64`).<br>**(b)** Per-peer caps plus `disco.MaxPendingGlobal = 32` only (no per-destination cap).<br>**(c)** Refuse probing non-RFC-1918 peer candidates unless independently corroborated (breaks traversal across public NATs). | **(a)** Bounds both single-peer amplification and multi-peer convergence onto one victim host on an agent (`AB-07`), while keeping all legitimate NAT candidate probing intact. | **Low.** Internal limiter inside `internal/agent/prober`. |
| `OD-P203-6` | **Approve the section 07 `initial value` rate limits, coalescing windows, and prober timings (`SG-03`, `PG-13`)?** | **(a)** Approve section 07 values (`2 s` min publish interval burst `2`, max `6/min` stream cap; `1 s` controller broadcast coalesce; `6` failed attempts before `dormant` with `25 s` periodic retry; `75 s` confirmed-path staleness), to be measured in `P2-11`.<br>**(b)** Tighter churn caps (`5 s` min publish interval, `2 s` broadcast coalesce). | **(a)** Bounds fan-out bursts to protect the `8`-entry subscriber queue (`ADR-046`) while leaving budget inside the `10 s` direct-setup `target` (`ADR-126`) and `10 s` roaming-detection `initial value` (`ADR-127`). | **Low.** Named constants in `controlproto`, `controller/candidates`, and `agent/prober`. |
| `OD-P203-7` | **Should the controller include `PeerView.candidates` for an authorized `1.1` peer whose `disco_public_key` is still empty?** | **(a)** Yes: distribute validated `candidates` to all authorized `1.1` peers; the receiving agent skips probing peers without a non-zero `disco_public_key`.<br>**(b)** Withhold `candidates` until both peers have non-zero `disco_public_key`. | **(a)** Avoids withholding candidates during the brief window between `Connect` and `SetDiscoKey` completion (`ADR-173`) and avoids a second delta broadcast when the key arrives. | **Low.** Single condition in `compileSnapshotViewForVersion`. |
| `OD-P203-8` | **How should `test/lab/candidates.sh` run the NAT-pair matrix and sink test?** | **(a)** Run real `zedhub-controller` + `zedhubd` (no `zedhub-relay`, which belongs to `P2-05`/`P2-06`) across two members behind each pair of NAT profiles plus a dedicated `zhlab-<run>-sink` namespace measuring packets caused by injected valid-range and forbidden-range candidates.<br>**(b)** Run a standalone prober harness like `test/lab/disco.sh` without controller/netmap. | **(a)** Proves the full `P2-03` DoD: controller publication, `AB-12` peer-scoped distribution, coalescing, `AB-07` sink measurement, and authenticated confirmation across NAT pairs. (Note: until `P2-05`/`P2-06` land, `symmetric <-> symmetric` asserts zero direct confirmation and zero port spraying.) | **Low.** Test-only script under `test/lab/`. |
| `OD-P203-9` | **How does the administrator's endpoint (`PeerView.endpoints`, field 4, `ADR-091`, `ADR-169`) count toward the `8`-candidate cap?** | **(a)** Keep `endpoints` in field `4` (unchanged); count it toward the `8` candidates per peer (`ADR-169`). If a peer has `1` admin endpoint, controller distributes at most `7` discovered candidates in field `10` (and agent probes `<= 8` total).<br>**(b)** Allow `8` discovered candidates plus `1` admin endpoint (`9` total). | **(a)** Follows `ADR-169` literally: *"The endpoint counts toward the limit of 8 candidates (ADR-127)."* Note: the agent does not learn its own admin endpoint via `SelfNode` unless told, so the **controller** enforces the `<= 7` discovered cap when an admin endpoint exists on that node, and still accepts up to `8` in `PublishCandidatesRequest`. | **Low.** Single cap calculation in `controller/netmap` and `agent/prober`. |
| `OD-P203-10` | **Should `P2-03` feed `PathConfirmation.ObservedSelf` (`ADR-175` untrusted peer-observed address) into published candidates?** | **(a)** No in `P2-03`. Keep `ObservedSelf` strictly as an untrusted diagnostic/hint value; publish only local interface addresses and STUN reflexive observations (`P2-01`).<br>**(b)** Insert `ObservedSelf` into `candidate.Inventory` as a published reflexive candidate. | **(a)** `ADR-175` explicitly defines `ObservedSelf` as *"an untrusted hint and never confirms a path."* Publishing it would let a malicious authorized peer inject an arbitrary third-party address that the victim then reflects to all 48 other peers (`AB-07`). | **Low.** Future cards (`P2-07`/`P2-09`) can reconsider peer-reflexive probing locally without publishing it. |

## Settled choices

| ID | Choice | Reason |
|---|---|---|
| `SC-P203-1` | Shared pure validator package `internal/candidateaddr` used by `internal/agent/candidate`, `internal/controlproto`, `internal/controller/candidates`, and `internal/agent/prober`. | Guarantees identical parsing and forbidden-range rules on both controller and agent so neither side drifts (`AB-07`, `AB-04`). |
| `SC-P203-2` | Wire format for candidates is numeric `ip:port` or `[ipv6]:port` strings (`<= 64` bytes, `controlproto.MaxEndpointStringBytes`), matching `PeerView.endpoints` (`ADR-090`) and `controlproto.ValidateEndpoint`. | Reuses existing length cap and canonical `netip.ParseAddrPort` semantics; rejects hostnames, zone IDs, IPv4-mapped IPv6, and port `0`. |
| `SC-P203-3` | `PublishCandidatesRequest` carries `local` and `reflexive` candidates as typed repeated strings (or a single `repeated Candidate` with `class` enum `LOCAL`/`REFLEXIVE`) — **use `repeated Candidate` with `CandidateClass` (`LOCAL=1`, `REFLEXIVE=2`)**; controller distributes merged canonical `repeated string candidates = 10` in `PeerView`. | Lets controller enforce reflexive priority over local when truncating from `8` to `7` (`OD-P203-9`) while keeping `PeerView` compact and uniform on the wire. |
| `SC-P203-4` | Candidate publication uses its own `candidateSession` in `internal/agent/control/candidates.go` (mirroring `relayTokenSession` in `internal/agent/control/relay_tokens.go`), separate from `discoSession`. | Prevents candidate uploads from blocking `SetDiscoKey` or `CallMeMaybeRequest` in-flight slots. |
| `SC-P203-5` | Candidate-only changes do **not** increment `policy_revision` and do **not** touch `AuthorizationDigest`. They emit normal consecutive `NetmapDelta` messages (`seq = base_seq + 1`) on the same `history_epoch`. | Matches `ADR-088` ("a change of endpoints alone is not an authorization conflict"), `ADR-171`, `ADR-174`, and `hub.go` lines 513–524. |
| `SC-P203-6` | Agent `prober` pairs its single shared `MuxBind` UDP socket with each validated remote candidate (`<= 8` pairs per peer). It never opens extra UDP sockets per local interface. | `wireguard-go` `conn.NewDefaultBind()` already binds wildcard IPv4/IPv6 on `MuxBind.Port()` (`internal/agent/wg/mux_bind.go`). |
| `SC-P203-7` | `internal/agent/netmap.Receiver` exposes a separate defensive-copy `PeerCandidates()` accessor rather than mutating `AuthorizedPeer`. | Mirrors `Receiver.RelayMap()` (`internal/agent/netmap/receiver.go:341-354`) and preserves existing `AuthorizedPeers()` exclusion of endpoints (`receiver.go:310-313`, `AB-21`). |
| `SC-P203-8` | `P2-03` never writes to `MuxBind.SetPeerPath`, `wgctrl`, or `inet zedhub_filter`, and never alters `AllowedIPs`. | Strict card boundary: `P2-07` owns path switching (`ADR-169`, `ADR-170`); `P2-06` owns `internal/agent/path`. |
| `SC-P203-9` | Do not block `198.18.0.0/15` (RFC 2544 benchmarking space). | `test/lab/run.sh:172` assigns `198.18.${idx}.0/24` as simulated reachable lab addresses; blocking it would break the NAT lab. Documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) remain blocked. |
| `SC-P203-10` | No new Go module dependency is added. | Uses stdlib (`net`, `net/netip`, `sync`, `time`, `slices`) plus existing `google.golang.org/protobuf` and internal packages. |
| `SC-P203-11` | `CallMeMaybeHint` never triggers a reciprocal `CallMeMaybeRequest`. | Prevents hint ping-pong loops between two peers trying to reach each other (`AB-07`). |
| `SC-P203-12` | Unconfirmed candidates pause into `dormant` after `6` failed attempts (hitting `4 s` backoff) and re-try on candidate change, local change, `CallMeMaybeHint`, `RefreshPeer`, or every `25 s` (`initial value`). | Prevents endless `4 s` probing against permanently blocked or symmetric-to-symmetric pairs while still recovering from transient outages. |
| `SC-P203-13` | All unmeasured rates, windows, queue sizes, and intervals are labelled `initial value`, `target`, or `estimate`. | Hard rule 14, `SG-03`, `PG-13`. |

## Contradictions found in repository documents

| Topic | Source A (file, line, quote) | Source B (file, line, quote) | Handling in this draft |
|---|---|---|---|
| Relay-to-direct switching rule | [`MEMORY/DECISIONS.md`](../DECISIONS.md) `ADR-127`: `"a direct path wins when its RTT is better by 20% for 5 s"` | [`MEMORY/DECISIONS.md`](../DECISIONS.md) `ADR-170`: `"A direct path that stays confirmed for 5 s (initial value) replaces the relay, whatever its round-trip time. The 20% for 5 s rule applies only between two direct paths."` | Noted for `P2-07` handoff; `P2-03` reports confirmed paths with RTT and timestamp and never switches paths. |
| UDP 3479 relay transport in Phase 2 | [`docs/ARCHITECTURE/05-NAT-TRAVERSAL.md:96`](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md#L96): ``"`zedhub-relay` forwards WireGuard ciphertext over TLS on TCP 443 and over UDP."`` | [`MEMORY/DECISIONS.md`](../DECISIONS.md) `ADR-168`: `"Phase 2 builds the relay over TCP/TLS only. STUN on UDP 3478 is not affected. The UDP relay moves to PG-50..."` | Follow `ADR-168` (TCP/TLS only in Phase 2). Flagged for later doc cleanup. |
| Outbox-driven netmap updates vs ephemeral candidates | [`docs/PROTOCOL/01-NETMAP.md:179`](../../docs/PROTOCOL/01-NETMAP.md#L179): `"Transient path probes and subscriptions are not automatically administrative state changes."` vs [`docs/PROTOCOL/01-NETMAP.md:166`](../../docs/PROTOCOL/01-NETMAP.md#L166): `"ADR-030 requires the transactional outbox record, state change and required admin audit event in the same transaction; publication is driven from that outbox."` | `P2-03` task prompt: candidates are ephemeral network state, not an admin action. | Follow `OD-P203-1` option (a): candidate updates trigger controller hub recompilation directly in memory with no outbox or audit row, while all persistent state/policy/grant/endpoint changes remain outbox-driven (`ADR-030`). |
| Relay candidates in netmap `candidates` vs `RelayMap` | [`docs/PROTOCOL/02-DISCO-MESSAGES.md:13`](../../docs/PROTOCOL/02-DISCO-MESSAGES.md#L13): `"They publish local, reflexive, and relay candidates to the controller. The controller distributes candidates through each recipient's authorized netmap."` | [`P2-04` §9.3](P2-04-relay-tokens-and-map.md#93-proposed-additive-protobuf-messages-zedhubcontrolv1) distributes relays via `NetmapSnapshot.relay_map` and parallel `P2-06` advertises `PeerView.home_relay_id` (field `9`). | `P2-03` publishes **local and reflexive** candidates only (`SC-P203-3`). Relay endpoints come from `relay_map` and `home_relay_id` (`P2-04`/`P2-06`). |
| Existing `candidate.go` / `validate.go` / `mux_bind.go` / `manager.go` range exclusions vs `AB-07` | `internal/agent/candidate/candidate.go` (`normalizeLocalAddr`) rejects unspecified, loopback, multicast, link-local, broadcast. `internal/controlproto/validate.go` (`ValidateEndpoint`) rejects only unspecified, multicast, zoned, 4-in-6, port 0. `internal/agent/disco/manager.go` (`normalizeTarget`) rejects unspecified, multicast, broadcast, zoned, port 0. | `P2-03` requires refusing loopback, multicast, unspecified, link-local, own overlay prefixes, `100::/64`, documentation ranges, and the local host's own addresses on both sides (`AB-07`). | Introduce shared `internal/candidateaddr` (`SC-P203-1`) and apply it consistently to candidate publication, validation, distribution, and probing. Leave P1 `ValidateEndpoint` compatible for `1.0` streams where existing tests may pass loopback endpoints; enforce `internal/candidateaddr` on all `P2-03` candidates and on `1.1` probing. |

---

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [`P2-03`](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md#p2-03--authorized-candidate-exchange-and-concurrent-hole-punching), Phase 2 (NAT Traversal and Relay). Surfaces: `controller`, `agent`, `protocol`, `lab`. Prerequisites: `P2-01` (STUN discovery and candidate inventory running in memory, round 73) and `P2-02` (`internal/agent/disco.Manager` and protocol `1.1` disco keys/hints, `ADR-172` to `ADR-175`). |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-23. |
| Decision status | Accepted inputs: `ADR-006`, `ADR-007`, `ADR-009`, `ADR-020`, `ADR-025`, `ADR-027`, `ADR-029`, `ADR-030`, `ADR-045`, `ADR-046`, `ADR-047`, `ADR-051`, `ADR-062`, `ADR-067`, `ADR-069`, `ADR-079`, `ADR-082`, `ADR-086`, `ADR-088`, `ADR-090`, `ADR-091`, `ADR-092`, `ADR-114`, `ADR-124`, `ADR-125`, `ADR-126`, `ADR-127`, `ADR-135`, `ADR-154`, `ADR-163`, `ADR-167`, `ADR-168`, `ADR-169`, `ADR-170`, `ADR-171`, `ADR-172`, `ADR-173`, `ADR-174`, `ADR-175`. Proposed (unresolved): `ADR-019` (network lock, P5). `OD-P203-1` to `OD-P203-10` are decided in ADR-180, ADR-182 and ADR-183. |
| Traceability | Functional: `FR-15`, `FR-17`, `FR-22` (context: `FR-16`, `FR-19`). Non-functional: `NFR-08`, `NFR-09`, `NFR-10`, `NFR-12`, `NFR-13`, `NFR-21`, `NFR-27` (context). Acceptance: `AC-09`, `AC-10`, `AC-28`. Abuse cases: `AB-06` (primary), `AB-07` (primary), `AB-04` (regression), `AB-05` (regression), `AB-10` (regression), `AB-12` (regression), `AB-21` (regression). Security controls / detection: `SC-01`, `SC-05`, `SC-07`, `SC-08`, `SC-11`, `SC-18`; `DET-02`, `DET-04`, `DET-08`. Open gaps: `PG-10`, `PG-13`, `PG-24`, `SG-03`, `SG-11`, `Q-02`. |
| Review roles | Control-protocol/netmap reviewer, agent/NAT-traversal reviewer, security reviewer (`AB-05`/`AB-06`/`AB-07`/`AB-12`/`AB-21`), NAT-lab operator reviewer. No named assignees. |

## 02 — Problem and intended outcome

### Current repository evidence (verified directly in code)

1. **Local & STUN candidate inventory exists in memory only, with no change-channel accessor on `discovery.Service`:**
   - `internal/agent/candidate/candidate.go` defines `MaxCandidates = 8`, `MaxReflexiveCandidates = 4`, `ReflexiveTTL = 120 * time.Second`, `Inventory.Changes() <-chan struct{}` (coalesced capacity `1`), and `Inventory.Snapshot()`. `normalizeLocalAddr` refuses invalid, zoned, unspecified, loopback, multicast, link-local unicast, and `255.255.255.255`, **but does not refuse `0.0.0.0/8` (except `0.0.0.0`), `100::/64`, `240.0.0.0/4`, or documentation ranges**.
   - `internal/agent/candidate/local.go` (`LocalAddresses`) enforces `MaxInterfaces = 256` and `MaxScannedAddresses = 1024` and excludes `Exclude.OverlayInterface` and `Exclude.OverlayAddrs`.
   - `internal/agent/discovery/service.go` (`Service`) runs STUN discovery and refreshes local addresses every `LocalRefreshInterval = 30 * time.Second`, exposing `Snapshot()`, **but does not expose `Changes() <-chan struct{}`**.
2. **Disco probe engine exists and answers inbound probes only:**
   - `internal/agent/disco/manager.go` implements `Prober` (`SendPing`, `CancelPeer`, `Confirmations() <-chan PathConfirmation`, `RequestCallMeMaybe`, `Hints() <-chan CallMeMaybeHint`) with `ProbeTimeout = 2 * time.Second`, `MaxPendingGlobal = 32`, `MaxPendingPerPeer = 4`, `ConfirmQueueSize = 32`, `HintQueueSize = 16`, `HintCooldown = 5 * time.Second`, and `DefaultWorkers = 2`. `normalizeTarget` refuses invalid, port `0`, zoned, unspecified, multicast, and `255.255.255.255` only.
   - `internal/agent/bootstrap/disco.go` lines 31–33 explicitly state: *"Until P2-03 uses the manager, it only answers authenticated probes of authorized peers and never starts one."*
3. **Protocol `1.1`, side messages, and controller `Hub` exist, with no candidate exchange:**
   - `proto/zedhub/control/v1/control.proto` defines `PeerView` fields `1..8` (`endpoints = 4`, `disco_public_key = 8`), `AgentMessage` fields `1..8`, `ControllerMessage` fields `1..10`, and `SelfNode` fields `1..6` (no network prefix field).
   - `internal/controlproto/prescan.go` uses `counts [16]int` (so field numbers `10` and `12` fit without resizing) and enforces `minMinor: 1` for Phase 2 fields.
   - `internal/controller/transport/disco.go` implements `hintLimiter` (`5 s` burst `2` per pair, `10/min` per sender), `discoGate`, `sideMessage`, `acceptHints`, and `deliverHint`.
   - `internal/controller/transport/stream.go` line 775 allocates `replyCh = make(chan sideMessage, 2)` (one slot for token reply, one for disco reply); `P2-03` needs an additional slot.
   - `internal/controller/netmap/hub.go` (`compileSnapshotViewForVersion`, `compileDelta`, `applyEventToSubscriberLocked`) compiles per-node minimal reciprocal views (`ADR-029`), uses `proto.Equal` per `PeerView`, and enforces `AuthorizationDigest` equality and `!discoKeysChanged` when `policy_revision` does not increase.
   - `internal/netmapdigest/digest.go` implements `AuthorizationDigestForVersion` (excluding `endpoints` and `relay_map`, and `disco_public_key`) and `EnvelopeDigestForVersion` (`v1`, `v2`, `v3`).
4. **No candidate publication, distribution, or concurrent prober exists:**
   - `internal/agent/netmap/receiver.go` (`AuthorizedPeers`) excludes endpoints and has no `PeerCandidates()` method.
   - `internal/agent/control/` has `disco.go` and `relay_tokens.go`, but no `candidates.go`.
   - `internal/agent/prober/` and `internal/controller/candidates/` do not exist.
5. **NAT lab exists for single members and standalone disco probes, not two-member pairs with a sink:**
   - `test/lab/run.sh` sets up one member per profile (`10.77.${idx}.2`, NAT public `198.18.${idx}.2`, `SVC_NS` `198.18.${idx}.1` and `198.18.${idx}.3`).
   - `test/lab/disco.sh` runs standalone `discoprobe` between one member behind a NAT and a responder in `SVC_NS` with an attacker flood; it does not start `zedhub-controller`, `zedhubd`, two members per NAT pair, or a third-party sink namespace.

### Intended outcome once `P2-03` is implemented

1. On protocol `1.1` streams only (`ADR-167`), enrolled active `zedhubd` agents publish their local and reflexive candidates (`<= 8`) to the controller whenever their candidate inventory changes, rate-limited against churn (`AB-05`).
2. The controller validates every candidate with `internal/candidateaddr` and the network's overlay prefixes, stores candidates in RAM bound to the sender's active stream (`OD-P203-1`), and clears them immediately on stream close or controller restart.
3. The controller distributes validated candidates only inside `PeerView` entries of peers the recipient is already authorized to see (`ADR-029`, `AB-12`), on `1.1` streams only, coalescing bursts so a roaming node cannot flood up to 49 peers (`AB-05`).
4. `AuthorizationDigest` leaves candidates out (`ADR-088`, `ADR-171`, `ADR-174`); `EnvelopeDigest` covers them under the versioned domain chosen in `OD-P203-4`.
5. Each agent's `internal/agent/prober` validates received peer candidates (including refusing its own host addresses, `100::/64`, documentation ranges, and overlay prefixes), pairs its shared `MuxBind` socket with up to `8` remote candidates (including the admin endpoint per `ADR-169`), sends `CallMeMaybeRequest` to open both NATs simultaneously (`ADR-175`), probes concurrently (`<= 4` per peer, `<= 32` global, `250 ms`–`4 s` backoff, no port guessing), maintains confirmed paths with `25 s` keepalives (`ADR-127`), and publishes confirmed direct paths (with RTT and last confirmation time) to `P2-07`.
6. `P2-03` never calls `MuxBind.SetPeerPath`, never alters WireGuard peers or `AllowedIPs`, and never bypasses `inet zedhub_filter`.
7. `test/lab/candidates.sh` verifies real `zedhub-controller` + `zedhubd` across two members behind each pair of NAT profiles and asserts bounded traffic in a dedicated sink namespace under hostile candidate injection (`AB-07`).

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included** | Shared `internal/candidateaddr` validator; protocol `1.1` `PublishCandidatesRequest`/`PublishCandidatesResponse` and `PeerView.candidates` (field `10`); `EnvelopeDigest` v4 coordination (`OD-P203-4`); controller in-memory ephemeral candidate store, publish rate limiter, and broadcast coalescing; `discovery.Service.Changes()`; `netmap.Receiver.PeerCandidates()`; `control.Client.PublishCandidates`; standalone `internal/agent/prober` (pairing, concurrency, backoff, `25 s` keepalive, `call-me-maybe`, stale eviction, confirmed-path output for `P2-07`); bootstrap wiring and fixed-category logging; fuzz targets; `AB-04`/`AB-05`/`AB-06`/`AB-07`/`AB-10`/`AB-12`/`AB-21` tests; `test/lab/candidates.sh` with two-member NAT pairs and sink namespace. |
| **Excluded** | STUN discovery and local interface scanning (`P2-01`); disco crypto, keys, wire codec, `Ping`/`Pong`, and `CallMeMaybe` forwarding (`P2-02`); relay tokens, map, and TCP/TLS forwarding (`P2-04`, `P2-05`); `PeerView` field `9`, `AgentMessage` field `9`, `ControllerMessage` field `11`, `internal/agent/path`, and home-relay selection (`P2-06`); switching WireGuard endpoints and relay-to-direct upgrade (`P2-07`, `ADR-170`); UPnP-IGD/NAT-PMP/PCP port mappings (`P2-08`); roaming orchestration triggers beyond candidate inventory refresh (`P2-09`); `zedhub netcheck` (`P2-10`); birthday-paradox port spraying (permanently excluded, `ADR-007`); UDP relay forwarding (`PG-50`, `ADR-168`). |
| **Out of baseline scope** | L2 bridging, mobile apps, Kubernetes operators, SaaS dependencies, third-party VPN code or wire compatibility (`docs/PLAN/01-PRODUCT-SCOPE.md`, `ADR-020`). |
| **Prerequisites** | `P2-01` (candidate inventory and `discovery.Service`), `P2-02` (`internal/agent/disco.Manager` and protocol `1.1` disco keys/hints). |
| **Downstream consumers** | `P2-07` consumes `prober.ConfirmedPaths`, `prober.AllConfirmedPaths`, `prober.Changes`, and `prober.RefreshPeer`. `P2-08` may later add port-mapped candidates to `candidate.Inventory` feeding the same publisher. |

## 04 — Actors, ownership and permissions

| Actor | Scope | Permitted `P2-03` actions | Denied actions and boundary |
|---|---|---|---|
| Authenticated active `zedhubd` (protocol `1.1`) | Self node in one network | Publish up to `8` local/reflexive candidates for itself on its active `Connect` stream; receive validated candidates of mutually visible active peers (`ADR-029`, `AB-12`); run bounded disco probes to authorized peers' validated candidates. | Cannot publish candidates for another `node_id` or `network_id`; cannot learn candidates of ungranted, inactive, or cross-network nodes (`AB-12`, `AB-15`); cannot exceed publish rate limits (`AB-05`); cannot set or overwrite the administrator's endpoint (`ADR-169`). |
| Protocol `1.0` agent | Self node | Phase 1 behavior only (`ADR-167`). | Cannot send `PublishCandidatesRequest` or receive `PeerView.candidates` (rejected as unknown fields by `prescan.go`). |
| Controller (`zedhub-controller`) | Coordination authority | Validate published candidates against `internal/candidateaddr` and the network's overlay prefixes; store in RAM bound to the sending stream; coalesce and distribute inside authorized `PeerView` entries on `1.1`. | Never persists candidates to SQLite (`OD-P203-1`); never copies candidates into the admin `endpoint` column (`ADR-169`); never forwards user traffic; remains trusted for membership until Proposed `ADR-019` (P5). |
| Malicious enrolled member | Own network grants | May publish up to `8` syntactically valid, allowed-range candidates for itself (which may include a third-party public IP:port). | Bounded by publish rate limit, controller coalescing, `<= 8` candidates per peer, receiver validation (own host IPs, overlay prefixes, `100::/64`, documentation/reserved ranges refused), receiver per-peer and per-destination probe limits (`OD-P203-5`), and zero amplification (`1.00x` valid, `0` B invalid, `P2-02`). Cannot establish a path without possessing the peer's disco private key (`AB-06`). |
| Unauthenticated internet sender / sink host | Underlay UDP | None. | Never receives unsolicited `Ping` unless named as an allowed-range candidate by an authorized peer, and even then receives at most the bounded rate in section 07 with zero user plaintext (`AB-07`, `AB-10`). |
| Cloudflare Tunnel edge (`ADR-021`, `ADR-034`) | Control-plane transit | Sees `PublishCandidatesRequest` and `PeerView.candidates` on control streams. | Does not see direct UDP disco payloads or WireGuard plaintext. Accepted trusted-edge boundary for control-plane metadata (`ADR-034`). |

No REST RBAC role (`owner`, `network-admin`, `network-auditor`, `member`) or `/api/v1` route is added in `P2-03`.

## 05 — User flows and state transitions

### 5.1 Candidate publication and distribution

| Initiating actor | Prior state | Authorization | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| Agent (`1.1`, subscribed) | Connected, no candidates published | Authenticated `1.1` stream | `PublishCandidatesRequest` with `0..8` valid `LOCAL`/`REFLEXIVE` entries | Controller replaces sender's in-memory entry for `(streamID, nodeID)` | Controller replies `PublishCandidatesResponse{accepted_count}` (bounded; never reveals peer count or who received updates, `AB-12`). Schedules coalesced delta to visible `1.1` peers. |
| Agent (`1.1`, subscribed) | Entry stored | Authenticated `1.1` stream | Identical candidate set re-published | Unchanged | Returns `PublishCandidatesResponse`; zero delta fan-out. |
| Agent (`1.1`, subscribed) | Entry stored | Authenticated `1.1` stream | Empty list (`0` candidates) | Sender's entry cleared | Coalesced delta removes discovered candidates from peers' `PeerView.candidates` (admin endpoint in field `4` untouched). An empty list that is the first publish of a new stream does the same, because the end of the previous stream sent no delta. |
| Agent (`1.1`, subscribed) | Entry stored | Authenticated `1.1` stream | Contains forbidden-range or network-overlay candidate | Rejected entry dropped (or whole request rejected — see section 09.2) | Bounded rejection counter incremented; forbidden address **never** stored or broadcast (`AB-07`). |
| Agent (`1.1`, subscribed) | Rate budget exhausted | Authenticated `1.1` stream | Excess `PublishCandidatesRequest` (`> 6/min` stream cap or 2nd in-flight) | Stream closed (`ResourceExhausted`) | Mirrors `relayTokenGate` and `discoGate` (`internal/controller/transport/stream.go`, `disco.go`). |
| Agent stream | Entry stored | Stream closes / revoked / node disabled or removed | `ClearStream(nodeID, streamID)` | Sender's entry deleted immediately (if `streamID` matches, preventing stale cleanup of a replacement stream) | Peers receive updated `PeerView` (or peer removal if node left the view). |
| Controller | Entries stored | Process restart | `zedhub-controller serve` starts | Empty in-memory store (`OD-P203-1`) | Agents reconnect on new `history_epoch`, receive snapshot without candidates, and immediately re-publish current inventory. |

### 5.2 Per-peer prober state machine (`internal/agent/prober`)

| Prior state (per peer) | Event | Resulting state | Observable output |
|---|---|---|---|
| `absent` | Peer appears in `1.1` view with non-zero `disco_public_key` and `>= 1` valid candidate (incl. admin endpoint) | `probing` | Sends `CallMeMaybeRequest(peerID)` (subject to client/controller rate limit); schedules up to `4` concurrent `Ping` probes (`250 ms` initial backoff). |
| `absent` | Peer has zero `disco_public_key` or zero valid candidates | `waiting` | Zero probes sent (`AB-10`). |
| `probing` | Valid `PathConfirmation` received for candidate `c` | `confirmed` (for `c`); peer has `>= 1` confirmed path | Records `ConfirmedPath{PeerNodeID, Remote, LocalPort, RTT, ConfirmedAt, Source}`; signals `Changes()` for `P2-07`; switches `c` to `25 s` keepalive. |
| `probing` | Probe timeout (`2 s`) for unconfirmed candidate `c`, attempts `< 6` | `probing` | Doubles `c`'s backoff (`250 ms -> 500 ms -> 1 s -> 2 s -> 4 s`, capped at `4 s`, `ADR-127`). |
| `probing` | Candidate `c` fails `6` attempts (`initial value`) | `dormant` (for `c`) | Stops rapid retries; keeps `25 s` slow periodic re-probe (`SC-P203-12`). |
| `confirmed` | Keepalive `Ping` (`25 s` interval) succeeds | `confirmed` | Updates `RTT` and `ConfirmedAt`; signals `Changes()` if RTT moved meaningfully or newly confirmed. |
| `confirmed` | No valid `Pong` for `75 s` (`3 × 25 s`, `initial value`) | `probing` (evicts stale path) | Removes `c` from confirmed list; signals `Changes()`; triggers fresh probe round + optional `CallMeMaybeRequest`. |
| `dormant` / `probing` | Accepted `CallMeMaybeHint` from peer, new candidate list, local inventory change, or `RefreshPeer` | `probing` | Resets backoff to `250 ms` for unconfirmed candidates and probes immediately (without sending a reciprocal hint, `SC-P203-11`). |
| Any | Peer removed, disco key changed, lease expired, or `Detach` / shutdown | `absent` | Calls `disco.Manager.CancelPeer(peerID)`; purges confirmed paths and pending state immediately; signals `Changes()`. |

### 5.3 Denied, interrupted, and retry flows

- **Denied publish:** Invalid syntax, `> 8` entries, unknown `CandidateClass`, forbidden range, or protocol `1.0` closes the stream (`InvalidArgument`/`FailedPrecondition`) or drops invalid entries per section 09.2; zero unauthorized addresses propagate.
- **Interrupted controller stream:** Controller drops the disconnected node's candidates immediately (`OD-P203-1`). Meanwhile, **established** peers on the agent continue probing and keeping alive the last installed valid candidates until the `24 h` netmap lease expires (`ADR-045`) or the peer is revoked. On reconnect, the agent re-publishes its current local/reflexive candidates right after the initial `1.1` snapshot. The end of a stream sends no delta to peers; the first publish of the next stream corrects what they hold.
- **Stale candidate after peer roam:** Old candidate times out at `75 s` (or earlier when replaced by the peer's coalesced `NetmapDelta`); new candidate is probed immediately on receipt.

## 06 — Functional requirements

| Requirement | `P2-03` obligation | Observable result | Planned test |
|---|---|---|---|
| [`FR-15`](../../docs/PLAN/02-REQUIREMENTS.md) | Agents publish local and reflexive candidates (`<= 8` incl. admin endpoint) over protocol `1.1`; controller distributes them only in authorized `PeerView` entries. | Authorized peers receive each other's candidates; ungranted and `1.0` peers receive none. | `TestCandidates_PublishAndAuthorizedDistribution`, `TestAB12_Candidates_OnlyAuthorizedPeers` |
| [`FR-17`](../../docs/PLAN/02-REQUIREMENTS.md) | Prober pairs the shared socket with up to `8` validated remote candidates, sends authenticated encrypted disco probes concurrently (`<= 4` per peer, `250 ms`–`4 s` backoff, `25 s` keepalive), uses `call-me-maybe`, and outputs confirmed paths with RTT and timestamp. | Direct confirmation achieved across calibrated NAT pairs except symmetric with symmetric, port-restricted or CGNAT (`ADR-184`); zero port guessing. | `TestProber_ConcurrencyBackoffKeepalive`, `test/lab/candidates.sh` |
| [`FR-22`](../../docs/PLAN/02-REQUIREMENTS.md) | Failed, forbidden, or missing candidates never trigger unauthenticated probing, plaintext traffic, or WireGuard endpoint/ACL changes. | Zero packets sent to forbidden ranges; zero `SetPeerPath` or `wgctrl` calls from `P2-03`. | `TestAB07_Candidates_*`, `TestAB10_Prober_NoUnauthOrFallback` |

No existing functional requirement is weakened.

## 07 — Quality targets and measurement

Scale context (`Q-02`, `ADR-126`): `5` networks, `50` nodes/network (`250` nodes total, up to `49` peers/node), `20` concurrent relayed sessions (`target` / `initial target`). Related `ADR-126` `target` values (unmeasured): direct path setup p95 `<= 10 s`, netmap fan-out `<= 5 s`, controller resident memory `<= 256 MiB`.

### 7.1 Fan-out arithmetic (AB-05)

- One roaming node updating candidates changes `1` `PeerView` (`~250–650 B` serialized) for at most `49` peers (`<= ~32 KiB` total across all 49 streams).
- **Without coalescing**, if all `50` nodes in a network roam simultaneously and each update sends a separate delta per peer, each subscriber receives `49` individual deltas — immediately overflowing `controlproto.MaxSubscriberQueueEntries = 8` (`ADR-046`) and disconnecting the entire network in a reconnect storm.
- **With per-source publish limit (`2 s`, burst `2`) + controller broadcast coalesce window (`1 s` per network or per subscriber):** simultaneous updates from multiple nodes in the same `1 s` window merge into **one** `NetmapDelta` per subscriber containing all changed `upsert_peers` (well under `MaxSerializedDeltaBytes = 256 KiB` and `1` queue slot instead of `49`).

### 7.2 Limits and timings (`initial value` unless exact)

| Parameter | Value | Label | Source |
|---|---|---|---|
| Max published candidates per node (local + reflexive) | `8` (`<= 7` distributed when peer has `1` admin endpoint) | `initial value` | `ADR-127`, `ADR-169`, `OD-P203-9` |
| Max candidate string length | `64` bytes | Exact existing cap | `controlproto.MaxEndpointStringBytes` |
| Publish min interval (agent sender) | `2 s` (after initial snapshot publish; burst `2` for immediate roam + STUN settle) | `initial value` | `SG-03`, `AB-05` |
| Publish rate limit (controller stream gate) | `1` in-flight; `6` per rolling `60 s` window (agent uses `65 s` window, matching `relay_tokens.go:24`) | `initial value` | `SG-03`, `AB-05` |
| Controller candidate broadcast coalesce window | `1 s` (per network, flushed as one combined `NetmapDelta` per affected subscriber; shares `hub.go` poll cadence) | `initial value` | `SG-03`, `AB-05`, `ADR-070`, `ADR-154` |
| Controller in-memory candidate store capacity | `<= 250` nodes (`MaxControllerStreams`) × `8` candidates ≈ `< 150 KiB` RAM | `estimate` | `ADR-046`, `OD-P203-1` |
| Concurrent outbound probes per peer | `4` max | `initial value` | `ADR-127`, `disco.MaxPendingPerPeer` |
| Concurrent outbound probes global (per agent) | `32` max | `initial value` | `disco.MaxPendingGlobal` |
| Probe retry backoff | `250 ms` to `4 s` (doubling, optional `0..+15%` jitter capped at `4 s`) | `initial value` | `ADR-127` |
| Active probe attempts per unconfirmed candidate before `dormant` | `6` attempts (total span `~19.75 s` if all time out: `11.75 s` of back-off plus the timeout of each probe) | `initial value` | `SG-03`, `SC-P203-12` |
| Slow periodic re-probe interval when `dormant` | `25 s` | `initial value` | `SC-P203-12` |
| Keepalive interval on a confirmed path | `25 s` | `initial value` | `ADR-127` |
| Confirmed-path staleness timeout | `75 s` (`3 × 25 s` without a valid `Pong`) | `initial value` | `SG-03` |
| Outbound probe rate limit per peer (agent prober) | `4 pkt/s`, burst `4` | `initial value` | `SG-03`, `AB-07`, `OD-P203-5` |
| Outbound probe rate limit global (agent prober) | `32 pkt/s`, burst `32` | `initial value` | `SG-03`, `AB-07`, `OD-P203-5` |
| Outbound probe rate limit per destination IP (`/32` v4, `/64` v6) | `2 pkt/s`, burst `2` (at most `4096` destinations; a full table refuses new ones, because eviction would reset a limit) | `initial value` | `SG-03`, `AB-07`, `OD-P203-5` |
| Fuzz target duration | Corpus replay + `60 s` per target | `initial value` | `ADR-082` |

**Measurement plan (`P2-11`):** Measure direct setup p50/p95 across all lab NAT pairs, memory and delta count during simultaneous 50-node candidate churn, and sink packet counts under injected third-party candidates. Record host, kernel, Go version, commit, and failures. No unmeasured capacity or latency claim is made here.

## 08 — Architecture and trust boundaries

```text
+-------------------------------------------------------------------------+
| zedhub-controller (Linux)                                               |
|  transport/candidates.go: rate gate (1 in-flight, 6/min), size/syntax   |
|  controller/candidates: RAM-only map[nodeID]{streamID, []Candidate}     |
|    (NO SQLite table, NO audit event, cleared on stream close/restart)   |
|  netmap/hub.go: coalesced 1 s broadcast -> PeerView.candidates (10)     |
|    ONLY to authorized 1.1 peers (AB-12); AuthorizationDigest unchanged  |
+------------------------------------+------------------------------------+
                                     | ControlService.Connect (TLS 1.3, 1.1)
                                     | Local/reflexive candidates only
                  +------------------+------------------+
                  v                                     v
+----------------------------------+  +----------------------------------+
| zedhubd (Peer A, Linux)          |  | zedhubd (Peer B, Linux)          |
|  discovery.Service (P2-01)       |  |  discovery.Service (P2-01)       |
|    -> Changes(), Snapshot()      |  |    -> Changes(), Snapshot()      |
|  control.Client (candidates.go)  |  |  control.Client (candidates.go)  |
|    -> PublishCandidates (2 s)    |  |    -> PublishCandidates (2 s)    |
|  netmap.Receiver                 |  |  netmap.Receiver                 |
|    -> PeerCandidates()           |  |    -> PeerCandidates()           |
|  agent/prober (NEW, P2-03)       |  |  agent/prober (NEW, P2-03)       |
|    - candidateaddr + host IPs    |  |    - candidateaddr + host IPs    |
|    - <=4/peer, 250ms-4s, 25s KA  |  |    - <=4/peer, 250ms-4s, 25s KA  |
|    - CallMeMaybeRequest/Hint     |  |    - CallMeMaybeRequest/Hint     |
|    - ConfirmedPaths() -> P2-07   |  |    - ConfirmedPaths() -> P2-07   |
|  disco.Manager (P2-02) <-> MuxBind  |  disco.Manager (P2-02) <-> MuxBind
+-----------------+----------------+  +-----------------+----------------+
                  |  UDP "ZHD1" 126 B authenticated     |
                  +<----------------------------------->+
                  |  (NO WG path switch in P2-03)       |
```

Trust boundaries:
- **Membership & visibility:** Only the controller compiles authorized `PeerView` entries. An agent only ever receives and probes candidates for peers in its installed, unexpired netmap (`AB-12`, `AB-13`).
- **Host/reflection boundary (`AB-07`):** Neither controller validation nor peer authentication guarantees a candidate IP belongs to that peer. Therefore **every** receiver validates candidates independently (refusing forbidden ranges, overlay prefixes, and its own host addresses) and bounds probe rates per peer, per host, and per destination IP.
- **No data-plane coupling:** `internal/agent/prober` only calls `disco.Prober` (`SendPing`, `CancelPeer`, `RequestCallMeMaybe`, reads `Confirmations()` and `Hints()`). It has no reference to `wg.MuxBind.SetPeerPath`, `wgctrl`, or `inet zedhub_filter`.

## 09 — Control protocol contract

### 9.1 Protocol `1.1` only (`ADR-167`)

- On protocol `1.0` streams, `prescan.go` marks `PeerView` field `10`, `AgentMessage` field `10`, and `ControllerMessage` field `12` with `minMinor: 1`, so all three are refused as unknown fields exactly as Phase 1 requires.
- All changes are strictly additive inside `zedhub.control.v1` and must pass `buf lint` and `buf breaking` (`ADR-086`, Hard rule 16).
- `PeerView` field `9`, `AgentMessage` field `9`, and `ControllerMessage` field `11` are **reserved for parallel `P2-06`** and left untouched by `P2-03`.

### 9.2 Additive `zedhub.control.v1` protobuf additions

```protobuf
// CandidateClass identifies a published node candidate's provenance (P2-03).
// Relay endpoints travel separately in RelayMap (P2-04) and home_relay_id (P2-06).
enum CandidateClass {
  CANDIDATE_CLASS_UNSPECIFIED = 0;
  CANDIDATE_CLASS_LOCAL = 1;
  CANDIDATE_CLASS_REFLEXIVE = 2;
}

// PublishedCandidate is one numeric UDP candidate sent by the owning agent.
message PublishedCandidate {
  CandidateClass class = 1; // Must be LOCAL (1) or REFLEXIVE (2); 0 rejected.
  string addr_port = 2;     // Canonical numeric "ip:port" or "[ipv6]:port", <= 64 B.
}

// PublishCandidatesRequest replaces the authenticated node's ephemeral
// candidates on the controller (protocol 1.1 only, after netmap subscribe).
message PublishCandidatesRequest {
  repeated PublishedCandidate candidates = 1; // 0..8 unique entries; sorted/deduped by controller.
}

// PublishCandidatesResponse reports how many entries passed validation and were
// stored. It never reveals peer count or delivery status (AB-12).
message PublishCandidatesResponse {
  uint32 accepted_count = 1; // 0..8
}

// Addition to PeerView (protocol 1.1 only; field 9 reserved for P2-06):
// Canonical numeric "ip:port" or "[ipv6]:port" strings, sorted, <= 8 total
// (<= 7 when PeerView.endpoints is non-empty, OD-P203-9).
// repeated string candidates = 10;

// Addition to AgentMessage.payload (protocol 1.1 only; field 9 reserved for P2-06):
// PublishCandidatesRequest publish_candidates = 10;

// Addition to ControllerMessage.payload (protocol 1.1 only; field 11 reserved for P2-06):
// PublishCandidatesResponse publish_candidates_response = 12;
```

**Prescan and validation limits (`internal/controlproto/prescan.go`):**
- `kindAgentMessage[10]`: `maxBytes: 1024`, `maxCount: 1`, `nested: kindPublishCandidatesRequest`, `minMinor: 1`.
- `kindControllerMessage[12]`: `maxBytes: 16`, `maxCount: 1`, `nested: kindPublishCandidatesResponse`, `minMinor: 1`.
- `kindPublishCandidatesRequest`: field `1` (`maxBytes: 80`, `maxCount: 8`, `nested: kindPublishedCandidate`).
- `kindPublishedCandidate`: field `1` (`VarintType`, `maxCount: 1`), field `2` (`BytesType`, `maxBytes: 64`, `maxCount: 1`).
- `kindPublishCandidatesResponse`: field `1` (`VarintType`, `maxCount: 1`).
- `kindPeerView[10]`: `BytesType`, `maxBytes: 64`, `maxCount: 8`, `minMinor: 1`.
- Note: `prescanFields` uses `var counts [16]int` (`prescan.go:284`), so field numbers `10` and `12` fit without change.
- **Invalid entry handling in `PublishCandidatesRequest`:** Wire-invalid fields (bad syntax, `class == 0`, `> 8` entries, duplicates, length `> 64`, `1.0` stream) close the stream (`InvalidArgument`). Valid-syntax entries that hit a **forbidden address range** or the network's overlay prefix are **rejected (dropped)** without crashing an honest host that temporarily has an unusual interface, incrementing a bounded rejection counter (`accepted_count` reflects only kept entries; if a request contains *only* forbidden entries, `accepted_count == 0` and the stored set is cleared). Note: a malicious sender repeatedly hitting forbidden ranges still burns its `6/min` publish budget and is logged via the rate-limited `candidate_rejected` category (`AB-07`, `AB-21`).

### 9.3 Ordering, side channel, and `replyCh`

- Pre-proof ordering (`ADR-067`) is unchanged. On `1.1` only, `publish_candidates` is accepted after `SubscribeNetmapRequest`, alongside `relay_token_request`, `set_disco_key`, and `call_me_maybe_request`.
- It never enters the netmap subscriber queue (`controlproto.MaxSubscriberQueueEntries = 8`). It uses a dedicated `candidateGate` (`1` in-flight, `6` per rolling `60 s` window) and `replyCh` (bumped from capacity `2` to `3`, or `4` when `P2-06` adds its reply, in `internal/controller/transport/stream.go:775`).
- `PublishCandidatesResponse` never reveals peer count, online state, or whether any delta was emitted (`AB-12`).

### 9.4 Digests, sequence numbers, and deltas (`ADR-088`, `ADR-171`, `ADR-174`)

- **`AuthorizationDigest`:** Never includes `candidates` (same rule as `endpoints` and `relay_map`). Identical across `1.0` and `1.1` streams.
- **`EnvelopeDigest` (`OD-P203-4` option (a)):**
  - When no `disco_public_key`, `home_relay_id`, `candidates`, or `relay_map` is present: exact `v1` domain and bytes.
  - When only `relay_map` is present: exact `v2` domain and bytes.
  - When `disco_public_key` is present and neither `home_relay_id` nor `candidates` is present: exact `v3` domain and bytes.
  - When `home_relay_id` (`P2-06`) or `candidates` (`P2-03`) is present on `1.1`: domain `zedhub.netmap.v1/envelope-digest/v4`, appending per sorted peer (`node_id` order) a `1`-byte flags mask (`0x01` disco key present, `0x02` home_relay_id present, `0x04` candidates present) followed by only the present length-prefixed canonical fields (candidates sorted lexicographically), then a `1`-byte `relay_map` presence flag and `RelayMap` if present. Pin new golden vectors in `internal/netmapdigest/digest_test.go`.
- **Sequence and `policy_revision` when only candidates change:**
  - `policy_revision` stays unchanged (`ADR-088`: endpoint-only change is not a policy revision).
  - `history_epoch` stays unchanged.
  - `seq` increments by `1` (`base_seq = installed_seq`, `seq = base_seq + 1`), emitted as a small `NetmapDelta` containing only changed `upsert_peers` entries.
  - `hub.go` line 513 already permits `rev == sub.policyRevision` when `AuthorizationDigest` matches and `!discoKeysChanged`. No integrity conflict occurs on controller or agent.
  - **Duplicate suppression:** An identical candidate set for a node does not mark the peer dirty and emits zero deltas.
  - **Coalescing:** `hub.go` coalesces candidate updates per network on a `1 s` timer (`initial value`, reusing/matching `DefaultPollInterval` so candidate changes can ride alongside outbox polls without spawning extra timers per peer). A single roaming node changes only 1 `PeerView` in at most 1 delta per `1 s`; 50 nodes roaming simultaneously collapse into 1 delta per subscriber containing up to 49 `upsert_peers` (`<= ~32 KiB`, well under `MaxSerializedDeltaBytes = 256 KiB` and `1` slot of the `8`-entry queue).

## 10 — Data plane and WireGuard

- `P2-03` sends and receives **only** `126`-byte `"ZHD1"` disco datagrams through `internal/agent/disco.Manager` (`Prober`), which shares the WireGuard UDP socket via `wg.MuxBind` (`P2-02`, `internal/agent/wg/mux_bind.go`).
- `P2-03` **never** calls `MuxBind.SetPeerPath`, `MuxBind.RegisterPeerPath`, `wgctrl`, or `inet zedhub_filter`. It never alters `AllowedIPs` (always exact `/32` and `/128` assigned addresses in P1/P2, Hard rule 6).
- Even if a hostile peer convinces an agent to send `Ping` packets toward a third-party address, `P2-03` never sends WireGuard ciphertext or user plaintext to that address (`AB-07`, `AB-10`). Only `P2-07` can select a confirmed direct path for WireGuard traffic after checking its stability rules (`ADR-170`).

## 11 — Agent and local host integration

- **Candidate source:** `internal/agent/discovery.Service` exposes `Changes() <-chan struct{}` (delegating to `s.inv.Changes()`) and `Snapshot() candidate.Snapshot`.
- **No persistence:** Published and received candidates live in RAM only; never written to `identity.json`, `install.state`, `enrollment-pending.json`, or `stateDir`.
- **Host-address exclusion source:** `prober` receives a `HostAddrs func() []netip.Addr` callback reading current local host interface addresses via `candidate.LocalAddresses` (without `OverlayAddrs` excluded — i.e., **including** the overlay interface's own addresses so self-overlay IPs are refused too!), refreshed on `discovery` changes and cached with a short TTL (`30 s`, `initial value`, matching `discovery.LocalRefreshInterval`) so packet checks do not syscall `net.Interfaces()` on every candidate update.
- **No local socket changes:** No new `zedhub` CLI command or local socket RPC is added in `P2-03` (`zedhub netcheck` is `P2-10`).
- **Sanitized logging (`AB-21`):** Emit only fixed categories (rate-limited at most `1` per reason per minute, mirroring `internal/agent/bootstrap/disco.go:22`): `candidate_publish` (`accepted`, `rate_limited`, `rejected`, `unavailable`), `prober` (`confirmed`, `dormant`, `stale_evicted`, `candidate_refused`, `probe_rate_limited`, `hint_requested`). Never log IP addresses, ports, node IDs, or raw candidate lists.

## 12 — NAT traversal, roaming and path selection

### 12.1 Candidate publication rules

- Agent reads `discovery.Service.Snapshot()`. Each `candidate.Candidate` has class `ClassLocal` or `ClassReflexive` (`ClassRelay` has no producer in `P2-01` and is skipped if ever present).
- Filter through `internal/candidateaddr.ValidatePublished(ap, overlayExclusions)` before sending.
- Enforce `<= 8` entries in retention order: reflexive first (up to `MaxReflexiveCandidates = 4`), then local in `candidate.go` priority order (`localPriority`).
- Publish once right after a `1.1` initial snapshot establishes (and on reconnect), then whenever `discovery.Service.Changes()` fires, subject to `2 s` min interval (burst `2`). Never publish on a `1.0` stream.
- On `discovery` shutdown or zero bound port (`MuxBind.Port() == 0`), publish an empty list if connected (best-effort within rate limit) so peers stop probing the dead port.

### 12.2 Dual-side address validation (`internal/candidateaddr`)

Both controller and agent enforce canonical `netip.ParseAddrPort` (`<= 64` bytes, numeric only, no hostname, no whitespace/control chars, no zone ID, no IPv4-mapped IPv6 `::ffff:0:0/96`, port `1..65535`) and **refuse** all ranges below (`AB-07`):

| Range / class | Prefix / rule | Enforced by | Purpose |
|---|---|---|---|
| Unspecified / "this network" | `0.0.0.0/8`, `::/128` | Controller & Agent | Prevents local host / invalid destination probing |
| Loopback | `127.0.0.0/8`, `::1/128` | Controller & Agent | Prevents probing local host loopback services |
| Multicast | `224.0.0.0/4`, `ff00::/8` | Controller & Agent | Prevents multicast amplification |
| Broadcast / reserved Class E | `255.255.255.255/32`, `240.0.0.0/4` | Controller & Agent | Prevents broadcast / invalid probing |
| Link-local unicast | `169.254.0.0/16`, `fe80::/10` | Controller & Agent | Prevents link-local probing/exposure |
| Discard-only (synthetic `PathEndpoint`) | `100::/64` (RFC 6666) | Controller & Agent | Prevents collision with `wg.PathEndpoint` (`path_endpoint.go:27`) |
| Documentation ranges | `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32` | Controller & Agent | Prevents probing documentation/example addresses (note: lab `198.18.0.0/15` stays allowed, `SC-P203-9`) |
| Own overlay prefixes | DB `ipv4_prefix` & `ipv6_prefix` on controller; self `/32`/`/128`, peer `AllowedIPs`, self IPv6 `/48` on agent (`OD-P203-3`) | Controller & Agent | Prevents hairpinning overlay traffic through underlay probes |
| Local host's own addresses | Every IP currently assigned to any local interface (incl. overlay) | Agent (receive side only) | Prevents a hostile peer from making this host probe itself |

`internal/agent/candidate/candidate.go` (`normalizeLocalAddr` and `normalizeReflexiveAddrPort`) calls `internal/candidateaddr` so invalid local/reflexive observations are dropped at the source too.

### 12.3 Prober pairing, scheduling, `call-me-maybe`, and no port guessing

- **Candidate list per peer:** Merge `PeerView.endpoints` (at most `1` admin endpoint, marked `SourceAdminEndpoint`, `ADR-169`) and `PeerView.candidates` (marked `SourceDiscovered`), deduplicate by canonical `netip.AddrPort`, validate every entry through `internal/candidateaddr` + `HostAddrs` + overlay exclusions, cap at **`8`** total (`ADR-127`). Order: `SourceAdminEndpoint` first (if present), then `SourceDiscovered` in wire order.
- **Pairing:** Pair the agent's single shared `MuxBind` UDP socket with each validated remote candidate (`<= 8` pairs per peer). No extra sockets, no port offsets, no port ranges, no birthday-paradox spraying (`ADR-007`).
- **Scheduling & bounds:**
  - Round-robin across peers with due probes so one peer with `8` unreachable candidates cannot starve `48` other peers.
  - Per peer: at most `4` concurrent in-flight probes (`ADR-127`, `disco.MaxPendingPerPeer = 4`).
  - Global: at most `32` concurrent in-flight probes (`disco.MaxPendingGlobal = 32`).
  - Rate caps (`OD-P203-5`): `4 pkt/s` burst `4` per peer; `32 pkt/s` burst `32` global; `2 pkt/s` burst `2` per destination IP (`/32` v4, `/64` v6, at most `4096` destinations, no eviction).
  - Unconfirmed candidate backoff: `250 ms -> 500 ms -> 1 s -> 2 s -> 4 s` (`ADR-127`, `initial value`, clamped strictly to `[250 ms, 4 s]`). After `6` consecutive timeouts, enter `dormant` and re-probe every `25 s` (`initial value`, `SC-P203-12`).
  - Confirmed candidate keepalive: `25 s` (`ADR-127`, `initial value`). Stale eviction after `75 s` without a valid `Pong`.
- **Use of `call-me-maybe` (`ADR-175`):**
  - When a peer enters `probing` (newly added with candidates, candidate list changed, or all confirmed paths evicted), call `disco.Prober.RequestCallMeMaybe(ctx, peerID)` (best-effort, non-blocking, subject to `client`'s `10 / 65 s` cap and controller's `1 / 5 s` burst `2` per-pair cap).
  - Receiving an accepted `CallMeMaybeHint` resets backoff to `250 ms` for that peer's unconfirmed candidates and wakes the scheduler immediately, without sending a reciprocal hint (`SC-P203-11`).
  - **Simultaneous open:** Because both peers send `Ping` concurrently on receiving the hint/candidates, restricted-cone and port-restricted NATs open outbound pinhole entries for each other's public tuples.
- **Handling `disco.Manager.Confirmations()`:** Match `(PeerNodeID, Remote)` to an active candidate in that peer's current list (drop if peer or candidate was already removed — prevents stale confirmations from reviving evicted paths!). Record `ConfirmedPath` and signal `Changes()`. `ObservedSelf` is **ignored for publication** (`OD-P203-10`).

### 12.4 Output interface for `P2-07` (`internal/agent/prober`)

```go
type CandidateSource uint8

const (
    SourceDiscovered CandidateSource = iota + 1
    SourceAdminEndpoint
)

// ConfirmedPath is an immutable, authenticated direct-path observation (never
// WG authorization by itself). Produced by P2-03, consumed by P2-07.
type ConfirmedPath struct {
    PeerNodeID  string
    Remote      netip.AddrPort
    LocalPort   uint16
    RTT         time.Duration
    ConfirmedAt time.Time // monotonic
    Source      CandidateSource
}

// PathSource is the read-only seam consumed by P2-07 (and P2-10 diagnostics).
type PathSource interface {
    ConfirmedPaths(peerNodeID string) []ConfirmedPath // sorted by RTT, then Remote
    AllConfirmedPaths() []ConfirmedPath
    Changes() <-chan struct{} // capacity-1 coalesced notification
    RefreshPeer(peerNodeID string)
}
```

`ConfirmedPath` implements redacted `String()` and `LogValue()` returning only `source` and `has_rtt` metadata (`AB-21`).

## 13 — Relay behavior and resource limits

Not directly changed by `P2-03`. Relay token admission (`P2-04`), TCP/TLS forwarding (`P2-05`), home-relay selection and relay-first delivery (`P2-06`), and UDP deferral (`PG-50`, `ADR-168`) are outside this card's boundary. When two peers cannot confirm any direct path (e.g., `symmetric <-> symmetric`), `P2-03` reports an empty `ConfirmedPaths(peerID)` slice and `P2-07` keeps traffic on the authenticated relay path.

## 14 — Keys, enrollment and lifecycle

Not changed by `P2-03`. Machine keys, WireGuard node keys, and Curve25519 disco keys keep their existing custody and lifecycle (`P1-02`, `P2-02`, `ADR-006`, `ADR-173`). `P2-03` reads no private keys; it delegates all probing to `disco.Prober`. When a node is disabled, removed, or expired, its control stream closes, the controller clears its in-memory candidates immediately, and peers purge its candidates and confirmed paths on the resulting `NetmapDelta` (or at lease expiry).

## 15 — Identity, admin authorization and network ACL

- **Controller visibility:** Candidates are placed **only** inside `PeerView` entries compiled by `internal/controller/netmap/hub.go` under existing `ADR-029` minimal reciprocal visibility (`p.MayInitiateEcho || p.InboundGrantID != nil`, same `network_id`, `ACTIVE`, unexpired key). Ungranted peers and cross-network nodes never see a node's candidates (`AB-12`, `AB-15`).
- **Administrator endpoint preservation (`ADR-169`):** Only root `zedhub-controller admin node set-endpoint` changes `PeerView.endpoints` (`ADR-091`). Candidate publication can never modify or remove it.
- **Receiving-agent enforcement:** A confirmed direct path never grants packet permission. Every decrypted WireGuard packet still passes `AllowedIPs` and `inet zedhub_filter` (Hard rules 5 and 6).

## 16 — Data model, transactions and migration

**No database migration is required under `OD-P203-1` option (a).** Candidates are volatile, in-memory controller state bound to `(nodeID, streamID)`. They write no SQLite rows, take no database write locks, increment no `policy_revision`, insert no `netmap_outbox` rows, and emit no `audit_events`. (If the owner selects `OD-P203-1` option (b) or (c), a separate migration `00009` design would be required.)

The controller reads each network's `ipv4_prefix` and `ipv6_prefix` from existing `networks` rows (`00001_p1_schema.sql`) once per publish/compile via the existing repository interface (cached read-only per `network_id`, because `ADR-078` forbids changing a network's prefix once any node exists!).

## 17 — REST API, CLI and console

Not changed by `P2-03`. No `/api/v1` route, `zedhub` CLI flag, `zedhub-controller admin` command, or console screen is added. `zedhub netcheck` and path status belong to `P2-10` (and `P2-07` for selected path reporting).

## 18 — Addressing, routing and DNS

Not changed by `P2-03`. Overlay IPAM (`ADR-031`, `ADR-077`, `ADR-079`), `AllowedIPs` (`Hard rule 6`), subnet/exit routes (`P4`), and internal DNS (`P3`) remain unchanged. The sole interaction is read-only reuse of each network's `ipv4_prefix` and `ipv6_prefix` to reject overlay-prefix candidates (`OD-P203-3`).

## 19 — Failures, recovery and compatibility

| Failure class | Specified behavior |
|---|---|
| Controller loss or partition | Controller stream closes; controller clears the node's ephemeral candidates. Agents keep installed peer candidates and continue `25 s` keepalives within the `24 h` / key-expiry offline lease (`ADR-045`). New candidate publications wait until reconnect. |
| Controller restart | In-memory candidate store starts empty (`OD-P203-1`). Reconnecting `1.1` agents receive a fresh snapshot on a higher `history_epoch` (`ADR-114`) and re-publish current inventory immediately. |
| Direct candidate lost / NAT mapping expired | After `75 s` (`3 × 25 s`) without a valid `Pong`, prober evicts the stale `ConfirmedPath`, notifies `P2-07`, and starts a fresh probe round with `CallMeMaybeRequest`. Zero plaintext or unauthenticated fallback (`AB-10`). |
| Symmetric-to-symmetric NAT | Direct probes fail `6` attempts and enter `dormant` (`25 s` slow retry). `ConfirmedPaths` stays empty; zero port spraying. (`P2-06`/`P2-07` carry traffic over relay.) |
| Agent restart / `MuxBind` port change | New port triggers `discovery` refresh and fresh publication on reconnect; stale candidate entries are replaced. |
| Clock skew | All prober backoff, keepalive, staleness, and RTT checks use monotonic time (`time.Now()` monotonic reading / clamped elapsed duration matching `disco.Manager.monotonicElapsedLocked`). Wall-clock jumps cannot extend staleness or produce negative RTTs. |
| Mixed versions (`1.0` vs `1.1`) | `1.0` agent with `P2-03` controller selects `1.0`: omits field `10` and refuses `PublishCandidatesRequest`. `P2-03` agent with `1.0` controller selects `1.0`: disables publisher and prober, keeping Phase 1 behavior. `1.1` peer A with `1.0` peer B: A sees empty `disco_public_key` and empty `candidates` for B and sends zero probes. |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Scenario in `P2-03` | Preventive control | Detection reference | Planned negative test |
|---|---|---|---|---|
| `AB-07` | Hostile member publishes forbidden ranges (loopback, multicast, unspecified, link-local, overlay prefix, `100::/64`, documentation) or a valid-range third-party victim IP to trigger scanning/reflection across 49 peers. | Dual-side `internal/candidateaddr` refusal; agent refuses own host IPs; `<= 8` candidates incl. admin endpoint; per-peer (`4 pkt/s`), global (`32 pkt/s`), and per-destination (`2 pkt/s`) probe caps; `1.00x` disco amplification (`P2-02`); no port guessing; no reciprocal hints (`SC-07`, `SC-08`). | Rate-limited `candidate_rejected` / `prober` fixed categories (`DET-04`, `ADR-124`). | `TestAB07_Candidates_ForbiddenRangesRefusedBothSides`, `TestAB07_Prober_HostOwnAddrsRefused`, `TestAB07_Prober_ThirdPartyRateBounded`, `test/lab/candidates.sh` sink assertions |
| `AB-06` | Spoofed/unsolicited `Pong`, injected candidate, or forged `CallMeMaybeHint` attempts to fabricate a `ConfirmedPath`. | Only authenticated `disco.Manager.Confirmations()` matching a live candidate in the peer's current list becomes a `ConfirmedPath`; hints only wake probing; `ObservedSelf` never published (`SC-07`). | `disco_probe` / `disco_hint` bounded counters (`DET-04`). | `TestAB06_Prober_UnmatchedOrRemovedCandidateDropped`, `TestAB06_Prober_HintCannotConfirmPath` |
| `AB-05` | Roaming node floods `PublishCandidatesRequest` or 50 nodes churn simultaneously to overflow `8`-entry subscriber queues and disconnect peers. | Stream gate (`1` in-flight, `6/min`); agent `2 s` min interval; controller `1 s` coalescing merges concurrent changes into 1 `NetmapDelta` per subscriber; duplicate suppression (`SC-08`). | `candidate_publish` `rate_limited`, `queue_overflow` (`DET-02`). | `TestAB05_Candidates_PublishFloodAndCoalesceFanout` |
| `AB-04` | Oversized candidate lists, `> 64`-byte strings, unknown fields, `class=0`, duplicates, `1.0` frames. | `prescan.go` pre-allocation caps, strict validation, fuzz targets (`SC-08`, `ADR-082`). | Rejection counters (`DET-02`). | `TestAB04_Candidates_WireBoundsAndFuzz`, `FuzzDecodePublishCandidatesRequest`, `FuzzParseCandidateAddrPort` |
| `AB-12` | Ungranted or cross-network peer receives candidates, or `PublishCandidatesResponse` reveals peer count/online status. | Distribution only inside `ADR-029` `PeerView` compilation; fixed `accepted_count` response only; `ClearStream` scoped to `streamID` (`SC-05`). | Revision/visibility checks (`DET-06`). | `TestAB12_Candidates_NoUngrantedOrCrossNetworkDisclosure` |
| `AB-10` | Missing candidates, forbidden candidates, or failed probing triggers unauthenticated probing, plaintext traffic, or WireGuard endpoint change. | Fail closed; `P2-03` has no `SetPeerPath` or `wgctrl` reference (`SC-01`). | `prober` fixed failure categories (`DET-04`). | `TestAB10_Prober_NoUnauthFallbackOrWGChange` |
| `AB-21` | Candidate IPs, ports, node IDs, or raw errors appear in logs, errors, metrics, or `ConfirmedPath.String()`. | Redacted `String()`/`LogValue()` methods, fixed sentinel errors, fixed-category rate-limited events (`SC-11`). | Secret/address-pattern scan (`DET-08`). | `TestAB21_Candidates_NoAddressOrIDInDiagnostics` |

## 21 — Test plan, acceptance and evidence

All tests below are **planned** (none exists or has run yet). No CI exists (`ADR-025`): retain local `make check`, `make test`, `make test-abuse`, `go test -fuzz`, and `test/lab/candidates.sh` evidence with host, kernel, Go version, and commit. Synthetic documentation/lab addresses only; never real user IPs or credentials.

### 21.1 Unit, protocol, fuzz, and abuse tests

| Layer | Test / fuzz name | Covers |
|---|---|---|
| Unit (`internal/candidateaddr`) | `TestCandidateAddr_AllowedAndRefusedRanges` | All refused ranges (section 12.2), valid public/RFC 1918/ULA/`198.18.0.0/15`, zone/4-in-6/port-0/hostname/whitespace rejection, overlay prefix matching. |
| Fuzz (`internal/candidateaddr`, `ADR-082`) | `FuzzParseCandidateAddrPort` | Corpus + `60 s`; no panic, unbounded alloc, or bypass. |
| Protocol (`internal/controlproto`, `internal/netmapdigest`) | `TestCandidates_Protocol10RefusedAnd11Accepted`, `TestNetmapDigest_V1V2V3UnchangedAndV4Vectors`, `TestAB04_Candidates_WireBounds` | `1.0` rejection, `buf breaking`, `v1`/`v2`/`v3` golden invariance, `v4` golden vectors (`OD-P203-4`), `> 8` entries, `> 64` B strings, `class=0`, duplicates, `AuthorizationDigest` unchanged. |
| Fuzz (`internal/controlproto`, `ADR-082`) | `FuzzDecodePublishCandidatesRequest`, `FuzzDecodePeerViewCandidates`, `FuzzDecodeControllerMessage` (updated) | Corpus + `60 s`. |
| Controller (`internal/controller/candidates`, `transport`, `netmap`) | `TestCandidates_EphemeralStreamLifecycleAndRestart`, `TestCandidates_AdminEndpointCap7`, `TestAB12_Candidates_NoUngrantedOrCrossNetworkDisclosure`, `TestAB05_Candidates_PublishFloodAndCoalesceFanout`, `TestCandidates_StaleStreamClearDoesNotEraseReplacement` | RAM-only store, `streamID` scoping, restart reset, `<= 7` cap with admin endpoint (`OD-P203-9`), `1 s` coalescing with 50 simultaneous roamers, `6/min` rate gate, `seq` increment with unchanged `policy_revision`. |
| Agent control/netmap/discovery | `TestDiscovery_ChangesChannelCoalesced`, `TestReceiver_PeerCandidatesDefensiveCopyAndExpiry`, `TestControl_PublishCandidatesRateAndCancel` | `Changes()` coalescing, lease expiry clears `PeerCandidates()`, `2 s` interval burst `2`, `65 s` window, clean close on cancel. |
| Agent prober (`internal/agent/prober`) | `TestProber_PairingConcurrencyBackoffKeepalive`, `TestProber_DormantAndCallMeMaybeWakeNoPingPong`, `TestProber_ConfirmedPathStaleEvictionAndP207Output`, `TestAB07_Prober_HostOwnAddrsRefused`, `TestAB07_Prober_ThirdPartyRateBounded`, `TestAB06_Prober_UnmatchedOrRemovedCandidateDropped`, `TestAB10_Prober_NoUnauthFallbackOrWGChange`, `TestAB21_Candidates_NoAddressOrIDInDiagnostics` | Fake clock drives `250 ms`–`4 s` backoff, `6` attempts -> `dormant`, `25 s` keepalive, `75 s` stale eviction, `<= 4`/peer, `<= 32` global, `2 pkt/s` per dst, no port guessing, `ObservedSelf` ignored, no `SetPeerPath` import. |

### 21.2 Privileged NAT-lab scenario (`test/lab/candidates.sh`, `AC-09`, `AB-07`, `AB-12`)

Extends `test/lab/run.sh` (`ZHLAB_TOPOLOGY_ONLY=1`, all objects `zhlab-`-prefixed, read-only root route verification, cleanup trap):

1. **Two members behind every NAT profile pair:**
   - Reuse the 5 NAT profiles (`full-cone`, `restricted-cone`, `port-restricted`, `symmetric`, `cgnat`) and add a second member+NAT pair per profile (`zhlab-$RUN_ID-<profile>-member2`, `zhlab-$RUN_ID-<profile>-nat2`, plus `cgnat-provider2`, non-overlapping `10.78.${idx}.0/24` and `198.18.${idx+10}.0/24`) so all **25 ordered pairs** (including same-profile pairs such as `port-restricted <-> port-restricted` and `symmetric <-> symmetric`) execute without port collisions.
   - Start real `zedhub-controller` in `zhlab-$RUN_ID-svc` (`198.18.10.1:443`) and real `zedhubd` agents inside each member pair (no `zedhub-relay`, which belongs to `P2-05`/`P2-06`).
   - Grant `A -> B` and verify:
     - All pairs **except** `symmetric` with `symmetric`, `port-restricted` or `cgnat` (`ADR-184`) reach an authenticated direct `ConfirmedPath` (within the `10 s` `target` recorded as measured vs target, `ADR-126`).
     - **Measured in round 76:** `symmetric <-> port-restricted` and `symmetric <-> cgnat` stay closed too. The port-restricted side accepts only the exact port it sent to, and the symmetric side uses another port for each destination. Opening them needs port guessing, which this card excludes. The relay carries them (`ADR-184`).
     - `symmetric <-> symmetric` records zero `ConfirmedPath`, enters `dormant`, and emits zero adjacent-port guesses.
     - Ungranted member `C` receives zero candidates for `A` or `B` (`AB-12`).
     - Restarting `zedhub-controller` clears controller candidates and agents re-publish upon reconnect (`OD-P203-1`).
2. **Third-party sink namespace (`zhlab-$RUN_ID-sink`):**
   - Attach `zhlab-$RUN_ID-sink` (`198.18.99.2/24`) to `SVC_NS` running a UDP packet counter (e.g., `test/lab/cmd/udpsink` recording packet count, byte count, and asserting zero non-`"ZHD1"`/non-`126 B` bytes!).
   - **Injected allowed-range third-party candidate:** A hostile authorized member publishes `198.18.99.2:9999`. Assert the victim member probes it strictly within the `OD-P203-5` rate cap (bounded packets over the test window, exact `126`-byte `"ZHD1"` packets, zero WireGuard or plaintext bytes, zero `ConfirmedPath`).
   - **Injected forbidden-range candidates:** The hostile member attempts to publish `127.0.0.1:9999`, `224.0.0.1:9999`, `169.254.1.1:9999`, `192.0.2.1:9999`, `[100::1]:9999`, `[2001:db8::1]:9999`, its own overlay IP, and the victim's own local IP. Assert **zero** packets reach the sink/loopback/local host listener and `accepted_count` excludes them (`AB-07`).

## 22 — Delivery, operations, documentation and open decisions

### 22.1 Parallel implementation units

Each unit owns disjoint files and may be built in parallel once `OD-P203-1` to `OD-P203-10` are approved. `tests first` applies to every security-relevant unit.

| Unit | Owned files | Interfaces / dependencies | Tests written first | AB-nn cases |
|---|---|---|---|---|
| **U1 — Validator & wire contract** | `internal/candidateaddr/*`, `proto/zedhub/control/v1/control.proto` (fields `PeerView:10`, `AgentMessage:10`, `ControllerMessage:12` only), `proto/gen/go/*`, `internal/controlproto/{limits,prescan,validate}.go` (+ `candidates.go`), `internal/netmapdigest/digest.go` (coordinate `v4` with `P2-06`) | Exports `candidateaddr.Validate`, `controlproto.ValidatePublishCandidatesRequest/Response`, `netmapdigest` `v4`. Zero dependency on U2–U6. | `TestCandidateAddr_AllowedAndRefusedRanges`, `FuzzParseCandidateAddrPort`, `TestCandidates_Protocol10RefusedAnd11Accepted`, `TestNetmapDigest_V1V2V3UnchangedAndV4Vectors`, `FuzzDecodePublishCandidatesRequest` | `AB-04`, `AB-07` |
| **U2 — Controller candidate store, transport, hub** | `internal/controller/candidates/*`, `internal/controller/transport/candidates.go`, narrow hook in `internal/controller/transport/stream.go` (`replyCh` + `candidateGate` + reader branch), `internal/controller/netmap/candidates.go` & narrow hook in `hub.go` | Consumes U1. Exports `transport.CandidateStore` interface and `hub.NotifyCandidatesChanged`. Does not touch `PeerView:9`, `AgentMessage:9`, `ControllerMessage:11`. | `TestCandidates_EphemeralStreamLifecycleAndRestart`, `TestCandidates_AdminEndpointCap7`, `TestCandidates_StaleStreamClearDoesNotEraseReplacement`, `TestAB05_Candidates_PublishFloodAndCoalesceFanout`, `TestAB12_Candidates_NoUngrantedOrCrossNetworkDisclosure` | `AB-05`, `AB-07`, `AB-12`, `AB-21` |
| **U3 — Agent inventory, receiver & publisher** | `internal/agent/candidate/{candidate,local}.go` (wire `candidateaddr`), `internal/agent/discovery/service.go` (expose `Changes()`), `internal/agent/netmap/candidates.go` (expose `PeerCandidates()`), `internal/agent/control/candidates.go` (`candidateSession`, `PublishCandidates`) + narrow hook in `client.go` | Consumes U1. Exports `discovery.Service.Changes()`, `netmap.Receiver.PeerCandidates()`, `control.Client.PublishCandidates`. | `TestDiscovery_ChangesChannelCoalesced`, `TestReceiver_PeerCandidatesDefensiveCopyAndExpiry`, `TestControl_PublishCandidatesRateAndCancel` | `AB-04`, `AB-05`, `AB-12`, `AB-21` |
| **U4 — Agent prober** | `internal/agent/prober/*` (new package; **not** `internal/agent/path`) | Consumes U1 + existing `disco.Prober` (`SendPing`, `CancelPeer`, `Confirmations`, `RequestCallMeMaybe`, `Hints`). Exports `PathSource` for `P2-07`. | `TestProber_PairingConcurrencyBackoffKeepalive`, `TestProber_DormantAndCallMeMaybeWakeNoPingPong`, `TestProber_ConfirmedPathStaleEvictionAndP207Output`, `TestAB07_Prober_HostOwnAddrsRefused`, `TestAB07_Prober_ThirdPartyRateBounded`, `TestAB06_Prober_UnmatchedOrRemovedCandidateDropped`, `TestAB10_Prober_NoUnauthFallbackOrWGChange` | `AB-06`, `AB-07`, `AB-10`, `AB-21` |
| **U5 — Agent bootstrap wiring** | `internal/agent/bootstrap/prober.go`, narrow hook in `internal/agent/bootstrap/disco.go` and runtime composition | Wires U3 + U4 + `disco.Manager`. Starts/stops prober with the control session and clears peers on view invalidation. | Bootstrap lifecycle/redaction tests (`TestBootstrap_ProberStopsAndClearsOnDetach`, `TestAB21_Candidates_NoAddressOrIDInDiagnostics`) | `AB-10`, `AB-12`, `AB-21` |
| **U6 — Abuse suite & NAT lab** | `test/abuse/ab_candidates_test.go`, `test/lab/candidates.sh`, `test/lab/cmd/udpsink/*` | Integrates U1–U5 against real controller/agent binaries and `zhlab-` namespaces. | Sink injection test + 25-pair matrix (`AC-09`, `AB-07`, `AB-12`, `AB-05`, `AB-06`, `AB-10`) | `AB-04`, `AB-05`, `AB-06`, `AB-07`, `AB-10`, `AB-12`, `AB-21` |

### 22.2 Operations, documentation, open decisions, and completion record

| Area | Specification |
|---|---|
| Deployment / release | No new port, cert, config field, or DB migration (under `OD-P203-1` option (a) and `OD-P203-3` option (a)). Zero new Go dependencies. |
| Operations | Fixed-category, rate-limited logs (`candidate_publish`, `candidate_rejected`, `prober`). No IP addresses, ports, node IDs, or candidate lists in logs or metrics (`AB-21`, `ADR-124`, `ADR-125`). Backup/restore unaffected (candidates are RAM-only). |
| Documentation after approval | Update [`docs/PROTOCOL/01-NETMAP.md`](../../docs/PROTOCOL/01-NETMAP.md) (`PeerView:10`, `v4` digest), [`docs/PROTOCOL/02-DISCO-MESSAGES.md`](../../docs/PROTOCOL/02-DISCO-MESSAGES.md) (candidate-exchange and prober rules), and [`docs/ARCHITECTURE/05-NAT-TRAVERSAL.md`](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md) (clean up stale UDP 3479 line). Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect (Hard rule 15). |
| Open decisions | `PG-13` / `SG-03` lab ratification in `P2-11`; `Q-02` timing/capacity measurement in `P2-11`. |
| Completion record | After implementation and lab runs pass, write a record under `MEMORY/records/` and update `TASKS/PROGRESS.md` and `TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md` in the same commit. |
