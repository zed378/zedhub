# P2-07 — Path Selection and Relay-to-Direct Upgrade

**Status:** Implemented on Linux and verified in the NAT lab only (rounds 77 and 81; ADR-185, ADR-186, ADR-192).

This specification defines the target contract for Phase 2 card [`P2-07`](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md#p2-07--path-selection-and-relay-to-direct-upgrade): selecting the best working authenticated path per path-managed peer, upgrading established relay traffic to a stable direct path, switching between two direct paths with hysteresis, detecting direct-path loss, falling back to the relay without downgrade, and keeping WireGuard roaming disabled for path-managed peers. It connects the card to [NAT traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), [agent architecture](../../docs/ARCHITECTURE/03-AGENT.md), [WireGuard data plane](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [performance method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md), [abuse catalog](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [`P2-03`](P2-03-candidate-exchange-and-hole-punching.md), [`P2-06`](P2-06-home-relay-and-relay-first.md), and accepted decisions `ADR-006`, `ADR-007`, `ADR-029`, `ADR-045`, `ADR-055`, `ADR-091`, `ADR-124` to `ADR-127`, `ADR-164` to `ADR-183`. No new Go module dependency is required. Nothing in this document describes a working `P2-07` capability (Hard rule 19).

---

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [`P2-07`](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md#p2-07--path-selection-and-relay-to-direct-upgrade), Phase 2 (NAT Traversal and Relay). Surfaces: `agent`, `lab`. Depends on `P2-03` (confirmed direct paths) and `P2-06` (home relay selection and relay-first delivery). |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-23. |
| Decision status | Accepted inputs: `ADR-006`, `ADR-007`, `ADR-029`, `ADR-045`, `ADR-055`, `ADR-091`, `ADR-118`, `ADR-124` to `ADR-127`, `ADR-164` to `ADR-185`. Proposed (not accepted): `ADR-019` (network lock, P5). The owner settled `OD-P207-1` to `OD-P207-8` in `ADR-185` (section 22.2). |
| Traceability | Functional: `FR-13`, `FR-17`, `FR-19`, `FR-22` (context: `FR-15`, `FR-20`). Non-functional: `NFR-01`, `NFR-02`, `NFR-06`, `NFR-09`, `NFR-10`, `NFR-11`, `NFR-12`, `NFR-17`, `NFR-27`. Acceptance: `AC-09`, `AC-10`, `AC-12`. Abuse cases: `AB-06` (primary), `AB-07` (primary), `AB-10` (primary), `AB-03` (source-ownership regression); retained regressions: `AB-09`, `AB-12`, `AB-21`. Open gaps: `PG-13`, `SG-03`, `Q-02`. |
| Review roles | Agent/WireGuard reviewer, NAT-traversal reviewer, security reviewer (`AB-03`/`AB-06`/`AB-07`/`AB-10`/`AB-21`), NAT-lab operator reviewer. No named assignees. |

## 02 — Problem and intended outcome

### Current repository state (verified in code)

1. **Candidate probing reports confirmed paths but nothing consumes them:**
   - `internal/agent/prober/prober.go` implements `Prober` (`New`, `WithClock`, `WithHostAddrs`, `SetPeers`, `RefreshPeer`, `ConfirmedPaths`, `AllConfirmedPaths`, `Changes`, `Stats`, `Run`).
   - `internal/agent/prober/limits.go` defines `PathSource` (`ConfirmedPaths`, `AllConfirmedPaths`, `Changes`, `RefreshPeer`), `ConfirmedPath` (`PeerNodeID`, `Remote`, `LocalPort`, `RTT`, `ConfirmedAt`, `Source`), `CandidateSource` (`SourceDiscovered`, `SourceAdminEndpoint`), and `Stats`.
   - `internal/agent/prober/limits.go` sets `KeepaliveInterval = 25 * time.Second`, `ConfirmedStaleTimeout = 75 * time.Second`, `ProbeTimeout = 2 * time.Second`, `BackoffInitial = 250 * time.Millisecond`, `BackoffMax = 4 * time.Second`, `DormantAfterFailures = 6`, and `DormantRetryInterval = 25 * time.Second` (all `initial value`).
   - `Prober.publishSnapshot` sorts each peer's `ConfirmedPaths` by `RTT` ascending, then `Remote` ascending.
   - `Prober.resetUnconfirmed` (called by `RefreshPeer`) skips candidates in `candConfirmed`. It does not re-probe an already-confirmed candidate.
   - `Prober.applyConfirmation` schedules the next keepalive `KeepaliveInterval` (`25 s`) after confirmation. It does not schedule a faster check for a newly confirmed candidate.
2. **Path switching only supports relay-first today:**
   - `internal/agent/path/path.go` defines `Manager` (`New`, `Prepare`, `Installed`, `Clear`, `SetHome`, `ControllerReady`, `AnnouncedHome`), `Bind` (`SetPeerPath`, `SetRelaySender`, `EnqueueRelayPacket`), `Relay`, and `Config` (`NewRelay`, `Bind`, `Supported`, `OnHomeState`, `OnAnnounce`, `OnRelayPath`, `Jitter`).
   - `internal/agent/path/pairs.go` implements `Manager.Run`, `Manager.pump`, `Manager.wantedPairs`, `Manager.anchorLocked`, `Manager.startPair`, `Manager.keepPair`, `Manager.refresh`, and `relayGate`.
   - `Manager.refreshLocked` is the only caller of `wg.MuxBind.SetPeerPath` (`SC-P206-7`). Today it sets `wg.PathRelay` when `box.PairAdmitted(id, p.key)` is true, otherwise `wg.PathDirect` to `p.endpoint` (the administrator endpoint) if valid, otherwise `wg.PathNone`. It never reads `prober.PathSource`.
   - `internal/agent/bootstrap/paths.go` creates `s.prober` and `s.manager`, and calls `s.prober.SetPeers(probeInputs(c), overlay)` in `pathService.installed`. It does not pass `s.prober` into `path.Config`. Its comment states: `Confirmed direct paths are only reported here; P2-07 will use them.`
3. **WireGuard path endpoints and roaming guard already exist:**
   - `internal/agent/admission/admission.go` defines `PeerConfig.PathManaged` and `WireGuardPeer.PathManaged`.
   - `internal/agent/wg/path_endpoint.go` defines `PathKind` (`PathNone`, `PathDirect`, `PathRelay`), `PathChoice`, `PathEndpoint` (synthetic `[100::n]:1` address, atomic `current`, no-op `ClearSrc`), and `isSyntheticPathAddr`.
   - `internal/agent/wg/relay_endpoint.go` defines `RelayEndpoint` (`DstToBytes` 48 B, no-op `ClearSrc`).
   - `internal/agent/wg/mux_bind.go` defines `MuxBind` (`RegisterPeerPath`, `UnregisterPeerPath`, `SetPeerPath`, `PeerPath`, `SetRelaySender`, `EnqueueRelayPacket`, `Send`, `ParseEndpoint`, `validatePathChoice`). `validatePathChoice` rejects invalid, port `0`, 4-in-6, zoned, unspecified, multicast, broadcast, and `100::/64` direct targets. It does not call `candidateaddr.Check`.
   - `internal/agent/wg/peer_config.go` defines `peerPathState` (`syncBind`, `retiring`, `unregisterRetiring`, `registerManaged`, `planAndApply`), `resolveManagedForVerify`, `checkPathManagedSupport`, `peerConfigWithManaged`, and `isStrictSyntheticUDPAddr`.
   - `internal/agent/wg/manager_linux.go` calls `wgDev.DisableSomeRoamingForBrokenMobileSemantics()` when creating the `wireguard-go` device. That disables WireGuard roaming for peers created with a configured endpoint, including synthetic `[100::n]:1` path-managed endpoints.
4. **Relay client already exposes pair admission and state:**
   - `internal/agent/relayclient/client.go` defines `Client`, `Config`, `ConnState` (`StateDisconnected`, `StateConnecting`, `StateConnected`, `StateFailed`, `StateAuthRefused`), `EnsurePair`, `ClosePair`, `PairAdmitted`, `SendPacket`, `Packets`, `Changes`, and `ConnectionState`.

### Intended outcome once `P2-07` is implemented

1. `internal/agent/path` consumes `prober.PathSource` (`ConfirmedPaths`, `Changes`, `RefreshPeer`) and stays the sole caller of `wg.MuxBind.SetPeerPath` (`SC-P206-7`).
2. Each path-managed peer runs a deterministic four-state selection machine: `relay`, `trial`, `direct`, and `fallback` (with `PathNone` when neither relay nor direct is usable).
3. Traffic starts on the authenticated relay (`P2-06`, `ADR-181`). When a confirmed direct path stays stable for `5 s` (`initial value`, `ADR-170`), `P2-07` upgrades the peer to `PathDirect`, whatever its RTT compared to the relay.
4. Between two confirmed direct paths, `P2-07` switches only when the challenger is faster by at least `20%` and by at least `5 ms` for `5 s` (`initial value`, `ADR-127`, `ADR-170`), subject to switch cooldown.
5. When a direct path is lost, the peer falls back to `PathRelay` (or `PathNone` if no relay pair is admitted, `AB-10`), triggers `prober.RefreshPeer`, and waits for a cooldown before retrying the same candidate.
6. WireGuard roaming never moves a path-managed peer to an unauthenticated address. Peer identity, exact `/32` and `/128` `AllowedIPs`, and `inet zedhub_filter` do not change across path transitions.
7. `test/lab/upgrade.sh` verifies relay-first delivery, relay-to-direct upgrade, direct-path loss, and fallback on real `zedhub-controller`, `zedhub-relay`, and `zedhubd` binaries inside `zhlab-` namespaces.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included** | Per-peer path-selection state machine (`relay`, `trial`, `direct`, `fallback`) in `internal/agent/path`; consuming `prober.PathSource`; RTT ranking and stability hold (`ADR-170`); direct-to-direct `20%` for `5 s` rule (`ADR-127`); cooldown and hysteresis; direct-loss detection and return to relay; `prober` trial and active-path probes, with per-peer traffic counters in `internal/agent/wg`; defense-in-depth `candidateaddr` check in `path` (`OD-P207-8`); WireGuard roaming regression tests; bootstrap wiring and fixed-category logging; `AB-03`, `AB-06`, `AB-07`, `AB-10` tests; `test/lab/upgrade.sh`. |
| **Excluded** | New control-protocol messages or protobuf fields (none needed); database changes; relay token or relay forwarding changes (`P2-04`, `P2-05`); home-relay latency selection (`P2-06`); STUN discovery (`P2-01`); disco crypto or candidate publication (`P2-02`, `P2-03`); UPnP-IGD, NAT-PMP, or PCP mappings (`P2-08`); network-change/controller-outage recovery orchestration (`P2-09`); `zedhub netcheck` and path fields in `zedhub status`/`ping` (`P2-10`); UDP relay (`PG-50`, `ADR-168`); birthday-paradox port spraying (`ADR-007`). |
| **Out of baseline scope** | L2 bridging, mobile apps, Kubernetes operators, SaaS dependencies, third-party VPN code (`docs/PLAN/01-PRODUCT-SCOPE.md`). |
| **Prerequisites** | `P2-03` (`internal/agent/prober` and `PathSource`), `P2-06` (`internal/agent/path`, `relayselect`, `relayclient`, `PathManaged`). |
| **Open gaps affecting scope** | `PG-13` (path-selection/hysteresis constants), `SG-03` (numeric limits), `Q-02` (upgrade-time target). |

## 04 — Actors, ownership and permissions

| Actor | Scope | Permitted behavior | Denied behavior and boundary |
|---|---|---|---|
| `zedhubd` (`internal/agent/path`) | Self node, visible path-managed peers | Select `PathRelay`, `PathDirect`, or `PathNone` per peer from `relayclient` state and `prober.ConfirmedPath`. Call `MuxBind.SetPeerPath`. | Never reads or writes private keys. Never modifies `AllowedIPs`, routes, or `inet zedhub_filter`. Never uses unconfirmed discovered candidates (`AB-06`, `AB-07`). |
| `internal/agent/prober` (`P2-03`) | Self node, visible peers | Provide read-only `ConfirmedPaths`, `Changes`, and `RefreshPeer`. | Never calls `MuxBind.SetPeerPath` or `wgctrl` (`SC-P203-8`). |
| Controller | Coordination authority | Supplies authorized peer list, `endpoints`, `candidates`, `disco_public_key`, `home_relay_id`, and `relay_map`. | Never picks a peer's active path and never forwards user plaintext. |
| Administrator | Host / controller CLI | Sets the audited `endpoint` field (`ADR-091`, `ADR-169`) and the relay map (`P2-04`). | No new admin command or API route is added in `P2-07`. |
| Malicious peer or on-path attacker | Underlay UDP / control candidate input | May send forged UDP packets, inject valid-range third-party candidates, or drop direct UDP. | Cannot move a path-managed peer without authenticating a disco `Pong` with the peer's disco key (`AB-06`). Cannot cause WireGuard ciphertext to flow to an unconfirmed injected candidate (`AB-07`). Cannot trigger plaintext fallback (`AB-10`). |

No REST RBAC role (`owner`, `network-admin`, `network-auditor`, `member`) or `/api/v1` endpoint changes in `P2-07`.

## 05 — User flows and state transitions

### 5.1 Per-peer path-selection state machine (`internal/agent/path`)

Each path-managed peer (`SC-P206-1`) tracks one state in `{relay, trial, direct, fallback}`. Before either a relay pair is admitted or a direct path is selected, its `wg.PathChoice` is `PathNone`. An unconfirmed administrator endpoint is never used.

| Prior state | Event / guard | Resulting state | `wg.PathChoice` | Observable output |
|---|---|---|---|---|
| `none` (new peer) | Peer installed as path-managed; relay pair not yet admitted | `relay` (pending) | `PathNone` | Relay pair open requested (`P2-06`). Sends fail closed (`AB-10`). |
| `relay` (pending) | Relay pair admitted (`PairAdmitted == true`) | `relay` | `PathRelay(peer.relay)` | `relay_path` `up` if first relay path; first packet uses relay. |
| `relay` | Valid `ConfirmedPath` appears (passes `candidateaddr` check, `OD-P207-8`) | `trial` | `PathRelay(peer.relay)` (or `PathNone` if relay down) | Starts `trial` hold timer (`5 s`, `initial value`, `ADR-170`) for the ranked best candidate. Does not switch traffic yet. |
| `trial` | Trial candidate disappears from `ConfirmedPaths` or fails validation before hold completes | `relay` (or `trial` on next best confirmed candidate) | `PathRelay(peer.relay)` | Cancels hold timer. If another confirmed candidate exists, starts a new `5 s` hold for it. |
| `trial` | Trial candidate stays confirmed for `5 s` (`ADR-170`) and answers a second probe near the end of that time | `direct` | `PathDirect(candidate.Remote)` | Switches outbound packets to `PathDirect`. Records `switchedAt` for cooldown. Emits `path_select` `upgraded`. |
| `direct` | Another confirmed candidate `c2` stays faster than active `c1` by `>= 20%` and `>= 5 ms` for `5 s`, and switch cooldown elapsed | `direct` (new candidate `c2`) | `PathDirect(c2.Remote)` | Switches outbound packets to `c2`. Resets switch cooldown (`15 s`, `initial value`). Emits `path_select` `switched`. |
| `direct` | Active candidate is no longer published, and the peer is still authorized | `direct` | unchanged until the check is answered or missed | The prober checks the path at once. With an answer in `2 s` it stays as a learned address; without one it is lost (`ADR-192`). |
| `direct` | Active candidate lost (evicted, not published and unanswered, host-address conflict, or active check failed); another confirmed candidate exists | `trial` | `PathRelay(peer.relay)` if admitted, else `PathNone` | Calls `prober.RefreshPeer`. Places lost candidate on fallback cooldown (`30 s`, `initial value`). Starts `trial` on best remaining confirmed candidate while relay traffic flows. Emits `path_select` `fallback`. |
| `direct` | Active candidate lost; no other confirmed candidate exists | `fallback` | `PathRelay(peer.relay)` if admitted, else `PathNone` | Calls `prober.RefreshPeer`. Places lost candidate on fallback cooldown (`30 s`, `initial value`). Emits `path_select` `fallback`. |
| `direct` | A packet of the peer arrives through a relay, at most one check per `5 s` | `direct` | unchanged until the check is answered or missed | Checks the active path at once. The peer may have left the path first; its answers through the relay hide the stall on this side (`ADR-186`). |
| `fallback` | Relay pair is down, then becomes admitted again | `fallback` | `PathRelay(peer.relay)` | Traffic resumes over relay without dropping out of `fallback`. |
| `fallback` | A *new* candidate (not on cooldown) is confirmed, or cooldown expires while a candidate is confirmed | `trial` | `PathRelay(peer.relay)` (or `PathNone` if relay down) | Starts `5 s` hold before re-entering `direct`. |
| Any | Peer removed, lease expired, `Clear()`, integrity error, or `Detach` | Removed / `none` | `PathNone` | All timers, candidate state, cooldowns, and RTT history deleted immediately (`AB-10`, `AB-12`). |

### 5.2 Ranking and stability rules

1. **Direct vs relay (`ADR-170`):** Do **not** compare direct RTT to relay RTT. Any confirmed direct path that finishes `trial` (`5 s`, `initial value`) replaces the relay, even if its RTT is higher than the relay's RTT.
2. **Candidate ranking among confirmed paths:**
   - Start from `prober.ConfirmedPaths(peerNodeID)` (sorted by `RTT` ascending, then `Remote` ascending).
   - Skip candidates on active fallback cooldown unless no other confirmed candidate exists and the cooldown expired.
   - Skip candidates rejected by `candidateaddr.Check` and overlay exclusions (`OD-P207-8`).
   - Treat `SourceAdminEndpoint` and `SourceDiscovered` equally by measured RTT (`ADR-169`).
   - On exact RTT tie, keep the current active candidate if it is tied, otherwise pick the lexicographically smaller `Remote`.
3. **Direct-to-direct switching (`ADR-127`, `ADR-170`):**
   - Challenger `c2` beats active `c1` when `c2.RTT <= c1.RTT * 80 / 100` (integer arithmetic: at least `20%` faster) and is at least `5 ms` faster.
   - `c2` must beat `c1` continuously for `5 s` (`initial value`). If `c2` drops out, stops beating `c1`, or a third candidate `c3` overtakes `c2`, restart the `5 s` timer for the new leader. `c2` must also answer a second probe before the switch, like any trial.
   - After any direct-to-direct switch, wait for the switch cooldown (`15 s`, `initial value`, `OD-P207-7`) before starting the next switch evaluation (loss of `c1` bypasses cooldown).
4. **Hysteresis on direct loss:**
   - When a candidate is declared lost from `direct`, put that `(peerNodeID, Remote)` pair on a fallback cooldown (`30 s`, `initial value`, `OD-P207-7`).
   - Keep cooldown entries bounded to `8` per peer (`MaxCandidatesPerPeer`) and drop them when the peer leaves the view or the candidate is removed from `PeerView`.
5. **No flap loop:** Because `trial` holds for `5 s`, fallback applies a `30 s` cooldown to the failed candidate, and direct-to-direct switching applies a `15 s` cooldown, a flapping candidate cannot alternate between `relay` and `direct` faster than once per cooldown window.

### 5.3 Denied, interrupted, and retry flows

- **Symmetric NAT with symmetric, port-restricted or CGNAT (`ADR-184`):** `prober.ConfirmedPaths` stays empty. The peer stays in `relay` using `PathRelay`. No port guessing runs (`ADR-007`).
- **Forged direct packet:** An attacker sends UDP packets with a valid peer key or garbage bytes from another IP:port. `wireguard-go` has roaming disabled (`DisableSomeRoamingForBrokenMobileSemantics`) and `MuxBind.Send` reads `PathEndpoint.current` atomically. Outbound path does not move (`AB-06`).
- **Relay loss while in `direct`:** Direct traffic continues unaffected (`ADR-165` — direct paths do not depend on the controller or relay). The relay pair stays open as standby, and `relayclient` reconnects in the background with `ADR-046` backoff.
- **Both direct and relay lost:** `SetPeerPath(peer.key, PathChoice{Kind: PathNone})`. Outbound packets fail closed without queuing (`AB-10`). `prober` keeps probing at its bounded schedule; `relayclient` keeps retrying with backoff.
- **Controller restart:** In-memory candidates on the controller clear (`ADR-180`). Existing `prober` confirmed paths and `path.Manager` state stay active in memory on the running agent until lease expiry (`ADR-045`) or peer removal.

## 06 — Functional requirements

| Requirement | `P2-07` obligation | Observable result | Planned test |
|---|---|---|---|
| [`FR-13`](../../docs/PLAN/02-REQUIREMENTS.md) | Path transitions never widen `AllowedIPs` (always exact `/32` and `/128` assigned addresses in P1/P2). | `wg.Manager.Verify` passes with exact host prefixes on both relay and direct paths. | `TestAB03_PathSwitch_ExactAllowedIPs` |
| [`FR-17`](../../docs/PLAN/02-REQUIREMENTS.md) | Rank confirmed candidate pairs and switch between direct paths only when `20%` faster for `5 s` and `5 ms` faster. | Best stable direct path is chosen; jitter below threshold does not flap. | `TestPathSelect_DirectToDirectHysteresis` |
| [`FR-19`](../../docs/PLAN/02-REQUIREMENTS.md) | Keep first traffic on the relay and upgrade to direct after the path stays confirmed for `5 s` (`ADR-170`), regardless of RTT. | First echo reply crosses relay; after `5 s` stability, traffic moves to direct; direct loss returns to relay. | `TestPathSelect_RelayToDirectUpgrade`, `test/lab/upgrade.sh` |
| [`FR-22`](../../docs/PLAN/02-REQUIREMENTS.md) | Failed direct and relay paths fail closed (`PathNone`). No unauthenticated endpoint or plaintext path is ever used. | Zero peer packets on the wire when both secure paths are blocked; unconfirmed candidates never enter `SetPeerPath`. | `TestAB10_PathSelect_FailsClosed`, `TestAB06_PathSelect_ForgedConfirmationCannotRoam` |

No existing functional requirement is weakened.

## 07 — Quality targets and measurement

Scale context (`Q-02`, `ADR-126`): `5` networks, `50` nodes per network (`250` total, up to `49` peers per node), `20` concurrent relayed sessions (`target`).

### 7.1 Related accepted targets (unmeasured)

| Measure | Value | Label | Source |
|---|---|---|---|
| Direct-path setup time (p95) | `<= 10 s` | `target` | `ADR-126`, `docs/PERFORMANCE/00-TARGETS-AND-METHOD.md` |
| Roaming detection | within `10 s` | `initial value` | `ADR-127` |
| Relay-to-direct upgrade time | unresolved (depends on `5 s` hold + discovery time) | unresolved (`Q-02`, `Q-03`) | `docs/PERFORMANCE/00-TARGETS-AND-METHOD.md` |
| Relay latency overhead | unresolved | unresolved (`Q-02`, `Q-03`) | `docs/PERFORMANCE/00-TARGETS-AND-METHOD.md` |

### 7.2 `P2-07` timing and bound constants

| Constant | Value | Label | Source |
|---|---|---|---|
| `trial` stability hold (relay to direct) | `5 s` | `initial value` | `ADR-170` |
| Direct-to-direct RTT improvement ratio | `20%` (`challenger <= active * 80 / 100`) | `initial value` | `ADR-127`, `ADR-170` |
| Direct-to-direct RTT hold duration | `5 s` | `initial value` | `ADR-127`, `ADR-170` |
| Direct-to-direct minimum RTT floor | `5 ms` | `initial value` | `OD-P207-5` |
| Direct-to-direct switch cooldown | `15 s` | `initial value` | `OD-P207-7` |
| Fallback cooldown per lost candidate | `30 s` | `initial value` | `OD-P207-7` |
| Active-path check | after `5 s` with outbound but no inbound traffic; lost after a `2 s` miss | `initial value` | `OD-P207-4`, `ADR-127` |
| Existing `prober` keepalive / stale timeout | `25 s` / `75 s` | `initial value` (existing) | `internal/agent/prober/limits.go`, `ADR-127`, `ADR-183` |
| Max tracked peers per agent | `49` | `initial value` (existing) | `prober.MaxPeers`, `ADR-046` |
| Max cooldown entries per peer | `8` (`MaxCandidatesPerPeer`) | `initial value` | `prober.MaxCandidatesPerPeer`, `ADR-127` |
| Decision wake/timer coalescing | capacity-`1` channel, no per-peer goroutine | `initial value` | design bound |

### 7.3 Measurement discipline (`test/lab/upgrade.sh` and `P2-11`)

Report these stages separately with monotonic timestamps:
1. Control + relay-pair ready to first relayed echo reply (relay setup / first traffic).
2. Direct UDP unblocked to `prober` confirmation (direct setup).
3. `prober` confirmation to first direct WireGuard packet on the wire (relay-to-direct upgrade, includes the `5 s` `trial` hold).
4. Direct UDP blocked to first resumed relayed echo reply (direct-loss fallback).
5. Record packet loss during upgrade and fallback, environment (host, kernel, Go version, commit), and failures. Do not merge stages into one unlabeled number.

## 08 — Architecture and trust boundaries

```text
  netmap (1.1): endpoints, candidates, disco_public_key, home_relay_id, relay_map
         |
         +---------------------------+---------------------------+
         v                           v                           v
  internal/agent/prober       internal/agent/path         internal/agent/relayclient
  (P2-03, read-only)          (P2-06 + NEW P2-07)         (P2-05, P2-06)
    - ConfirmedPaths(peer) ---> - select.go (NEW)           - PairAdmitted(relay, peer)
    - Changes()            --->   states: relay, trial,     - Changes()
    - RefreshPeer(peer)    <---   direct, fallback          - SendPacket / Packets
                                - candidateaddr check
                                        |
                                        | ONLY caller (SC-P206-7)
                                        v
                                wg.MuxBind.SetPeerPath(peerKey, PathChoice)
                                        |
                                        +---> PathDirect(Remote) -> inner UDP socket
                                        +---> PathRelay(RelayID) -> relayclient TLS 1.3
                                        +---> PathNone           -> fail closed (AB-10)
                                        |
                                wireguard-go (roaming disabled for PathEndpoint)
                                        |
                                inet zedhub_filter (identical on direct & relay)
```

Trust boundaries:
- **No new plaintext hop:** Both `PathDirect` and `PathRelay` carry WireGuard ciphertext only.
- **No authorization bypass:** A `ConfirmedPath` proves disco key possession at a UDP tuple, not packet permission. `AllowedIPs` and `inet zedhub_filter` still check every decrypted packet (`Hard rules 5 and 6`).
- **Single writer:** `internal/agent/path.Manager` remains the only caller of `MuxBind.SetPeerPath`.
- **Immutable `PathEndpoint` on receive:** Inbound packets on either direct UDP or `RelayEndpoint` never mutate `PathEndpoint.current`.

## 09 — Control protocol contract

No control-protocol change is required for `P2-07`. All needed inputs already travel on protocol `1.1` (`ADR-167`):
- `PeerView.endpoints` (field `4`, `ADR-091`, `ADR-169`).
- `PeerView.disco_public_key` (field `8`, `ADR-173`).
- `PeerView.home_relay_id` (field `9`, `P2-06`, `ADR-180`).
- `PeerView.candidates` (field `10`, `P2-03`, `ADR-180`).
- `NetmapSnapshot.relay_map` (`P2-04`).

`buf breaking` is unaffected. `AuthorizationDigest` and `EnvelopeDigest` (`v4`) are unchanged. Protocol `1.0` agents and peers continue unchanged (`ADR-167`, `SC-P206-1`).

## 10 — Data plane and WireGuard

### 10.1 How `PathManaged` and `MuxBind` behave

- A `PathManaged` peer (`admission.WireGuardPeer.PathManaged == true`) is registered in `MuxBind` via `peerPathState.registerManaged` (`internal/agent/wg/peer_config.go`), giving it a unique synthetic endpoint `[100::n]:1` (`wg.PathEndpoint`).
- `wg.Manager.Apply` configures `wireguard-go` with that synthetic endpoint. `wg.Manager.Verify` checks readback against the same synthetic endpoint via `resolveManagedForVerify`.
- When `path.Manager` switches between `PathNone`, `PathRelay`, and `PathDirect`, it calls `MuxBind.SetPeerPath(peer.key, choice)`. That swaps `PathEndpoint.current` atomically without calling `wgctrl`, without changing `AllowedIPs`, without flushing `inet zedhub_filter` live echo sets, and without restarting the WireGuard session.
- `MuxBind.SetPeerPath` pre-parses the inner `conn.Endpoint` once for `PathDirect` outside `pathMu`, so `Send` never parses addresses or holds `pathMu` per packet.
- If `SetPeerPath` returns an error for a `PathDirect` or `PathRelay` choice, `path.Manager.refreshLocked` immediately forces `PathNone` (fail closed, `AB-10`).

### 10.2 WireGuard roaming invariant (`AB-06`)

- `wg.Manager.startUserspaceDeviceLocked` (`internal/agent/wg/manager_linux.go`) calls `wgDev.DisableSomeRoamingForBrokenMobileSemantics()`.
- Because every path-managed peer is created with a non-empty synthetic endpoint (`[100::n]:1`), `wireguard-go` disables endpoint roaming for that peer.
- `PathEndpoint.ClearSrc()` and `RelayEndpoint.ClearSrc()` are no-ops.
- `MuxBind.ParseEndpoint` refuses unregistered `100::/64` strings, zones, 4-in-6 forms, and ports other than `1`, and never creates a `RelayEndpoint`.
- `peerConfigWithManaged` removes and re-adds a peer if its `PathManaged` flag flips or if `wgctrl` readback ever shows a non-synthetic endpoint (`!isStrictSyntheticUDPAddr(got.Endpoint)`).
- Inbound packets from an unauthenticated or unexpected UDP address therefore cannot redirect outbound WireGuard traffic.
- Inbound relayed packets arriving via `MuxBind.EnqueueRelayPacket` are wrapped in `*RelayEndpoint` and decrypted through the same WireGuard peer and `inet zedhub_filter`, without moving `PathEndpoint`.

### 10.3 Receiving packet filter and backend limit

- `inet zedhub_filter` runs after decryption identically for `PathDirect` and `PathRelay`. No filter change is needed.
- `P2-07` applies only to the `wireguard-go` userspace backend (`wg.Manager.SupportsPeerPaths() == true`, `ADR-118`). `BackendKernel` keeps Phase 1 behavior (`checkPathManagedSupport` rejects `PathManaged` on kernel).
- Tunnel MTU remains `1280` (`initial value`, `ADR-092`).

## 11 — Agent and local host integration

- **Wiring (`internal/agent/bootstrap/paths.go`):** Pass a `PathSource` adapter backed by `s.prober` into `path.Config` (`DirectPaths prober.PathSource`, new field). No new daemon goroutine is strictly required if `path.Manager.Run` selects on `direct.Changes()` alongside `m.wake`, `relay.Changes()`, and its timer.
- **No persistence:** Path states, RTT values, trial timers, and fallback cooldowns live in memory only. Restart always begins closed (`ADR-057`) and starts fresh in `relay`.
- **No new socket RPC or CLI flag:** `zedhub status` and `zedhub ping` path display belong to `P2-10`.
- **Fixed-category events (`AB-09`, `AB-21`):** Emit through the existing `events.Disco(category, reason, failed)` seam (rate-limited, no IP addresses, ports, node IDs, or relay IDs):
  - Category `path_select` (new): reasons `upgraded`, `switched`, `fallback`, `direct_rejected`.
  - Keep existing `home_relay` and `relay_path` categories (`P2-06`).
- **Redaction (`AB-21`):** Any new selection state or event type implements redacted `String()`, `GoString()`, `Format()`, and `LogValue()` returning fixed labels or `diag.Redacted`.
- **Goroutine and lock discipline:** No callback is invoked while holding `Manager.mu`. `Manager.Run` owns its single decision loop and joins all `pairWorker` and `pump` goroutines before returning.

## 12 — NAT traversal, roaming and path selection

- `P2-07` consumes `P2-03`'s `ConfirmedPath` stream and does not change STUN (`P2-01`), disco crypto (`P2-02`), candidate publication, or `call-me-maybe` (`P2-03`).
- On `direct`, the agent continues using `P2-03`'s authenticated keepalives (`25 s`, `ADR-127`, and the active-path check when traffic stalls).
- **Interaction with `prober.ConfirmedPaths` and `trial` (`OD-P207-1`):** `prober.go` currently sends the next keepalive `25 s` after confirmation and `RefreshPeer` skips confirmed candidates. `P2-07` adds one probe near the end of the `5 s` hold, inside the existing rate limits, and needs its answer before the switch.
- **Admin endpoint (`ADR-169`):** `SourceAdminEndpoint` competes on equal footing with `SourceDiscovered`. Discovered addresses never overwrite `PeerView.endpoints`. It needs a confirmation like every other candidate, also when the relay pair is down.
- **Network change / roaming (`P2-09` boundary):** When local addresses or NAT mappings change, `P2-03` removes or re-probes stale candidates and `P2-07` reacts via `Changes()` by falling back to relay and retrying direct. Full roaming orchestration and recovery targets remain `P2-09`.
- **No port spraying (`ADR-007`, `ADR-184`):** `symmetric <-> symmetric`, `symmetric <-> port-restricted`, and `symmetric <-> cgnat` (measured in `P2-03` lab round 76) return zero `ConfirmedPaths` and stay on `relay`.

## 13 — Relay behavior and resource limits

- No change to `zedhub-relay` or `internal/relayproto`. `ADR-179` limits remain unchanged.
- `relayclient` continues to maintain pairs per `path.Manager.wantedPairs` (`internal/agent/path/pairs.go`).
- **Warm standby (`OD-P207-2`):** A relay pair stays open while its peer uses `direct`. This costs at most `49` pairs per node (within the `4096` total of `ADR-179`), needs no new token on fallback, and renews tokens as before.
- **`relay_path` event accuracy:** In `internal/agent/path/path.go`, `relayUp` should still accurately reflect whether any peer is currently using `PathRelay` (so upgrading all peers to `direct` does not leave misleading state). `homeStateLocked` uses `box.ConnectionState(homeID)`, not `relayUp`, so home-relay failover (`15 s`, `P2-06`) is unaffected when peers are on `direct`.
- **Asymmetric paths:** Peer A may send over `PathDirect` while Peer B is still in `trial` sending over `PathRelay`. `MuxBind` and `RelayEndpoint` already decrypt both paths simultaneously without conflict.

## 14 — Keys, enrollment and lifecycle

Not changed by `P2-07`. Machine keys, WireGuard node keys, and disco keys retain their existing custody and lifecycle (`ADR-006`, `ADR-172`, `ADR-173`). `P2-07` reads no private keys. When a peer is disabled, removed, or expired, `Manager.Prepare` sets `PathNone` and removes the peer's selection state before WireGuard removes the peer.

## 15 — Identity, admin authorization and network ACL

- Path selection grants no peer visibility (`AB-12`) and no packet authorization (`Hard rule 5`).
- Only peers in the installed, unexpired netmap view can hold selection state or receive `SetPeerPath` calls.
- A peer's `PathDirect` target must come from `prober.ConfirmedPath` (which checks the peer's `disco_public_key`) and pass `candidateaddr.Check` + overlay exclusions (`OD-P207-8`).
- Every decrypted packet on both `PathDirect` and `PathRelay` traverses `AllowedIPs` and `inet zedhub_filter`.

## 16 — Data model, transactions and migration

Not changed by `P2-07`. No SQLite table, migration, outbox event, or audit event is added. All `P2-07` state is volatile agent RAM.

## 17 — REST API, CLI and console

Not changed by `P2-07`. No `/api/v1` route, CLI flag, or console screen is added. Showing whether a peer is on `direct` or `relay` belongs to `P2-10` (and follows Hard rule 7 when exposed in the API).

## 18 — Addressing, routing and DNS

Not changed by `P2-07`. Overlay IPAM, `/32` and `/128` `AllowedIPs`, host routes, and DNS are unchanged. The synthetic `100::/64` prefix stays internal to `wg.MuxBind` and is refused as a candidate or `PathDirect` target.

## 19 — Failures, recovery and compatibility

| Failure class | Specified behavior |
|---|---|
| Controller unreachable | Existing `direct` and admitted `relay` paths continue until lease/key expiry (`ADR-045`, `ADR-165`). No new relay pair can open until the controller returns. No change to `PathEndpoint` roaming protection. |
| Direct path lost, relay admitted | Transitions to `fallback`, sets `PathRelay`, calls `prober.RefreshPeer`, applies `30 s` cooldown (`initial value`) to the lost candidate. |
| Direct path lost, relay down | Transitions to `fallback`, sets `PathNone` (fails closed, `AB-10`), calls `prober.RefreshPeer`. Uses `PathRelay` once the relay pair admits again. |
| Relay lost while in `direct` | `direct` continues uninterrupted. `relayclient` reconnects in the background with `ADR-046` backoff. |
| Both direct and relay lost | Sets `PathNone`. Outbound packets fail without queuing. Zero plaintext or unauthenticated fallback (`AB-10`). |
| `prober` exits early or returns empty | No new `ConfirmedPath` arrives. Existing direct paths remain until eviction/removal, then fall back to relay or `PathNone`. |
| `SetPeerPath` returns an error | Forces `PathNone` immediately (`AB-10`). Emits `path_select` `direct_rejected`. |
| View apply failure, lease expiry, integrity error | `pathApplier` calls `paths.clear()`, which clears all selection state, timers, cooldowns, and sets `PathNone` before returning. |
| Host restart | Starts fresh with no persisted path state (`ADR-057`). Waits for new authenticated snapshot before opening any path. |
| Clock skew | Selection timers, hold durations, cooldowns, and RTT comparisons use monotonic elapsed time (clamped non-decreasing via `clock.Now()` monotonic reading or injected fake clock). Wall-clock jumps cannot skip holds or lock out upgrades. |
| Mixed versions (`1.0` vs `1.1`) | `1.0` agents and `1.0` peers are not `PathManaged` (`SC-P206-1`) and keep Phase 1 pinned/roaming behavior (`ADR-167`, `ADR-169`). A `1.1` peer talking to a `1.0` peer with no `home_relay_id` stays in Phase 1 mode. |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Scenario in `P2-07` | Preventive control | Detection reference | Planned negative test |
|---|---|---|---|---|
| `AB-03` | Peer switches between `PathRelay` and `PathDirect` while spoofing another member's tunnel source IP. | Exact `/32` and `/128` `AllowedIPs` and `inet zedhub_filter` never change on path switches (`Hard rules 5, 6`, `SC-05`, `SC-06`). | `DET-03` | `TestAB03_PathSwitch_ExactAllowedIPs`, `test/lab/upgrade.sh` spoofed-source check |
| `AB-06` | Attacker sends forged/replayed UDP WireGuard or disco packets from a different IP:port to hijack a path-managed peer, or passes an unconfirmed path into `path`. | `DisableSomeRoamingForBrokenMobileSemantics` on synthetic `[100::n]:1` endpoint; `PathEndpoint.ClearSrc` no-op; `RelayEndpoint.ClearSrc` no-op; `MuxBind.Send` reads atomic `current`; `path` accepts only `prober.ConfirmedPath` (`SC-07`). | `path_select` `direct_rejected`, `DET-04` | `TestAB06_PathSelect_ForgedConfirmationCannotRoam`, `TestAB06_WG_PathManagedPeerNeverRoams`, `test/lab/upgrade.sh` injected-UDP check |
| `AB-07` | Hostile peer injects forbidden ranges, overlay prefixes, host-own IPs, or a third-party victim IP as a candidate to draw WireGuard ciphertext. | `prober` validates via `candidateaddr` + `hostAddrs` + overlay exclusions and requires authenticated `Pong`; `path` re-checks `candidateaddr` + overlay before `SetPeerPath(PathDirect)` (`OD-P207-8`, `SC-07`, `SC-08`). | `path_select` `direct_rejected`, `DET-04` | `TestAB07_PathSelect_ForbiddenAddressRejected` |
| `AB-10` | Direct path fails, relay fails, both fail, or `SetPeerPath` fails; attacker tries to induce plaintext or unauthenticated fallback. | Strict `PathNone` fail-closed; proxy rules unchanged (`ADR-177`, `ADR-181`); no unconfirmed fallback (`SC-01`). | `path_select` `fallback` / `direct_rejected`, `relay_path` `down`, `DET-04`, `DET-05` | `TestAB10_PathSelect_FailsClosed`, `TestAB10_PathSelect_SetPeerPathErrorCloses`, `test/lab/upgrade.sh` total-loss check |
| `AB-09` / `AB-21` | Path-selection logs, errors, or formatted structs leak node IDs, relay IDs, candidate IPs, or ports. | Fixed-category `path_select` events; redacted `String()`/`LogValue()` (`SC-11`). | `DET-08` | `TestAB21_PathSelect_Redacted`, `test/lab/upgrade.sh` log scan |
| `AB-12` | Path state survives peer removal or lease expiry. | `Prepare` and `Clear` purge all per-peer selection state immediately (`SC-05`). | `DET-06` | `TestAB12_PathSelect_RemovedPeerStartsAgain` |

Residual risk (`AB-09`): while in `relay` or `fallback`, the relay operator sees ciphertext timing, sizes, and source/destination node keys. Upgrading to `direct` removes payload flow from the relay, though the controller and peer still know candidate metadata.

## 21 — Test plan, acceptance and evidence

The tests below exist; the round records say which commit they ran on. The selector uses the monotonic clock of Go, so a wall-clock jump needs no test. No CI exists (`ADR-025`): record local `go test -race`, `go vet`, `gofmt`, `make check`, `make test-abuse`, and `test/lab/upgrade.sh` results with host, kernel, Go version, and commit. Because `P2-07` touches the data plane and path control, full suite plus lab run are required before claiming completion (`AGENTS.md`). Use synthetic addresses and keys only.

### 21.1 Unit and abuse tests (deterministic fake clock, no sleep, no real network)

| Layer | Test name | What it proves |
|---|---|---|
| Selector unit (`internal/agent/path/select_test.go`, new) | `TestPathSelect_RelayToDirectUpgrade` | Stays on `relay` for `< 5 s`; upgrades to `direct` at `5 s` even when direct RTT is slower than relay RTT (`ADR-170`). |
| Selector unit | `TestPathSelect_TrialNeedsSecondAnswer` | Candidate dropped before `5 s` returns to `relay` (or restarts trial on next candidate) without calling `PathDirect`. |
| Selector unit | `TestPathSelect_DirectToDirectHysteresis` | Challenger faster by `19%` does not switch; `20%` with less than `5 ms` gain or for `< 5 s` does not switch; sustained `5 s` switches and enforces `15 s` cooldown. |
| Selector unit | `TestPathSelect_LostPathReturnsToRelay` | Direct loss switches to `relay`, requests `RefreshPeer`, blocks retry of the lost candidate for `30 s`, then re-trials. |
| Selector unit | `TestProber_ConfirmedPathStaleEvictionAndP207Output` | `SourceAdminEndpoint` and `SourceDiscovered` rank strictly by RTT (`ADR-169`); ties keep current path or pick smaller `Remote`. |
| Selector unit | `TestPathSelect_UpgradeKeepsTheRelayPair` | Validates `OD-P207-2` standby policy and `relay_path` event state across upgrades and fallbacks. |
| Manager integration (`internal/agent/path/path_test.go`) | `TestAB10_PathSelect_FailsClosed` | Both direct and relay unavailable yields `PathNone`; no queuing and no fallback. |
| Manager integration | `TestAB10_PathSelect_SetPeerPathErrorCloses` | `SetPeerPath` failure on `PathDirect` forces `PathNone`. |
| Manager integration | `TestAB07_PathSelect_ForbiddenAddressRejected` | Forbidden range, `100::/64`, or overlay prefix in `ConfirmedPath` is rejected (`OD-P207-8`). |
| Manager integration | `TestAB12_PathSelect_RemovedPeerStartsAgain` | `Prepare` (peer removed) and `Clear` drop all selection state, timers, and cooldowns immediately. |
| Manager integration | `TestAB21_PathSelect_Redacted` | Formatted selector state, errors, and events contain no IP, port, node ID, or relay ID. |
| WireGuard roaming (`internal/agent/wg/roaming_test.go`, new) | `TestAB06_WG_PathManagedPeerNeverRoams` | Inbound packets on a `PathManaged` peer from an unexpected UDP source or via `RelayEndpoint` do not move `PathEndpoint.current` or `wgctrl` endpoint. |
| WireGuard source ownership (`internal/agent/wg/roaming_test.go`, new) | `TestAB03_PathSwitch_ExactAllowedIPs` | Switching `PathNone -> PathRelay -> PathDirect -> PathRelay` preserves exact `/32` and `/128` `AllowedIPs` and `Verify` passes. |
| Abuse suite (`test/abuse/ab_path_upgrade_test.go`, new) | `TestAB06_PathSelect_ForgedConfirmationCannotRoam`, `TestAB07_PathSelect_InjectedCandidateNeverUsed`, `TestAB10_PathSelect_NoFallbackWithoutAPath` | End-to-end in-process abuse checks using fake clock, `MuxBind`, `prober`, and `path.Manager`. |
| `prober` (`internal/agent/prober/prober_test.go`) | `TestProber_TrialReprobe`, `TestProber_ActivePathLossDetection` | Covers `OD-P207-1` and `OD-P207-4`. |

### 21.2 Privileged NAT-lab scenario (`test/lab/upgrade.sh`, new; `AC-09`, `AC-10`, `AC-12`)

Sources `test/lab/run.sh` with `ZHLAB_TOPOLOGY_ONLY=1` and reuses helpers from `test/lab/lib/common.sh` and `test/lab/lib/relay.sh`. Uses real `zedhub-controller`, `zedhub-relay`, and `zedhubd` binaries inside `zhlab-`-prefixed namespaces. Enforces read-only root route/link/stateless-nftables checks and removes all owned namespaces/processes on exit.

1. **Relay first:** Start controller, relay, and agents `A` and `B` (for example `full-cone` and `port-restricted`, with an echo grant `A -> B`). Install a temporary nftables drop blocking direct UDP between the two NAT publics so the first `ping` packet must traverse `zedhub-relay`. Assert echo reply arrives, relay capture is non-empty, and direct UDP carries zero WireGuard ciphertext.
2. **Upgrade:** Remove the direct-UDP drop. Wait for `prober` confirmation and the `5 s` `trial` hold (`ADR-170`). Record monotonic time from unblock to confirmation and from confirmation to first direct WireGuard packet. Assert direct WireGuard ciphertext appears on both uplinks, relay stops carrying the ping payload, echo continues, `AllowedIPs` remain exact `/32` and `/128`, and no direct↔relay flap occurs during a `15 s` (`initial value`) hold window.
3. **Direct loss:** Re-install the nftables drop on direct UDP while keeping relay TCP/TLS up. Record monotonic time until echo resumes over the relay. Assert relay traffic resumes and zero plaintext or unauthenticated packets appear on any uplink.
4. **Fallback and negative checks:**
   - Confirm sustained echo delivery over the relay during direct loss.
   - Remove the direct-UDP drop again and verify the peer waits for the fallback cooldown (`OD-P207-7`) before re-upgrading.
   - Stop `zedhub-relay` with direct UDP blocked and assert `ping` fails closed with zero peer packets on the wire (`AB-10`).
   - Inject forged UDP packets from a third-party lab namespace toward `A` and `B` and assert the selected path does not move (`AB-06`).
   - Scan saved agent/controller/relay logs for keys, tokens, node IDs, relay IDs, or addresses (`AB-21`).
   - Confirm `symmetric <-> symmetric` and the `ADR-184` pairs stay on relay without port spraying.

## 22 — Delivery, operations, documentation and open decisions

### 22.1 Parallel implementation units

All units own disjoint files. `U1`, `U3`, `U4` and `U7` can run in parallel. `U2` runs after `U1`, `U3` and `U7`. `U5` runs after `U2`, then `U6`. Write tests first for every security-relevant unit.

| Unit | Owned files | Interfaces / dependencies | Primary tests | AB-nn cases |
|---|---|---|---|---|
| **U1 — Per-peer path selector** | `internal/agent/path/select.go` (new), `internal/agent/path/select_test.go` (new) | Pure state machine (`relay`, `trial`, `direct`, `fallback`), RTT ranking, `5 s` hold, `20%` switch rule, cooldowns, redacted types. Zero dependency on `wg` or `relayclient`. | `TestPathSelect_*` (fake clock) | `AB-06`, `AB-07`, `AB-10`, `AB-21` |
| **U2 — Manager integration** | `internal/agent/path/path.go`, `internal/agent/path/pairs.go`, `internal/agent/path/path_test.go` | Consumes `U1` and `prober.PathSource` (`ConfirmedPaths`, `Changes`, `RefreshPeer`). Re-checks `candidateaddr` (`OD-P207-8`). Clears state on `Prepare`/`Clear`. Applies `OD-P207-2`/`OD-P207-3`. | `TestAB10_PathSelect_*`, `TestAB07_PathSelect_*`, `TestAB12_PathSelect_*`, `TestAB21_PathSelect_*` | `AB-07`, `AB-10`, `AB-12`, `AB-21` |
| **U3 — Prober hooks** | `internal/agent/prober/prober.go`, `internal/agent/prober/limits.go`, `internal/agent/prober/prober_test.go` | Adds `CheckPath(peerNodeID, remote)`: one probe of a confirmed candidate now, within the existing rate limits. A miss of `2 s` removes the confirmation. `U2` uses it for the trial and for a stalled active path. | `TestProber_TrialReprobe`, `TestProber_ActivePathLossDetection` | `AB-06`, `AB-07` |
| **U4 — WG roaming & AllowedIPs tests** | `internal/agent/wg/roaming_test.go` (new) | Tests existing `MuxBind`, `PathEndpoint`, `RelayEndpoint`, `peerConfigWithManaged`, and `DisableSomeRoamingForBrokenMobileSemantics`. | `TestAB06_WG_PathManagedPeerNeverRoams`, `TestAB03_PathSwitch_ExactAllowedIPs` | `AB-03`, `AB-06` |
| **U7 — Per-peer traffic counters** | `internal/agent/wg/traffic.go` (new), `internal/agent/wg/traffic_test.go` (new) | Reports sent and received bytes per path-managed peer from the WireGuard device, so only authenticated packets count as received. `U2` samples it once per second (`initial value`) to find a stall. | `TestAB21_TrafficUAPIProjection` | `AB-06` |
| **U5 — Bootstrap wiring** | `internal/agent/bootstrap/paths.go`, `internal/agent/bootstrap/paths_test.go` (new) | Passes `s.prober` as `PathSource` into `path.Config` and emits fixed-category `path_select` events via `discoEvents`. | Bootstrap lifecycle and event-redaction tests | `AB-09`, `AB-10`, `AB-21` |
| **U6 — Abuse suite & NAT lab** | `test/abuse/ab_path_upgrade_test.go` (new), `test/lab/upgrade.sh` (new), `test/lab/lib/upgrade.sh` (new) | Integrates `U1`–`U5` against real controller, relay, and agent binaries inside `zhlab-` namespaces. | `TestAB*` abuse suite + `test/lab/upgrade.sh` | `AB-03`, `AB-06`, `AB-07`, `AB-10`, `AB-21` |

### 22.2 Owner decisions

The owner accepted the recommendation of every row on 2026-12-23 (`ADR-185`).

Only decisions not already settled by `ADR-164` to `ADR-183` are listed below.

| ID | Question | Options | Recommendation and one-sentence reason |
|---|---|---|---|
| `OD-P207-1` | **How does `trial` verify stability during the `5 s` hold (`ADR-170`)?** Today `prober` waits `25 s` before the next keepalive and `RefreshPeer` skips confirmed candidates. | **(a)** Probe the trial candidate once more near the end of the `5 s` hold (inside existing rate limits) and require that reply before upgrading.<br>**(b)** Keep `prober` unchanged and upgrade if the candidate stays un-evicted in the netmap for `5 s`.<br>**(c)** Probe again at `2 s` and hold until `5 s` total. | **(a)** A second authenticated `Pong` near `t = 5 s` proves the NAT mapping stays alive instead of relying on a single packet. |
| `OD-P207-2` | **Should a peer's relay pair stay open while the peer uses `direct`?** | **(a)** Keep all path-managed relay pairs open as warm standby while peers stay visible.<br>**(b)** Close a peer's relay pair after `direct` stays stable for `60 s` (`initial value`), keeping only the anchor pair (`SC-P206-3`).<br>**(c)** Close the relay pair immediately when switching to `direct`. | **(a)** Keeping pairs warm gives zero-round-trip fallback on direct loss and avoids exhausting the `10/min` token budget during flaps while staying inside `ADR-179` limits. |
| `OD-P207-3` | **May an unconfirmed administrator endpoint (`ADR-169`, `ADR-181`) be used as `PathDirect` when the relay pair is not admitted?** `ADR-181` applied only "until P2-07 exists". | **(a)** Keep `ADR-181`: allow the unconfirmed admin endpoint while the relay pair is down, never for discovered candidates.<br>**(b)** Require authenticated disco confirmation for every `1.1` path, including the admin endpoint; otherwise set `PathNone`.<br>**(c)** Allow the unconfirmed admin endpoint only while the peer has no `disco_public_key`. | **(b)** Requiring authenticated confirmation for every path ensures a stale or wrong endpoint cannot bypass fail-closed rules and matches `ADR-169`. |
| `OD-P207-4` | **How should a live `direct` path detect loss before moving to `fallback`?** `prober.ConfirmedStaleTimeout` (`75 s`) exceeds the `10 s` roaming target (`ADR-127`). | **(a)** Add an active-path probe every `5 s` in `prober` and evict after `2` misses (`~10 s`, `initial value`).<br>**(b)** Keep only the existing `25 s` keepalive and `75 s` eviction timeout.<br>**(c)** Trigger a `prober` check of the active candidate only when outbound WireGuard traffic sees no inbound progress for `5 s` (`initial value`), falling back after a `2 s` miss. | **(c)** Probing on stalled traffic hits the `10 s` `ADR-127` target without adding idle keepalive traffic for quiet peers. |
| `OD-P207-5` | **Should direct-to-direct switching (`ADR-127`, `ADR-170`) require an absolute RTT floor alongside `20%`?** | **(a)** Require `>= 20%` faster **and** `>= 5 ms` faster (`initial value`) for `5 s`.<br>**(b)** Strict `>= 20%` for `5 s` with no absolute floor.<br>**(c)** Require `>= 20%` faster **and** `>= 10 ms` faster (`initial value`) for `5 s`, matching `P2-06` (`ADR-183`). | **(a)** A `5 ms` floor stops sub-millisecond jitter on LAN links from triggering unnecessary switches while still upgrading meaningfully better WAN paths. |
| `OD-P207-6` | **Should `P2-07` manage `1.1` peers in a network that has no relay map?** `SC-P206-1` defines `PathManaged` only when a relay map exists. | **(a)** Keep `SC-P206-1` unchanged: relay-less `1.1` networks keep Phase 1 behavior.<br>**(b)** Also mark `1.1` peers `PathManaged` when the relay map is empty and `disco_public_key` is non-zero, switching between `PathNone` and confirmed `PathDirect`. | **(a)** Every deployment requires at least one reachable relay, and keeping `SC-P206-1` avoids changing relay-less lab tests such as `test/lab/candidates.sh`. |
| `OD-P207-7` | **Approve the new `P2-07` `initial value` hysteresis constants in section 07 (`PG-13`, `SG-03`)?** | **(a)** Approve `30 s` fallback cooldown per lost candidate and `15 s` direct-to-direct switch cooldown as `initial value` until measured in `P2-11`.<br>**(b)** Use shorter cooldowns (`10 s` fallback, `5 s` switch) for faster return to direct.<br>**(c)** Set different values before implementation. | **(a)** Longer cooldowns suppress flap storms on lossy links and will be tuned from `P2-11` lab measurements. |
| `OD-P207-8` | **Should `internal/agent/path` re-validate `ConfirmedPath.Remote` with `candidateaddr.Check` and overlay exclusions before calling `SetPeerPath(PathDirect)`?** | **(a)** Yes: validate inside `internal/agent/path` before every `PathDirect` call from a `ConfirmedPath`.<br>**(b)** Rely only on `prober` validation and `MuxBind.validatePathChoice`. | **(a)** Re-checking at the single `SetPeerPath` boundary protects `AB-07` even if another `PathSource` producer is added later. |

### 22.3 Operations, documentation, and completion record

| Area | Content |
|---|---|
| Deployment / release | No new port, cert, config field, protobuf field, DB migration, or Go dependency. |
| Operations | Fixed-category `path_select` events (`upgraded`, `switched`, `fallback`, `direct_rejected`). No addresses, ports, node IDs, or relay IDs in logs (`AB-09`, `AB-21`). Update runbook with "peer stays on relay" checks after implementation. |
| Documentation after approval | Update [`docs/ARCHITECTURE/05-NAT-TRAVERSAL.md`](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md) and [`docs/ARCHITECTURE/03-AGENT.md`](../../docs/ARCHITECTURE/03-AGENT.md) once implemented. Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect (Hard rule 15). |
| Related open backlog items | `PG-13` (ratified in `P2-11`), `SG-03` (numeric bounds), `Q-02` (upgrade-time and relay-overhead targets). |
| Completion record | After implementation, unit/abuse tests, and `test/lab/upgrade.sh` pass, write a record under `MEMORY/records/` and update `TASKS/PROGRESS.md` and `TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md` in the same commit. |
