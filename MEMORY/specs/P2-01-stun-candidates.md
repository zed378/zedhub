# P2-01 — STUN discovery and candidate inventory

**Status:** Ready for implementation. Nothing is implemented yet. The design choices are settled in section 22.

This specification defines the target contract for Phase 2 STUN binding discovery and the agent-local candidate inventory (`P2-01`). It connects [card P2-01](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md#p2-01--stun-discovery-and-candidate-inventory) to [NAT traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), [Relay](../../docs/ARCHITECTURE/06-RELAY.md), [Agent](../../docs/ARCHITECTURE/03-AGENT.md), [Disco messages](../../docs/PROTOCOL/02-DISCO-MESSAGES.md), [NAT lab](../../docs/TESTING/01-NAT-LAB.md), [Key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md), and the [abuse catalog](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md). No Phase 2 capability is implemented yet.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P2-01 — STUN discovery and candidate inventory](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md#p2-01--stun-discovery-and-candidate-inventory); Phase 2, NAT Traversal and Relay; surfaces: `agent`, `relay`, `protocol` |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-22 after Phase 1 exit acceptance ([ADR-163](../DECISIONS.md)) |
| Preceding gate | Phase 1 exit accepted on 2026-12-22 (ADR-163); open Phase 1 leftovers stay in PG-49 |
| Decision status | **Accepted (specification):** ADR-001, ADR-006, ADR-007, ADR-008, ADR-020, ADR-021, ADR-022, ADR-024, ADR-025, ADR-027, ADR-029, ADR-039, ADR-042, ADR-043, ADR-045, ADR-046, ADR-047, ADR-055, ADR-056, ADR-057, ADR-082, ADR-090, ADR-091, ADR-092, ADR-094, ADR-097, ADR-104, ADR-115, ADR-118, ADR-120, ADR-124, ADR-125, ADR-126, ADR-127, ADR-135, ADR-136, ADR-140, ADR-141, ADR-145, ADR-154, ADR-163. **Proposed (unresolved):** ADR-019 (network lock, P5). ADR-167, ADR-168, ADR-169. **Choices settled in this spec:** `Q-P201-1` through `Q-P201-10` (Section 22) |
| Traceability | **FR:** FR-12, FR-15 (inventory only; publication is P2-03), FR-16, FR-22 (FR-21 belongs to P2-10). **NFR:** NFR-08, NFR-10, NFR-12, NFR-13, NFR-22, NFR-27, NFR-30 (context: NFR-01, NFR-04, NFR-06). **Acceptance:** AC-09 (foundation), AC-10 (non-authorization boundary), AC-28 (parser size/fuzz). **Abuse cases:** AB-07, AB-10, AB-21 (regression); context: AB-04, AB-06, AB-08, AB-09. **Controls/detection:** SC-01, SC-04, SC-07, SC-08, SC-11, SC-18, SC-20; DET-02, DET-04, DET-08. |
| Open backlog references | Q-01, Q-02, Q-03; PG-05, PG-07, PG-10, PG-11, PG-13, PG-19, PG-24, PG-27, PG-29, PG-49; SG-03, SG-04, SG-10, SG-11 |
| Review roles | Relay implementation reviewer, agent/WireGuard implementation reviewer, security reviewer (parser bounds, reflection, socket demux, redaction), and NAT-lab operator reviewer. No named assignees. |

## 02 — Problem and intended outcome

Phase 1 requires administrator-configured numeric UDP endpoints for reachable peers (ADR-091). Behind NAT, an agent cannot learn its translated public UDP address from local interfaces alone. A STUN request sent from a separate socket observes a different NAT mapping on port-restricted and symmetric NATs, making that observation useless for WireGuard hole punching.

Today, `internal/relay` is empty and `cmd/zedhub-relay/main.go` is a P0-01 scaffold that serves only `--version` and `--help`. In `internal/agent/wg/device_linux.go`, `startUserspaceDeviceLocked` passes `conn.NewDefaultBind()` to `wireguard-go`, so WireGuard owns the UDP socket privately.

The planned outcomes for `P2-01` are:
1. `zedhub-relay` runs an unauthenticated, stateless STUN Binding responder on UDP port `3478` (`initial value`, ADR-039) with strict RFC 8489 parsing, bounded responses, silent refusal of invalid traffic, rate limits, and zero per-client logging.
2. `zedhubd` replaces `conn.NewDefaultBind()` with a Zedhub-owned `conn.Bind` implementation that shares the WireGuard UDP socket(s) and demultiplexes WireGuard and STUN packets safely, reserving an extension point for P2-02 disco packets.
3. `zedhubd` sends bounded, deterministic STUN Binding requests over that shared socket, correlates responses by 96-bit transaction ID and source tuple, and observes mapping behavior across two server addresses when configured.
4. `zedhubd` maintains a bounded, local-only candidate inventory (`local`, `reflexive`, and an empty `relay` slot, at most `8` entries `initial value`, ADR-127) with local exclusions, staleness tracking, and change detection. No candidates are published to the controller yet (`P2-03`).

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included** | RFC 8489 STUN Binding Request (`0x0001`) and Binding Success Response (`0x0101`) codec; `XOR-MAPPED-ADDRESS` (IPv4 and IPv6); `FINGERPRINT` validation/handling; strict size limits and fuzz targets; `zedhub-relay` UDP `3478` (`initial value`) listener with rate limits, bounded state, shutdown, and aggregate-only logging; agent `conn.Bind` socket sharing and safe demultiplexing in `internal/agent/wg/`; deterministic timeout/retransmit schedule and two-server mapping observation; agent-local candidate inventory (`local`, `reflexive`, reserved `relay` slot); `STUNSource` seam that P2-04 fills from the relay map; unit, component, fuzz, AB-07/AB-10/AB-21, and five-profile NAT-lab tests. |
| **Excluded** | TURN (any method or allocation); STUN authentication (`MESSAGE-INTEGRITY`, `MESSAGE-INTEGRITY-SHA256`, `USERNAME`, `REALM`, `NONCE`); RFC 3489 attributes (`CHANGE-REQUEST`, `RESPONSE-ADDRESS`, `MAPPED-ADDRESS` fallback); STUN over TCP/TLS; disco keys and probe messages (`P2-02`); candidate publication, controller netmap extensions, and hole punching (`P2-03`); relay tokens and relay map (`P2-04`); TCP/TLS 443 and UDP 3479 relay forwarding (`P2-05`); home-relay selection and relay-first delivery (`P2-06`); path selection and relay-to-direct upgrade (`P2-07`); UPnP-IGD, NAT-PMP, and PCP (`P2-08`); roaming trigger orchestration (`P2-09`); `zedhub netcheck` CLI (`P2-10`); birthday-paradox port spraying (permanently out of scope); Windows/macOS agents (P4); kernel WireGuard backend (ADR-118). |
| **Prerequisites** | Accepted Phase 1 exit (`ADR-163`); existing `internal/agent/wg/device_linux.go`, `internal/agent/config/config.go`, `internal/agent/bootstrap/run_linux.go`, and `test/lab/` fixtures (`ADR-027`, `ADR-047`). |
| **Unresolved dependencies** | `SG-03` ratification of numeric bounds; `PG-27` Prometheus exporter wiring; `PG-13` lab ratification of `ADR-127` constants. |

## 04 — Actors, ownership and permissions

| Actor | Scope | Permitted P2-01 actions | Denied actions and boundaries |
|---|---|---|---|
| **Member agent (`zedhubd`)** | Own host UDP socket(s) and memory | Send STUN Binding requests from the WireGuard UDP socket(s) to configured/supplied STUN endpoints; maintain its local candidate inventory; keep all P1 invariants. | Cannot publish candidates (`P2-03`); cannot authorize a peer or alter `AllowedIPs` from STUN; cannot use STUN to request relay forwarding (ADR-039). |
| **Relay STUN listener (`zedhub-relay`)** | Public UDP port `3478` (`initial value`, ADR-039) | Answer well-formed STUN Binding Requests within rate limits with the observed source address inside `XOR-MAPPED-ADDRESS`. | Holds no WireGuard private key, no relay-token signing key, and no user plaintext interface; creates no session state; never authorizes forwarding; never logs client addresses. |
| **Relay operator** | Relay host OS | Configure listen address(es), port, and rate limits; read aggregate lifecycle logs on `stderr`. | Cannot use STUN logs as a per-client tracking record; cannot enable a sensitive diagnostic mode (ADR-125). |
| **Unauthenticated internet sender** | Public UDP port `3478` | Send a bounded Binding Request within rate limits. | Cannot obtain oversized responses, echoed attributes, error reflections, forwarding, or relay state allocation. |
| **Host/network attacker** | Underlay path | None authorized. | Cannot cause the agent to accept unsolicited, mismatched, malformed, or `MAPPED-ADDRESS` responses, nor trigger plaintext fallback. |

No controller admin role (`owner`, `network-admin`, `network-auditor`, `member`) or REST RBAC route is exercised in P2-01.

## 05 — User flows and state transitions

### Relay STUN request flow

1. Listener reads one UDP datagram into a bounded buffer (`maxSTUNRequestBytes + 1` bytes to detect truncation/oversize).
2. Drop silently if source address is invalid for reply (port `0`, unspecified, broadcast, or multicast) or if the global/per-source rate limiter rejects the packet.
3. Validate the exact RFC 8489 Binding Request layout (Section 13). On any failure, drop silently with zero bytes sent.
4. Encode a Binding Success Response (`0x0101`) copying the 12-byte transaction ID, placing the observed UDP source in `XOR-MAPPED-ADDRESS` (IPv4 or IPv6), and adding `FINGERPRINT` only when the request carried a valid one (`Q-P201-2`).
5. Send the response directly to the request source address with a bounded write deadline. Do not create per-client session state or emit a per-client log line.

### Agent STUN transaction and inventory transitions

| Initiating actor | Prior state | Event | Resulting state | Observable output |
|---|---|---|---|---|
| Agent STUN client | `idle` | `muxBind` open and `STUNSource` provides 1..`N` numeric server endpoints | `probing` | One transaction per server per family with fresh 96-bit CSPRNG txID; sent from `muxBind` socket |
| Agent STUN client | `probing` | Valid `0x0101` matching live txID and queried server `AddrPort` | `observed` | Reflexive candidate upserted with monotonic `observedAt` and `expiresAt`; retry timer cancelled |
| Agent STUN client | `probing` | Attempt timer expires and attempts `< 4` (`initial value`) | `probing` | Retransmit exact same packet and txID on deterministic schedule |
| Agent STUN client | `probing` | Attempt `4` (`initial value`) expires or socket send fails | `unreachable` | Pending txID purged; no reflexive candidate added; backoff started; no blocking of overlay/relay |
| Agent `muxBind` | `probing` | Unsolicited, wrong-source, wrong-txID, malformed, or over-limit packet | Unchanged | Packet dropped silently; bounded counter incremented; never passed to WireGuard |
| Agent inventory | `observed` | Monotonic clock passes `expiresAt` (`TTL` `120 s` `initial value`) | `expired` | Candidate removed from active snapshot; change signal emitted |
| Agent inventory | Any | Second server observation arrives in the same cycle (same family) | `observed` | Mapping observation updated (`endpoint-independent`, `port-dependent`, `address-dependent`, or `indeterminate`) |
| Agent `zedhubd` | Any | `zedhub down`, `SIGINT`, or `SIGTERM` | `stopped` | Pending transactions cancelled, timers stopped, sockets closed, workers joined |

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| [FR-12](../../docs/PLAN/02-REQUIREMENTS.md) | STUN and candidate inventory never read, store, serialize, or transmit machine, node, or disco private keys. | Struct inspection and sentinel tests show zero key material in STUN packets, inventory snapshots, or logs. | `TestAB21_STUN_CandidateInventoryNoPrivateKeysOrRawErrors` |
| [FR-15](../../docs/PLAN/02-REQUIREMENTS.md) | Maintain local, reflexive, and reserved relay-slot candidates (bounded at `8`, `initial value`, ADR-127). Publication to the controller is deferred to `P2-03`. | Inventory returns deterministic bounded snapshots and emits change events without any control-stream message. | `TestCandidateInventoryBoundsAndPriority`, `TestCandidateInventoryChangeDetection` |
| [FR-16](../../docs/PLAN/02-REQUIREMENTS.md) | Discover reflexive UDP addresses from STUN Binding Success Responses sent and received on the exact same UDP socket as WireGuard. | Reflexive `AddrPort` matches the translated source observed by the relay STUN listener in every lab profile. | `TestMuxBindSharedSocketSTUNAndWireGuard`, P2-01 NAT-lab runs |
| [FR-22](../../docs/PLAN/02-REQUIREMENTS.md) | Unreachable, malformed, hostile, or timed-out STUN fails closed for discovery only and never falls back to unauthenticated methods, `MAPPED-ADDRESS`, or plaintext transport. | Discovery failure leaves no forged candidate, keeps Phase 1 overlay behavior intact, and never blocks future relay fallback. | `TestAB10_STUN_FailureNeverBlocksOrDowngrades`, `TestAB10_STUN_NoFallbackToMappedAddressOrAuthMethod` |

No existing functional requirement is weakened or changed. `FR-21` (`zedhub netcheck`) is delivered in `P2-10`, not `P2-01`.

## 07 — Quality targets and measurement

Applicable NFRs: `NFR-08` (private keys local), `NFR-10` (no unauthenticated fallback), `NFR-12` (no secrets in telemetry), `NFR-13` (bounded/fuzzed parsers), `NFR-22` (pinned Go 1.27.5), `NFR-27` (secret-free diagnostics), and `NFR-30` (self-hosted, no SaaS).

No measured latency, throughput, or memory claim is made in this specification. Related `ADR-126` small-scale `target` values (for `Q-02`: `5` networks, `50` nodes/network, `20` relayed sessions): direct-path setup `<= 10 s` at p95 (`target`, unmeasured). The STUN retry budget below fits inside that `10 s` setup target so failed STUN does not consume the whole budget.

All numeric limits below are **`initial value`** (`Q-P201-9`, `SG-03`, `PG-13`) until the P2-11 NAT-lab measurement:

| Parameter | Value | Label | Source |
|---|---|---|---|
| Relay STUN UDP listen port | `3478` | `initial value` | ADR-039 |
| Relay STUN max request size | `128` bytes | `initial value` | `Q-P201-9`, SG-03 |
| Agent STUN max response size | `128` bytes | `initial value` | `Q-P201-9`, SG-03 |
| Relay STUN response size (IPv4 / IPv6) | `32` or `40` B / `44` or `52` B | Exact RFC 8489 layout | `Q-P201-2` |
| Relay STUN per-source rate limit | `10 req/s`, burst `20` | `initial value` | `Q-P201-5`, `Q-P201-9`, SG-03 |
| Relay STUN global rate limit | `1000 req/s`, burst `2000` | `initial value` | `Q-P201-9`, SG-03 |
| Relay STUN rate-limit table capacity | `4096` buckets | `initial value` | `Q-P201-5`, `Q-P201-9`, SG-03 |
| Relay STUN worker goroutines | `4` | `initial value` | `Q-P201-9`, SG-03 |
| Relay STUN shutdown deadline | `5 s` | `initial value` | Matches ADR-121 controller shutdown |
| Agent STUN attempt schedule (4 attempts) | `250 ms`, `500 ms`, `1000 ms`, `2000 ms` (`3.75 s` total) | `initial value` | `Q-P201-9` |
| Agent STUN periodic refresh interval | `30 s` | `initial value` | `Q-P201-9` |
| Agent STUN failure backoff | `5 s` to `60 s` (doubling) | `initial value` | `Q-P201-9` |
| Reflexive candidate TTL | `120 s` | `initial value` | `Q-P201-9` |
| Max active candidates per node | `8` | `initial value` | ADR-127, PG-13 |
| Max configured STUN server endpoints | `8` | `initial value` | `Q-P201-9` |
| Max concurrent agent STUN transactions | `16` | `initial value` | `Q-P201-9` |
| Agent `muxBind` STUN receive queue | `16` datagrams | `initial value` | `Q-P201-9` |
| Local interface / address scan cap | `256` interfaces / `1024` addresses | `initial value` | `Q-P201-9` |
| Fuzz target duration | Corpus replay + `60 s` per target | `initial value` | ADR-082 (P5 campaign: PG-19) |
| NAT lab run-scoped ports | Member/public `40000–41999`; service `7001–7099` | `initial value` | ADR-047 |

## 08 — Architecture and trust boundaries

```text
+------------------------------------------------------------------------+
| zedhubd (Linux, root, ADR-073)                                         |
|                                                                        |
|  [wireguard-go device]  <--->  [muxBind (conn.Bind)]                   |
|     |                            |  |  \                               |
|     | decrypted TUN              |  |   +--> (P2-02 disco slot, empty) |
|     v                            |  +------> [STUN receive queue (16)] |
|  [inet zedhub_filter]            |                     |               |
|  (unchanged, ADR-055)            |                     v               |
|                                  |           [STUN client]             |
|                                  |           (deterministic retries,   |
|                                  |            2-server mapping obs.)   |
|                                  |                     |               |
|  [local iface enumerator] -------+---------> [candidate inventory]     |
|  (read-only, exclusions)                     (local, reflexive,        |
|                                               relay slot; <= 8;        |
|                                               in-memory only, no P2-03)|
+----------------------------------+-------------------------------------+
                                   |
                   shared UDP socket(s) (same local port
                   as WireGuard, default 51820, ADR-097)
                                   |
                     NAT / CGNAT (changes source tuple)
                                   |
                                   v
+------------------------------------------------------------------------+
| zedhub-relay (separate public VPS, ADR-021)                            |
|                                                                        |
|  [UDP 3478 STUN listener] (initial value, ADR-039)                     |
|    - stateless Binding responder only                                  |
|    - bounded read/parse/response, silent refusal                       |
|    - per-source + global rate limits                                   |
|    - NO keys, NO relay state, NO forwarding, NO per-client logs        |
|                                                                        |
|  (TCP 443 follows in P2-05; UDP 3479 is deferred, ADR-168)             |
+------------------------------------------------------------------------+
```

Trust boundaries:
- **STUN is untrusted discovery.** A STUN response is an address hint from an unauthenticated responder. It never establishes peer identity, membership, relay authorization, or packet permission.
- **No plaintext user traffic.** STUN packets contain only RFC 8489 header bytes, random transaction ID, and observed underlay `AddrPort`. User traffic stays encrypted inside WireGuard.
- **No private keys cross the boundary.** Neither `zedhub-relay` nor the STUN client holds or touches WireGuard, machine, or disco private keys.
- **Controller trust is unchanged.** The controller remains fully trusted for membership until Proposed `ADR-019` (network lock) is accepted and enabled.

## 09 — Control protocol contract

This section does not apply to `P2-01` because no `proto/` message, gRPC RPC, netmap field, or `control.proto` version changes are made; candidate publication waits for `P2-03` and relay-map delivery waits for `P2-04`, so `buf breaking` sees no schema change.

## 10 — Data plane and WireGuard

### Current socket ownership (`internal/agent/wg/device_linux.go`)

In the current repository (`internal/agent/wg/device_linux.go`, lines 273–337):
1. `startUserspaceDeviceLocked()` creates the userspace TUN via `tun.CreateTUN(m.ifname, TunnelMTU)` (MTU `1280`, `initial value`, ADR-092).
2. It opens the UAPI socket via `ipc.UAPIOpen(m.ifname)` and `ipc.UAPIListen(m.ifname, uapiFile)`, serving at most `maxUAPIConnections = 8` concurrent connections (`initial value`, ADR-141).
3. Line 292 creates the device with:
   `wgDev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))`
4. `Apply` (lines 419–422) configures `cfg.ListenPort = &spec.ListenPort` via `wgctrl` when `(spec.ListenPort > 0 && dev.ListenPort != spec.ListenPort) || dev.ListenPort == 0` (preserving U233 port-zero initial-allocation behavior).
5. `Verify` (lines 483–485) checks `dev.ListenPort == spec.ListenPort` when `spec.ListenPort > 0`, and `verifyWGPeers` (lines 764–799) checks exact peer counts, public keys, host `AllowedIPs`, and `got.Endpoint == *want.Endpoint` whenever `want.Endpoint != nil`.
6. `peerConfig` (`internal/agent/wg/peer_config.go`) tracks `m.pinnedEndpoints[wgtypes.Key]bool`, removing and re-adding a peer when clearing a previously pinned endpoint and leaving `Endpoint` unset when unpinned so roaming is preserved.

Because `conn.NewDefaultBind()` privately creates and owns the UDP socket(s) inside `golang.zx2c4.com/wireguard/conn`, external agent code cannot send STUN requests from or receive STUN responses on WireGuard's UDP socket.

### Specified change: Zedhub `conn.Bind` multiplexer (`muxBind`)

Wrap the bind that `conn.NewDefaultBind()` returns (on Linux `*conn.StdNetBind`) in a Zedhub type that implements `golang.zx2c4.com/wireguard/conn.Bind` (working name `muxBind`), and pass the wrapper to `device.NewDevice`. The pinned `golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee` was checked: `Send(bufs, ep)` writes arbitrary bytes from the WireGuard sockets, `ParseEndpoint` builds the destination, and `Open` returns the receive functions, so no access to private sockets is needed. Batched reads and segmentation offload of the inner bind stay in use.

Required `muxBind` behavior:
- **Open:** Call the inner `Open`, wrap every returned `ReceiveFunc`, and record the actual port for local candidates. Port selection, including U233 port-zero behavior, stays with the inner bind and the device.
- **Side-channel send:** A method outside `conn.Bind` sends one STUN packet (later also a P2-02 disco packet) through the inner `Send`. It refuses IPv4-mapped IPv6, port `0`, unspecified and multicast destinations, and returns an error when the bind is closed. A send error returns to the STUN caller and never closes the WireGuard sockets.
- **Side-channel receive:** The wrapped `ReceiveFunc` classifies each datagram after the inner read. It copies a matching STUN packet (at most `maxSTUNResponseBytes`) into a bounded queue (`16` slots, `initial value`) without blocking. When the queue is full it drops the packet and increments a counter. **It never blocks the WireGuard receive loop.**
- **Removal from the batch:** Set the size of an intercepted packet to `0`. The `conn.ReceiveFunc` contract says callers ignore such elements, so no packet has to move.
- **Extension slot for P2-02:** Accept an optional classifier hook for disco packets. P2-02 adds the hook together with its wire format; P2-01 ships none.
- **Pass-throughs:** `SetMark`, `ParseEndpoint`, `Send` and `BatchSize` go to the inner bind unchanged. Endpoints stay `*conn.StdNetEndpoint`, which the inner `Send` requires.
- **Close and reopen:** The device closes and reopens its bind when the port or mark changes. `muxBind` supports this repeatedly; `Close` never panics with concurrent sends and never deadlocks `wgDev.Close()`. No lock is held during an inner send, because `Close` must be able to end a blocked one.
- **Source check:** `muxBind` passes the source address on. The STUN client accepts an answer only from the server and family it asked.

### Safe packet demultiplexing

WireGuard packets (`Noise_IKpsk2`) have minimum length `32` bytes and a 4-byte little-endian message type at bytes `0..3`: `0x01 0x00 0x00 0x00` (handshake init), `0x02 0x00 0x00 0x00` (handshake response), `0x03 0x00 0x00 0x00` (cookie reply), or `0x04 0x00 0x00 0x00` (transport data). Notice byte `1` is always `0x00` for WireGuard.

RFC 8489 STUN messages have minimum length `20` bytes, top two bits of byte `0` equal to `00`, and magic cookie `0x21 0x12 0xA4 0x42` at bytes `4..7`.

| Packet prefix check (evaluated in order) | Classification | Action on agent `muxBind` |
|---|---|---|
| `len >= 20 && len <= maxSTUNResponseBytes && buf[0] == 0x01 && buf[1] == 0x01 && buf[4:8] == 0x2112A442` | STUN Binding Success Response | Intercept. Check source `AddrPort` matches an active pending STUN target (drop silently if not). Copy into bounded STUN queue (drop if full). Never pass to WireGuard. |
| `len >= 20 && len <= maxSTUNResponseBytes && buf[0] == 0x01 && buf[1] == 0x11 && buf[4:8] == 0x2112A442` | STUN Binding Error Response | Intercept and drop silently (never pass to WireGuard; see Section 13). |
| `len >= 20 && buf[0] == 0x00 && buf[1] == 0x01 && buf[4:8] == 0x2112A442` | Unexpected STUN Binding Request on agent socket | Intercept and drop silently (agent is not a STUN server). |
| Future P2-02 disco hook (not installed in P2-01) | Reserved | Unused in P2-01; P2-02 specifies its own disjoint header. |
| All other packets | WireGuard candidate | Pass unchanged to `wireguard-go`, which authenticates/decrypts or drops. |

Because WireGuard always has `buf[1] == 0x00`, STUN Binding Request (`0x00 0x01`), Success Response (`0x01 0x01`), and Error Response (`0x01 0x11`) are strictly disjoint from WireGuard on bytes `0..1` and further separated by the 32-bit magic cookie at bytes `4..7`.

### Phase 1 invariants that must not change

- `m.pinnedEndpoints` and `peerConfig` reconciliation in `internal/agent/wg/peer_config.go` and `device_linux.go`.
- `Verify` readback of `dev.PublicKey`, `dev.ListenPort`, exact host `AllowedIPs`, and pinned `got.Endpoint`.
- `ListenPort` configuration (default `51820`, ADR-097) and U233 port-zero behavior.
- `maxUAPIConnections = 8` (ADR-141) and UAPI per-connection deadlines.
- `inet zedhub_filter`, five-step deny barrier (ADR-055), `live4`/`live6` (ADR-056), restart fail-closed (ADR-057), and `install.state` v2 (ADR-089, ADR-154).
- Underlay STUN packets bypass the TUN interface and therefore never touch `inet zedhub_filter`, host routes, or `AllowedIPs`.
- Overlay lab scenarios **S1 through S8** (S7 remains in-process per ADR-115; S6 retains the ADR-140 one-probe reconnect budget).
- P2-01 never sets a WireGuard peer endpoint from a STUN observation or candidate.

## 11 — Agent and local host integration

- **Ownership:** `zedhubd` remains root-owned on Linux (`ADR-073`) with `agent.lock` (`ADR-111`) acquired first and released last. All STUN client and inventory goroutines are owned by the session/overlay lifecycle created in `internal/agent/bootstrap/run_linux.go`, started only after `muxBind` opens, and joined before `muxBind.Close()` on `zedhub down` or `SIGINT`/`SIGTERM` within the existing `ADR-145` two-budget shutdown (`10 s` + `10 s` `initial value`).
- **STUN server addresses:** The agent depends on a `STUNSource` interface returning a bounded list (`<= 8`, `initial value`) of numeric `netip.AddrPort` targets. P2-04 fills it from the relay map. Until then the source is empty and the agent sends no STUN request (`Q-P201-1`). No arbitrary DNS lookup is performed inside the STUN client.
- **Local interface enumeration:** Read-only scan using `golang.org/x/sys` netlink (respecting `ADR-120` `256 KiB` / `16,384` headers) or standard `net.Interfaces()` capped at `256` interfaces and `1024` addresses (`initial value`). Only `IFF_UP` interfaces are considered. Interface names are never stored in candidate records.
- **Local socket and CLI:** `/run/zedhub/agent.sock` permissions (`ADR-044`, `ADR-059`) and all Phase 1 CLI commands (`up`, `down`, `status`, `ping`) remain unchanged. `zedhub netcheck` remains unimplemented until `P2-10`.
- **Platforms:** Phase 2 implements Linux userspace `wireguard-go` only (`ADR-118`). Windows and macOS agents wait for Phase 4 (`ADR-133`).

## 12 — NAT traversal, roaming and path selection

### Candidate classes and bounds

| Class | Source in P2-01 | Active in P2-01? | Notes |
|---|---|---|---|
| `local` | Host interface enumeration + `muxBind` bound UDP port | Yes | Potentially reachable on a shared or routed LAN; never proves reachability |
| `reflexive` | Valid STUN Binding Success Response on `muxBind` socket | Yes | Address observed by that STUN endpoint only; another destination may get a different mapping |
| `relay` | Reserved empty slot in candidate inventory model | Slot only | Populated by `P2-04`/`P2-05`/`P2-06` after relay map and signed tokens exist |

Total inventory cap: **at most `8` candidates** (`initial value`, ADR-127, PG-13). When more than `8` candidates exist, keep `reflexive`, then the `relay` slot, then `local` in this order: IPv4 outside `100.64.0.0/10` and RFC 1918, global IPv6, ULA, RFC 1918, `100.64.0.0/10` (`Q-P201-6`).

### Local address selection and exclusions

Every candidate stores `(class, addrPort, observedAt, expiresAt)` with `addrPort` normalized to canonical IPv4 or IPv6 (IPv4-mapped IPv6 unmapped to IPv4) and port `1..65535` (no zone ID, ADR-090).

Exclude from `local` candidates:
- The managed overlay interface (`cfg.InterfaceName`, default `zedhub0`, ADR-104) and any address matching the node's own assigned `self4`/`self6` overlay addresses.
- Interfaces that are down (`IFF_UP == 0`).
- Loopback (`127.0.0.0/8`, `::1/128`).
- Unspecified (`0.0.0.0`, `::`).
- Multicast (`224.0.0.0/4`, `ff00::/8`).
- IPv4 link-local (`169.254.0.0/16`).
- IPv6 link-local (`fe80::/10`, requires zone ID which is forbidden).
- Duplicate `(class, addrPort)` entries.

Do **not** exclude RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IPv6 ULA (`fc00::/7`), or `100.64.0.0/10` (other than own overlay addresses), because LAN and CGNAT-adjacent peers may require them (`docs/PROTOCOL/02-DISCO-MESSAGES.md`). Interfaces are not filtered by name (`Q-P201-6`).

### Staleness, change detection, and non-publication

- **Clock:** Measure candidate age and timeouts using monotonic time via an injected clock interface (no wall-clock drift vulnerability; aligns with ADR-115 testing style).
- **Reflexive TTL:** `120 s` (`initial value`, `Q-P201-9`). Each valid Binding Success Response refreshes `observedAt` and sets `expiresAt = observedAt + TTL`. Expired reflexive candidates are purged from the active snapshot.
- **Change detection:** Compare canonical sorted `(class, addrPort)` tuples, ignoring timestamps. Increment a monotonic `version uint64` and notify a single non-blocking subscriber hook (buffered size `1`, coalesced) only when the active set changes.
- **No publication yet:** Inventory stays volatile and in-memory inside `zedhubd`. It is never written to `install.state`, `stateDir`, or sent to the controller. Authorized candidate publication and exchange belong to `P2-03`.

### Deterministic timeouts and retransmission

For each STUN transaction (one per server endpoint per enabled address family):
1. Generate a fresh 96-bit transaction ID from `crypto/rand`.
2. Send attempt 1 immediately from the shared `muxBind` socket.
3. Wait `250 ms` (`initial value`). If no valid matching response arrived, retransmit the **exact same bytes and transaction ID** (RFC 8489 §6.2.1).
4. Repeat with deterministic waits `500 ms`, `1000 ms`, and `2000 ms` (`4` attempts total, `3.75 s` cumulative wait, `initial value`, `Q-P201-9`).
5. On timeout after attempt 4, delete the pending transaction and record outcome `timeout`. Do not block startup, control session, or future relay fallback (`AB-10`).
6. Refresh active observations every `30 s` (`initial value`). On total failure, back off deterministically: `5 s`, `10 s`, `20 s`, `40 s`, capped at `60 s` (`initial value`), resetting to `30 s` on the next valid response.
7. Cap concurrent pending transactions at `16` (`initial value`). Excess targets wait for the next cycle; they never spawn unbounded goroutines.

### Mapping behavior observation with two server addresses

When at least two distinct STUN server `AddrPort` values of the same address family (`S1`, `S2`, ideally distinct IPs) are available, send one transaction to each from the **same** `muxBind` socket within the same probe cycle and compare the returned `XOR-MAPPED-ADDRESS` values `M1` and `M2`:

| Comparison | Recorded observation | Limit |
|---|---|---|
| `M1 == M2` | `endpoint-independent` | Observation for `(S1, S2)` only; cannot distinguish full-cone, restricted-cone, or port-restricted filtering |
| `M1.Addr() == M2.Addr() && M1.Port() != M2.Port()` | `port-dependent` | Consistent with symmetric NAT for `(S1, S2)` |
| `M1.Addr() != M2.Addr()` | `address-dependent` | Consistent with address-pool symmetric NAT or multi-WAN |
| Fewer than 2 servers or either failed | `indeterminate` | Never assume a mapping model from one or zero responses |

For chained CGNAT, the agent sees only the outermost translated mapping (`M1`, `M2`). Two-server STUN does not probe inbound filtering and does not predict arbitrary internet NATs. No birthday-paradox port spraying is permitted.

### Out of scope for P2-01

Disco probing (`P2-02`), concurrent hole punching (`P2-03`), relay-to-direct upgrade (`P2-07`), UPnP-IGD/NAT-PMP/PCP (`P2-08`), and active roaming recovery (`P2-09`) are specified in later P2 cards.

## 13 — Relay behavior and resource limits

### Accepted RFC 8489 message layout (Binding only)

Zedhub implements only the public RFC 8489 STUN Binding method (`0x001`). No TURN, no `STUN` authentication, no `Indication` (`0x0011`), no `MAPPED-ADDRESS` (`0x0001`) fallback, and no other methods are supported.

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|0 0|     STUN Message Type     |         Message Length        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Magic Cookie (0x2112A442)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
|                Transaction ID (96 bits, random)               |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Header rules (network byte order, big-endian):
- Total header size: `20` bytes.
- Top two bits of byte `0` must be `00`.
- Message Type:
  - Relay accepts only `0x0001` (Binding Request).
  - Agent accepts only `0x0101` (Binding Success Response).
- Message Length: byte count of attributes only (excluding the 20-byte header), must be a multiple of `4`, and `20 + message_length` must equal the exact UDP datagram length (no trailing bytes).
- Magic Cookie: exact bytes `0x21 0x12 0xA4 0x42`.
- Transaction ID: `12` bytes (`96` bits), generated via `crypto/rand` by the agent, echoed verbatim by the relay, matched exactly against an active pending transaction by the agent.

Attributes (TLV, each padded to a 4-byte boundary; padding bytes ignored on receipt and zero on emit):

| Attribute | Type | Length | Relay handling | Agent handling |
|---|---|---|---|---|
| `XOR-MAPPED-ADDRESS` | `0x0020` | `8` (IPv4) or `20` (IPv6) | Emit exactly one in `0x0101`. First byte `0x00`; family `0x01` (IPv4) or `0x02` (IPv6); X-Port = port `^ 0x2112`; X-Address = IPv4 `^ 0x2112A442` or IPv6 `^ (0x2112A442 \|\| txID)`. | Require exactly one in `0x0101`. Ignore first reserved byte per RFC 8489 §14.1. Reject wrong family/length, duplicate, port `0`, unspecified, loopback (outside explicit test config), multicast, or IPv4-mapped IPv6 in family `0x02`. |
| `FINGERPRINT` | `0x8028` | `4` | If present, must be the final attribute, length `4`, unique, and equal `CRC32_IEEE(header_with_len_up_to_attr) ^ 0x5354554E`. Emit it only when the request carried a valid one (`Q-P201-2`). | If present, must be the final attribute, length `4`, unique, and pass CRC-32 check; otherwise reject the entire response. |
| Unknown comprehension-required | `0x0000`–`0x7FFF` | Any | Silently drop the request (`Q-P201-3`; covers `CHANGE-REQUEST` `0x0003`, `USERNAME`, `MESSAGE-INTEGRITY`, TURN attributes). | Reject the entire response (RFC 8489 §7.4.3). |
| Unknown comprehension-optional | `0x8000`–`0xFFFF` (not `0x8028`) | Any | Ignore without echoing (bounded by `maxSTUNRequestBytes`). | Ignore (bounded by `maxSTUNResponseBytes`). |

### Size limits and reflection bound (AB-07)

| Message | Bytes | Relative to minimum `20` B request |
|---|---|---|
| Minimum valid Binding Request | `20` B (header only) | `1.0x` |
| Minimum valid Binding Request with `FINGERPRINT` | `28` B | `1.0x` |
| Maximum accepted Binding Request on relay | `128` B (`initial value`, `Q-P201-9`) | — |
| Binding Success Response (IPv4, no `FINGERPRINT`) | `32` B (`20 + 12`) | `1.6x` (`+12` B over `20` B) |
| Binding Success Response (IPv4, with `FINGERPRINT`) | `40` B (`20 + 12 + 8`) | `2.0x` over `20` B; `1.43x` over `28` B |
| Binding Success Response (IPv6, no `FINGERPRINT`) | `44` B (`20 + 24`) | `2.2x` (`+24` B over `20` B) |
| Binding Success Response (IPv6, with `FINGERPRINT`) | `52` B (`20 + 24 + 8`) | `2.6x` over `20` B; `1.86x` over `28` B |
| Maximum accepted Binding Response on agent | `128` B (`initial value`, `Q-P201-9`) | — |

The relay never emits `SOFTWARE`, `ALTERNATE-SERVER`, `ERROR-CODE`, or echoed request attributes. Response length is strictly fixed per address family and `FINGERPRINT` choice (`Q-P201-2`).

### What the relay refuses silently (zero bytes sent, no per-client log)

- Datagram length `< 20` or `> maxSTUNRequestBytes` (`128` B `initial value`).
- Top two bits of byte `0` not `00`.
- Message type not `0x0001` (includes TURN, indications, responses, errors).
- Magic cookie not `0x2112A442` (includes RFC 3489).
- `message_length` not divisible by `4`, or `20 + message_length != len(datagram)`.
- Truncated/overflowing attribute header or length.
- Any unknown comprehension-required attribute (`0x0000`–`0x7FFF`) (`Q-P201-3`).
- Duplicate, misplaced (non-final), wrong-length, or invalid-CRC `FINGERPRINT`.
- Source address with port `0`, unspecified, broadcast, or multicast.
- Per-source or global rate limit exceeded.

### Relay UDP 3478 listener, rate limits, bounded state, shutdown, and logging

- **Port and family:** Default UDP `3478` (`initial value`, ADR-039), independently configurable from future TCP `443` and UDP `3479` (`P2-05`). Each enabled address family has its own socket (`Q-P201-10`), which avoids IPv4-mapped IPv6 ambiguity.
- **No forwarding authority:** STUN responses never authorize forwarding, create relay sessions, or accept tokens (ADR-039).
- **Rate limits (`initial value`, `Q-P201-5`, `Q-P201-9`, SG-03):**
  - Per-source token bucket: `10 req/s`, burst `20`. Bucket key: IPv4 `/32`, IPv6 `/64` prefix (`Q-P201-5`).
  - Global token bucket: `1000 req/s`, burst `2000`. Hard ceiling even under spoofed-IP rotation.
  - Rate-limit table: fixed capacity `4096` entries; the least recently seen entry is evicted when full (`Q-P201-5`).
- **Bounded workers and buffers:** `4` worker goroutines (`initial value`), each reusing a fixed receive buffer (`129` bytes to detect oversize without large allocation) and a fixed `52`-byte encode buffer. Zero goroutine-per-packet spawning.
- **Configuration and shutdown:** `--config` names a strict JSON file of at most `4 KiB` (`initial value`), root-owned, with unknown and duplicate keys refused (`Q-P201-4`). Keep `--version`, `--help`/`-h`, and discarded flag-parser output (`AB-21`) from `cmd/zedhub-relay/main.go`. On `SIGINT`/`SIGTERM`, close UDP socket(s) to unblock readers, join all workers within `5 s` (`initial value`, matching ADR-121), and exit `0` (clean), `1` (startup/shutdown error), or `2` (usage error).
- **Logging and metrics:** Follow ADR-125 (`slog` text to `stderr`, UTC host-clock timestamps, fixed categories, no sensitive diagnostic mode). Emit lifecycle events (`start`, `listen`, `shutdown`) only. **Never log client source IP, port, transaction ID, mapped address, or per-request records** (`AB-09`, `AB-21`). Planned counters (`zedhub_relay_stun_requests_total{outcome}`, `zedhub_relay_stun_dropped_total{reason}`) use bounded category labels only (`ADR-124`; exporter awaits `PG-27`).

### Fuzz targets

- `FuzzSTUNParseRequest` — relay Binding Request parser bounded at `maxSTUNRequestBytes`.
- `FuzzSTUNParseResponse` — agent Binding Success Response parser bounded at `maxSTUNResponseBytes` (IPv4/IPv6 `XOR-MAPPED-ADDRESS`, `FINGERPRINT`, unknown comprehension-required).
- `FuzzSTUNDemuxClassify` — agent `muxBind` packet classifier (WireGuard vs STUN vs truncated/colliding inputs).
- `FuzzCandidateInventory` — candidate validation, normalization, exclusion rules, and 8-slot cap.

Acceptance bar: committed seed corpus replay plus `60 seconds` per target with zero panics, hangs, or unbounded allocations (`initial value`, ADR-082; longer campaign under `PG-19` in P5).

## 14 — Keys, enrollment and lifecycle

This section does not apply to `P2-01` because STUN discovery is unauthenticated and adds no key generation, key storage, enrollment, rotation, expiry, or node lifecycle changes.

## 15 — Identity, admin authorization and network ACL

This section does not apply to `P2-01` because STUN does not authenticate peers, change controller RBAC or membership, or modify `inet zedhub_filter` rules.

## 16 — Data model, transactions and migration

This section does not apply to `P2-01` because no SQLite table, migration, outbox event, or persisted candidate record is introduced; all STUN and inventory state is volatile in memory.

## 17 — REST API, CLI and console

This section does not apply to `P2-01` because no `/api/v1` endpoint, `zedhub` CLI subcommand, or console screen is added; `zedhub netcheck` belongs to `P2-10`.

## 18 — Addressing, routing and DNS

This section does not apply to `P2-01` because IPAM allocation, WireGuard `AllowedIPs`, host routes, and DNS are unchanged; local candidate enumeration reads host addresses only without mutating them.

## 19 — Failures, recovery and compatibility

| Failure class | Specified behavior |
|---|---|
| Controller loss or partition | STUN client and local candidate inventory continue with already-supplied `STUNSource` addresses; no new peer membership or netmap authority is acquired. |
| STUN server unreachable / all attempts time out | Drop pending transactions after attempt 4 (`3.75 s` `initial value`), apply deterministic backoff (`5 s` to `60 s` `initial value`), retain valid local candidates, and never block overlay setup or future relay fallback (`AB-10`). |
| Malformed, spoofed, or oversized UDP packets | Relay drops silently with zero response bytes; agent drops before entering the STUN queue (or rejects in parser) without passing malformed STUN to WireGuard or crashing. |
| Agent `muxBind` STUN queue full | Drop the newest STUN datagram and increment a bounded counter; WireGuard receive loop never blocks. |
| Host interruption / `zedhub down` / `SIGTERM` | Cancel pending STUN context, stop refresh/retry timers, close `muxBind` sockets, join all owned goroutines within the `ADR-145` budgets (`10 s` + `10 s` `initial value`). No candidate state is persisted across restarts. |
| Clock skew | All STUN timeouts, backoff, and candidate TTLs use monotonic time; wall-clock jumps cannot extend reflexive TTLs or hang retries. |
| Mixed versions / non-RFC 8489 traffic | Non-cookie (RFC 3489) messages, TURN methods, and `MAPPED-ADDRESS`-only responses are refused without fallback; no `control.proto` version change occurs. |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| **AB-07** | Third-party hosts and relay/agent availability; attacker sends spoofed/minimal/malformed STUN requests to relay UDP `3478` or injects hostile/unsolicited responses toward agent | Strict RFC 8489 Binding-only parser; `128 B` caps (`initial value`); fixed response size (`32`/`40` B IPv4, `44`/`52` B IPv6); silent refusal of invalid/unknown comprehension-required requests; no `ERROR-CODE`/attribute echoing; per-source + global rate limits; bounded `4096` bucket table; agent checks source `AddrPort` + 96-bit txID; `8` candidate cap (`initial value`, SC-07, SC-08) | DET-02, DET-04 (bounded aggregate counters only; no per-client logs) | `TestAB07_STUN_ReflectionBoundAndSilentRefusal`, `TestAB07_STUN_RateLimitAndBoundedState`, `TestAB07_STUN_AgentRejectsHostileAndUnsolicitedResponses`, `TestAB07_STUN_CandidateBoundsAndExclusions` (P2) |
| **AB-10** | Traffic confidentiality and secure-path integrity; STUN blocked, times out, returns `MAPPED-ADDRESS` only, or sends auth/TURN challenge | Unreachable STUN never blocks overlay or relay fallback; agent refuses `MAPPED-ADDRESS` fallback, TURN, and unauthenticated alternatives; malformed STUN never bypasses WireGuard (SC-01, SC-08) | DET-04 (aggregate `timeout` / `invalid` reason categories) | `TestAB10_STUN_FailureNeverBlocksOrDowngrades`, `TestAB10_STUN_NoFallbackToMappedAddressOrAuthMethod` (P2) |
| **AB-21** | Diagnostics and privacy; synthetic client IP, txID, mapped address, or private-key sentinel in logs, errors, metrics, or inventory | Relay emits lifecycle events only (no per-client logs); bounded metric labels only (`ADR-124`); inventory excludes private keys; discarded flag-parser output (`SC-11`, `SC-20`) | DET-08 (canary sentinel checks) | `TestAB21_STUN_NoPerClientLogsOrSecrets`, `TestAB21_STUN_CandidateInventoryNoPrivateKeysOrRawErrors` (P2) |
| **AB-04** (regression) | Parser availability; truncated, oversized, trailing-byte, and malformed TLV inputs | Pre-allocation byte caps; strict length checks; fuzz targets (SC-08) | DET-02 | `FuzzSTUNParseRequest`, `FuzzSTUNParseResponse`, `FuzzSTUNDemuxClassify`, `FuzzCandidateInventory` (P2) |

Residual risk note (`AB-09` context): an active relay STUN operator can observe the underlay source IP/port of requesting nodes at packet arrival time even without logging them. Zedhub makes no anonymity claim against the relay operator.

## 21 — Test plan, acceptance and evidence

All tests below are planned; none has run yet. Use synthetic keys, addresses, and traffic only.

### Unit tests

- `TestSTUNEncodeDecodeBindingRequest` — exact 20-byte layout, magic cookie, 96-bit random txID, optional `FINGERPRINT`.
- `TestSTUNEncodeDecodeXORMappedAddressV4AndV6` — RFC 8489 XOR rules, zero reserved byte on emit, ignored on receipt, rejection of invalid lengths, wrong family, port `0`, unspecified, multicast, duplicate, and v4-mapped IPv6.
- `TestSTUNFingerprintValidation` — valid CRC-32 passes; bad CRC, wrong length, duplicate, and non-final position fail.
- `TestSTUNUnknownAttributes` — unknown comprehension-required (`0x0000`–`0x7FFF`) rejected/silently dropped; comprehension-optional (`0x8000`–`0xFFFF`) ignored within size cap.
- `TestSTUNRejectsNonBindingAndRFC3489` — TURN, indications, responses on relay, requests on agent, wrong magic cookie, top bits != `00`, non-multiple-of-4 length, trailing bytes, `> 128 B`.
- `TestSTUNClientDeterministicRetryAndBackoff` — fake monotonic clock verifies `250/500/1000/2000 ms` schedule, reused txID, `30 s` refresh, `5 s`–`60 s` failure backoff, and no goroutine leak.
- `TestSTUNMappingObservationTwoServers` — `endpoint-independent`, `port-dependent`, `address-dependent`, single-server `indeterminate`, and partial-failure `indeterminate`.
- `TestCandidateInventoryBoundsAndPriority` — `<= 8` cap, deduplication, canonical IPv4/IPv6, reserved `relay` slot.
- `TestCandidateInventoryLocalExclusions` — excludes `cfg.InterfaceName`, own overlay IPs, down interfaces, loopback, unspecified, multicast, `169.254.0.0/16` and `fe80::/10`; unmaps v4-mapped interface addresses before these checks (section 12); retains LAN RFC 1918 / ULA.
- `TestCandidateInventoryStalenessAndChangeDetection` — monotonic TTL expiry at `120 s` (`initial value`), version bump only on material set change, non-blocking coalesced notification.

### Component integration tests

- `TestMuxBindSharedSocketSTUNAndWireGuard` — verifies STUN request/response leaves/enters the exact UDP port bound by `wireguard-go`; WireGuard traffic passes intact; intercepted packets are removed from mixed batches.
- `TestMuxBindFullSTUNQueueDoesNotBlockWireGuard` — fills 16-slot STUN queue, asserts STUN drops cleanly while WireGuard packets continue.
- `TestMuxBindPreservesPhase1Invariants` — verifies `pinnedEndpoints`, `peerConfig` reconciliation, `Verify` readback (`ListenPort`, `AllowedIPs`, `Endpoint`), and U233 port-zero behavior remain unchanged.
- `TestRelaySTUNListenerLifecycleAndShutdown` — starts on ephemeral loopback test port, answers IPv4 and IPv6 requests, stops cleanly on context cancel within `5 s` (`initial value`) with zero leaked goroutines.
- `TestSTUNSourceInjection` — verifies agent accepts addresses from `STUNSource` without hardcoding relay endpoints.

### Fuzz targets (`ADR-082`: corpus replay + `60 s` each, `initial value`)

- `FuzzSTUNParseRequest`
- `FuzzSTUNParseResponse`
- `FuzzSTUNDemuxClassify`
- `FuzzCandidateInventory`

### Abuse tests (`test/abuse/`, matching `scripts/test-abuse.sh`)

- `TestAB07_STUN_ReflectionBoundAndSilentRefusal`
- `TestAB07_STUN_RateLimitAndBoundedState`
- `TestAB07_STUN_AgentRejectsHostileAndUnsolicitedResponses`
- `TestAB07_STUN_CandidateBoundsAndExclusions`
- `TestAB10_STUN_FailureNeverBlocksOrDowngrades`
- `TestAB10_STUN_NoFallbackToMappedAddressOrAuthMethod`
- `TestAB21_STUN_NoPerClientLogsOrSecrets`
- `TestAB21_STUN_CandidateInventoryNoPrivateKeysOrRawErrors`

### NAT lab observations (all five profiles, `ADR-027`, `ADR-047`, `zhlab-` namespaces)

Run the relay STUN responder, and a lab probe program built from the same `muxBind` and STUN client packages, inside the lab: the responder in `zhlab-*-svc` on two distinct service tuples (`S1`, `S2`) using run-scoped `ADR-047` ports (`7001–7099` service ports, `40000–41999` member/public mapping ports, `initial value`) and record:

| Profile | Expected mapping observation (`S1`, `S2`) | Required lab check |
|---|---|---|
| `full-cone` | `M1 == M2` (`endpoint-independent`) | Observed reflexive IP:port matches calibrated router SNAT mapping |
| `restricted-cone` | `M1 == M2` (`endpoint-independent`) | Observed reflexive IP:port matches calibrated router SNAT mapping |
| `port-restricted` | `M1 == M2` (`endpoint-independent`) | Observed reflexive IP:port matches calibrated router SNAT mapping; WireGuard packet from same socket uses same mapping |
| `symmetric` | `M1.Addr() == M2.Addr() && M1.Port() != M2.Port()` (`port-dependent`) | Distinct port observed per destination tuple `(S1, S2)` |
| `cgnat` | Recorded against both `cgnat-local` (port-restricted) and `cgnat-provider` (restricted-cone) | Agent observes outer translated mapping (`M1`, `M2`); lab separately records both router translation layers |

Plus Phase 1 overlay lab regressions (`test/lab/overlay/run.sh`): S1–S6 and S8 must stay green (S7 stays in-process per ADR-115; S6 stays within ADR-140). Evidence record must capture commit, kernel/OS, `make check`, `make test`, `make test-abuse`, fuzz runs, lab manifest, and `build-all` output (`ADR-025`, no CI claimed).

## 22 — Delivery, operations, documentation and open decisions

### Delivery and operations

- **Task order:** `P2-01` depends on accepted Phase 1 exit (`ADR-163`). `P2-02` and `P2-03` depend on `P2-01`; `P2-10` depends on `P2-01`. Do not start `P3` before `P2` exits.
- **Deployment impact:** Adds UDP `3478` (`initial value`, ADR-039) on `zedhub-relay` (separate VPS, ADR-021). Firewall rules must permit inbound UDP `3478` on the relay host only; member nodes need no inbound port. No TLS certificate is needed for STUN.
- **Operations:** Relay logs lifecycle events to `stderr` (`ADR-125`). No per-client logs or sensitive diagnostic mode. Prometheus exporter wiring waits for `PG-27`.
- **Documentation updates at completion:** Update `TASKS/PROGRESS.md`, `TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md`, and add a completion record under `MEMORY/records/`. Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect.
- **Completion record:** After implementation and verification, record exact command outputs, fuzz logs, NAT-lab observations, and any amended ADR decisions under `MEMORY/records/`.

### Settled choices

The product owner decided the Phase 2 direction in ADR-164 to ADR-170. The choices below are technical and were settled by the orchestrator on 2026-12-22; a change needs an update of this specification.

| ID | Choice | Reason |
|---|---|---|
| `Q-P201-1` | No temporary STUN setting in `agent.json`. The relay map (P2-04) is the only production source. NAT-lab evidence before P2-04 comes from a lab probe program that uses the same packages. | Agents are configured with the controller URL only (ADR-039) |
| `Q-P201-2` | The relay adds `FINGERPRINT` only when the request carried a valid one. | Smaller answer to a minimal request (AB-07) |
| `Q-P201-3` | The relay drops a request with an unknown required attribute without an answer. This deviates from the `420` error of RFC 8489. | An error answer would reflect attacker-chosen content (AB-07) |
| `Q-P201-4` | The relay reads one strict, bounded JSON configuration file. | P2-04 and P2-05 add TLS and identity settings to the same file |
| `Q-P201-5` | Rate-limit keys are IPv4 `/32` and IPv6 `/64`; the least recently seen of `4096` entries (`initial value`) is evicted. The global limit always applies. | One host cannot escape the limit by changing its IPv6 address |
| `Q-P201-6` | No filter by interface name; fixed retention order in section 12. | Name rules are fragile |
| `Q-P201-7` | `muxBind` wraps the standard bind of `wireguard-go`. | Its public interface is sufficient and keeps batching and offload |
| `Q-P201-8` | A small codec in `internal/stun` instead of `pion/stun`. | Only Binding is needed; no new dependency |
| `Q-P201-9` | The numbers in section 07 are `initial value` until P2-11 measures them. | SG-03, PG-13 |
| `Q-P201-10` | One UDP socket per address family. | No IPv4-mapped addresses in answers or limits |
