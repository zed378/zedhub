# P2-02 — Disco Keys and Authenticated Probe Messages

**Status:** Ready for implementation. The product owner accepted the recommended option of every decision below on 2026-12-23 (ADR-172 to ADR-175). Nothing in this specification is implemented yet.

This specification defines the target contract for Phase 2 card [`P2-02`](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md#p2-02--disco-keys-and-authenticated-probe-messages): local Curve25519 disco-key custody and distribution to authorized peers, encrypted and authenticated discovery `ping` and `pong` probes, bounded `call-me-maybe` coordination hints, replay and rate-limit rules, wire demultiplexing beside WireGuard and STUN on `MuxBind`, and the interfaces consumed by `P2-03` and `P2-07`. It connects the card to [disco messages](../../docs/PROTOCOL/02-DISCO-MESSAGES.md), [control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [netmap](../../docs/PROTOCOL/01-NETMAP.md), [NAT traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), [WireGuard data plane](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [enrollment and node lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md), [attack surface](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [data model](../../docs/DATABASE/00-DATA-MODEL.md), and accepted decisions `ADR-006`, `ADR-007`, `ADR-041`, `ADR-088`, `ADR-105`, `ADR-127`, `ADR-128`, `ADR-135`, and `ADR-164` to `ADR-171`. Nothing in this document describes working capability (Hard rule 19).

## Owner decisions (accepted 2026-12-23)

The product owner chose the recommended option for each row: ADR-172 (`OD-P202-1`), ADR-173 (`OD-P202-2`, `-6`, `-7`), ADR-174 (`OD-P202-4`) and ADR-175 (`OD-P202-3`, `-5`).

| ID | Question | Options | Recommendation and reason | Cost to change later |
|---|---|---|---|---|
| `OD-P202-1` | **Cryptographic construction and `golang.org/x/crypto` direct dependency.** `ADR-135` specifies "Curve25519 boxes ... with a random nonce". In `go.mod`, `golang.org/x/crypto v0.60.0` is currently `// indirect` only. | **A.** `crypto/ecdh.X25519` + `HKDF-SHA256` (directional key) + `golang.org/x/crypto/chacha20poly1305.NewX` (24-byte random nonce + AAD); promotes `golang.org/x/crypto` to direct in `go.mod` (no new external module, BSD-3-Clause).<br>**B.** `golang.org/x/crypto/nacl/box` (XSalsa20-Poly1305, 24-byte random nonce, **no AAD**); also promotes `golang.org/x/crypto` to direct. Requires binding `network_id`, node IDs, and direction in the plaintext and/or derived key.<br>**C.** Pure Go stdlib: `crypto/ecdh.X25519` + `crypto/hkdf` + `crypto/aes` GCM (12-byte nonce only; requires strict counter-derived nonces or restart-safe nonce discipline). | **A.** Gives a 192-bit random nonce (safe across restarts without persisted counters), explicit directional key separation (`A->B != B->A`), and native AAD binding, while using the exact `golang.org/x/crypto v0.60.0` already pinned in `go.mod` (`ADR-149`). `nacl/box` is legacy and lacks AAD; 12-byte AES-GCM nonces risk reuse if randomly generated across restarts or high probe volume. | **High.** Changes wire format, nonce length, golden vectors, and every peer must upgrade (new disco wire version byte). |
| `OD-P202-2` | **Nodes enrolled before `P2-02` (`node_public_keys.disco_pubkey IS NULL`) and enrollment retry binding.** `internal/agent/control/enroll.go` currently omits `IncludeDiscoKey: true`, so every P1-enrolled node stores `NULL`. `enrollment_retry_bindings` (`00001_p1_schema.sql`) does not store `disco_pubkey`. | **A.** Add a protocol `1.1` post-auth in-stream registration message `SetDiscoKeyRequest` (sets `disco_pubkey` once while `NULL` or on exact match; refuses overwrite; atomic audit + `policy_revision` + outbox) **and** set `IncludeDiscoKey: true` on new enrollments. Keep `enrollment_retry_bindings` schema unchanged in `P2-02` (compare `disco_pubkey` against `node_public_keys` on retry).<br>**B.** Require `zedhubd --reset-identity` (`ADR-162`) and re-enrollment for every P1 node.<br>**C.** Add migration `00009` storing `disco_pubkey` on `enrollment_retry_bindings` plus a `UNIQUE` index on `node_public_keys(disco_pubkey)`. | **A.** Lets P1 nodes adopt Phase 2 in place without losing node IDs, addresses, or grants (`ADR-031`), avoids a destructive re-enroll for existing nodes, and checks retry equality against `node_public_keys.disco_pubkey` in the same transaction without forcing a schema migration for retry. Uniqueness of `disco_pubkey` can be checked in the `BEGIN IMMEDIATE` write transaction (`ErrConflict`) without altering migration 1. | **Medium.** Replacing `SetDiscoKeyRequest` later with P3 key-rotation messages requires keeping or deprecating the 1.1 message within major `1` (Hard rule 16). |
| `OD-P202-3` | **`call-me-maybe` transport.** `ADR-135` says "Candidate hints travel through the controller; probes over UDP." `docs/PROTOCOL/02-DISCO-MESSAGES.md` line 48 leaves the hint transport open under `PG-10`. Phase 2's relay (`P2-05`) forwards WireGuard ciphertext only and has no disco-hint frame. | **A.** Controller-relayed `call-me-maybe` hint on the existing protocol `1.1` `ControlService.Connect` stream (`CallMeMaybeRequest` -> `CallMeMaybeHint`, referencing existing authorized candidates only or carrying no arbitrary third-party addresses). Rate-limited per sender and per peer.<br>**B.** Unicast UDP `msg_type = 0x03` sent only to already-known peer candidates (cannot wake a peer behind restrictive NAT when no direct path is open yet).<br>**C.** Defer `call-me-maybe` entirely to `P2-03` alongside candidate publication, leaving `P2-02` with `ping` and `pong` only. | **A** if `call-me-maybe` is required in `P2-02` (aligns with `ADR-135` and works even when both peers are behind NAT before hole punching opens). Alternatively **C** if the owner prefers to define all controller-stream candidate/hint messages together in `P2-03` (note card `P2-02` names call-me-maybe explicitly, so **A** fulfills the card text cleanly). | **Medium.** Moving a hint between controller stream and UDP changes protocol `1.1` messages or disco wire message types; both stay additive inside v1 if handled cleanly. |
| `OD-P202-4` | **Should `PeerView.disco_public_key` enter `AuthorizationDigest`?** `ADR-171` excluded the relay map from `AuthorizationDigest` because including it on `1.1` only caused `1.0 <-> 1.1` version switches to fail `install.state` comparisons (`PG-51`). | **A.** Exclude `disco_public_key` from `AuthorizationDigest` (keep P1 digest identical on `1.0` and `1.1`). Track `(history_epoch, policy_revision, node_id -> disco_public_key)` separately in memory inside `agent/netmap.Receiver` (refusing any change without a `policy_revision` increment or regression within the epoch).<br>**B.** Include `disco_public_key` in `AuthorizationDigest` on `1.1` under a new domain `/v2` and persist the protocol minor version in a new `install.state` v3 record. | **A.** A wrong `disco_public_key` is a real threat (path hijack / metadata redirection, `AB-06`, unlike a relay map), **not** a WireGuard decryption or ACL bypass. Putting it in `AuthorizationDigest` unconditionally reintroduces the exact `PG-51` outage whenever an agent upgrades `1.0 -> 1.1` or downgrades `1.1 -> 1.0` at the same `policy_revision` (`ADR-171`). Keeping the P1 digest untouched and enforcing a strict `policy_revision` check on `disco_public_key` in memory protects running sessions without breaking version transitions. | **Low to medium.** Adding a persisted `install.state` v3 later is possible if cross-restart detection of a compromised controller changing `disco_public_key` at equal `policy_revision` is ever required (currently already inside `AB-24` controller trust). |
| `OD-P202-5` | **Should `Pong` echo the observed sender UDP address (`observed_src`)?** | **A.** Yes: pad `Ping` by `19` zero bytes and include `observed_family` (`1` B) + `observed_addr` (`16` B) + `observed_port` (`2` B) in `Pong` so both messages are **exactly `126` bytes** (`1.00x` amplification). Treat `observed_src` strictly as an untrusted hint (`AB-07`).<br>**B.** Omit `observed_src`; both `Ping` and `Pong` are `107` bytes (`1.00x` amplification). Peers learn reflexive addresses only from STUN (`P2-01`). | **A.** Keeps `1.00x` amplification while enabling peer-reflexive observation in `P2-03`/`P2-07` at zero extra round trips. Does not bypass STUN or path confirmation. | **Medium.** Changing plaintext length changes wire size and golden vectors. |
| `OD-P202-6` | **Disco-key rotation with node-key rotation (`SG-10`, `PG-18`).** Today no node-key rotation RPC exists (deferred to P3 under `PG-18`), and `ADR-162` resets all three keys together. | **A.** Defer online disco-key rotation to P3 together with node-key rotation (`PG-18`), documenting that `P2-02` binds one `disco_public_key` per active `node_public_keys` row and rotates both together when P3 adds rotation (or via `zedhubd --reset-identity` today).<br>**B.** Add a standalone disco-key rotation RPC in `P2-02`. | **A.** `docs/SECURITY/03-KEY-MANAGEMENT.md` (line 66) leaves disco-key rotation cadence open under `SG-10`, and `node_public_keys` already pairs `(node_pubkey, disco_pubkey)` on one row (`00001_p1_schema.sql`). Rotating them together in P3 avoids inventing an interim overlap/grace protocol before node-key rotation exists. | **Low.** P3 rotation will supersede the current row via `superseded_at` and bump `policy_revision`. |
| `OD-P202-7` | **What should happen to a `disco_public_key` supplied on enrollment if it is all-zero or low-order Curve25519?** | **A.** Reject all-zero and non-canonical / low-order X25519 public keys at `controlproto`, controller enrollment, `SetDiscoKey`, and agent netmap validation (`ErrInvalidField` / `ErrMalformed`), matching `keys.generateX25519()`.<br>**B.** Keep the P1 length-only check (`0` or `32` bytes) and fail only during `ECDH`. | **A.** Fails closed at the parser boundary before storing or broadcasting an unusable key. (`crypto/ecdh.X25519().NewPublicKey` checks length 32; `ECDH` rejects all-zero shared secrets, and we also reject the known 32-byte zero key and RFC 7748 low-order points explicitly.) | **Low.** Strict rejection only refuses invalid keys that cannot complete X25519 anyway. |

## Settled choices

These technical choices do not change product scope or trust boundaries and are settled in this draft.

| ID | Choice | Reason |
|---|---|---|
| `SC-P202-1` | Wire magic `"ZHD1"` (`0x5a 0x48 0x44 0x31`), version `0x01`, flags `0x00`. | Disjoint from WireGuard (`b[0] in 1..4`, `b[1..3] == 0`), RFC 8489 STUN (top 2 bits `00`, magic cookie `0x2112a442`), DTLS (`20..63`), RTP (`128..191`), and does not copy another VPN's magic (Hard rule 17, `ADR-020`). |
| `SC-P202-2` | Put full `32`-byte `sender_disco_pubkey` in the cleartext wire header as an **untrusted lookup hint** only. | Zero collision risk among `<= 49` peers, avoids an extra hash before lookup, matches `AB-09` transparency, and lets receivers reject unknown senders before doing any X25519/AEAD work (`AB-07`). |
| `SC-P202-3` | Fixed, identical `126`-byte UDP datagram size for both `Ping` and `Pong` (assuming `OD-P202-5` option A; `107` bytes if option B). | Guarantees amplification ratio `<= 1.00x` (`AB-07`), hides `msg_type` from on-path observers, and fits well inside the `1280`-byte tunnel MTU and `1360`-byte underlay minimum (`ADR-092`). |
| `SC-P202-4` | Keep `discoPrivate` strictly inside `internal/agent/keys`; never add an accessor returning raw private bytes. | Mirrors `SignChallenge` in `internal/agent/keys/keys.go` and preserves `AB-21` double-pointer redaction (`**identityMaterial`). |
| `SC-P202-5` | Use **no wall-clock timestamps** inside `Ping` or `Pong` for replay protection. Use a `96`-bit CSPRNG `tx_id`, an `8`-byte random per-process `sender_boot_epoch`, a `u64be` `probe_seq`, and receiver **monotonic** `30 s` replay TTL (`ADR-135`). | Immune to skewed, frozen, or jumped system clocks on both peers. `Pong` replay is impossible because it must match a live, single-use outbound `tx_id`. |
| `SC-P202-6` | A received `Ping` **never** updates or confirms a peer's WireGuard endpoint. Only a valid `Pong` matching a live outbound `Ping` confirms reachability on that candidate pair. | Bounds the impact of a replayed `Ping` right after a receiver restart (`AB-06`): at worst a single rate-limited `1.00x` `Pong` is emitted; no path changes. |
| `SC-P202-7` | Add a bounded classifier/hook on `wg.MuxBind` (`discoQueueSize = 16`, `initial value`) matching `stunQueueSize = 16` in `internal/agent/wg/mux_bind.go`. | Never blocks the WireGuard receive loop; zero allocation for non-disco packets (`TestMuxBindMixedBatchAndZeroAlloc` style). |
| `SC-P202-8` | All numeric limits, windows, and rates in section 07 are `initial value` until measured in `P2-11`. | `SG-03`, `PG-13`, Hard rule 14. |
| `SC-P202-9` | Reuse `P2-01` rate-limit key convention: IPv4 `/32`, IPv6 `/64`, fixed `4096`-entry LRU table, plus a global ceiling and per-authorized-peer ceiling (`Q-P201-5`). | Prevents one host from bypassing per-source limits by rotating IPv6 interface IDs. |
| `SC-P202-10` | No new controller database migration is required under `OD-P202-2` option A (`node_public_keys.disco_pubkey` already exists in `00001_p1_schema.sql`). | Reuses the existing column and `scanNodeRecord` mapping. |

---

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [`P2-02`](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md#p2-02--disco-keys-and-authenticated-probe-messages), Phase 2 (NAT Traversal and Relay). Surfaces: `agent`, `protocol`, `controller` (netmap + enrollment/backfill + optional hint forwarding). Prerequisite: `P2-01` (`WIP`; the agent runs STUN discovery since round 73, with candidates in memory only). |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-22 (after round 72, commit `53b783f`). |
| Decision status | Accepted inputs: `ADR-006`, `ADR-007`, `ADR-020`, `ADR-022`, `ADR-025`, `ADR-029`, `ADR-030`, `ADR-032`, `ADR-041`, `ADR-045`, `ADR-046`, `ADR-048`, `ADR-051`, `ADR-054`, `ADR-055`, `ADR-062`, `ADR-067`, `ADR-082`, `ADR-083`, `ADR-086`, `ADR-088`, `ADR-090`, `ADR-091`, `ADR-092`, `ADR-105`, `ADR-114`, `ADR-124`, `ADR-125`, `ADR-126`, `ADR-127`, `ADR-128`, `ADR-135`, `ADR-149`, `ADR-154`, `ADR-162`, `ADR-163`, `ADR-164` to `ADR-171`. Proposed (unresolved): `ADR-019` (network lock, P5). Owner decisions needed for this card: `OD-P202-1` to `OD-P202-7` (above). |
| Traceability | Functional: `FR-12`, `FR-17`, `FR-22` (context: `FR-15`, `FR-16`). Non-functional: `NFR-08`, `NFR-09`, `NFR-10`, `NFR-12`, `NFR-13`, `NFR-21`, `NFR-22`, `NFR-27`. Acceptance: `AC-09` (foundation), `AC-10` (no unauthenticated fallback), `AC-28` (parser bounds/fuzz). Abuse cases: `AB-06` (primary), `AB-07` (primary), `AB-10` (primary), `AB-12` (peer-visibility regression), `AB-21` (diagnostics/redaction regression), `AB-04` (parser-bounds regression). Security controls / detection: `SC-01`, `SC-04`, `SC-07`, `SC-08`, `SC-11`, `SC-18`; `DET-02`, `DET-04`, `DET-08`. Open gaps: `PG-10`, `PG-13`, `SG-03`, `SG-10`, `SG-11`. |
| Review roles | Cryptography/protocol reviewer, agent/WireGuard reviewer, controller/storage reviewer, security reviewer (`AB-06`/`AB-07`/`AB-10`/`AB-12`/`AB-21`), NAT-lab operator reviewer. No named assignees. |

## 02 — Problem and intended outcome

### Current repository evidence (checked directly against code)

1. **Disco key exists on disk locally, never leaves the device, and has no crypto helper:**
   - `internal/agent/keys/keys.go` (`Generate`, lines 50–78) generates an X25519 disco keypair with `ecdh.X25519().GenerateKey(rand.Reader)` (rejecting an all-zero public key) and keeps `discoPrivate [32]byte` behind double-pointer indirection `**identityMaterial` with redacted `fmt`/`slog`/`TextMarshaler` methods.
   - `internal/agent/keys/storage_linux.go` (`LoadOrCreate`, lines 31–89) persists `disco.key` (`72` bytes: `ZHKEY\x01\x03\x00` + 32-byte private + 32-byte public) atomically with `0600` mode, `RENAME_NOREPLACE`, and `fsync`.
   - `internal/agent/keys/records_linux.go` (`identityFromRecords`, `validateX25519Record`) validates `roleDisco = 3` and recomputes the public key.
   - `internal/agent/keys/keys.go` exposes `PublicKeys().Disco` and `SignChallenge`, **but no disco DH/seal/open method**.
2. **Disco public key does NOT yet reach the controller from real agents:**
   - `proto/zedhub/control/v1/control.proto` (`EnrollRequest`, line 229) defines `bytes disco_public_key = 4;`.
   - `internal/controlproto/validate.go` (`ValidateEnrollRequestForVersion`) checks only `len == 0 || len == 32` (does not reject all-zero or low-order X25519 keys).
   - `internal/agent/control/auth.go` (`EnrollAuthenticatorConfig`, line 129; `SignChallenge`, lines 224–228) already supports `IncludeDiscoKey bool`.
   - **`internal/agent/control/enroll.go` (`Enroll`, lines 69–73) omits `IncludeDiscoKey: true`**, so real enrollments always send an empty `disco_public_key`.
   - `internal/controller/challenge/handler.go` (`VerifyAndEnroll`, lines 247–252) already extracts a 32-byte `disco_public_key` into `store.EnrollNodeParams.DiscoPubKey`.
3. **Storage accepts and returns `disco_pubkey`, with two gaps:**
   - `internal/controller/store/sqlite/migrations/00001_p1_schema.sql` (`node_public_keys`, line 35) already defines `disco_pubkey BLOB NULL CHECK (disco_pubkey IS NULL OR length(disco_pubkey)=32)`. **No `UNIQUE` constraint exists on `disco_pubkey`.**
   - `internal/controller/store/sqlite/repo_enrollment.go` (`EnrollNode`, lines 163–171) writes `params.DiscoPubKey` when non-nil; `scanNodeRecord` reads `k.disco_pubkey` into `rec.ActiveKey.DiscoPubKey`.
   - `enrollment_retry_bindings` (`00001_p1_schema.sql`, lines 81–94) and `tryEnrollmentRetry` (`repo_enrollment.go`, lines 318–320) do **not** store or compare `disco_pubkey`.
4. **Netmap does NOT carry peer disco public keys yet:**
   - `PeerView` in `proto/zedhub/control/v1/control.proto` (lines 198–206) has fields `1..7` only; no `disco_public_key` field exists.
   - `internal/controller/netmap/hub.go` (`compileSnapshotViewForVersion`) emits `PeerView` without a disco key.
   - `internal/agent/netmap/receiver.go` (`AuthorizedPeer`, lines 81–87) carries `NodePublicKey` only.
5. **MuxBind demultiplexes STUN only:**
   - `internal/agent/wg/device_linux.go` (lines 296–297) already wraps `conn.NewDefaultBind()` in `NewMuxBind(...)`.
   - `internal/agent/wg/mux_bind.go` (`demux`, lines 203–239) intercepts `stun.Classify(pkt)` only; there is no disco hook or queue yet.
6. **Protocol 1.1 is already active on both controller and agent** (`internal/controlproto/limits.go:38-41`, `internal/agent/control/client.go:205-210`, round 72 record `53b783f`).

### Intended outcome once `P2-02` is implemented

1. New enrollments transmit the node's 32-byte X25519 `disco_public_key`, validated against zero/low-order points; nodes enrolled before `P2-02` (`disco_pubkey IS NULL`) register it once via the mechanism chosen in `OD-P202-2`.
2. On protocol `1.1` streams only (`ADR-167`), `PeerView` carries the authorized peer's `disco_public_key` (never for ungranted or cross-network peers, `AB-12`). Protocol `1.0` streams and digests stay byte-identical to Phase 1.
3. Peers exchange encrypted, authenticated, fixed-size `126`-byte (`OD-P202-5` option A) disco `Ping` and `Pong` probes over UDP sharing the WireGuard socket via `MuxBind`, using a header provably disjoint from WireGuard and STUN.
4. Forged, replayed, wrong-peer, wrong-network, wrong-direction, truncated, oversized, and rate-limited probes are dropped silently with zero path updates and zero amplification beyond `1.00x` (`AB-06`, `AB-07`).
5. A confirmed path is strictly an authenticated `Ping`/`Pong` reachability signal passed to `P2-03` and `P2-07`; it never creates a WireGuard peer, widens `AllowedIPs`, or bypasses `inet zedhub_filter` (`AB-10`).
6. Bounded `call-me-maybe` hints follow `OD-P202-3` and never establish reachability or membership by themselves.
7. All diagnostics emit fixed category events without peer IDs, IP addresses, keys, nonces, or transaction IDs (`AB-21`).

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included** | Disco public-key enrollment wiring and P1-node backfill (`OD-P202-2`); zero/low-order X25519 key rejection; protocol `1.1` `PeerView.disco_public_key` distribution and `EnvelopeDigest` update; `ADR-171`-style in-memory revision check (or `OD-P202-4`); disco wire codec with disjoint `"ZHD1"` header and golden vectors; `internal/agent/keys` sealed disco operations; `Ping`, `Pong`, and `call-me-maybe` (`OD-P202-3`); monotonic replay cache, restart/wrong-clock behavior, per-source/global/per-peer rate limits, and `<= 1.00x` amplification; `MuxBind` disco hook/queue; confirmed-path seam for `P2-03`/`P2-07`; sanitized events; fuzz targets; abuse tests; `zhlab-` lab scenario. |
| **Excluded** | STUN discovery and local candidate inventory (`P2-01`); candidate publication, controller candidate exchange, and concurrent hole-punching scheduling (`P2-03`); relay tokens, relay map, and forwarding (`P2-04`, `P2-05`, `P2-06`); path-selection hysteresis and relay-to-direct upgrade (`P2-07`); UPnP-IGD/NAT-PMP/PCP (`P2-08`); roaming trigger orchestration (`P2-09`); `zedhub netcheck` (`P2-10`); online disco-key + node-key rotation RPC (P3, `PG-18`, `OD-P202-6`); birthday-paradox port spraying (permanently excluded); UDP relay forwarding (`PG-50`, `ADR-168`). |
| **Out of baseline scope** | L2 bridging, mobile apps, Kubernetes operators, SaaS dependencies, third-party VPN wire compatibility or copied source code (`docs/PLAN/01-PRODUCT-SCOPE.md`, `ADR-020`, `ADR-022`). |
| **Prerequisites** | `P2-01` (`MuxBind` and STUN framing); protocol `1.1` active (`P2-04` round 72, `ADR-167`, `ADR-171`). |
| **Downstream consumers** | `P2-03` (candidate exchange + concurrent hole punching) and `P2-07` (path selection + relay-to-direct upgrade) consume the probe interfaces in section 12. |

## 04 — Actors, ownership and permissions

| Actor | Scope | Permitted `P2-02` actions | Denied actions and boundary |
|---|---|---|---|
| Authenticated active `zedhubd` (enrolled) | Own node in one network | Register own `disco_public_key` at enrollment or once via `SetDiscoKeyRequest` (`OD-P202-2`); receive `disco_public_key` of authorized peers only on `1.1`; send/receive authenticated `Ping`/`Pong` with authorized peers; send/receive bounded `call-me-maybe` hints to/from authorized peers (`OD-P202-3`). | Never exports `discoPrivate`; never receives `disco_public_key` of ungranted, inactive, or cross-network nodes (`AB-12`, `AB-15`); cannot overwrite an already-set `disco_pubkey` via `SetDiscoKeyRequest`; cannot establish a peer path from `Ping` or a hint alone (`AB-06`). |
| Controller (`zedhub-controller`) | Installation coordination authority | Validate and store `disco_public_key` (public only); distribute to authorized peers on `1.1` streams; forward bounded `call-me-maybe` hints between mutually visible active peers (`OD-P202-3` option A). | Never sees `discoPrivate`; never sends or decrypts UDP disco probes; never emits `disco_public_key` on `1.0` streams; remains fully trusted for membership until Proposed `ADR-019` (network lock, P5). |
| Relay (`zedhub-relay`) | Public VPS (`ADR-021`) | None for `P2-02` (`P2-05` forwards WireGuard ciphertext only). | Never receives disco keys, disco hints, or disco probes in Phase 2 (`ADR-168`). |
| Malicious member node (authorized peer) | Own network grants | May send valid probes to peers it is granted to reach. | Bounded by per-peer rate limits, `1.00x` amplification, single-use `tx_id` correlation, and receiving-agent `inet zedhub_filter` (`AB-06`, `AB-07`). Cannot impersonate another peer's disco key or send probes to ungranted nodes. |
| Unauthenticated internet sender | Member UDP port | None. | Packets fail the key lookup or a rate limit before any DH/AEAD work; zero response bytes sent (`AB-07`). |
| Cloudflare Tunnel edge (`ADR-021`, `ADR-034`) | Control-plane transit | Sees control messages (`EnrollRequest`, `SetDiscoKeyRequest`, `NetmapEnvelope`, controller-relayed `CallMeMaybe`). | Does not see `discoPrivate`, WireGuard plaintext, or direct UDP disco probe payloads. Can alter public disco keys in transit under the accepted `ADR-034` trusted-edge boundary. |

No REST RBAC role (`owner`, `network-admin`, `network-auditor`, `member`) or `/api/v1` route is added in `P2-02`.

## 05 — User flows and state transitions

### 5.1 Disco public-key registration and distribution

| Initiating actor | Prior state | Authorization | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| New agent (`ENROLL`) | Absent | Valid `ENROLL` challenge + pre-auth key (`ADR-032`) | `EnrollRequest` with valid 32-byte `disco_public_key` | `active` with `disco_pubkey` set | `node_public_keys.disco_pubkey` populated; `policy_revision` incremented; `1.1` authorized peers receive `PeerView.disco_public_key`. |
| New agent (`ENROLL`) | Absent | Valid `ENROLL` proof | `EnrollRequest` with all-zero / low-order / bad-length `disco_public_key` | Unchanged (aborted) | Pre-auth key not consumed; `InvalidArgument` returned (`OD-P202-7`). |
| P1-enrolled agent (`1.1`, `OD-P202-2` A) | `active`, `disco_pubkey IS NULL` | Authenticated `1.1` `Connect` stream | `SetDiscoKeyRequest` with valid 32-byte `disco_public_key` | `active` with `disco_pubkey` set | Atomic tx updates row (where `disco_pubkey IS NULL`), writes `audit_events` (`node.disco_key.set`), increments `policy_revision`, inserts `netmap_outbox` row; returns empty `SetDiscoKeyResponse`. |
| Agent (`1.1`, `OD-P202-2` A) | `active`, `disco_pubkey` already set | Authenticated `1.1` `Connect` stream | `SetDiscoKeyRequest` with **identical** key | Unchanged (idempotent no-op) | Returns `SetDiscoKeyResponse`; no audit/revision churn. |
| Agent (`1.1`, `OD-P202-2` A) | `active`, `disco_pubkey` already set | Authenticated `1.1` `Connect` stream | `SetDiscoKeyRequest` with **different** key | Unchanged (refused) | Returns `SetDiscoKeyResponse{accepted: false}` and the stream stays open (no overwrite; rotation waits for P3, `OD-P202-6`). Closing the stream would cost the node its tunnel over a key that only path discovery needs. A key that another node of the network holds is refused the same way. |
| Any agent | `active` | Any | Retry `EnrollRequest` with different `disco_public_key` | Unchanged (refused) | `AlreadyExists` (`store.ErrConflict`), matching `ADR-032` identity-bound retry. |

### 5.2 Probe (`Ping` / `Pong`) lifecycle

| Initiating actor | Prior state | Event | Resulting state | Observable output |
|---|---|---|---|---|
| Local agent (`P2-03`/`P2-07` caller) | `idle` | `SendPing(peerNodeID, dst)` for an authorized peer with non-nil `disco_public_key` | `pending` | Fresh `96`-bit `tx_id`, `probe_seq++`, `24`-byte random nonce; `126`-byte `Ping` sent over `MuxBind`; expiry timer set (`probeTimeout`, `initial value` `2 s`). |
| Peer agent | `listening` | Valid `Ping` (passes rate limit, header, authorized-peer lookup, AEAD, replay check) | `listening` | `tx_id` recorded in `30 s` monotonic replay cache; **no peer path updated**; `126`-byte `Pong` echoing `tx_id`, `sender_boot_epoch`, `probe_seq`, and `observed_src` sent if peer/source reply budget allows. |
| Peer agent | `listening` | Invalid, unknown-sender, undecryptable, replayed, wrong-context, or rate-limited `Ping` | Unchanged | Silent drop (`0` bytes sent); bounded counter incremented. |
| Local agent | `pending` | Valid `Pong` matching live `(peerNodeID, dst, tx_id, sender_boot_epoch, probe_seq)` | `confirmed` | Pending entry consumed (single-use); RTT computed on monotonic clock; `PathConfirmation` delivered to `P2-03`/`P2-07` callback. |
| Local agent | `pending` | `Pong` with wrong `tx_id`, wrong `peerNodeID`, wrong `src` (if strict — see 12.4), wrong `boot_epoch`, wrong `probe_seq`, or unsolicited `Pong` | Unchanged | Silent drop; bounded counter incremented. |
| Local agent | `pending` | Monotonic timeout expires or `peer` removed/revoked from netmap | `expired` / `canceled` | Pending entry purged; no confirmation emitted. |

### 5.3 `Call-me-maybe` hint flow (`OD-P202-3` option A)

1. Authenticated `1.1` agent A sends `CallMeMaybeRequest{target_node_id}` on its `Connect` stream (no arbitrary IP/port list in `P2-02`; candidate exchange belongs to `P2-03`).
2. Controller verifies A and target B are both `active`, in the same `network_id`, and share an authorized grant (`AB-12`, `AB-15`), and applies A's hint rate limit (`initial value`: `1` per `5 s` per `(sender, target)`, burst `2`; `10/min` total per sender).
3. If authorized and B has an active `1.1` stream, controller forwards `CallMeMaybeHint{source_node_id: A}` through B's bounded side slot (never the netmap subscriber queue, mirroring `P2-04` section 9.4). If B is absent, on `1.0`, or not granted, controller returns the same empty response without disclosing B's state (`AB-12`).
4. Agent B verifies A is in its installed `AuthorizedPeers`, checks B's per-peer hint cooldown, and notifies `P2-03`/`P2-07` to refresh probing toward A. It **never** changes a peer path from the hint alone (`AB-06`).

## 06 — Functional requirements

| Requirement | `P2-02` obligation | Observable result | Planned test |
|---|---|---|---|
| [`FR-12`](../../docs/PLAN/02-REQUIREMENTS.md) | Keep `discoPrivate` strictly on its generating device; transmit and store only 32-byte public keys for authorized peers. | No raw private key leaves `internal/agent/keys`; controller DB/netmaps hold public keys only; unauthorized peers never see `disco_public_key`. | `TestDiscoKeys_PrivateNeverLeavesPackage`, `TestAB12_DiscoKey_OnlyAuthorizedPeers` |
| [`FR-17`](../../docs/PLAN/02-REQUIREMENTS.md) | Authenticate and encrypt `ping`/`pong` probes with per-node X25519 disco keys, bound to network, both node IDs, direction, message type, and transaction ID; reject replays and malformed inputs. | Valid round-trip yields `PathConfirmation`; forged, replayed, wrong-peer, wrong-network, wrong-direction, truncated, and oversized probes are dropped silently. | `TestAB06_Disco_*`, `TestAB07_Disco_*`, `FuzzDisco*` |
| [`FR-22`](../../docs/PLAN/02-REQUIREMENTS.md) | Probe failure, missing disco key, `1.0` peer, or undecryptable packets never trigger unauthenticated probing, plaintext fallback, or WireGuard/ACL bypass. | Unreachable/invalid disco leaves peer path unchanged and `AllowedIPs`/`inet zedhub_filter` intact. | `TestAB10_Disco_NoUnauthenticatedOrPlaintextFallback` |

No existing functional requirement is weakened.

## 07 — Quality targets and measurement

Scale context (`Q-02`, `ADR-126`): `5` networks, `50` nodes/network (`250` total, up to `49` peers/node), `20` concurrent relayed sessions (`target` / `initial target`). Related `ADR-126` `target` values (unmeasured): direct path setup p95 `<= 10 s`, netmap fan-out `<= 5 s`, controller resident memory `<= 256 MiB`.

All numeric parameters below are **`initial value`** (`SG-03`, `PG-13`, `SC-P202-8`) until measured in `P2-11`. None is a measured performance result.

| Parameter | Value | Label | Source |
|---|---|---|---|
| Disco wire datagram size (`Ping` and `Pong`) | `126` B (`107` B without `observed_src`) | Exact layout | `SC-P202-3`, `OD-P202-5` |
| Max accepted disco UDP datagram size | `126` B (exact match required) | `initial value` | `SG-03` |
| Amplification ratio (`Pong` / `Ping`) | `1.00x` (valid); `0` B (invalid/unauth/rate-limited) | Exact layout | `AB-07` |
| Replay cache window (receiver monotonic) | `30 s` | `initial value` | `ADR-135` |
| Replay cache capacity | `320` entries per peer (`10 pkt/s` for `30 s` plus burst `20`), at most `49` peers = `15680` entries (`~1 MiB` `estimate`). One peer cannot fill another peer's share. | `initial value` | `SG-03` |
| Outstanding outbound probes (global / per peer) | `32` global / `4` per peer (matches `ADR-127` `4` concurrent probes) | `initial value` | `ADR-127`, `SG-03` |
| Probe confirmation timeout (single `Ping`) | `2 s` | `initial value` | `SG-03` |
| Probe backoff range (used by `P2-03`/`P2-07`) | `250 ms` to `4 s` | `initial value` | `ADR-127` |
| Keepalive probe interval (used by `P2-07`) | `25 s` | `initial value` | `ADR-127` |
| Unauthenticated / pre-crypto rate limit per source | `20 pkt/s`, burst `40` (IPv4 `/32`, IPv6 `/64`) | `initial value` | `SG-03`, `SC-P202-9` |
| Unauthenticated / pre-crypto global rate limit | `500 pkt/s`, burst `1000` | `initial value` | `SG-03` |
| Pre-crypto source rate-limit table capacity | `4096` entries (evict least-recently-seen) | `initial value` | `SC-P202-9`, `Q-P201-5` |
| Authenticated `Ping` rate limit per peer | `10 pkt/s`, burst `20` | `initial value` | `SG-03` |
| `Pong` reply rate limit per peer | `10 pkt/s`, burst `20` | `initial value` | `SG-03` |
| Agent `MuxBind` disco receive queue | `16` datagrams (never blocks WireGuard receive loop) | `initial value` | `SC-P202-7`, `P2-01` |
| Disco processing workers per agent | `2` (bounded; no goroutine per packet) | `initial value` | `SG-03` |
| `SetDiscoKeyRequest` rate limit per stream | `1` open, `4` per `60 s` | `initial value` | `SG-03` |
| `CallMeMaybeRequest` rate limit (controller) | `1` per `5 s` per `(sender, target)` (burst `2`); `10` per `60 s` per sender | `initial value` | `SG-03`, `OD-P202-3` |
| `CallMeMaybeHint` cooldown (receiving agent) | `1` per `5 s` per peer | `initial value` | `SG-03` |
| Fuzz target duration | Corpus replay + `60 s` per target | `initial value` | `ADR-082` |

## 08 — Architecture and trust boundaries

```text
+-------------------------------------------------------------------------+
| zedhub-controller (Linux)                                               |
|  SQLite: node_public_keys.disco_pubkey (public X25519 ONLY, 32 B)       |
|  Netmap compiler: emits PeerView.disco_public_key on 1.1 ONLY (AB-12)   |
|  Optional (OD-P202-2/3): SetDiscoKeyRequest & CallMeMaybe relay (1.1)   |
+------------------------------------+------------------------------------+
                                     | ControlService.Connect (TLS 1.3, 1.1)
                                     | Public disco keys only; no private keys
                  +------------------+------------------+
                  v                                     v
+----------------------------------+  +----------------------------------+
| zedhubd (Peer A, Linux)          |  | zedhubd (Peer B, Linux)          |
|  keys.Identity (discoPrivate)    |  |  keys.Identity (discoPrivate)    |
|    - never leaves pkg keys       |  |    - never leaves pkg keys       |
|  netmap.Receiver                 |  |  netmap.Receiver                 |
|    - AuthorizedPeer.DiscoPubKey  |  |    - AuthorizedPeer.DiscoPubKey  |
|  agent/disco (Ping/Pong/CMM)     |  |  agent/disco (Ping/Pong/CMM)     |
|    - X25519+HKDF+XChaCha20-P1305 |  |    - X25519+HKDF+XChaCha20-P1305 |
|    - 30s replay cache, rate caps |  |    - 30s replay cache, rate caps |
|  wg.MuxBind (shared UDP socket)  |  |  wg.MuxBind (shared UDP socket)  |
+-----------------+----------------+  +-----------------+----------------+
                  |     UDP "ZHD1" 126 B encrypted      |
                  +------------------------------------>+
                  |  WireGuard ciphertext (separate)    |
                  +====================================>+
```

Trust boundaries:
- **Private-key isolation:** `discoPrivate` never leaves `internal/agent/keys` on its generating host (`FR-12`, `SC-04`).
- **Discovery vs. authorization:** Disco authenticates peer reachability on a candidate UDP tuple using `disco_public_key`. It **never** replaces WireGuard encryption (`Noise_IKpsk2` under `node_public_key`), `AllowedIPs` source binding, or `inet zedhub_filter` (`Hard rules 2–5`).
- **Controller membership trust:** The controller remains fully trusted to distribute `disco_public_key` until optional Phase 5 network lock (Proposed `ADR-019`, `AB-24`).
- **On-path metadata (`AB-09` context):** An underlay observer sees UDP source/destination IP:port, timing, fixed `126`-byte size, `"ZHD1"` header, and `sender_disco_pubkey` (32 B). It cannot read `msg_type`, `tx_id`, `sender_boot_epoch`, `probe_seq`, or `observed_src`, and cannot forge or modify packets.

## 09 — Control protocol contract

### 9.1 Protocol 1.0 compatibility (`ADR-167`)

- On a `1.0` stream, **no** `P2-02` field or message is sent or accepted. `prescan.go` marks every new field `minMinor: 1`, so a `1.0` stream rejects them as unknown fields exactly as Phase 1 does.
- `AuthorizationDigest` remains identical on `1.0` and `1.1` streams (`OD-P202-4` option A, matching `ADR-171`).
- `EnvelopeDigest` keeps domain `zedhub.netmap.v1/envelope-digest/v1` and Phase 1 bytes whenever neither `RelayMap` nor any `PeerView.disco_public_key` is present. On `1.1` when any `PeerView.disco_public_key` is present (or `RelayMap` is present), `EnvelopeDigest` uses a canonical versioned domain (see 9.4) so Phase 1 golden vectors never change.
- All changes are strictly additive inside `zedhub.control.v1`; `buf lint` and `buf breaking` must pass (`ADR-086`, Hard rule 16).

### 9.2 Additive `zedhub.control.v1` protobuf additions (proposed field numbers)

```protobuf
// Addition to PeerView (protocol 1.1 only, ADR-167):
// 0 bytes (absent) when the peer has not registered a disco key yet;
// otherwise exactly 32 bytes (validated non-zero, non-low-order X25519).
// bytes disco_public_key = 8;

// Optional addition under OD-P202-2 option A (protocol 1.1 only):
message SetDiscoKeyRequest {
  bytes disco_public_key = 1; // exactly 32 bytes, validated X25519 public key
}
message SetDiscoKeyResponse {
  bool accepted = 1; // false: another key is stored, or another node holds this key
}

// Optional addition under OD-P202-3 option A (protocol 1.1 only):
message CallMeMaybeRequest {
  string target_node_id = 1; // 36-byte canonical lowercase UUID (ADR-062)
}
message CallMeMaybeResponse {}
message CallMeMaybeHint {
  string source_node_id = 1; // 36-byte canonical lowercase UUID (ADR-062)
}

// AgentMessage oneof additions (next free numbers after relay_token_request = 6):
// SetDiscoKeyRequest set_disco_key = 7;          // OD-P202-2 option A
// CallMeMaybeRequest call_me_maybe_request = 8;  // OD-P202-3 option A

// ControllerMessage oneof additions (next free numbers after relay_token_response = 7):
// SetDiscoKeyResponse set_disco_key_response = 8; // OD-P202-2 option A
// CallMeMaybeResponse call_me_maybe_response = 9; // OD-P202-3 option A
// CallMeMaybeHint call_me_maybe_hint = 10;        // OD-P202-3 option A
```

**Ordering rules (`ADR-067`):** Pre-proof ordering is unchanged. Only on an authenticated, subscribed `1.1` stream are `set_disco_key` and `call_me_maybe_request` accepted (alongside `relay_token_request`). Neither uses the netmap subscriber queue; each has its own single-slot bounded reply/hint path (mirroring `P2-04` section 9.4).

### 9.3 Should `disco_public_key` be in `AuthorizationDigest`? (`ADR-171` analysis)

`ADR-171` excluded the relay map from `AuthorizationDigest` because a relay map grants no peer access, holds no peer key, and adding it on `1.1` alone broke `1.0 <-> 1.1` transitions at unchanged `policy_revision` (`PG-51`).

What does a **wrong** `disco_public_key` allow compared to a wrong `relay_map`?
- **Cannot do:** decrypt WireGuard traffic, forge WireGuard packets, spoof overlay source IPs, widen `AllowedIPs`, or bypass `inet zedhub_filter` (those all use `node_public_key` and policy).
- **Can do:** authenticate forged disco `Ping`/`Pong` messages as that peer (`AB-06`), allowing an attacker with the matching private key to hijack the selected underlay UDP endpoint for that peer (causing blackholing, DoS, or traffic-analysis redirection) and to steer outbound disco probes toward an attacker-chosen address (`AB-07` context).

Therefore `disco_public_key` **is security-relevant peer identity** — stronger than `relay_map` — **yet** placing it inside `AuthorizationDigest` unconditionally on `1.1` reproduces the exact `PG-51` outage on any `1.0 <-> 1.1` agent or controller version change at constant `policy_revision`. `OD-P202-4` recommends **Option A**:
1. Keep `AuthorizationDigest` bytes unchanged (`ADR-171` pattern).
2. Inside `internal/agent/netmap.Receiver`, keep an in-memory map `discoKeys[nodeID] = [32]byte` paired with `discoRevision[nodeID]` and `discoEpoch`. Within one `history_epoch`, any change of a peer's `disco_public_key` (including `nil -> key` or `key1 -> key2` or `key -> nil`) without a strictly higher `policy_revision` triggers `OnIntegrityError(ErrPolicyRevisionConflict)` and closes the stream. A `1.0` snapshot in between does not erase this check; a restart resets it.
3. On the controller, `hub.go` refuses to emit a changed `PeerView.disco_public_key` without a `policy_revision` increment (matching `checkRelayMapSuccessor`).

### 9.4 `EnvelopeDigest` compatibility

- When `hasRelayMap == false && hasAnyDiscoKey == false`: exact `zedhub.netmap.v1/envelope-digest/v1` (P1 golden vectors unchanged).
- When `hasRelayMap == true && hasAnyDiscoKey == false`: exact `zedhub.netmap.v1/envelope-digest/v2` (`P2-04` golden vectors unchanged).
- When `hasAnyDiscoKey == true`: use `zedhub.netmap.v1/envelope-digest/v3`, appending `u32be(len(disco_public_key)) || disco_public_key` (`0` or `32` bytes) for each peer in canonical `node_id` order (and `RelayMap` if present, with a `1`-byte presence flag `0`/`1`). Pin new golden vectors in `internal/netmapdigest/digest_test.go`.

### 9.5 Mixed-version compatibility matrix

| Agent | Controller | Expected result |
|---|---|---|
| P1 (`1.0`) | P2-02 (`1.0..1.1`) | Selects `1.0`; no `disco_public_key`, no `SetDiscoKey`, no `CallMeMaybe`; unchanged P1 digests. |
| P2-02 (`1.0..1.1`) | P1 (`1.0`) | Selects `1.0`; pure P1 behavior; no disco probing or `SetDiscoKey`. |
| P2-02 (`1.0..1.1`) | P2-02 (`1.0..1.1`) | Selects `1.1`; full `disco_public_key` distribution and authenticated probing. |
| P2-02 Peer A (`1.1`) | P2-02 Peer B (`1.0`, no disco key) | Peer A sees `PeerView.disco_public_key == nil` for B; sends zero disco probes to B; uses P1/relay path only (`AB-10`). |

An agent or controller built between round 72 (`53b783f`) and `P2-02` also selects `1.1`, but refuses `PeerView.disco_public_key` as an unknown field (ADR-167). No release contains such a build. All Phase 2 development builds must therefore be updated together; the matrix above holds for released versions only. This must be true before the first release that offers `1.1`.

## 10 — Data plane and WireGuard

### 10.1 Demultiplexing header disjoint from WireGuard and STUN in `MuxBind`

Every packet entering `MuxBind.demux` (`internal/agent/wg/mux_bind.go`) is classified in constant time with zero heap allocation for non-matching traffic:

| Protocol | Length | First bytes | Disjointness proof |
|---|---|---|---|
| **WireGuard** (`Noise_IKpsk2`) | `>= 32` B | `b[0] in {0x01,0x02,0x03,0x04}` and **`b[1..3] == 0x00 0x00 0x00`** | Disco has `b[0] = 0x5a`, `b[1] = 0x48`, `b[2] = 0x44`, `b[3] = 0x31`. Disjoint on **all 4 bytes**. |
| **RFC 8489 STUN** (`internal/stun/stun.go:79-90`) | `20..128` B | Top 2 bits of `b[0]` are **`00`** (`0x00..0x3f`) and `b[4..7] == 0x21 0x12 0xa4 0x42` | Disco has `b[0] = 0x5a` (`0b01011010`, top 2 bits **`01`**). Disjoint on **byte 0** and magic cookie. |
| **DTLS / TLS** | variable | `b[0] in 0x14..0x3f` (`20..63`) | Disco `b[0] = 0x5a` (`90`). Disjoint. |
| **RTP / RTCP** | variable | Top 2 bits `10` (`0x80..0xbf`) | Disco top 2 bits `01`. Disjoint. |
| **Zedhub Disco v1** | **exactly `126` B** (`107` B if `OD-P202-5` B) | **`5a 48 44 31`** (`"ZHD1"`), `b[4] == 0x01`, `b[5] == 0x00` | Intercepted by `MuxBind` disco hook **only** when `len == DiscoWireBytes && b[0:4] == "ZHD1"`. |

**Critical `MuxBind` rule for malformed `"ZHD1"` packets:** Any packet with `len >= 4 && b[0:4] == "ZHD1"` (even truncated, oversized, bad version, or non-zero flags) is zeroed out of WireGuard's batch (`sizes[i] = 0`) so it never wastes WireGuard parsing, and only exact-length `v1` packets (`b[4] == 0x01 && b[5] == 0x00 && len == 126`) are copied into the bounded `16`-slot `discoCh`. Full `discoCh` drops the newest packet and increments a bounded counter without blocking WireGuard (`SC-P202-7`).

### 10.2 What a confirmed path means — and WireGuard authorization is unchanged

A confirmed disco path is strictly the tuple `(peerNodeID, localPort, remoteAddrPort, confirmedAtMono, rtt)` proving that a peer holding the authorized `disco_public_key` for `peerNodeID` decrypted a fresh `Ping` and returned a valid `Pong` carrying the exact `tx_id`, `sender_boot_epoch`, and `probe_seq` over `remoteAddrPort`.

It **does not**:
- Add, remove, or modify any WireGuard peer key.
- Widen `AllowedIPs` (always exact `/32` and `/128` assigned addresses in P1/P2, plus approved routes in P4, Hard rule 6).
- Bypass or relax `inet zedhub_filter` (`live4`/`live6`, `grant_in*`, `grant_out*`, `ADR-055`, `ADR-056`).
- Guarantee future reachability after NAT mapping expiry or roaming.
- Replace WireGuard's `Noise_IKpsk2` handshake or transport encryption (`Hard rule 2`, `Hard rule 3`).

Note: `P2-02` itself **does not call `wgctrl` to update a peer's WireGuard endpoint**. Switching endpoints belongs to `P2-07` (`ADR-169`, `ADR-170`).

## 11 — Agent and local host integration

- **Key custody (`internal/agent/keys`):** `disco.key` already exists on Linux (`ADR-038`, `ADR-073`). Add disco crypto operations on `*keys.Identity` (e.g., `SealDisco` / `OpenDisco` or `DeriveDiscoKey` returning an opaque redacted handle — preferred: `SealDisco` / `OpenDisco` so even the derived symmetric key stays inside `keys` or `internal/disco` with `Zero()` support). `keys.Identity` keeps `**identityMaterial` redaction (`AB-21`).
- **Lifecycle ownership:** `agent/disco` goroutines (at most `2` workers plus optional timer owner) start only after `MuxBind` opens and stop/join before `MuxBind.Close()` within the `ADR-145` two-budget shutdown (`10 s` + `10 s`, `initial value`).
- **No persistence:** Replay cache, rate-limit tables, `sender_boot_epoch`, outstanding probe map, and path confirmations live **in memory only**. Nothing is written to `stateDir` or `install.state`.
- **Local socket / CLI:** No new local socket command or privilege change (`ADR-044`, `ADR-059`). `zedhub netcheck` and path reporting belong to `P2-10`.
- **Platforms:** Linux userspace `wireguard-go` only in Phase 2 (`ADR-118`); Windows/macOS key storage remains unsupported until P4 (`SG-10`, `internal/agent/keys/storage_windows.go`, `storage_other.go`).

## 12 — NAT traversal, roaming and path selection

### 12.1 Wire format and byte layout (`OD-P202-1` option A, `OD-P202-5` option A)

All multi-byte integers are big-endian. No padding beyond explicit fields, no trailing bytes.

**UDP Wire Envelope (`126` bytes exact):**

| Offset | Field | Bytes | Rule |
|---:|---|---:|---|
| `0` | `magic` | `4` | Exact ASCII `"ZHD1"` (`0x5a 0x48 0x44 0x31`) |
| `4` | `version` | `1` | Exact `0x01`; reject any other value |
| `5` | `flags` | `1` | Exact `0x00`; reject any non-zero value |
| `6` | `sender_disco_pubkey` | `32` | Untrusted lookup hint; must match an authorized peer in installed netmap (`AB-06`, `AB-12`); reject zero / low-order keys |
| `38` | `nonce` | `24` | `192`-bit CSPRNG nonce (`crypto/rand`) for XChaCha20-Poly1305 |
| `62` | `ciphertext` | `48` | Encrypted `DiscoPlaintext` (`48` B) |
| `110` | `tag` | `16` | Poly1305 authentication tag over `ciphertext` and `AAD` |

**Total: `4 + 1 + 1 + 32 + 24 + 48 + 16 = 126` bytes.** (If `OD-P202-5` chooses option B, `plaintext` is `29` B and total is `107` B.)

**Decrypted `Ping` Plaintext (`48` bytes):**

| Offset | Field | Bytes | Rule |
|---:|---|---:|---|
| `0` | `msg_type` | `1` | `0x01` (`PING`) |
| `1` | `tx_id` | `12` | `96`-bit CSPRNG transaction ID (`crypto/rand`), unique per probe |
| `13` | `sender_boot_epoch` | `8` | `64`-bit CSPRNG epoch generated once at sender daemon start |
| `21` | `probe_seq` | `8` | `u64be` strictly increasing counter per peer within sender boot (`>= 1`) |
| `29` | `reserved_pad` | `19` | Must be all `0x00`; reject non-zero |

**Decrypted `Pong` Plaintext (`48` bytes):**

| Offset | Field | Bytes | Rule |
|---:|---|---:|---|
| `0` | `msg_type` | `1` | `0x02` (`PONG`) |
| `1` | `tx_id` | `12` | Echoed verbatim from the valid `Ping` |
| `13` | `sender_boot_epoch` | `8` | Echoed verbatim from the valid `Ping` |
| `21` | `probe_seq` | `8` | Echoed verbatim from the valid `Ping` |
| `29` | `observed_family` | `1` | `0x04` (IPv4) or `0x06` (IPv6); `0x00` if omitted; reject any other value |
| `30` | `observed_addr` | `16` | IPv4 in `30..34` with `34..46` all `0x00`, or IPv6 in `30..46` (unmapped, no zone, not unspecified/multicast) |
| `46` | `observed_port` | `2` | `u16be`, `1..65535` (or `0` only if `observed_family == 0x00`) |

### 12.2 Cryptographic construction, key separation, and context binding (`OD-P202-1` A)

- **Key agreement:** `shared = ecdh.X25519().ECDH(localDiscoPriv, peerDiscoPub)`. `crypto/ecdh` rejects non-32-byte inputs and all-zero low-order shared secrets.
- **Explicit public-key validation:** Reject the all-zero 32-byte key and RFC 7748 low-order curve points on decode/enrollment/netmap receipt (`OD-P202-7`).
- **Directional key derivation (HKDF-SHA256, Go stdlib `crypto/hkdf` in Go 1.27.5):**
  - `salt = "zedhub.disco.v1/key-salt/v1"` (`27` B ASCII).
  - `info` (`204` B exact):
    - `"zedhub.disco.v1/dir-key/v1"` (`26` B ASCII)
    - `u16be(36) || network_id` (`38` B canonical lowercase UUID, `ADR-062`)
    - `u16be(36) || sender_node_id` (`38` B)
    - `u16be(36) || receiver_node_id` (`38` B)
    - `sender_disco_pubkey` (`32` B)
    - `receiver_disco_pubkey` (`32` B)
  - Output: `32`-byte directional key `K_{sender -> receiver}`. Because `(sender_node_id, sender_disco_pubkey)` precedes `(receiver_node_id, receiver_disco_pubkey)`, **`K_{A->B} != K_{B->A}`** unconditionally; reflection fails authentication.
  - Domain prefix `zedhub.disco.v1/...` cannot collide with `zedhub.control.v1/*`, `zedhub.netmap.v1/*`, or `zedhub.relay.v1/*`.
- **AEAD:** `golang.org/x/crypto/chacha20poly1305.NewX(K_{sender -> receiver})` (XChaCha20-Poly1305).
- **Nonce handling:** Fresh `24`-byte CSPRNG nonce (`crypto/rand`) per transmitted message. With 192-bit random nonces, collision probability across billions of probes and restarts without persisted nonce state is negligible. Never reuse a nonce buffer or derive a nonce from a wall clock.
- **AAD (`178` bytes exact, reconstructed independently by sender and receiver):**
  - `0..38`: wire header (`magic || version || flags || sender_disco_pubkey`)
  - `38..74`: `network_id` (`36` B canonical UUID)
  - `74..110`: `sender_node_id` (`36` B canonical UUID)
  - `110..146`: `receiver_node_id` (`36` B canonical UUID)
  - `146..178`: `receiver_disco_pubkey` (`32` B raw public key)
- **Message-type binding:** `msg_type` is byte `0` of the AEAD-authenticated plaintext, so tampering or substituting `Ping` for `Pong` fails authentication.

### 12.3 Golden payload vectors (synthetic public inputs; no fabricated ciphertext/tag)

Synthetic test inputs (public, zero secrets):
- `network_id = "11111111-1111-4111-8111-111111111111"`
- `sender_node_id = "22222222-2222-4222-8222-222222222222"`, `sender_disco_pubkey = 32 * 0x01`
- `receiver_node_id = "33333333-3333-4333-8333-333333333333"`, `receiver_disco_pubkey = 32 * 0x02`
- `nonce = 101112131415161718191a1b1c1d1e1f2021222324252627` (`24` B)

| Vector | Offset | Len | Hex |
|---|---:|---:|---|
| Wire header (`magic`, `ver`, `flags`, `sender_disco_pubkey`) | `0` | `38` | `5a484431` `01` `00` `0101...01` (`32` B) |
| Nonce | `38` | `24` | `101112131415161718191a1b1c1d1e1f2021222324252627` |
| `Ping` plaintext (`PING`, `tx_id`, `boot_epoch`, `seq=1`, `pad`) | `0` | `48` | `01` `a0a1a2a3a4a5a6a7a8a9aaab` `b0b1b2b3b4b5b6b7` `0000000000000001` `00`*19 |
| `Pong` plaintext (`198.51.100.42:41000`) | `0` | `48` | `02` `a0a1a2a3a4a5a6a7a8a9aaab` `b0b1b2b3b4b5b6b7` `0000000000000001` `04` `c633642a` `00`*12 `a028` |

Real AEAD `ciphertext` (`48` B) and `tag` (`16` B) are **not** fabricated here; `internal/disco/disco_test.go` pins them from fixed synthetic X25519 seeds.

### 12.4 Processing order (cheap checks before expensive crypto), freshness, and replay

Receiver executes these checks **in exact order** before any X25519/HKDF/AEAD operation (`AB-07`):
1. Exact byte length (`== 126`), `magic == "ZHD1"`, `version == 0x01`, `flags == 0x00` (inside `MuxBind` / decode).
2. Reject invalid source `AddrPort` (port `0`, unspecified, multicast, broadcast, zone ID, unmap v4-in-v6).
3. O(1) lookup of `sender_disco_pubkey` in the installed `AuthorizedPeers` map (skip any peer with nil/revoked key or expired lease). Unknown key: drop silently before DH/AEAD. The lookup comes before the limits, so packets with unknown keys cannot use up the global budget.
4. Per-source rate limit (`20 pkt/s`, burst `40`; `/32` v4, `/64` v6) and global rate limit (`500 pkt/s`, burst `1000`). On exhaustion: drop silently (`0` B). Residual risk: a sender that has seen a peer's public disco key on the path and spoofs source addresses can still use up the global budget. Probing then fails for that time; WireGuard traffic on existing paths does not depend on it.
5. Fetch cached directional key pair `(K_{peer->self}, K_{self->peer})` (derived once per `(peer, disco_pub)` change, cleared on peer removal/key change — avoids repeating X25519 DH per packet!).
6. Decrypt and authenticate with `K_{peer->self}` and reconstructed `AAD` (`178` B). Failure: drop silently (`0` B); do **not** update replay cache or rate-limit peer-auth bucket.
7. Validate plaintext `msg_type` (`0x01` or `0x02`), reserved/padding zeros, and `observed_*` validity.
8. **If `PING` (`0x01`):**
   - Check per-peer authenticated `Ping` rate limit (`10 pkt/s`, burst `20`).
   - Check monotonic `30 s` replay cache keyed by `(sender_node_id, sender_disco_pubkey, tx_id)`. Duplicate inside `30 s`: drop silently. If this peer's share is full (`320` entries, `initial value`): drop silently (never evict unexpired entries). The shares are per peer, so one authorized peer cannot block the others.
   - Insert into replay cache (only after AEAD + peer check pass!).
   - Check per-peer `Pong` reply budget (`10 pkt/s`, burst `20`); if allowed, send `126`-byte `Pong` echoing `tx_id`, `sender_boot_epoch`, `probe_seq`, and `observed_src` (source of received UDP packet). **Never update any peer path.**
9. **If `PONG` (`0x02`):**
   - Atomically look up and consume a live, unexpired outbound probe matching `(peerNodeID, remoteAddrPort, tx_id, sender_boot_epoch, probe_seq)`. Note: requiring exact `remoteAddrPort` ensures a reply from a different spoofed tuple cannot falsely confirm a candidate (`AB-06`).
   - Missing/expired/mismatched: drop silently.
   - Match: emit `PathConfirmation` with monotonic RTT and optional `observed_src` hint.

**After restart and with wrong clocks:**
- Receiver replay cache is volatile; after a restart, an attacker replaying a `< 30 s` captured `Ping` **cannot hijack a path** (`SC-P202-6`) and gets at most a rate-limited `1.00x` `Pong`.
- An attacker replaying a `Pong` after a restart **always fails** because the sender's outbound `pending` table is empty and `sender_boot_epoch` changed.
- Wall-clock skew or jumps (forward or backward) have **zero effect** on `Ping` replay TTL, `Pong` timeout, or RTT measurement because all use monotonic time.

### 12.5 Contracts provided to `P2-03` and `P2-07`

`P2-02` exposes narrow Go interfaces (package `internal/agent/disco`) with zero dependency on controller candidate storage or `wgctrl`:

```go
// PathConfirmation reports one authenticated Ping/Pong round trip (never WG auth).
type PathConfirmation struct {
	PeerNodeID   string
	Remote       netip.AddrPort
	LocalPort    uint16
	RTT          time.Duration
	ObservedSelf netip.AddrPort // untrusted hint from Pong; may be invalid if omitted
	ConfirmedAt  time.Time      // monotonic timestamp
}

// Prober is consumed by P2-03 (hole punching) and P2-07 (path selection/upgrade).
type Prober interface {
	SendPing(ctx context.Context, peerNodeID string, dst netip.AddrPort) error
	CancelPeer(peerNodeID string)
	Confirmations() <-chan PathConfirmation // bounded queue (initial value 32), coalesced/drop-newest
	RequestCallMeMaybe(ctx context.Context, peerNodeID string) error // OD-P202-3 A
	Hints() <-chan CallMeMaybeHint // bounded queue (initial value 16)
}
```

- **What `P2-03` needs from `P2-02`:** `AuthorizedPeer.DiscoPublicKey`, `SendPing(peer, candidatePairDst)`, `Confirmations()` to promote tested candidate pairs to confirmed pairs, and `RequestCallMeMaybe` / `Hints()` to wake peers when probing begins (plus `OD-P202-2` so peers actually have disco keys).
- **What `P2-07` needs from `P2-02`:** `Confirmations()` with monotonic `RTT` and `ConfirmedAt` (to implement the `5 s` relay-to-direct rule of `ADR-170` and `20%` for `5 s` direct-to-direct hysteresis of `ADR-127`), `CancelPeer` on peer removal/key change, and the guarantee that confirmed paths never mutate `AllowedIPs` or `inet zedhub_filter`.

## 13 — Relay behavior and resource limits

This section does not apply to `P2-02` because `zedhub-relay` is unchanged; Phase 2 relays forward WireGuard ciphertext over TCP/TLS only (`ADR-168`) and carry neither disco keys nor disco probes.

## 14 — Keys, enrollment and lifecycle

- **Three distinct keys (`ADR-006`, `ADR-038`):** Ed25519 machine key, Curve25519 WireGuard node key, and Curve25519 disco key. Never substitute one for another.
- **Generation and storage:** Already implemented on Linux in `internal/agent/keys/keys.go`, `storage_linux.go`, and `records_linux.go` (`disco.key`, `0600`, `ZHKEY\x01\x03\x00`). Private keys never leave the generating host.
- **Enrollment:** Set `IncludeDiscoKey: true` in `internal/agent/control/enroll.go`; validate non-zero/non-low-order X25519 (`OD-P202-7`). On ADR-032 retry, compare `params.DiscoPubKey` against the existing node's `node_public_keys.disco_pubkey` and return `store.ErrConflict` on mismatch.
- **Pre-`P2-02` nodes (`disco_pubkey IS NULL`):** Handled by `OD-P202-2` (`SetDiscoKeyRequest` once on `1.1`, refusing overwrite).
- **Rotation and expiry (`OD-P202-6`):** Online rotation waits for P3 (`PG-18`, `SG-10`), rotating `disco_pubkey` together with `node_pubkey` on a new `node_public_keys` row (`superseded_at` set on old row). Node-key expiry (`180 days`, `initial value`) ends peer visibility and therefore removes the peer's disco key and derived symmetric keys immediately. `zedhubd --reset-identity` (`ADR-162`) already deletes `disco.key` with `machine.key` and `node.key`.
- **Revocation / disable / remove:** When a peer leaves `AuthorizedPeers` (or lease expires), `agent/disco` immediately evicts its disco public key, zeroes cached derived keys (`clear`), cancels pending probes, and ignores further packets from it.

## 15 — Identity, admin authorization and network ACL

- **Peer visibility (`AB-12`):** `PeerView.disco_public_key` is populated under the exact same minimal reciprocal visibility rule as `node_public_key` (`ADR-029`, `hub.go` `compileSnapshotViewForVersion`). Ungranted, disabled, expired, removed, and cross-network peers are never included.
- **Controller point-of-use checks:** `SetDiscoKeyRequest` uses the authenticated stream's `(network_id, node_id)` only (never a caller-supplied node ID). `CallMeMaybeRequest` verifies active status, same `network_id`, and an existing grant in SQLite at use time; denied and unknown targets return the same empty response (`AB-12`, `AB-15`).
- **Receiving-agent ACL:** Unchanged (`Hard rule 5`). Disco operates on the underlay UDP socket and never grants permission inside `inet zedhub_filter`.

## 16 — Data model, transactions and migration

- **Existing schema:** `node_public_keys.disco_pubkey BLOB NULL CHECK (disco_pubkey IS NULL OR length(disco_pubkey)=32)` already exists in `00001_p1_schema.sql` (line 35). `EnrollNode` (`repo_enrollment.go:163-171`) already persists it; `scanNodeRecord` already reads it.
- **No migration under `OD-P202-2` option A.** If `OD-P202-2` chooses option C, migration `00009_disco_keys.sql` would add `disco_pubkey` to `enrollment_retry_bindings` and a `UNIQUE` index on `node_public_keys(disco_pubkey)` where non-null.
- **New repository method (`SetNodeDiscoPubKey`):** Inside one `BEGIN IMMEDIATE` `withWriteTx`: load active node + current key row (`superseded_at IS NULL`); if `disco_pubkey` equals input, return no-op; if non-null and differs, return `store.ErrConflict`; if `NULL`, verify no other row in `node_public_keys` shares that `disco_pubkey` (if checked), update `disco_pubkey`, increment `policy_revision`, insert `audit_events` (`action = 'node.disco_key.set'`, no raw key bytes), and insert `netmap_outbox` (`change_kind = 'node.disco_key.set'`). Audit failure rolls back everything (`Hard rule 8`).
- **Snapshot read:** The snapshot query already selects `k.disco_pubkey` (`internal/controller/store/sqlite/repo_grants_netmap.go:256`). A test must confirm that it reaches the peer's active key record.

## 17 — REST API, CLI and console

This section does not apply to `P2-02` because no `/api/v1` route, `zedhub` CLI command, or console screen is added. `zedhub netcheck` and path diagnostics belong to `P2-10`, and remote `/api/v1` routes remain denied until P3 (`ADR-035`).

## 18 — Addressing, routing and DNS

This section does not apply to `P2-02` because overlay IPAM (`ADR-031`, `ADR-077`, `ADR-079`), WireGuard `AllowedIPs` (`Hard rule 6`), host routes, and DNS (`ADR-134`, P3) are unchanged.

## 19 — Failures, recovery and compatibility

| Failure class | Specified behavior |
|---|---|
| Controller loss or partition | Existing authorized peers keep their installed `disco_public_key` until the snapshot lease or key cutoff ends (`ADR-045`); direct `Ping`/`Pong` probing continues with them. New `SetDiscoKeyRequest` and controller-relayed `CallMeMaybeRequest` fail closed until controller returns. |
| Disco probe timeout / packet loss | Pending probe purged after `2 s` (`initial value`); no path update; no unauthenticated fallback (`AB-10`). Relay path (once `P2-05`/`P2-06` ship) remains unaffected. |
| Agent restart | Replay cache, `sender_boot_epoch`, rate limits, and pending probes clear; `disco.key` reloads from disk. Fresh `1.1` snapshot required before any peer probing starts (`ADR-057`). Replayed pre-restart `Ping` cannot update a path (`SC-P202-6`); replayed `Pong` fails closed. |
| Clock skew (forward, backward, or frozen) | Zero impact on `Ping`/`Pong` freshness, replay cache, timeouts, or RTT (all monotonic, `SC-P202-5`). |
| `MuxBind` closed / reopened | `discoCh` readers tolerate channel/bind replacement without blocking or panicking; `agent/disco` cancels pending probes on close and drops late replies. |
| Mixed versions (`1.0` / `1.1`) | Handled per section 9.5 (`ADR-167`). A `1.1` agent never sends disco probes to a peer with nil `disco_public_key`. |

## 20 — Threats, abuse cases, controls and detection

### Observability — events without identifiers (`ADR-124`, `ADR-125`, `AB-21`)

All `zedhubd` disco logs go through `EventLogger` (`internal/agent/bootstrap/events_linux.go`) with fixed `slog` categories only — **never** node IDs, network IDs, IPs, ports, disco public keys, nonces, `tx_id`, `boot_epoch`, or raw errors:

- `event=disco_probe` with `outcome` (`success` | `failure`) and `reason` in `{timeout, malformed, rate_limited, unknown_peer, auth_failed, replay, mismatch, queue_full, key_unavailable, other}`. Log rate-limited aggregates / transitions only (never per-packet!).
- `event=disco_hint` with `outcome` (`success` | `failure`) and `reason` in `{accepted, cooldown, rate_limited, unknown_peer, unavailable, other}`.
- `event=disco_key` with `outcome` (`success` | `failure`) and `reason` in `{registered, unchanged, refused, invalid, other}`.
- Planned Prometheus counters (`ADR-124`; exporter awaits `PG-27`), bounded category labels only: `zedhub_disco_packets_dropped_total{reason}`, `zedhub_disco_probes_total{outcome}`, `zedhub_disco_hints_total{outcome}`.

### Abuse-case mapping

| `AB` | Scenario in `P2-02` | Preventive control | Detection | Planned negative test |
|---|---|---|---|---|
| `AB-06` | Spoofed/forged `Ping`/`Pong`, replay within `30 s`, post-restart `Ping` replay, wrong-peer/wrong-network/reflected (`A->B` as `B->A`) probe, unsolicited `Pong`, wrong-source `Pong`, unsolicited `call-me-maybe`. | X25519 + HKDF directional key + XChaCha20-Poly1305 AAD (`network_id`, both node IDs, both disco keys); `msg_type` inside AEAD; single-use `tx_id` + `boot_epoch` + `probe_seq` + exact `remoteAddrPort` match; `30 s` monotonic replay cache; `Ping` never updates path; hint never updates path (`SC-07`). | `DET-04`: `disco_probe` / `disco_hint` fixed reason counts. | `TestAB06_Disco_*` |
| `AB-07` | High-rate unauthenticated junk, oversized/truncated `"ZHD1"`, unknown-sender DH-exhaustion flood, IPv6 address-rotation flood, amplification attempt, `MuxBind` queue flood, `call-me-maybe` flood. | Exact `126`-byte check + header check before queue; O(1) authorized-peer lookup, then per-source (`/32`/`/64`) and global rate limit, all **before** DH/AEAD; `1.00x` exact reply size; `0` B on any failure; `16`-slot queue; `4096`-cap tables; hint rate caps (`SC-07`, `SC-08`). | `DET-02`, `DET-04`: `rate_limited`, `unknown_peer`, `queue_full`. | `TestAB07_Disco_*` |
| `AB-10` | Missing peer disco key, `1.0` peer, undecryptable probe, or probe failure causing plaintext/unauthenticated discovery or WireGuard bypass. | Fail closed; zero probe sent to nil-key peer; zero `wgctrl` or `inet zedhub_filter` mutation from disco (`SC-01`). | `DET-04`: `key_unavailable`, `auth_failed`. | `TestAB10_Disco_NoUnauthenticatedOrPlaintextFallback` |
| `AB-12` | `PeerView.disco_public_key` leaked to ungranted/cross-network peer; `CallMeMaybeRequest` oracle revealing peer existence/online state. | Compiled under `ADR-029` minimal reciprocal visibility; uniform empty response on denied/unknown/offline target (`SC-05`). | `DET-06`: revision/conflict events. | `TestAB12_DiscoKey_OnlyAuthorizedPeers`, `TestAB12_CallMeMaybe_UniformDeniedResponse` |
| `AB-21` | `discoPrivate`, derived keys, nonces, `tx_id`, peer IDs, or IPs in logs, errors, metrics, or test output. | `keys.Identity` double-pointer redaction; redacted symmetric key wrapper; fixed sentinel errors and event categories; synthetic canary scan (`SC-11`). | `DET-08`. | `TestAB21_Disco_NoSecretsOrIdentifiersInLogsOrErrors` |
| `AB-04` | Malformed, truncated, oversized, trailing-byte, bad-version, non-zero-flag, or low-order-key inputs. | Pre-allocation byte caps, `prescan.go`, strict X25519 validation, fuzz targets (`SC-08`). | `DET-02`. | `FuzzDisco*`, `TestAB04_Disco_SizeAndCollectionBounds` |

## 21 — Test plan, acceptance and evidence

All tests below are **planned** (none exists or has run yet). Synthetic keys and addresses only. No CI exists (`ADR-025`): record local `make check`, `make test`, `make test-abuse`, `go test -fuzz`, and NAT-lab outputs with commit, host, and Go version.

### 21.1 Parallel implementation units

Each unit owns disjoint files and can be built and unit-tested in parallel against the interfaces in section 12.5 and section 9.2:

| Unit | Files owned | Interfaces consumed / provided | Tests written first | `AB` cases |
|---|---|---|---|---|
| **A — Disco wire & crypto** | `internal/disco/wire.go`, `crypto.go`, `replay.go`, `ratelimit.go`, `*_test.go` | Pure library (no `agent`/`controller` imports). Provides `Classify`, `Encode*`/`Decode*`, `PairKeys`, `ReplayCache`, `RateLimiter`. | `TestDisco_GoldenVectors`, `TestDisco_HeaderDisjointFromWGAndSTUN`, `TestDisco_DirectionalKeySeparationAndAAD`, `TestDisco_RejectZeroAndLowOrderKeys`, `TestDisco_ReplayCache30sAndFullNoEvict`, `TestDisco_RateLimitsAndAmplification1x`, `FuzzDiscoDecode`, `FuzzDiscoClassify`, `FuzzDiscoPlaintext` | `AB-04`, `AB-06`, `AB-07`, `AB-21` |
| **B — Key custody seam** | `internal/agent/keys/disco.go` (or methods in `keys.go`), `disco_test.go` | Exposes `DeriveDiscoPairKeys` / `SealDisco` / `OpenDisco` on `*keys.Identity` without exporting `discoPrivate`. | `TestDiscoKeys_PrivateNeverLeavesPackage`, `TestDiscoKeys_RejectsLowOrderAndZero`, `TestDiscoKeys_RedactionAllVerbs` | `AB-06`, `AB-21` |
| **C — Protobuf, prescan, digest** | `proto/zedhub/control/v1/control.proto` (+ generated `proto/gen/go`), `internal/controlproto/prescan.go`, `validate.go`, `limits.go`, `internal/netmapdigest/digest.go`, `*_test.go` | Defines `PeerView.disco_public_key` (`minMinor: 1`), `SetDiscoKey*`, `CallMeMaybe*`, `EnvelopeDigest` v3, `ValidateDiscoPublicKey`. | `TestCompat_DiscoFieldsRefusedOn10`, `TestNetmapDigest_DiscoKeyV3AndP1Unchanged`, `TestValidateDiscoPublicKey_RejectsZeroAndLowOrder`, `FuzzDecodePeerView`, `FuzzDecodeSetDiscoKeyRequest`, `FuzzDecodeCallMeMaybe` | `AB-04`, `AB-10`, `AB-12` |
| **D — Controller & enrollment wiring** | `internal/agent/control/enroll.go`, `client.go`, `internal/controller/store/repository.go`, `internal/controller/store/sqlite/repo_enrollment.go` (and `SetNodeDiscoPubKey`), `internal/controller/challenge/handler.go`, `internal/controller/netmap/hub.go`, `*_test.go` | Sets `IncludeDiscoKey: true`; retry checks `disco_pubkey`; implements `SetNodeDiscoPubKey` (atomic audit/rev/outbox); emits `PeerView.disco_public_key` on `1.1` only; forwards bounded `CallMeMaybe`. | `TestEnroll_SendsDiscoKeyAndRetryMismatchRejected`, `TestSQLite_SetNodeDiscoPubKey_AtomicAuditAndNoOverwrite`, `TestNetmap_DiscoKeyVisibility11Only`, `TestCallMeMaybe_RateLimitAndUniformDenied` | `AB-06`, `AB-07`, `AB-12`, `AB-15`, `AB-21` |
| **E — Agent MuxBind, netmap, probe manager** | `internal/agent/wg/mux_bind.go`, `internal/agent/netmap/receiver.go`, `internal/agent/disco/manager.go`, `internal/agent/bootstrap/events_linux.go`, `discovery.go`, `*_test.go` | Adds disco hook/`16`-slot queue to `MuxBind`; exposes `AuthorizedPeer.DiscoPublicKey` + `ADR-171`-style in-memory check; implements `Prober` (section 12.5); adds fixed events. | `TestMuxBind_DiscoDemuxAndFullQueueNoBlock`, `TestNetmapReceiver_DiscoKeyRevisionConflict`, `TestDiscoManager_PingPongConfirmationAndRestart`, `TestDiscoManager_ClockSkewNoEffect`, `TestDiscoManager_PingNeverUpdatesPath`, `TestDiscoEvents_NoIdentifiers` | `AB-06`, `AB-07`, `AB-10`, `AB-21` |
| **F — Abuse & lab integration** | `test/abuse/ab_disco_test.go`, `test/lab/disco.sh` | Integration across Units A–E inside `zhlab-` namespaces. | `TestAB06_Disco_*`, `TestAB07_Disco_*`, `TestAB10_Disco_*`, `TestAB12_DiscoKey_*`, `TestAB21_Disco_*`, `test/lab/disco.sh` | `AB-04`, `AB-06`, `AB-07`, `AB-10`, `AB-12`, `AB-21` |

### 21.2 Fuzz targets (`ADR-082`: committed corpus + `60 s` each, `initial value`)

- `FuzzDiscoClassify` — `MuxBind` classifier (WireGuard, STUN, DTLS, RTP, `"ZHD1"`, truncated, oversized).
- `FuzzDiscoDecode` — `126`-byte wire envelope decoder.
- `FuzzDiscoPlaintext` — decrypted `48`-byte `Ping`/`Pong` validator (including `observed_*` and padding).
- `FuzzDecodeSetDiscoKeyRequest` / `FuzzDecodeCallMeMaybe` — `controlproto` prescan + validators (`OD-P202-2`/`3`).
- `FuzzDecodePeerView` / `FuzzDecodeNetmapEnvelope` — re-run with `PeerView.disco_public_key`.

### 21.3 Lab scenario (`test/lab/disco.sh`, `zhlab-` namespaces, `ADR-027`, `ADR-047`)

Run in isolated `zhlab-` namespaces (never touching root host networking):
1. Enroll Node A (behind NAT) and Node B (reachable or cone NAT) on `1.1`; verify `disco_pubkey` populated on controller and distributed to A and B, and **absent** from ungranted Node C (`AB-12`).
2. Exchange authenticated `Ping`/`Pong` over shared WireGuard UDP port; verify confirmation, monotonic RTT, and unchanged `AllowedIPs` / `inet zedhub_filter` / WireGuard peer endpoints.
3. Inject forged `Ping`, replayed `Ping`, reflected `Ping` (`A->B` sent back to `A`), unsolicited `Pong`, wrong-source `Pong`, wrong-peer `Ping`, truncated/oversized `"ZHD1"`, and unauthenticated flood from a third namespace; verify `0` path confirmations, `<= 1.00x` amplification, `0` B on invalid packets, and WireGuard traffic keeps flowing.
4. Restart Node B and replay a `< 30 s` captured `Ping`; verify zero path update and bounded response.
5. Verify no disco keys, nonces, `tx_id`, peer IDs, or IPs appear in `zedhubd` / `zedhub-controller` stderr (`AB-21`).
6. Re-run Phase 1 overlay lab regressions (`test/lab/overlay/run.sh`: S1–S6, S8; S7 in-process per `ADR-115`; S6 within `ADR-140`) and `P2-01` `test/lab/stun.sh`.

## 22 — Delivery, operations, documentation and open decisions

### 22.1 Delivery, operations, and documentation notes

- **Phase order:** `P2-02` waits on `P2-01` completion and owner approval of `OD-P202-1` to `OD-P202-7`. `P2-03` and `P2-07` consume `P2-02`'s `Prober` and `AuthorizedPeer.DiscoPublicKey` contracts. Do not start Phase 3 before Phase 2 exits.
- **Deployment impact:** No new listening port on controller, relay, or agents (reuses WireGuard UDP socket and existing `ControlService.Connect` `1.1` stream). No database migration under `OD-P202-2` option A.
- **Operations:** Fixed-category `stderr` events (`ADR-125`); no per-packet logs; no sensitive diagnostic mode. Prometheus exporter waits for `PG-27`.
- **Documentation updates after approval/completion:** Update [disco messages](../../docs/PROTOCOL/02-DISCO-MESSAGES.md) with approved wire tables, [control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) (remove stale `"ADR-167, not implemented"` wording), [netmap](../../docs/PROTOCOL/01-NETMAP.md), and [observability](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) with the new event names. Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect (`Hard rule 15`).
- **Completion record:** File a `MEMORY/records/` entry and update `TASKS/PROGRESS.md` and `TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md` in the implementation commit.

### 22.2 Contradictions and doc lag observed while drafting

| Location A | Location B | Discrepancy |
|---|---|---|
| `docs/PROTOCOL/00-CONTROL-PROTOCOL.md:150`: `"Phase 2 widens the supported range to 1.0 and 1.1; Phase 2 fields are used only on 1.1 (ADR-167, not implemented)."` (and line 231: `"The P1 controller supports exactly 1.0"`) | `internal/controlproto/limits.go:38-41`, `internal/agent/control/client.go:205-210`, round 72 record | Protocol `1.1` is already implemented on both controller and agent. |
| `docs/ARCHITECTURE/05-NAT-TRAVERSAL.md:98`: ``"`zedhub-relay` forwards WireGuard ciphertext over TLS on TCP 443 and over UDP."`` and `docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md:133`: `"on TCP/TLS and UDP"` | `MEMORY/DECISIONS.md` (`ADR-168`): `"Phase 2 builds the relay over TCP/TLS only. ... No listener opens on UDP 3479"` | UDP relay is deferred to `PG-50`; docs still mention UDP alongside TCP/TLS. |
| `MEMORY/DECISIONS.md:2474` (`ADR-135`): `"Messages are sealed with Curve25519 boxes between the disco keys"` and `docs/PROTOCOL/02-DISCO-MESSAGES.md:30`: `"Candidate hints travel through the controller, and probes travel over UDP."` | `docs/PROTOCOL/02-DISCO-MESSAGES.md:48`: `"Its transport and whether it carries candidates or references existing candidates are PG-10."` | Exact hint transport (`call-me-maybe`) is left open at line 48 while line 30 states controller; literal `nacl/box` lacks AAD and directional keys (`OD-P202-1`, `OD-P202-3`). |
| `docs/PROTOCOL/00-CONTROL-PROTOCOL.md:69`: `"`disco_public_key` is the optional 32-byte P2 slot"` and `internal/agent/control/auth.go:129` (`IncludeDiscoKey bool`) | `internal/agent/control/enroll.go:69-73` (omits `IncludeDiscoKey`) | Field exists in proto, validator, challenge handler, and DB, but real enrollments never send it. |
| `MEMORY/specs/P2-01-stun-candidates.md` §10 (`conn.NewDefaultBind()` on `device_linux.go:292`) | `internal/agent/wg/device_linux.go:296-297` | Round 70 already wrapped `conn.NewDefaultBind()` in `NewMuxBind(...)`. |

### 22.3 Decisions and pre-readiness check

- **Owner decisions:** none open. `OD-P202-1` to `OD-P202-7` are recorded in ADR-172 to ADR-175.
- **Template check:** All 22 sections are filled; inapplicable sections (`13`, `17`, `18`) state why in one sentence.
- **Safety check:** All unmeasured numbers labelled `initial value`, `target`, or `estimate`; no private keys, real tokens, or fabricated AEAD tags; `ADR-019` remains Proposed; no files other than this specification were modified.
