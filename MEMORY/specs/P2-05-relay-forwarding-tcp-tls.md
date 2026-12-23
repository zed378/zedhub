# P2-05 — Relay Forwarding over TCP/TLS

**Status:** Ready for implementation. The product owner accepted the recommended option of every decision below on 2026-12-23 (ADR-176 to ADR-179). Nothing in this specification is implemented yet.

This draft defines the target contract for Phase 2 card [`P2-05`](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md#p2-05--relay-forwarding-over-tcptls): TCP/TLS 1.3 ciphertext forwarding in `zedhub-relay`, TLS-session-bound node authentication, per-pair admission inside one connection per relay, bounded fair queues, resource limits, HTTP `CONNECT` proxy reuse, shared WireGuard bind integration (`MuxBind`), sanitized observability, fuzz targets, and a lab scenario. It builds directly on [`P2-04`](P2-04-relay-tokens-and-map.md), [`docs/PROTOCOL/03-RELAY-PROTOCOL.md`](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md), [`docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md`](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [`docs/ARCHITECTURE/05-NAT-TRAVERSAL.md`](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), [`docs/ARCHITECTURE/06-RELAY.md`](../../docs/ARCHITECTURE/06-RELAY.md), [`docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md`](../../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md), and [`docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md`](../../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md).

Current repository evidence: `zedhub-relay` (`cmd/zedhub-relay/main.go`) serves STUN (`internal/relay/stunserver`) and runs the relay state feed client (`internal/relay/feed`), with no TCP/TLS forwarding listener (`usage` line in `cmd/zedhub-relay/main.go:154` states: `"STUN is served when --config is given; relay forwarding is not implemented."`). `internal/relaytoken` implements token v1 encoding, parsing, Ed25519 verification, replay cache, and revocation checking; `internal/relayproto` implements the `FetchState` feed only. No UDP 3479 relay listener exists or is planned in Phase 2 (ADR-168, `PG-50`). No new Go module dependency is required by this draft.

## Owner decisions (accepted 2026-12-23)

The product owner chose the recommended option, (a), for each row: ADR-176 (`OD-P205-02`), ADR-177 (`-01`, `-06`, `-07`), ADR-178 (`-03`, `-04`, `-05`, `-09` to `-12`) and ADR-179 (`-08`).

| ID | Question | Options | Recommendation and reason | Cost to change later |
|---|---|---|---|---|
| `OD-P205-01` | How does `zedhub-relay` obtain and reload its TCP/TLS 1.3 server certificate? | **(a)** Operator-provisioned PEM cert/key files (`<= 64 KiB` each, mirroring `serve.ReadTLSFile`, ADR-121), reloaded on `SIGHUP`. **(b)** Built-in ACME client (new dependency or `x/crypto` direct dep, requires port 80 HTTP-01 or DNS-01 credentials). **(c)** Both (files default, optional ACME). | **(a)** Matches ADR-021, ADR-039, and ADR-121; zero new dependencies; no port 80 or CA API credentials on the relay VPS. | Low–medium: add an optional ACME loader behind the same `tls.Config.GetCertificate` hook. |
| `OD-P205-02` | Which key proves that the node opening the relay TLS session owns the token, so a stolen unused token alone is insufficient? (`P2-04` token v1 in `internal/relaytoken/token.go` carries `source_node_pubkey` Curve25519 only, not the Ed25519 machine key.) | **(a)** Amend `P2-04` token payload (before production use) to add `source_machine_pubkey[32]` (Ed25519); client signs a TLS-1.3-EKM-bound transcript with its Ed25519 machine key. **(b)** Keep token v1 unchanged; relay sends ephemeral X25519 public key and client proves possession of `source_node_pubkey` via `crypto/ecdh.X25519()` + HKDF/HMAC bound to TLS 1.3 EKM. **(c)** Controller embeds an agent-generated ephemeral Ed25519 proof key in `RelayTokenRequest` and token v2. | **(a)** Preserves ADR-006 separation (WireGuard key stays strictly inside WireGuard) and reuses the device authentication key role of ADR-005/ADR-048 with zero new key lifecycle. Because `P2-04` is not deployed yet, amending the payload before forwarding ships avoids a v1/v2 transition later. | High after tokens circulate in production (requires new token version and overlap window). Low now. |
| `OD-P205-03` | How should the relay handle a second authenticated connection from the same `(network_id, source_node_id)`? | **(a)** Replace the existing connection (send `CLOSE(replaced)` to old, adopt new) **only after** the new connection completes valid token verification and TLS-bound proof of possession. **(b)** Reject the new connection until the old times out (`60 s` `initial value`). **(c)** Allow multiple concurrent connections per node. | **(a)** Supports fast roaming after a silent NAT drop while ensuring a stolen token cannot kick off the real node (proof of possession gates replacement). Option (c) conflicts with ADR-164 ("one connection per relay"). | Low: local relay session-registry policy; wire frame already defines `CLOSE(replaced)`. |
| `OD-P205-04` | How should two nodes on **different** home relays reach each other when more than one relay is configured? (`Q-03` deploys 1 relay today; `P2-04` §13.7 allows up to `16`.) | **(a)** No relay-to-relay mesh; initiating peer connects directly to the recipient peer's home relay (one connection per relay per ADR-164, using a token issued for that relay). **(b)** Authenticated relay-to-relay forwarding mesh (new inter-relay protocol, credentials, and token scope). **(c)** Restrict an installation to one shared relay for a pair (refuse cross-relay pairs). | **(a)** Avoids building and securing an inter-relay mesh (`PG-11`) while staying compatible with Q-03 (1 relay) and ADR-164 ("one connection per relay"). Peer home-relay advertisement belongs to `P2-06`. | Medium–high if adding an inter-relay mesh later (requires new ADR, protocol, and token scope). |
| `OD-P205-05` | What is the drop policy when a per-pair or per-connection outbound queue is full? | **(a)** Non-blocking drop-newest (tail drop) on bounded pair and connection queues, paired with round-robin fairness across pairs on the writer. **(b)** Non-blocking drop-oldest (ring buffer). **(c)** Block sender read loop (not recommended: causes head-of-line blocking across unrelated pairs). | **(a)** Matches ADR-092 ("excess packets are dropped without fallback") and `MuxBind.demux` (`internal/agent/wg/mux_bind.go:228-235`); WireGuard handles retransmission end to end, and no slow peer can stall another pair. | Low: internal queue implementation inside `internal/relay/forward`. |
| `OD-P205-06` | How does the agent configure HTTP `CONNECT` egress for relay TCP connections? | **(a)** Reuse the single `proxyFile` in `agent.json` (ADR-081, ADR-093) for both controller and relay TCP/TLS connections, with zero fallback to direct. **(b)** Add an optional `relayProxyFile` to `agent.json` (amends ADR-097/ADR-104). **(c)** Direct TCP only for relays. | **(a)** Matches ADR-050 and ADR-081 ("for control and relay TCP connections") with no config-schema change and no unauthenticated fallback. | Low: `relayProxyFile` can be added later as an optional field if a deployment needs split egress. |
| `OD-P205-07` | Which CA trust pool verifies `zedhub-relay`'s TLS 1.3 certificate on the agent? (`agent.json` `caFile` holds the **controller's** CA bundle per ADR-102.) | **(a)** Add optional `relayCAFile` (`<= 64 KiB` root-owned PEM bundle, ADR-102 rules) to `agent.json`; when absent, verify against OS system roots (works for public CA certs on the relay VPS, ADR-021). **(b)** Reuse controller `caFile` for relays too (breaks when controller uses a private/Cloudflare CA and relay uses a public CA, or vice versa). **(c)** Always use OS system roots (blocks private-CA lab relays without modifying host trust stores). | **(a)** Keeps controller and relay trust roots cleanly separated while supporting both public VPS certificates (ADR-021) and isolated private-CA NAT lab runs without `InsecureSkipVerify`. | Low: additive optional field in `internal/agent/config/config.go`. |
| `OD-P205-08` | Approve the `initial value` resource limits, bandwidth caps, queue bounds, and keepalive/dead-peer timings in section 13.7 (`SG-03`, `Q-02`)? | **(a)** Approve the concrete section 13.7 table including per-node and global byte/frame rate limits. **(b)** Enforce connection/queue/frame bounds only, with no bandwidth rate cap in Phase 2 (leaves `AB-08` quota test without a byte cap). | **(a)** `P2-05` DoD explicitly requires `AB-08` quota/rate enforcement and tested queue/idle bounds. Values remain `initial value` until `P2-11` measures them. | Low: named constants in `internal/relay/forward` and `internal/relayproto`. |
| `OD-P205-09` | What synthetic value should `RelayEndpoint.DstToString()` return for `wireguard-go` UAPI (`wgctrl.Device`) readback? | **(a)** A reserved synthetic numeric `IP:port` (e.g., loopback `127.0.0.1:0` or per-relay synthetic `127.0.0.1:<slot>` verified against pinned `wgctrl`), never shown in `zedhub status`, while `DstToBytes()` is uniquely derived from `(relay_id, peer_pubkey)`. **(b)** A non-IP label such as `relay:<relay_id>` (risks breaking `wgctrl.Device` UAPI endpoint parsing; must check pinned `wgctrl` module outside this sandbox). | **(a)** Preserves `wgctrl.Device` compatibility on UAPI readback (`Manager.Verify`) and ensures `DstToBytes()` stays unique per `(relay, peer)` for WireGuard cookie accounting. Real path metadata comes from the relay manager (`P2-06`/`P2-10`), never from UAPI. | Low: encapsulated inside `internal/agent/wg/relay_endpoint.go`. |
| `OD-P205-10` | May the relay accept an unauthenticated `PING`/`PONG` frame before authentication (e.g., for latency probing)? | **(a)** No unauthenticated frames other than `CLIENT_HELLO` and `CLIENT_AUTH`; reject everything else before auth. **(b)** Allow unauthenticated `PING`/`PONG` before auth. | **(a)** Minimizes pre-auth attack and reflection surface (`AB-08`). `P2-06` can probe TCP/TLS connect RTT or STUN RTT without a token, or send authenticated `PING`/`PONG` after admission. | Low: additive frame type if ever justified. |
| `OD-P205-11` | When node A sends a packet for peer B on the relay, must B also have admitted `(B -> A)`, or is A's `(A -> B)` admission plus B's active connection enough? | **(a)** Forward when A has a valid admission for `(A -> B)` **and** B has an authenticated connection on this relay (neither revoked). **(b)** Require both `(A -> B)` **and** `(B -> A)` admitted before forwarding either direction. | **(a)** Avoids a first-packet chicken-and-egg stall when B is connected to its home relay before B knows it needs a token for A. The controller already verified a grant between A and B (`P2-04` §15.1), and B's WireGuard + `inet zedhub_filter` still enforce every packet (Hard rule 5). | Low: single lookup check in `internal/relay/forward/router.go`. |
| `OD-P205-12` | When A admits `(A -> B)` and sends ciphertext while B is not connected to this relay, should the relay drop silently or notify A? | **(a)** Drop silently and increment only the aggregate counter `zedhub_relay_frames_dropped_total{reason="dst_offline"}`. **(b)** Send a `PAIR_STATUS` offline notification frame to A. | **(a)** Avoids turning the relay into a peer online/offline oracle (`AB-09`, `AB-12`) and avoids buffering packets for absent peers. A learns real reachability from WireGuard handshake and encrypted disco replies (`P2-02`/`P2-06`). | Low: additive frame type if diagnostics later require it. |

## Settled choices

| ID | Choice | Reason |
|---|---|---|
| `SC-P205-01` | Custom fixed 4-byte binary framing (`version(u8) \|\| type(u8) \|\| length(u16be)`) on TCP/TLS, no protobuf/gRPC wrapping on the data path | Low constant overhead (`4 B`), trivial pre-allocation length check before reading body (Hard rule 9), deterministic fuzzing, zero dependency. |
| `SC-P205-02` | TLS 1.3 only (`MinVersion = MaxVersion = tls.VersionTLS13`) with ALPN `"zedhub-relay/1"` | Matches Hard rule 3 and `control`/`feed` TLS 1.3 policy; ALPN rejects accidental HTTP/gRPC traffic to the relay port and vice versa. |
| `SC-P205-03` | Domain-separated proof transcript `"zedhub.relay.v1/node-proof/v1"` (`29` bytes) using raw RFC 8032 Ed25519 (no pre-hash) + TLS 1.3 `ExportKeyingMaterial("EXPORTER-zedhub-relay-v1", nil, 32)` | Matches ADR-054 and `internal/relayproto/transcript.go` style; disjoint from all control, token, feed, and netmap domains. |
| `SC-P205-04` | Failed proof of possession does **not** consume `token_id` in the replay cache | Destroys the single-use `server_nonce` by closing the connection; prevents an attacker holding a stolen token from DoS-ing the real node's unused token, while rate limits cap verification CPU. |
| `SC-P205-05` | Relay overwrites the sender key in `DATA_RECV` with the connection's authenticated `source_node_pubkey` | Prevents a node from spoofing another peer's source identity inside the relay (`AB-03`, `AB-08`). |
| `SC-P205-06` | `PAIR_ADMIT` for an already-admitted `(src, dst)` atomically replaces the pair's `Admission` metadata (renewal) without dropping the connection or resetting other pairs | Supports proactive renewal before `session_max_unix_s` with zero packet interruption; failed renewal leaves invalid tokens rejected without tearing down healthy pairs. |
| `SC-P205-07` | Relay verifies `RelayState` freshness and revocations **both** immediately after `Verifier.SetState` succeeds **and** on a `1 s` (`initial value`) periodic sweep | Matches `ADR-166` ("ends matching open pairs at once") and enforces monotonic `session_max_unix_s` cutoffs within ~`1 s` without busy polling. |
| `SC-P205-08` | `MuxBind.ParseEndpoint(s)` returns a path endpoint only for a synthetic address that the agent's path code registered before; every other address of the synthetic range is refused | UAPI input cannot create a relay endpoint, and the pinned peer endpoint stops roaming between paths (section 10.1 item 6). |
| `SC-P205-09` | Zero new Go dependencies in `go.mod` | Uses Go 1.27.5 stdlib (`crypto/tls`, `crypto/ed25519`, `crypto/ecdh`, `crypto/rand`, `crypto/sha256`, `encoding/binary`, `net`, `net/netip`, `log/slog`) plus existing `wireguard/conn`, `wgctrl/wgtypes`, `x/sys/unix`. |
| `SC-P205-10` | Relay config (`internal/relay/config/config.go`) gains optional `relay` block (`listen`, `tlsCertFile`, `tlsKeyFile`) while staying strict JSON `<= 4 KiB` | Keeps existing STUN-only and `--print-identity` invocations valid (`cmd/zedhub-relay/main.go:203-224`); fails closed if `relay` is set without `feed` (ADR-166) or without valid cert/key custody. |
| `SC-P205-11` | `DATA_SEND` / `DATA_RECV` enforce `32 <= len(wg_ciphertext) <= 1500` (`initial value`) without inspecting encrypted WireGuard bytes | `32` bytes is the smallest valid WireGuard message (empty transport keepalive); `1500` bytes covers `TunnelMTU = 1280` (`1312` B max WG packet) with headroom for future MTU changes without allowing jumbo frames. |

## Contradictions found in repository documents

| Topic | Source A (file, line, quote) | Source B (file, line, quote) | Handling in this draft |
|---|---|---|---|
| UDP 3479 relay transport in Phase 2 | [`docs/ARCHITECTURE/05-NAT-TRAVERSAL.md:96`](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md): ``"`zedhub-relay` forwards WireGuard ciphertext over TLS on TCP 443 and over UDP."`` and [`docs/ARCHITECTURE/06-RELAY.md:37`](../../docs/ARCHITECTURE/06-RELAY.md): `"Forward encrypted WireGuard packets over TLS on TCP 443 (initial value) and authenticated UDP 3479 (initial value), independently configurable and advertised"` and [`docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md:55`](../../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md): `"TLS relay on TCP 443 (initial value) and authenticated relay on UDP 3479 (initial value)"` and [`docs/PROTOCOL/03-RELAY-PROTOCOL.md:116`](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md): `"Test intended HTTP-only egress and both transports in [the NAT lab](../TESTING/01-NAT-LAB.md)."` | [`MEMORY/DECISIONS.md` ADR-168](../../MEMORY/DECISIONS.md): `"Phase 2 builds the relay over TCP/TLS only. STUN on UDP 3478 is not affected. The UDP relay moves to PG-50... No listener opens on UDP 3479, and tokens for UDP are neither issued nor accepted."` (Also [`docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md:100`](../../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md) and [`docs/ARCHITECTURE/06-RELAY.md:11`](../../docs/ARCHITECTURE/06-RELAY.md).) | Follow **ADR-168**: TCP/TLS only in Phase 2; no UDP 3479 listener. Flag stale lines for deliberate doc cleanup after approval. |
| Reference deployment topology and ACME | [`MEMORY/DECISIONS.md` ADR-017](../../MEMORY/DECISIONS.md): `"The reference deployment uses a VPS with controller and relay together, with automatic ACME TLS or operator-supplied certificates."` and [`docs/SECURITY/03-KEY-MANAGEMENT.md:25`](../../docs/SECURITY/03-KEY-MANAGEMENT.md): `"Controller TLS key \| TLS certificate private key \| Controller deployment \| Terminates agent control TLS and relay TCP/TLS; operator supplies certificate or uses automatic TLS per deployment choice"` | [`MEMORY/DECISIONS.md` ADR-021](../../MEMORY/DECISIONS.md): `"The reference deployment runs zedhub-controller behind a Cloudflare Tunnel... zedhub-relay with STUN runs alone on a small VPS with a public IP, with its own TLS certificate."` and [`docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md:35`](../../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md): `"Certificate issuance and renewal are operator responsibilities"` | Follow **ADR-021** and **ADR-039** (separate relay VPS and its own certificate). ACME vs operator-supplied files is tracked in `OD-P205-01`. |
| Relay-to-direct switching rule | [`MEMORY/DECISIONS.md` ADR-127](../../MEMORY/DECISIONS.md): `"a direct path wins when its RTT is better by 20% for 5 s"` | [`MEMORY/DECISIONS.md` ADR-170](../../MEMORY/DECISIONS.md): `"A direct path that stays confirmed for 5 s (initial value) replaces the relay, whatever its round-trip time. The 20% for 5 s rule applies only between two direct paths."` (Reflected in [`docs/ARCHITECTURE/05-NAT-TRAVERSAL.md:79`](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md).) | Note for `P2-07` handoff; `P2-05` carries packets regardless of path ranking. |
| Multi-relay vs cross-relay design | [`docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md:106-123`](../../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md) illustrates `"Controller with several relays"` and [`P2-04` §13.7](P2-04-relay-tokens-and-map.md) allows `16` enabled relays | [`docs/PROTOCOL/03-RELAY-PROTOCOL.md:40`](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md): `"Cross-relay forwarding between different home relays has no decided design; PG-11 must resolve it."` | Tracked in `OD-P205-04`; no unauthenticated or undocumented inter-relay mesh. |
| `P2-04` proof of possession gap | [`P2-04` §13.1](P2-04-relay-tokens-and-map.md) puts `source_node_pubkey` (Curve25519) in the token and does not define a TLS-session-bound proof of possession | `P2-05` task requirement: a stolen token alone must not suffice to open a relay connection | Tracked in `OD-P205-02`. |

---

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | `P2-05`, Phase 2 (NAT Traversal and Relay). Surfaces: `relay`, `agent`, `protocol`. Prerequisite: `P2-04` (specification accepted via ADR-164 to ADR-168, ADR-171). |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-22. |
| Decision status | Accepted inputs: ADR-002, ADR-006, ADR-008, ADR-020, ADR-021, ADR-025, ADR-029, ADR-039, ADR-045, ADR-046, ADR-050, ADR-054, ADR-055, ADR-060, ADR-062, ADR-081, ADR-082, ADR-091, ADR-092, ADR-093, ADR-094, ADR-097, ADR-102, ADR-104, ADR-118, ADR-121, ADR-124, ADR-125, ADR-126, ADR-127, ADR-136, ADR-141, ADR-164, ADR-165, ADR-166, ADR-167, ADR-168, ADR-169, ADR-170, ADR-171. Proposed (unresolved): ADR-019 (network lock, P5). Owner decisions `OD-P205-01` to `OD-P205-12` are recorded in ADR-176 to ADR-179. |
| Traceability | Functional: `FR-19`, `FR-22`, `FR-23` (TCP/TLS only per ADR-168), `FR-24`, `FR-26`. Acceptance: `AC-10`, `AC-12`. Abuse cases: `AB-08` (primary), `AB-09` (primary), `AB-10` (primary), `AB-03` (regression), `AB-04` (regression), `AB-05` (regression), `AB-21` (regression). Open gaps: `PG-07`, `PG-11`, `PG-14`, `PG-50` (deferred UDP), `SG-03`, `SG-04`, `Q-02`, `Q-03`. |
| Review roles | Relay/network reviewer, crypto/protocol reviewer, agent/WireGuard reviewer, security reviewer, operator reviewer. No named assignees. |

## 02 — Problem and intended outcome

Phase 2 nodes behind restrictive NATs (including symmetric-to-symmetric pairs) cannot exchange WireGuard UDP packets directly and need `zedhub-relay` to forward already-encrypted WireGuard packets over outbound TCP/TLS 1.3 (port `443`, `initial value`). Without `P2-05`, `P2-04`'s signed tokens and relay map have no forwarding server, no agent relay client, and no path into `wireguard-go` through `MuxBind`.

Specified outcome once implemented:

1. `zedhub-relay` terminates TLS 1.3 on its configured TCP address (default `443`, `initial value`) with ALPN `"zedhub-relay/1"`, enforces strict pre-allocation binary framing, validates `P2-04` tokens and a TLS-session-bound proof of possession (`OD-P205-02`), and refuses all admissions before the first `FetchState` succeeds or whenever the cached state is older than `5 min` (monotonic, ADR-166).
2. Each authenticated node keeps **one** connection per relay and submits one directed pair token per peer (`ADR-164`) inside that connection.
3. The relay forwards WireGuard ciphertext addressed by `dest_node_pubkey` using non-blocking bounded per-pair and per-connection queues with round-robin fairness (`OD-P205-05`), overwriting the sender key with the authenticated `source_node_pubkey`.
4. The agent dials relays directly over TLS 1.3 or through the explicitly configured HTTP `CONNECT` proxy (`ADR-050`, `ADR-081`, `OD-P205-06`), with zero plaintext or direct fallback.
5. Relayed WireGuard packets enter and leave `wireguard-go` through `MuxBind` using a programmatic `*RelayEndpoint` (`OD-P205-09`), passing unchanged through `AllowedIPs` and `inet zedhub_filter` (Hard rules 5 and 6).
6. No UDP `3479` listener opens in Phase 2 (`ADR-168`). No token, key, packet payload, peer IP, or node ID appears in relay logs or metrics (`AB-09`, `AB-21`).

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| Included | TCP/TLS 1.3 relay listener and cert reload; binary framing + version negotiation; TLS-bound proof of possession (`OD-P205-02`); `CLIENT_AUTH`, `PAIR_ADMIT`, `PAIR_CLOSED`, `DATA_SEND`, `DATA_RECV`, `PING`/`PONG`, `CLOSE`; relay session router, duplicate-connection replacement (`OD-P205-03`), revocation/expiry sweep, stale-state gate (`> 5 min`); bounded queues, drop policy, per-node/global limits; agent `relayclient` with HTTP `CONNECT` proxy reuse; `MuxBind` `*RelayEndpoint` integration and `Verify`/pinning rules; sanitized events and in-process counters; fuzz targets; AB-08/09/10/04/05/21 tests; NAT lab relay scenario. |
| Excluded | UDP `3479` relay transport (`PG-50`, ADR-168); STUN responder changes (`P2-01` complete in `internal/relay/stunserver`); disco probes and hole punching (`P2-02`, `P2-03`); home-relay RTT selection, netmap relay-location publication, and automatic relay-first switching (`P2-06`); relay-to-direct upgrade (`P2-07`); router port mappings (`P2-08`); roaming orchestration (`P2-09`); `zedhub netcheck` (`P2-10`); Prometheus HTTP exporter deployment (`P4-08`, ADR-124/130); relay-to-relay forwarding mesh (`OD-P205-04`, `PG-11`). |
| Out of baseline scope | L2 bridging, mobile apps, Kubernetes operators, SaaS dependencies, third-party VPN code or wire compatibility (`docs/PLAN/01-PRODUCT-SCOPE.md`, ADR-020). |
| Prerequisites | `P2-04` contracts (ADR-164 to ADR-168, ADR-171) and existing `internal/relaytoken`, `internal/relayproto`, `internal/relay/feed`, `internal/agent/control/proxy.go`, `internal/agent/control/relay_tokens.go`, and `internal/agent/wg/mux_bind.go`. `P2-06` waits on this card. |

## 04 — Actors, ownership and permissions

| Actor | Scope | Permitted P2-05 actions | Denied actions and boundary |
|---|---|---|---|
| Authenticated active `zedhubd` agent | Self node in one network | Opens one outbound TLS 1.3 connection per relay (`ADR-164`); authenticates with valid token + TLS-bound proof; admits directed `(self, peer)` pairs; sends/receives ciphertext for admitted pairs. | Cannot send before auth; cannot spoof `src_node_pubkey`; cannot admit pairs for another `source_node_id`, another `network_id`, or another `relay_id`; cannot use UDP `0x02` tokens. |
| Unauthenticated / stolen-token attacker | External TCP client | Can complete TCP/TLS handshake and attempt `CLIENT_HELLO` / `CLIENT_AUTH` within pre-auth rate limits. | Cannot pass proof of possession without the node's private key (`OD-P205-02`); cannot consume the legitimate node's unused token (`SC-04`); cannot replace an active connection; cannot send `DATA_SEND` or unauthenticated `PING`. |
| `zedhub-relay` | Relay host (`relay_id`) | Terminates TLS 1.3; validates tokens via public keys from `FetchState` (`ADR-166`); forwards ciphertext; enforces quotas, expiry, revocation, and stale-state cutoff. | Holds no signing private key, no WireGuard private key, and no user plaintext. Never logs tokens, keys, node IDs, or client IPs (`AB-09`, `AB-21`). |
| Explicit HTTP `CONNECT` proxy (ADR-050, ADR-081) | Agent egress hop | Relays opaque TLS 1.3 byte stream to relay `host:port` after `HTTP/1.1 200`. | Cannot terminate or inspect end-to-end TLS 1.3 (TLS-inspection certs rejected, ADR-050); cannot read WireGuard plaintext or relay tokens. |
| `zedhub-controller` | Coordination | Signs relay tokens on protocol `1.1` control streams (`P2-04`); serves `RelayControlService.FetchState`. | Never forwards user WireGuard packets (`FR-26`). |
| Relay operator | Relay VPS host | Provisions relay TLS cert/key (`0600`, root-owned), `relay.json`, and `identityDir`. | Observes source IPs, timing, sizes, and public node keys/IDs as inherent metadata (`AB-09`); cannot decrypt user traffic. |

## 05 — User flows and state transitions

### 5.1 Relay connection state machine (server side)

| Prior state | Event | Validation / gate | Resulting state | Observable output |
|---|---|---|---|---|
| `ACCEPTED` | TCP accept | Under `MaxConcurrentTLSHandshakes`, `TLSHandshakeRate`, `MaxConnectionsGlobal`; `HandshakeDeadline = 10 s` | `TLS_HANDSHAKING` | Else close TCP immediately; increment rejection counter. |
| `TLS_HANDSHAKING` | TLS 1.3 + ALPN `"zedhub-relay/1"` succeeds | Export 32-byte `ekm` via `ExportKeyingMaterial` | `WAIT_HELLO` | Else close; increment `rejected{reason="tls"}`. |
| `WAIT_HELLO` | Valid `CLIENT_HELLO` (`1.0..1.0`) | Version overlap check | `WAIT_AUTH` | Send `SERVER_HELLO` with 32-byte CSPRNG `server_nonce` + `relay_id`. Else `CLOSE(unsupported_version)`. |
| `WAIT_AUTH` | Valid `CLIENT_AUTH` | State fresh (`<= 5 min`), sig, audience, `scope==0x01`, times, revocation, **proof of possession**, atomic `ReplayCache` insert, limits | `ACTIVE` (1st pair admitted) | If duplicate `(network_id, source_node_id)` exists, send `CLOSE(replaced)` to old (`OD-P205-03`). Send `SERVER_AUTH_OK`. Cancel handshake timer; start `20 s`/`60 s` liveness timer. |
| `WAIT_AUTH` | Any auth/proof/state failure | Do **not** consume `token_id` on failed proof (`SC-04`) | `CLOSED` | Send `CLOSE(auth_failed)` or `CLOSE(state_stale)`; close socket. |
| `ACTIVE` | `PAIR_ADMIT` | Matches connection `(network_id, source_node_id, source_machine_pubkey, source_node_pubkey)`; state fresh; valid token + unused `token_id`; under `MaxPairsPerConnection` (`49`) and `MaxPairsGlobal` (`4096`) | `ACTIVE` (pair added or renewed) | Send `PAIR_ADMITTED`. On valid-framed refusal, send `PAIR_CLOSED(refused\|pair_limit)`. On identity mismatch or malformed frame, `CLOSE(auth_failed\|protocol_error)`. |
| `ACTIVE` | `DATA_SEND` | Admitted unexpired `(src, dst)` pair; `32 <= wg_len <= 1500`; rate limits OK; `dst` connected (`OD-P205-11`) | `ACTIVE` | Non-blocking enqueue to `dst` pair queue with authenticated `src_node_pubkey`. Else silent drop + bounded counter (`OD-P205-12`). |
| `ACTIVE` | Revocation / compromised key / `session_max_unix_s` reached | Immediate on `SetState` + `1 s` sweep | `ACTIVE` (pair removed) or `CLOSED` (if node blocked or 0 pairs left) | Send `PAIR_CLOSED(revoked\|expired\|key_compromised)`. Never leaves an expired or blocked pair forwarding. |
| `ACTIVE` | `PING` / `PONG` | Exact 8-byte payload; resets dead-peer timer only | `ACTIVE` | Echo `PONG(opaque)` on `PING`. Never extends token or `session_max_unix_s`. |
| `ACTIVE` | Idle `>= 60 s`, malformed frame, unknown type, oversized length, duplicate replace, or shutdown | Immediate teardown | `CLOSED` | Send best-effort `CLOSE(reason)` with short write deadline (`1 s`, `initial value`); remove from registry **only if** registry still points to this connection pointer; close socket; join reader and writer goroutines. |

### 5.2 Normal, denied, interrupted, and retry flows

- **Normal flow:** Agent obtains a pair token via `control.Client.RequestRelayTokens` (`internal/agent/control/relay_tokens.go:260`), dials relay (direct or via `DialHTTPConnect`), completes TLS 1.3 + `CLIENT_HELLO`/`SERVER_HELLO`/`CLIENT_AUTH`, receives `SERVER_AUTH_OK`, admits additional peers via `PAIR_ADMIT`, and exchanges encrypted WireGuard packets via `MuxBind`.
- **Token renewal:** Agent proactively calls `RequestRelayTokens` for a fresh token before `session_max_unix_s` (and `4 min` `initial value` before a `5 min` token's `expires_at` if keeping a warm token ready for reconnect, `P2-04` §13.5). Submitting `PAIR_ADMIT` replaces the pair's lease without packet loss (`SC-P205-06`).
- **Denied flow:** Missing, truncated, oversized, forged, wrong-audience, wrong-scope (`0x02`), expired, replayed, revoked, or bad-proof submissions return fixed `CLOSE(auth_failed)` (no oracle) without forwarding or logging secrets.
- **Interrupted flow (relay state stale `> 5 min`):** Open pairs continue until their `session_max_unix_s` (or until revoked once state resumes); new `CLIENT_AUTH` and `PAIR_ADMIT` return `CLOSE(state_stale)` / `PAIR_CLOSED(refused)` (ADR-166).
- **Retry flow:** On connection loss, agent reconnects with full jitter backoff (`1 s` to `60 s`, `initial value`, matching ADR-046) using a **fresh unused token** fetched from the controller (ADR-165). If the controller is unreachable for `> 5 min`, new relay connections fail closed until the controller returns.

## 06 — Functional requirements

| Requirement | P2-05 obligation | Observable result | Planned test |
|---|---|---|---|
| `FR-19` | Expose a ready-to-use relay send/receive interface through `MuxBind` so `P2-06` can send the first WireGuard packet over relay while direct probing runs. | First encrypted packet crosses relay without waiting for direct NAT traversal. | `TestMuxBind_RelaySendReceiveFirstPacket` |
| `FR-22` | Fail closed on TLS downgrade, bad cert, proxy failure, invalid token, bad proof, stale relay state, or malformed framing. | Zero plaintext or unauthenticated packets forwarded; zero direct fallback when proxy is configured. | `TestAB10_Relay_*` |
| `FR-23` | Forward WireGuard ciphertext by `dest_node_pubkey` over TLS 1.3 TCP `443` (`initial value`); open no UDP `3479` listener (ADR-168). | Encrypted packet arrives at matching peer; UDP `3479` unbound. | `TestRelayForward_CiphertextByDestKey`, `TestRelayServer_NoUDP3479` |
| `FR-24` | Require valid controller-signed token + TLS-session-bound proof before any forwarding; enforce replay, expiry, revocation, quotas, and `scope == 0x01`. | All negative token/proof/quota cases rejected without forwarding. | `TestAB08_RelayForward_*` |
| `FR-26` | Hold no WireGuard private key and no token-signing private key on the relay; controller never carries user packets. | Synthetic plaintext canary never appears on relay capture or controller. | `TestAB09_RelayForward_CiphertextOnlyAndMetadataDoc` |

No existing functional requirement is weakened.

## 07 — Quality targets and measurement

Scale context (`Q-02`, ADR-126): `5` networks, `50` nodes per network (`250` nodes total), `20` concurrent relayed sessions (`target` / `initial target`), `1` relay (`Q-03`).

- **Existing ADR-126 targets (unmeasured):** direct path setup p95 `<= 10 s` (`target`); netmap fan-out `<= 5 s` (`target`); controller resident memory `<= 256 MiB` (`target`).
- **Relay overhead (`docs/PERFORMANCE/00-TARGETS-AND-METHOD.md`):** relay latency overhead, relay CPU/memory, and TCP/TLS bytes per delivered payload byte remain **unresolved targets** pending `P2-11` measurement (`Q-02`, `Q-03`). No throughput or latency number is promised here.
- **Estimated memory envelope (unmeasured `estimate` from section 13.7 `initial value` caps):**
  - Replay cache: `65536 × ~40 B ≈ 2.6 MiB` (`P2-04` §13.4).
  - At `Q-02` load (`20` relayed sessions = `40` directed pairs): `<= 40 × 128 KiB ≈ 5 MiB` pair queue payload + `<= 250` goroutine pairs.
  - Worst case: `64 MiB` queued payload for all connections together (`GlobalQueueMaxBytes`). The per-connection caps alone would allow `512 MiB`.
- **Measurement plan (`P2-11`):** Measure p50/p95/p99 RTT overhead vs matched direct path, relay RSS/CPU at `20` concurrent relayed sessions, slow-receiver isolation (one throttled receiver vs healthy pair), and reconnect-storm CPU/memory, recording host, kernel, Go version, commit, and failure counts.

## 08 — Architecture and trust boundaries

```text
+----------------------------------+          +----------------------------------+
| Node A: zedhubd (Linux)          |          | Node B: zedhubd (Linux)          |
|  WG TUN + inet zedhub_filter     |          |  WG TUN + inet zedhub_filter     |
|  wireguard-go <-> MuxBind        |          |  wireguard-go <-> MuxBind        |
|    (direct UDP | *RelayEndpoint) |          |    (direct UDP | *RelayEndpoint) |
|  relayclient (1 conn per relay)  |          |  relayclient (1 conn per relay)  |
+--------+-------------------------+          +-------------------------+--------+
         |                                                              ^
         | (optional HTTP CONNECT proxy, ADR-050/081)                   |
         | end-to-end TLS 1.3 (ALPN "zedhub-relay/1", TCP 443)          |
         v                                                              |
+-----------------------------------------------------------------------+--------+
| zedhub-relay (Linux VPS, public IP, ADR-021; NO UDP 3479, ADR-168)             |
|  TLS 1.3 listener (cert/key) -> frame parser (4 B hdr, cap 2048 B)             |
|  Verifier (pub keys, replay cache, block list, compromised keys, 5m stale)     |
|  Router (network_id, node_id) -> non-blocking per-pair queues -> RR writer     |
|  STUN UDP 3478 (P2-01, separate) | FetchState outbound TLS 1.3 (ADR-166)       |
+----------------------------------+---------------------------------------------+
                                   |
                                   v outbound TLS 1.3 gRPC (30 s, ADR-166)
                        +----------------------+
                        | zedhub-controller    |
                        | (no user packets)    |
                        +----------------------+
```

- **Plaintext locations:** Only Node A and Node B (before WireGuard encryption and after decryption).
- **Private-key holders:** Node A/B hold their own Ed25519 machine key and Curve25519 WireGuard/disco keys. Controller holds token-signing Ed25519 private key. Relay holds its own Ed25519 feed identity key and its TLS server certificate private key only.
- **Residual metadata (`AB-09`):** The relay observes client source IP, TLS SNI, packet lengths, timing, `network_id`, `source_node_id`, `source_node_pubkey`, and `dest_node_pubkey`. No anonymity or traffic-analysis resistance is claimed.
- **Proxy boundary:** An HTTP `CONNECT` proxy sees only the destination `host:port` (plus Basic proxy auth if configured) and opaque TLS 1.3 ciphertext. TLS-inspection proxies are rejected (`ADR-050`).

## 09 — Control protocol contract

No changes to `ControlService.Connect` RPCs, netmap digests, or `RelayControlService.FetchState` unless **`OD-P205-02` option (a)** is approved:
- If `OD-P205-02` option (a) is approved, `RelayTokenPayload` (`internal/relaytoken/token.go`) adds `source_machine_pubkey[32]` (Ed25519) before `P2-04` tokens are deployed (updating `MinPayloadBytes`/`MaxPayloadBytes`/`MinWireBytes`/`MaxWireBytes` by `+32` bytes and adjusting `MaxTokenBytes` check in `internal/controlproto` if `RelayTokenResult.token` caps at `627` → `659` bytes). `buf lint` and `buf breaking` must pass.
- Under `OD-P205-02` option (b), zero changes occur to `proto/zedhub/control/v1/control.proto`, `proto/zedhub/relay/v1/relay.proto`, `internal/controlproto`, or `internal/relaytoken`.
- Protocol `1.0` streams remain unchanged (`ADR-167`). Agents request relay tokens solely via `control.Client.RequestRelayTokens` (`internal/agent/control/relay_tokens.go:260`) on protocol `1.1` streams.

## 10 — Data plane and WireGuard

### 10.1 How a relayed packet reaches WireGuard through `MuxBind`

Existing code (`internal/agent/wg/mux_bind.go`, `internal/agent/wg/device_linux.go`):
- `startUserspaceDeviceLocked()` (`device_linux.go:296`) wraps `conn.NewDefaultBind()` in `NewMuxBind(...)` and passes it to `device.NewDevice(tunDev, muxBind, ...)`.
- `MuxBind.Open(port)` (`mux_bind.go:62`) returns wrapped `ReceiveFunc`s that demultiplex STUN packets (zeroing `sizes[i]`) and leave WireGuard packets untouched.
- `MuxBind.Send(bufs, ep)` (`mux_bind.go:116`) forwards directly to `b.inner.Send(bufs, ep)`.
- `peerConfig` (`internal/agent/wg/peer_config.go:12`) reconciles peers and removes/re-adds a peer if a pinned endpoint transitions to `nil` (`peer_config.go:36-41`).
- `verifyWGPeers` (`internal/agent/wg/device_linux.go:779-810`) checks exact `netip.AddrPort` equality against `*want.Endpoint` **only when `want.Endpoint != nil`**.

Required `P2-05` additions (userspace `wireguard-go` only per ADR-118; no kernel WireGuard claim):
1. **`RelayEndpoint` (`internal/agent/wg/relay_endpoint.go`):** Implements `conn.Endpoint` (`ClearSrc`, `SrcToString`, `DstToString`, `DstToBytes`, `DstIP`). Holds `relayID` (16 B UUID bytes), `peerPubKey` (32 B), and a synthetic numeric `netip.AddrPort` (`OD-P205-09`). `DstToBytes()` returns a deterministic `48`-byte key `(relayID || peerPubKey)` so WireGuard distinguishes relayed peers and relays cleanly. `DstIP()` returns the synthetic `100::/64` address so cookie rate limiting does not collapse unrelated peers into one bucket (`OD-P205-09`). Constructed **only** by the agent's relay path controller; `MuxBind.ParseEndpoint(s)` (`SC-P205-08`) **never** returns a `*RelayEndpoint`.
2. **Inbound (`MuxBind.Open`):** Appends one extra `conn.ReceiveFunc` (`relayReceive`) reading from a bounded in-memory channel `relayInCh` (capacity `256` packets, `initial value`, never closed; selects on `state.closed`/stop signal so `Close()` unblocks cleanly). Each dequeued packet copies ciphertext into `packets[i]`, sets `sizes[i]`, and assigns `eps[i] = &RelayEndpoint{...}`. **Drop policy:** `EnqueueRelayPacket` uses non-blocking send; on full queue it drops newest and increments `droppedRelayIn`.
3. **Outbound (`MuxBind.Send`):** Type-switches `ep`:
   - If `rep, ok := ep.(*RelayEndpoint)`: looks up the registered `RelaySender` callback (atomic pointer/interface guarded by `RWMutex`, never held during send) and submits each buffer non-blockingly for `(rep.relayID, rep.peerPubKey)`. Returns `nil` or a bounded error without calling `b.inner.Send` and without falling back to direct UDP (Hard rule 3).
   - Otherwise: calls `b.inner.Send(bufs, ep)` unchanged (direct UDP and STUN unaffected).
4. **Kernel-visible / UAPI-visible endpoint, `Verify` readback, and pinned endpoints:**
   - Because Linux uses userspace `wireguard-go` only (`ADR-118`), there is **no** kernel WireGuard endpoint table; `wgctrl.Device(name)` reads `wireguard-go` UAPI (`endpoint.DstToString()`).
   - Under `OD-P205-09` option (a), `DstToString()` returns a synthetic address of the range `100::/64` (item 6), checked against the pinned `wgctrl` in unit tests. `zedhub status` and `zedhub ping` (`P2-06`/`P2-10`) **must** read actual path state from the relay/path manager and never display the synthetic address as a peer endpoint.
   - On protocol `1.1` streams, `ADR-169` states the agent **no longer pins** the administrator's endpoint as the sole WireGuard endpoint, so `spec.Peers[i].Endpoint` is `nil`. `verifyWGPeers` (`device_linux.go:798`) therefore skips endpoint equality while still strictly verifying `PublicKey`, exact `/32` and `/128` `AllowedIPs`, interface addresses, MTU `1280`, and routes.
   - On protocol `1.0` streams, `spec.Peers[i].Endpoint` remains pinned exactly as in Phase 1 (`peer_config.go:36-41` handles `1.0 -> 1.1` unpinning by removing and re-adding the peer).
5. **Inbound packet filter and AllowedIPs:** Relayed packets decrypted by `wireguard-go` emerge on the exact same TUN interface and pass through `inet zedhub_filter` (`pre_frag`, `in_filter`, `fwd_filter`, `echo_in`, ADR-055) identically to direct UDP packets. `AllowedIPs` remain exact `/32` and `/128` host addresses (Hard rule 6).

6. **Endpoint roaming in `wireguard-go`:** `Peer.SetEndpointFromPacket` (`device/peer.go:279` of the pinned module) moves a peer's endpoint to the source of every authenticated packet. One packet that arrives over the relay would move a peer from a confirmed direct path back to the relay, and the other way round, which bypasses ADR-170. The solution:
   - The path code registers each path-managed peer with `MuxBind` and gets a **path endpoint**: one stable object per peer key with a unique synthetic address in the discard-only range `100::/64` (RFC 6666). This address is what `OD-P205-09` calls the synthetic numeric endpoint, and a packet that reached the kernel by mistake would go nowhere. The peer is configured with this address through `wgctrl`, so `Verify` keeps its exact endpoint check.
   - The device is created with `DisableSomeRoamingForBrokenMobileSemantics()`, called before any peer exists. A peer that is created with an endpoint then never roams. This also fixes the endpoint of peers pinned on 1.0 streams, as ADR-091 describes them. Peers without an endpoint still learn it from authenticated packets.
   - `MuxBind.Send` with a path endpoint reads the path that is currently chosen for the peer: none (the send fails, no fallback), direct (one numeric address) or relay (one relay). Only the path code changes this choice. Received packets never do.
   - A received relay packet carries a relay endpoint for `(relay, peer key)`. `wireguard-go` uses it only to answer that packet, for example with a cookie reply.
   A test sends packets over both paths at once and shows that the chosen path does not change. `P2-05` uses this for the relay path; `P2-06` and `P2-07` define the choice.

### 10.2 MTU on TCP/TLS relay

- `TunnelMTU` remains **`1280` bytes** (`initial value`, ADR-092, `internal/agent/wg/wg.go:22`).
- Maximum WireGuard packet for a `1280`-byte IP packet is `1280 + 32 = 1312` bytes (Type 4 header `16` B + Poly1305 tag `16` B; `1280` is already 16-byte aligned).
- Relay frame overhead on TCP/TLS is `4` B header + `32` B pubkey = `36` B, so max frame on the wire for MTU `1280` is `1348` bytes. `DATA` frames allow `32..1500` B WireGuard payloads (`initial value`, `SC-P205-11`).
- Because TCP is a byte stream segmented at the path MSS (e.g., `~1300` B on the `1360` B minimum underlay of ADR-092), a `1348`-byte relay frame plus TLS 1.3 record overhead (`22` B) splits across TCP segments rather than failing with `EMSGSIZE`. This avoids the UDP `1360`-byte fit problem deferred to `PG-50` (`ADR-168`), at the cost of potential TCP-over-WireGuard head-of-line delay on lossy links.

## 11 — Agent and local host integration

- **HTTP `CONNECT` proxy (`ADR-050`, `ADR-081`, `ADR-093`, `OD-P205-06`):** `internal/agent/relayclient/dial.go` calls `control.DialHTTPConnect(ctx, proxyCfg, net.JoinHostPort(dialHost, port))` (`internal/agent/control/proxy.go:295`) when `proxyCfg != nil`, then runs TLS 1.3 (`tls.Client`) inside the returned `net.Conn` with `ServerName = entry.tls_server_name` and `NextProtos = []string{"zedhub-relay/1"}`. Any proxy error or TLS error fails closed with **zero** fallback to a direct TCP connection (`AB-10`). With a proxy, `dialHost` is always `entry.hostname`, so the `CONNECT` target matches the TLS server name. Without a proxy, the agent may use a validated literal from `entry.addresses` when DNS fails.
- **TLS verification (`OD-P205-07`):** Agent enforces `MinVersion = MaxVersion = tls.VersionTLS13`, `InsecureSkipVerify = false`, exact `ServerName = entry.tls_server_name`, and `VerifyConnection` requiring `VersionTLS13` and `NegotiatedProtocol == "zedhub-relay/1"`. Root CAs come from optional `relayCAFile` (`cafile.Load`, `<= 64 KiB`, root-owned) or OS system roots when unset.
- **No token persistence:** Relay tokens remain in memory only inside `relayclient` and are zeroed (`Token.Zero()`) right after `CLIENT_AUTH`/`PAIR_ADMIT` transmission or stream close (`AB-21`, `P2-04` §11).
- **Local socket / privileges:** No new local socket command or operator permission is added by `P2-05` (`ADR-044`, `ADR-059`, `AB-20`).

## 12 — NAT traversal, roaming and path selection

`P2-05` does not implement STUN discovery (`P2-01`), disco probing (`P2-02`), candidate exchange (`P2-03`), home-relay selection (`P2-06`), path switching (`P2-07`, ADR-170), port mapping (`P2-08`), or roaming orchestration (`P2-09`). `P2-05` provides the transport primitives `P2-06` and `P2-09` call (section 22.1). On a network change, closing the dead relay TCP connection and reopening with a fresh token cleanly replaces the stale connection on the relay (`OD-P205-03`).

## 13 — Relay behavior and resource limits

### 13.1 TLS 1.3 listener and certificate source (`OD-P205-01`)

- Listens on the configured explicit TCP `addr:port` (default port `443`, `initial value`, ADR-039; supports 1 IPv4 and/or 1 IPv6 literal, rejecting `4-in-6`, zone IDs, multicast, broadcast, mirroring `internal/relay/config/config.go:275-285`). Single-host co-location with `zedhub-controller` binds separate addresses (`ADR-039`).
- **No UDP `3479` listener** opens (`ADR-168`). STUN on UDP `3478` (`internal/relay/stunserver`) remains separate.
- TLS config: `MinVersion: tls.VersionTLS13`, `MaxVersion: tls.VersionTLS13`, `NextProtos: []string{"zedhub-relay/1"}`, `ClientAuth: tls.NoClientCert` (node auth is at application layer via token + proof of possession), `GetCertificate` returning an `atomic.Pointer[tls.Certificate]`.
- Certificate and key files: loaded from `relay.tlsCertFile` and `relay.tlsKeyFile` with Linux root-only, non-symlink, `O_NOFOLLOW`, `O_NONBLOCK`, `<= 64 KiB` regular-file checks (mode `0600` required for private key, `<= 0644` non-group/world-writable for cert, mirroring `internal/relay/config/load_linux.go` and `serve.ReadTLSFile` ADR-121 with `10 s` read deadline ADR-141).
- On `SIGHUP`, reload both files atomically; if reload fails or cert/key do not match, retain the previous valid certificate and emit a fixed `tls_reload` failure event without paths or error text (`AB-21`).

### 13.2 Frame format (big-endian, fixed 4-byte header)

```text
 0               1               2               3
+---------------+---------------+---------------+---------------+
|    version    |     type      |          length (u16be)       |
+---------------+---------------+---------------+---------------+
|                      payload (length bytes)                   |
+---------------------------------------------------------------+
```

- `version` (`u8`): must be `0x01`. Any other value closes the connection (`CLOSE(unsupported_version)`).
- `type` (`u8`): one of `0x01..0x0C` below. Unknown types close the connection (`CLOSE(protocol_error)`).
- `length` (`u16be`): checked against the exact `(min, max)` bounds for `(type, direction, phase)` **before** allocating or reading the payload body (`Hard rule 9`, `AB-04`). Hard ceiling: `MaxFramePayloadBytes = 2048` (`initial value`, max wire frame `2052` B).
- Partial TCP reads use `io.ReadFull` bounded by connection deadlines; zero trailing bytes exist between frames.

| Type | Name | Direction | Allowed phase | Payload size (B) | Payload layout |
|---:|---|---|---|---:|---|
| `0x01` | `CLIENT_HELLO` | A → R | `WAIT_HELLO` | `4` (exact) | `min_major(u8) \|\| max_major(u8) \|\| min_minor(u8) \|\| max_minor(u8)` |
| `0x02` | `SERVER_HELLO` | R → A | `WAIT_HELLO` | `70` (exact) | `sel_major(u8) \|\| sel_minor(u8) \|\| server_nonce[32] \|\| relay_id_ascii[36]` |
| `0x03` | `CLIENT_AUTH` | A → R | `WAIT_AUTH` | `471..725` (`OD-P205-02`(a)) | `token_len(u16be) \|\| token_wire(405..659) \|\| proof_sig[64]` |
| `0x04` | `SERVER_AUTH_OK` | R → A | `WAIT_AUTH` | `40` (exact) | `dest_node_pubkey[32] \|\| session_max_unix_s(i64be)` |
| `0x05` | `PAIR_ADMIT` | A → R | `ACTIVE` | `407..661` (`OD-P205-02`(a)) | `token_len(u16be) \|\| token_wire(405..659)` |
| `0x06` | `PAIR_ADMITTED` | R → A | `ACTIVE` | `40` (exact) | `dest_node_pubkey[32] \|\| session_max_unix_s(i64be)` |
| `0x07` | `PAIR_CLOSED` | R → A | `ACTIVE` | `33` (exact) | `dest_node_pubkey[32] \|\| reason(u8)` |
| `0x08` | `DATA_SEND` | A → R | `ACTIVE` | `64..1532` (`init val`) | `dest_node_pubkey[32] \|\| wg_ciphertext[32..1500]` |
| `0x09` | `DATA_RECV` | R → A | `ACTIVE` | `64..1532` (`init val`) | `src_node_pubkey[32] \|\| wg_ciphertext[32..1500]` |
| `0x0A` | `PING` | Both | `ACTIVE` | `8` (exact) | `opaque[8]` |
| `0x0B` | `PONG` | Both | `ACTIVE` | `8` (exact) | `opaque[8]` |
| `0x0C` | `CLOSE` | Both | Any | `1` (exact) | `reason(u8)` |

*(If `OD-P205-02` option (b) is chosen instead of (a): `SERVER_HELLO` adds `server_ephem_pubkey[32]` → `102` B; `token_wire` stays `373..627` B; `CLIENT_AUTH` holds a `32`-byte HMAC tag → `407..661` B; `PAIR_ADMIT` is `375..629` B.)*

`CLOSE.reason` (`u8`): `0x00` `normal`, `0x01` `protocol_error`, `0x02` `unsupported_version`, `0x03` `auth_failed`, `0x04` `state_stale`, `0x05` `rate_limited`, `0x06` `replaced`, `0x07` `shutdown`, `0x08` `timeout`, `0x09` `revoked`.
`PAIR_CLOSED.reason` (`u8`): `0x01` `refused`, `0x02` `expired`, `0x03` `revoked`, `0x04` `key_compromised`, `0x05` `pair_limit`.

### 13.3 Handshake and version negotiation

1. Agent connects over TLS 1.3 (`ALPN "zedhub-relay/1"`) and sends `CLIENT_HELLO` offering `(1.0..1.0)`.
2. Relay rejects zero major, inverted range (`min > max`), or disjoint range with `CLOSE(unsupported_version)` and closes. Otherwise selects highest common minor (`1.0`).
3. Relay sends `SERVER_HELLO` with 32 fresh `crypto/rand` bytes (`server_nonce`) and its canonical 36-byte `relay_id`.
4. Agent verifies selected version is within its offer and `relay_id` matches the `RelayEntry.relay_id` it dialed.
5. Both sides compute `ekm = cs.ExportKeyingMaterial("EXPORTER-zedhub-relay-v1", nil, 32)`. Failure closes the connection (`AB-10`).

### 13.4 Proof of possession bound to the TLS session (`OD-P205-02`)

Under recommended option **(a)** (`source_machine_pubkey[32]` Ed25519 added to `RelayTokenPayload`):
- Exact signed transcript (`241` bytes, big-endian, no padding, no trailing bytes):
  1. `domain`: ASCII `"zedhub.relay.v1/node-proof/v1"` (`29` B)
  2. `selected_major`: `u8` (`1` B)
  3. `selected_minor`: `u8` (`1` B)
  4. `ekm`: TLS 1.3 exporter bytes (`32` B)
  5. `server_nonce`: from `SERVER_HELLO` (`32` B)
  6. `relay_id`: `u16be(36)` + canonical UUID (`38` B)
  7. `network_id`: `u16be(36)` + canonical UUID (`38` B)
  8. `source_node_id`: `u16be(36)` + canonical UUID (`38` B)
  9. `token_sha256`: `SHA-256(token_wire)` (`32` B)
- Signature: raw RFC 8032 Ed25519 (no pre-hash, no Ed25519ph/ctx) verified against `claims.SourceMachinePubKey`.
- **Why a stolen token alone fails:** Without the node's Ed25519 machine private key, the attacker cannot sign the live TLS 1.3 `ekm` and fresh `server_nonce`. Replay on another TLS connection fails because `ekm` and `server_nonce` differ.
- **Validation order before replay insertion (`SC-P205-04`):** (1) frame/token size & parse, (2) state loaded & fresh (`<= 5 min` monotonic), (3) `key_id` lookup & key expiry, (4) controller Ed25519 signature, (5) `relay_id`, `controller_id`, `transport_scope == 0x01`, (6) `not_before`/`expires_at` (`30 s` skew) & hard `session_max_unix_s` (no grace), (7) revocation & compromised keys, (8) **proof of possession**, (9) atomic `ReplayCache` check-and-insert (re-checking state if `SetState` ran concurrently).

### 13.5 One connection per relay, pair admissions, renewal, and block list

- One authenticated connection is indexed by `(network_id, source_node_id)` (`ADR-164`). Each admitted peer is stored under `dest_node_pubkey` inside that connection's pair map (at most `49` entries, `initial value`).
- **Secondary `PAIR_ADMIT`:** Relay verifies `claims.NetworkID`, `claims.SourceNodeID`, `claims.SourceMachinePubKey` (option a), and `claims.SourceNodePubKey` all match the connection's authenticated identity. Mismatch closes the connection (`CLOSE(auth_failed)`).
- **Renewal:** A valid `PAIR_ADMIT` for an already-admitted `dest_node_pubkey` replaces its `Admission` (`KeyID`, `IssuedAt`, `SessionMax`, `Deadline`) in place (`SC-P205-06`).
- **Block list & compromised keys (`ADR-166`):** On every successful `FetchState` update (via hook on `Verifier.SetState`) and every `1 s` (`initial value`), the relay iterates active connections/pairs calling `Verifier.Revoked(adm)` and checking monotonic `adm.Deadline`:
  - Compromised `KeyID`, global cutoff, or node block covering `src` or `dst` immediately removes the pair and sends `PAIR_CLOSED(revoked|key_compromised)`.
  - If a node block matches `src` itself, every pair on that connection is closed and the connection closes with `CLOSE(revoked)`.
  - Routine key rotation (key absent from `Keys`, not in `CompromisedKeys`) does **not** end open pairs (`internal/relaytoken/verifier.go:404-410`).

### 13.6 Relay state older than 5 minutes (`ADR-166`)

- `Verifier.SetState` records monotonic fetch time; `stateFresh` enforces `age <= 5 min` (`internal/relaytoken/verifier.go:420-423`, `MaxStateAge = 5 * time.Minute`, `initial value`).
- Before the first successful `FetchState`, and while `age > 5 min`:
  - New `CLIENT_AUTH` returns `CLOSE(state_stale)` and closes.
  - New `PAIR_ADMIT` (including renewals) returns `PAIR_CLOSED(refused)`.
  - Already-open pairs continue forwarding until their `session_max_unix_s` (or until revoked after feed recovery).

### 13.7 Queues, drop policy, rate limits, and keepalives (all `initial value`, `SG-03`)

| Limit / timer | Initial value | Enforcement / overflow behavior |
|---|---|---|
| `MaxConcurrentTLSHandshakes` | `20` per source IP / `200` global | Drop TCP before TLS handshake (mirrors ADR-060). A connection holds its slot until `CLIENT_AUTH` succeeds or it closes, so clients that stop after TLS cannot fill `MaxConnectionsGlobal`. |
| `TLSHandshakeRate` | `10/s` burst `20` per IP / `100/s` burst `200` global | Drop TCP before TLS handshake (mirrors ADR-060) |
| `AuthRate` (`CLIENT_AUTH`) | `20/s` burst `40` per IP / `200/s` burst `400` global | Close before Ed25519 verify (mirrors ADR-060) |
| `PairAdmitRateGlobal` (`PAIR_ADMIT`) | `200/s` burst `400` | Return `PAIR_CLOSED(refused)` before Ed25519 verify. No limit per IP: a node may admit 49 peers in one batch, and several nodes can share one address. |
| `PairAdmitRatePerConn` | `1/s` sustained, burst `49` | Return `PAIR_CLOSED(refused)` (burst covers 49-peer batch) |
| `HandshakeDeadline` | `10 s` | Close socket (`CLOSE(timeout)`) if `CLIENT_AUTH` incomplete |
| `WriteDeadline` | `5 s` per frame write | Close stalled recipient (`CLOSE(timeout)`); mirrors ADR-046 |
| `CloseWriteDeadline` | `1 s` | Best-effort `CLOSE` write before socket close |
| `MaxConnectionsGlobal` | `512` | Refuse TCP accept/handshake (`CLOSE(rate_limited)`) |
| `MaxConnectionsPerNode` | `1` per `(network_id, source_node_id)` | Replace old after new auth (`OD-P205-03`) |
| `MaxPairsPerConnection` | `49` | `PAIR_CLOSED(pair_limit)` (matches ADR-046/090) |
| `MaxPairsGlobal` | `4096` | `PAIR_CLOSED(pair_limit)` |
| `MaxFramePayloadBytes` | `2048` B (`2052` B wire) | Close (`CLOSE(protocol_error)`) before allocating body |
| `MaxRelayPacketBytes` | `1500` B (`32` B min) | Close (`CLOSE(protocol_error)`) |
| `PairQueue` (per `(dst_conn, src_pubkey)`) | `64` packets OR `128 KiB` | Non-blocking drop-newest (`OD-P205-05`); counter incremented |
| `ConnQueueMaxBytes` (per `dst_conn`) | `1 MiB` | Non-blocking drop-newest (`reason="conn_queue_full"`) |
| `GlobalQueueMaxBytes` (all connections) | `64 MiB` | Non-blocking drop-newest (`reason="global_queue_full"`); protects a small relay VPS |
| `ControlQueueEntries` (per `dst_conn`) | `16` | Priority ahead of `DATA_RECV`; full closes stalled conn |
| `NodeIngressLimit` | `4000` fps (burst `8000`) & `10 MiB/s` (burst `2 MiB`) | Drop `DATA_SEND` frames; keep connection & keepalives alive |
| `GlobalIngressLimit` | `40000` fps (burst `80000`) & `50 MiB/s` (burst `10 MiB`) | Drop `DATA_SEND` frames; increment `rate_global` |
| `KeepaliveInterval` | `20 s` idle | Both sides send `PING(8 B)`; never extends token/session |
| `DeadPeerTimeout` | `60 s` without any valid frame | Close socket and remove connection from registry |
| `RevocationSweepInterval` | `1 s` (+ immediate on `SetState`) | Remove revoked/expired pairs immediately |
| `ShutdownGrace` | `5 s` (matches ADR-121 / `stunserver.ShutdownTimeout`) | Send `CLOSE(shutdown)`, close listeners, join all goroutines |

Per-source IP buckets use the direct TCP peer IP (relays do not sit behind Cloudflare Tunnel, ADR-021; IPv6 keyed by `/64` prefix matching `internal/relay/stunserver/ratelimit.go:47-51`). No proxy header (`X-Forwarded-For`) is ever trusted.

### 13.8 Duplicate connections and cross-relay pairs

- **Duplicate node (`OD-P205-03`):** Registry swap happens atomically under lock **after** full auth + proof of possession of the new connection. Old connection receives `CLOSE(replaced)` and exits; its defer removes its registry entry **only if** `registry[key] == oldConn` (pointer compare, preventing a closing old connection from deleting the new connection).
- **Different relays (`OD-P205-04`):** No relay-to-relay mesh exists in Phase 2. If `peerB` uses a different home relay than `peerA`, `peerA` opens an additional outbound connection (still 1 per relay per ADR-164) to `peerB`'s relay with a token issued for that relay.

### 13.9 Graceful shutdown

On `SIGINT`/`SIGTERM` (`cmd/zedhub-relay/main.go:45`): stop accepting new TCP connections, cancel connection contexts, send best-effort `CLOSE(shutdown)` within `CloseWriteDeadline` (`1 s`), close active sockets to unblock readers/writers, wait for all reader, writer, sweep, and accept goroutines up to `ShutdownTimeout` (`5 s`, `initial value`, ADR-121), zero in-memory identity and token buffers, and emit `shutdown` event.

## 14 — Keys, enrollment and lifecycle

- Relay holds **no** WireGuard private key, **no** token-signing private key, and **no** pre-auth keys (`FR-26`).
- Relay Ed25519 identity key (`internal/relay/identity`) stays strictly for `FetchState` (`ADR-166`).
- TLS server private key stays in root-owned `0600` file on the relay VPS (`OD-P205-01`).
- Token lifetime (`5 min`), `session_max_unix_s` (`min(lease, src_key_not_after - 300, dst_key_not_after - 300)`), and signing-key rotation/compromise follow [`P2-04` §13–14](P2-04-relay-tokens-and-map.md).
- If `OD-P205-02` option (a) is approved, `source_machine_pubkey` is verified strictly inside the relay handshake and never stored to disk or logged.

## 15 — Identity, admin authorization and network ACL

- Relay admission never grants overlay access or replaces receiving-agent policy (`Hard rule 5`).
- `AllowedIPs` remain exact `/32` and `/128` host addresses (`Hard rule 6`).
- Every decrypted packet exiting `wireguard-go` from a `*RelayEndpoint` passes the exact same `inet zedhub_filter` checks as a direct UDP packet (`ADR-055`).
- Ungranted peers cannot obtain pair tokens from the controller (`P2-04` §15.1) and cannot send through the relay.

## 16 — Data model, transactions and migration

Not applicable to `P2-05`. No SQLite table or migration is added; `P2-04` migration `00008_relays.sql` already defines `relays`, `relay_map_state`, `relay_signing_keys`, and `relay_revocations`. Relay forwarding state, replay cache, queues, and active connections are strictly volatile in memory (`ADR-165`).

## 17 — REST API, CLI and console

Not applicable to `P2-05`. No `/api/v1` route, `zedhub` CLI command, or console screen is added (`zedhub netcheck` belongs to `P2-10`; relay map management belongs to `P2-04` / P3+). `zedhub-relay --config` gains the optional strict JSON `relay` object (`listen`, `tlsCertFile`, `tlsKeyFile`, `SC-P205-10`); `zedhubd` `agent.json` gains optional `relayCAFile` if `OD-P205-07` option (a) is approved.

## 18 — Addressing, routing and DNS

Not changed by `P2-05`. Overlay IPv4/IPv6 allocation, host routes, and P3 DNS remain outside this card's boundary.

## 19 — Failures, recovery and compatibility

| Failure class | Specified behavior |
|---|---|
| Controller unreachable `> 5 min` | Open relay pairs continue until `session_max_unix_s`; new `CLIENT_AUTH` / `PAIR_ADMIT` fail closed once tokens expire (`ADR-165`). Relay refuses new admissions once `FetchState` age `> 5 min` (`ADR-166`). |
| Relay restarts | In-memory sessions and replay cache reset (window bounded by `<= 5 min` token TTL and block list, `ADR-165`); relay refuses new admissions until its first `FetchState` succeeds (`ADR-166`). |
| Relay TLS cert invalid / expired / TLS 1.2 offered | Agent refuses connection (`AB-10`); no plaintext or `InsecureSkipVerify` fallback. |
| HTTP `CONNECT` proxy down / `407` / TLS-inspection cert | Agent fails closed with zero direct fallback (`ADR-050`, `ADR-081`). |
| One recipient stalls / drops TCP read | Only that recipient's bounded queues fill and drop newest; sender read loop and other pairs are unaffected; stalled recipient closes after `WriteDeadline` (`5 s`). |
| Direct path works while relay drops | Relay failure never alters or removes working direct WireGuard peer paths (`docs/PROTOCOL/03-RELAY-PROTOCOL.md`). |
| Clock skew | Token checks use `MaxClockSkew = 30 s` (`initial value`, `P2-04` §13.3) with zero grace past `session_max_unix_s`; open pairs and `FetchState` staleness use monotonic time. |
| Mixed versions | Unsupported `CLIENT_HELLO` version returns `CLOSE(unsupported_version)` and closes. Phase 1 agents (`1.0` control stream) never receive relay maps or tokens (`ADR-167`). |

## 20 — Threats, abuse cases, controls and detection

| AB ID | Scenario in P2-05 | Preventive control | Detection / observability | Planned negative test |
|---|---|---|---|---|
| `AB-08` | Unauthenticated forwarding, stolen unused token without private key, forged/expired/replayed/revoked/wrong-pair/wrong-relay/UDP-scope token, stalled/flooding client, `PAIR_ADMIT` source mismatch. | Token validation + TLS-1.3-EKM proof of possession (`OD-P205-02`); `ReplayCache`; `5 min` state freshness; `1 s` + `SetState` revocation sweep; per-pair/node/global rate & queue caps (`SC-08`, `SC-09`). | Bounded counters `zedhub_relay_rejected_total{reason}` and `zedhub_relay_frames_dropped_total{reason}` (no IDs/IPs/tokens; `DET-05`, ADR-124). | `TestAB08_RelayForward_*` (section 21) |
| `AB-09` | Relay operator observes traffic/metadata or attempts payload inspection; peer online/offline oracle. | WireGuard ciphertext only; silent drop when `dst` offline (`OD-P205-12`); relay logs emit fixed categories only with zero IPs/IDs/keys/sizes (`SC-01`, `SC-11`). Residual metadata (IPs, timing, sizes, public keys) documented honestly. | Fixed `EventLogger` categories (`DET-05`); capture audit asserts zero plaintext. | `TestAB09_RelayForward_NoPlaintextOrIdentifiers` |
| `AB-10` | TLS 1.2 downgrade, wrong SNI/CA, TLS-inspection proxy, `CONNECT` failure, exporter failure, missing state feed, bad frame version. | TLS 1.3 + ALPN `"zedhub-relay/1"`; `InsecureSkipVerify: false`; no direct fallback on proxy error; fail closed on EKM/state failure (`SC-01`, `SC-02`). | Fixed `EventLogger` `tls` / `state_stale` / `protocol` categories (`DET-05`). | `TestAB10_RelayForward_*` |
| `AB-04` | Oversized frame length, truncated header/body, fragmented TCP reads, unknown frame type, trailing bytes, invalid UTF-8/UUID. | Pre-allocation `length` check against per-type bounds (`<= 2048 B`), `io.ReadFull`, strict phase gate, fuzz targets (`SC-08`). | `zedhub_relay_rejected_total{reason="malformed"\|"oversized"}` (`DET-02`). | `FuzzDecodeRelayFrame`, `FuzzDecodeProofTranscript`, `TestAB04_RelayFrame_BoundsAndFragmentation` |
| `AB-05` | Accept flood, TLS handshake flood, slow-loris pre-auth connections, slow recipient exhausting relay memory, duplicate reconnect storm. | Pre-TLS concurrency/rate caps, `10 s` handshake deadline, `512` max conns, `1 MiB` conn queue cap, `5 s` write deadline, pointer-safe replacement (`SC-08`). | `zedhub_relay_connections_active`, `zedhub_relay_frames_dropped_total` (`DET-02`). | `TestAB05_RelayForward_SlowConsumerAndFloodBounds` |
| `AB-03` | Node A tries to spoof Node C's `src_node_pubkey` inside `DATA_SEND` or send unauthorized tunnel source IP. | Relay ignores sender identity on wire and writes authenticated `src_node_pubkey` into `DATA_RECV`; receiving WireGuard + `inet zedhub_filter` enforce exact `/32` & `/128` `AllowedIPs` (`SC-05`, `SC-06`). | Drop counter on mismatch/ACL (`DET-03`). | `TestAB03_RelayForward_SenderKeyOverwriteAndAllowedIPs` |
| `AB-21` | Tokens, proof signatures, private keys, client IPs, node IDs, or raw errors leaked in relay/agent logs, errors, or metrics. | Fixed sentinel errors; `EventLogger` allowlist; bounded metric labels only; `Token.Zero()` after send; synthetic canary scan (`SC-11`). | `diag.ScanForSecretPatterns` (`DET-08`, ADR-141). | `TestAB21_RelayForward_NoSecretsOrIDsInLogsOrMetrics` |

### 20.1 Metrics and events without identifiers (ADR-124, ADR-125, AB-09, AB-21)

In-process counters (Prometheus `zedhub_*` names reserved for `P4-08` exporter, **no** IP, node ID, network ID, relay ID, key, or token labels):

| Name | Bounded labels | Meaning |
|---|---|---|
| `zedhub_relay_connections_active` | none (gauge) | Currently authenticated connections |
| `zedhub_relay_pairs_active` | none (gauge) | Currently admitted directed pairs |
| `zedhub_relay_bytes_forwarded_total` | `direction="rx"\|"tx"` | Ciphertext payload bytes accepted / enqueued |
| `zedhub_relay_frames_forwarded_total` | `direction="rx"\|"tx"` | Ciphertext frames accepted / enqueued |
| `zedhub_relay_frames_dropped_total` | `reason="pair_queue_full"\|"conn_queue_full"\|"global_queue_full"\|"dst_offline"\|"pair_not_admitted"\|"rate_node"\|"rate_global"` | Dropped data frames by bounded reason |
| `zedhub_relay_rejected_total` | `reason="tls"\|"version"\|"malformed"\|"oversized"\|"auth"\|"proof"\|"state_stale"\|"rate"\|"capacity"\|"timeout"` | Rejected handshakes, frames, or admissions |
| `zedhub_relay_pair_closed_total` | `reason="refused"\|"expired"\|"revoked"\|"key_compromised"\|"pair_limit"\|"disconnect"` | Closed pairs by bounded reason |

`EventLogger` (`internal/relay/stunserver/events.go`) adds fixed events `relay_listen`, `tls_reload`, and `relay_state` with existing allowlisted `outcome` (`success`\|`failure`) and fixed `reason` categories only. Per-connection and per-packet events are **not** logged routinely (`AB-09`, `ADR-125`).

## 21 — Test plan, acceptance and evidence

All tests below are **planned** (none exists or has run). Use synthetic keys, synthetic hostnames (`relay-1.zhlab.test`), and local runs (`make check`, `make test`, `make test-abuse`, `go test -fuzz`, ADR-025/082).

### 21.1 Parallel implementation units

Each unit owns disjoint files and communicates only through the interfaces named below.

| Unit | Files owned | Interfaces exposed / consumed | Tests written first | AB-nn cases |
|---|---|---|---|---|
| **U1: Frame & proof codecs** | `internal/relayproto/frame.go`, `proof.go`, `frame_test.go`, `proof_test.go`, `frame_fuzz_test.go` | Exports `Frame`, `ReadFrame(io.Reader, Phase) (Frame, error)`, `WriteFrame(io.Writer, Frame) error`, `BuildProofTranscript`, `SignProof`, `VerifyProof`, constants/sentinels. Pure stdlib + `controlproto`. | `TestRelayFrame_RoundTripAndFragmentedReads`, `TestRelayFrame_PreAllocLengthAndPhaseGates`, `TestRelayProof_GoldenVectorAndTamper`, `FuzzDecodeRelayFrame`, `FuzzDecodeProofTranscript` | `AB-04`, `AB-08`, `AB-21` |
| **U2: Token verifier split** *(conditional on `OD-P205-02`(a))* | `internal/relaytoken/token.go`, `verifier.go`, `token_test.go`, `verifier_test.go`, `internal/controller/relayissue/*` | Exports `Verifier.Check(wire, now)` + `Verifier.Consume(parsed, now)` (or atomic callback `AdmitWithProof(wire, now, proofFn)`) so failed proof never consumes `token_id` (`SC-P205-04`), plus `SourceMachinePubKey` if Option (a) approved. | `TestRelayToken_AdmitWithProof_FailedProofDoesNotConsume`, `TestRelayToken_MachinePubKeyGoldenVectors` | `AB-08`, `AB-21` |
| **U3: Relay server & router** | `internal/relay/config/config.go`, `load_linux.go`, `internal/relay/forward/{server,conn,router,queues,ratelimit,metrics}.go`, `*_test.go`, `internal/relay/stunserver/events.go`, `cmd/zedhub-relay/main.go` | Consumes U1 + U2 + `relaytoken.Verifier` (`SetState` callback hook) + `feed.Client`. Exports `forward.Server` (`Open`, `Run`, `Close`, `ReloadTLS`, `Stats`, `OnStateUpdate`). | `TestRelayForward_AuthProofAndStaleState`, `TestRelayForward_PairRenewAndBlockList`, `TestRelayForward_DuplicateReplacesOnlyAfterAuth`, `TestRelayForward_SlowPeerNoCrossPairBlock`, `TestRelayForward_RateLimitsAndDeadPeer`, `TestRelayForward_TLSReloadAndShutdown`, `TestRelayServer_NoUDP3479` | `AB-04`, `AB-05`, `AB-08`, `AB-09`, `AB-10`, `AB-21` |
| **U4: Agent relay client** | `internal/agent/config/config.go` (`relayCAFile` if `OD-P205-07`(a)), `internal/agent/relayclient/{dial,client,session}.go`, `*_test.go` | Consumes U1 + `control.DialHTTPConnect` + `tokenFetcher` interface (`RequestRelayTokens`). Exports `relayclient.Client` (`SendPacket(relayID, peerKey, pkt) error`, `Packets() <-chan RelayPacket`, `EnsurePair(ctx, relay, peerKey, peerID) error`, `ClosePair`, `Close`). | `TestRelayClient_TLS13AndALPN`, `TestRelayClient_HTTPConnectNoDirectFallback`, `TestRelayClient_PairAdmitRenewAndZeroToken`, `TestRelayClient_ReconnectAndControllerOutage` | `AB-08`, `AB-10`, `AB-21` |
| **U5: `MuxBind` & `RelayEndpoint`** | `internal/agent/wg/{relay_endpoint,mux_bind,peer_config,device_linux}.go`, `mux_bind_test.go` | Exports `NewRelayEndpoint`, `MuxBind.SetRelaySender`, `MuxBind.EnqueueRelayPacket`, `MuxBind.DroppedRelayIn`. Consumed by `P2-06` and U4. | `TestMuxBind_RelaySendReceiveFirstPacket`, `TestMuxBind_ParseEndpointRejectsRelay`, `TestMuxBind_VerifyUnpinned11AndPinned10`, `TestRelayEndpoint_UniqueDstToBytesAndRedaction` | `AB-03`, `AB-08`, `AB-10` |
| **U6: Abuse & lab harness** | `test/abuse/ab_relay_forward_test.go`, `test/abuse/ab_relay_metadata_test.go`, `test/lab/relay/{run.sh,README.md}` | End-to-end integration of U1–U5 against synthetic `zhlab-` namespaces (section 21.3). | `TestAB08_RelayForward_*`, `TestAB09_RelayForward_*`, `TestAB10_RelayForward_*`, `TestAB03_RelayForward_*`, `TestAB05_RelayForward_*`, `TestAB21_RelayForward_*` | `AB-03`, `AB-04`, `AB-05`, `AB-08`, `AB-09`, `AB-10`, `AB-21` |

*Dependency order:* U1 and U2 run first (parallel); U3, U4, U5 run in parallel against U1/U2 interfaces; U6 integrates all.

### 21.2 Fuzz targets (ADR-082: corpus + `60 s` `initial value` each)

- `FuzzDecodeRelayFrame`: truncated headers, oversized `length`, bad `version`, unknown `type`, phase mismatches, fragmented `io.Reader` boundaries; asserts zero panics and bounded allocations.
- `FuzzDecodeProofTranscript`: wrong domain, length mismatches, trailing bytes, non-canonical UUIDs.
- Existing `FuzzParseRelayToken` (`P2-04`) must be re-run if `OD-P205-02` option (a) extends the token payload.

### 21.3 Lab scenario (`test/lab/relay/run.sh`, shared-VM `zhlab-` isolated)

1. Spin up `zhlab-<run_id>-svc` running `zedhub-controller` (TLS 1.3) and `zhlab-<run_id>-relay` running `zedhub-relay` (TCP `443` + STUN UDP `3478`; verify UDP `3479` is closed, `ADR-168`).
2. Spin up two NATed member namespaces (`nat-a`/`member-a`, `nat-b`/`member-b`) with direct UDP between them **blocked** by nftables, forcing relay-only connectivity (plus an ungranted `member-c` for `AB-12`/`AB-08` checks).
3. Enroll A, B, C; create grant `A -> B`; verify relay-only encrypted ICMPv4/ICMPv6 ping succeeds, reverse `B -> A` ping is denied (`ADR-029`, Hard rule 5), and `member-c` cannot admit `(C -> B)`.
4. Capture packets on `zhlab-<run_id>-relay` with synthetic payload canary; assert canary plaintext is absent (`AB-09`), TLS 1.3 is used on TCP `443`, and relay stderr logs contain zero tokens, keys, IPs, or node IDs (`AB-21`).
5. Run a local HTTP `CONNECT` test proxy (no-auth and Basic) on `zhlab-<run_id>-proxy`: verify relay connects through it with end-to-end TLS 1.3; kill the proxy and verify zero direct fallback (`AB-10`).
6. Disable `member-a` via `admin node disable`: verify relay ends the open pair within `~35 s` (`30 s` fetch + `5 s` margin, `initial value`, ADR-166).
7. Verify clean `SIGTERM` shutdown, zero leaked `zhlab-` namespaces, and unchanged root host routes/links/nftables.

## 22 — Delivery, operations, documentation and open decisions

### 22.1 What `P2-06` needs from `P2-05`

`P2-06` (home relay selection and relay-first delivery) requires these exact `P2-05` surfaces:
1. `relayclient.Client` API: `EnsurePair(ctx, RelayEntry, peerNodeID, peerPubKey)` (fetches token via `control.Client.RequestRelayTokens` on demand, opens/reuses the single connection per relay, sends `CLIENT_AUTH` or `PAIR_ADMIT`), `SendPacket(relayID, peerPubKey, wgPkt)`, `Packets() <-chan RelayPacket`, `ClosePair`, `ConnectionState(relayID)` (connected / connecting / failed / auth-refused), and `Close`.
2. `MuxBind` hooks: `SetRelaySender(fn)` and `EnqueueRelayPacket(relayID, peerPubKey, wgPkt)` plus `NewRelayEndpoint(relayID, peerPubKey, syntheticAddrPort)`.
3. Guaranteed fail-closed errors distinguishing `state_stale`, `auth_failed`, `proxy_failed`, `tls_failed`, `controller_unreachable`, and `capacity` (fixed sentinel errors, no secrets, `AB-21`), so `P2-06` can pick an alternate relay or fail closed without fallback.
4. Token renewal hook (`OnPairExpiring`) or internal proactive renewal before `session_max_unix_s` so active relayed sessions survive across `5 min` token windows while the controller is reachable.
5. Confirmation of `OD-P205-04` (multiple relays) and `OD-P205-10` (pre-auth latency probing method: TCP/TLS connect RTT or STUN RTT).

### 22.2 Delivery, operations, and documentation notes

- **Delivery:** `P2-05` precedes `P2-06`. Do not begin Phase 3 before Phase 2 exits (`Hard rule 13`).
- **Deployment:** Update systemd unit/docs for `zedhub-relay` TCP `443` + STUN UDP `3478` (`initial value`), root-owned `0600` TLS key, outbound HTTPS to controller, and **no** UDP `3479`.
- **Documentation after approval:** Reconcile the stale UDP `3479` lines listed in *Contradictions found* (`05-NAT-TRAVERSAL.md`, `06-RELAY.md`, `03-RELAY-PROTOCOL.md`, `00-DEPLOYMENT-TOPOLOGIES.md`), update `03-RELAY-PROTOCOL.md` with the approved frame table and proof transcript, and register the new counters in `00-LOGS-METRICS-ALERTS.md`. Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect (`Hard rule 15`).
- **Completion record:** Create a `MEMORY/records/` entry and update `TASKS/PROGRESS.md` and `TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md` in the implementation commit.

### 22.3 Open decisions summary

No product-owner choice is open: `OD-P205-01` to `OD-P205-12` are recorded in ADR-176 to ADR-179. External backlog gaps still open outside `P2-05`: `Q-02`/`Q-03` (measurement scale & production relay hosts), `PG-07` (firewall/cert deployment tables), `PG-11` (remaining cross-relay/proxy ratification), `PG-14` (relay MTU/queue lab evidence), `PG-50` (deferred UDP `3479`), `SG-03` (measured relay budgets), `SG-04` (`AB-08` tests). Proposed `ADR-019` (network lock) stays Proposed.

### 22.4 Pre-readiness checklist

- All 22 template sections filled; inapplicable sections (`16`, `17`, `18`) state why.
- All unmeasured numbers labelled `initial value`, `target`, or `estimate`.
- Zero new Go dependencies introduced (`SC-P205-09`).
- Synthetic test data only; no secrets, real keys, or production hostnames.
- Nothing described as implemented or working (`Hard rule 19`).
