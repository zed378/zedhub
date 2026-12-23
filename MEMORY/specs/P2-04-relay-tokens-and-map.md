# P2-04 — Controller-Signed Relay Tokens and Relay Map

**Status:** Ready for implementation. Nothing is implemented yet. The owner decided the open points in ADR-164 to ADR-168; section 22 lists the settled choices.

This specification defines the target contract for Phase 2 card `P2-04`: controller-signed relay admission tokens, the relay-token signing key, the operator-configured relay map, and backward-compatible distribution to agents. It connects [card P2-04](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md#p2-04--controller-signed-relay-tokens-and-relay-map) to the [relay protocol](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md), [relay architecture](../../docs/ARCHITECTURE/06-RELAY.md), [netmap contract](../../docs/PROTOCOL/01-NETMAP.md), [key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md), [data model](../../docs/DATABASE/00-DATA-MODEL.md), and accepted decisions including ADR-136. Nothing in this specification is implemented: `internal/relay` is empty and `cmd/zedhub-relay` is a P0-01 scaffold.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | `P2-04`, Phase 2 (NAT Traversal and Relay). Surfaces: `controller`, `relay`, `protocol`, `db`, `agent` (receipt/validation only). Prerequisite: `P1-14` (Phase 1 exit accepted 2026-12-22, ADR-163). |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-22. |
| Decision status | Accepted inputs: ADR-007, ADR-008, ADR-021, ADR-024, ADR-026, ADR-031, ADR-035, ADR-037, ADR-039, ADR-045, ADR-046, ADR-047, ADR-050, ADR-051, ADR-054, ADR-055, ADR-060, ADR-061, ADR-062, ADR-068, ADR-069, ADR-070, ADR-075, ADR-076, ADR-080, ADR-081, ADR-082, ADR-083, ADR-086, ADR-088, ADR-090, ADR-091, ADR-114, ADR-118, ADR-124, ADR-125, ADR-126, ADR-127, ADR-135, ADR-136, ADR-137, ADR-139, ADR-141, ADR-160, ADR-161, ADR-163. Proposed (unresolved): ADR-019 (network lock, P5). Owner decisions for this card: ADR-164, ADR-165, ADR-166, ADR-167, ADR-168 (`OD-01` through `OD-10`, section 22). |
| Traceability | Functional: `FR-22`, `FR-24`, `FR-25`, `FR-26`, `FR-36`, `FR-37`. Non-functional: `NFR-08`, `NFR-10`, `NFR-12`, `NFR-13`, `NFR-18`, `NFR-21`, `NFR-30`. Acceptance: `AC-10`, `AC-12`, `AC-18`. Abuse cases: `AB-08` (primary), `AB-21` (primary), `AB-04`, `AB-10`, `AB-13`, `AB-15` (regressions). Open gaps: `PG-11`, `SG-01`, `SG-03`, `SG-04`, `SG-05`, `Q-01`, `Q-02`, `Q-03`. |
| Review roles | Controller/storage reviewer, protocol/crypto reviewer, relay reviewer, security reviewer, operator reviewer. No named assignees. |

## 02 — Problem and intended outcome

Phase 2 introduces `zedhub-relay` to forward end-to-end encrypted WireGuard packets when nodes cannot connect directly. Without a binding authorization contract, a public relay becomes an open forwarding proxy or allows stolen, expired, or cross-node credentials to abuse bandwidth. Without a managed relay map, agents have no authenticated list of relays to measure or connect to.

Specified outcome once the card is implemented:

1. The controller holds a dedicated Ed25519 relay-token signing key separate from every device key, TLS key, HMAC key, and pre-auth pepper.
2. Only controller-authenticated, active, eligible nodes receive short-lived signed relay tokens bound to the relay audience and the authorized scope.
3. Operators manage the relay map through root-only `zedhub-controller admin` commands (and P3+ `/api/v1/relays`), with every change committed atomically with its audit event and netmap outbox publication.
4. Phase 2 agents receive the relay map and tokens over the existing `ControlService.Connect` stream on protocol 1.1 only, so deployed Phase 1 agents, which reject unknown protobuf fields, see an unchanged 1.0 stream (ADR-167).
5. Relays reject missing, malformed, forged, expired, replayed, wrong-audience, wrong-scope, and revoked tokens (`AB-08`). Phase 2 has the TCP/TLS transport only (ADR-168); the admission package does not depend on the transport.
6. No private signing key, raw token, or token payload appears in logs, errors, metrics, or test output (`AB-21`).

This card belongs to Phase 2 because `P2-05` (forwarding) and `P2-06` (home relay selection and relay-first delivery) depend on an approved token and relay-map contract. Current repository evidence shows zero Phase 2 relay implementation: `cmd/zedhub-relay/main.go` only parses `--version` and `--help`, and `proto/zedhub/control/v1/control.proto` has no relay fields.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| Included | Relay-token claims, canonical binary encoding, Ed25519 signing/verification, `key_id`, size limits, golden payload vectors, clock-skew rules, single-use replay protection, renewal rules, small revocation list contract, ADR-045/ADR-136 outage analysis, node-pair vs. node-scoped scaling analysis, signing-key custody/rotation/exposure/restore rules, relay-map schema (migration 8), `zedhub-controller admin` commands with atomic audit and outbox, backward-compatible protobuf contract, eligibility and visibility rules, test plan and abuse tests. |
| Excluded | Relay packet framing, TCP/TLS/UDP listeners, forwarding queues, keepalives, and STUN responders (`P2-01`, `P2-05`); home-relay RTT probing and relay-first switching (`P2-06`); direct hole punching and disco probes (`P2-02`, `P2-03`, `P2-07`); HTTP `CONNECT` proxy config changes (reuses ADR-050/ADR-081/ADR-093); cross-relay forwarding mesh (`PG-11`, undecided); REST `/api/v1/relays` remote exposure (denied until P3 under ADR-035); production relay hostnames/regions/costs (`Q-03`). |
| Out of baseline scope | L2 bridging, mobile apps, Kubernetes operators, SaaS dependencies, third-party VPN wire compatibility or copied code (`docs/PLAN/01-PRODUCT-SCOPE.md`, ADR-020). |
| Prerequisites | `P1-14` accepted (ADR-163). `P2-05` and `P2-06` wait on this card. |

## 04 — Actors, ownership and permissions

Relay-map permissions follow the accepted RBAC table in [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) (ADR-026). UI hiding never supplies authorization.

| Actor | Scope | Permitted P2-04 actions | Denied actions and boundary |
|---|---|---|---|
| Global `owner` (including Linux root running `zedhub-controller admin`, ADR-035/ADR-075) | Installation-global | `relay:read`, `relay:manage` (add, update, enable, disable, remove relays); generate, rotate, retire relay signing keys; add/list manual revocation entries. | Cannot export node private keys; cannot read or print the raw relay signing private key via CLI; remote `/api/v1/relays` remains denied until P3 (ADR-035). |
| `network-admin` (P3+ REST contract) | One network | `relay:read` (non-secret relay-map metadata). | Denied `relay:manage`, signing-key operations, and revocation mutation (ADR-026). |
| `network-auditor` (P3+ REST contract) | One network | `relay:read`, `audit:read` for their network. | Denied all mutations; never sees raw tokens or signing keys. |
| `member` (P3+ REST contract) | Own nodes | None on `/api/v1/relays` (ADR-026). Agents of active nodes receive the relay map and tokens over the authenticated control stream only. | Cannot list relays via management API; cannot mint, extend, or inspect signing keys. |
| Authenticated active `zedhubd` agent | Self node in one network | Receives authorized relay map and tokens bound to its own identity after `Connect` authentication. Presents tokens to the named relay. | Cannot request tokens for another `source_node_id`, another network, an unauthorized peer, or a disabled relay. |
| Unauthenticated, `pending`, `expired`, `disabled`, or `removed` node | None | None. | Receives no relay map and no relay token. |
| `zedhub-relay` | Relay host (`relay_id`) | Verifies controller-signed tokens with public verification key(s) only; checks replay cache and revocation list; enforces expiry and scope. | Never holds the private signing key; never signs tokens; never sees WireGuard plaintext. |
| Cloudflare Tunnel edge (ADR-021, ADR-034) | Control-plane transit (reference topology) | Trusted edge for control-plane HTTPS/gRPC on TCP 443. | Can observe/alter relay maps and relay tokens traversing the control plane in tunnel deployments. Does not hold the relay signing private key or user traffic plaintext. Operators who reject this trust boundary run the controller directly on a public address (ADR-021). |

## 05 — User flows and state transitions

### 5.1 Relay-map lifecycle (controller)

| Initiating actor | Prior state | Authorization | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| Root admin CLI (`owner` in P3+) | Absent | Effective UID 0 (ADR-075) | `admin relay add` | `enabled` (`enabled=1`, `removed_at IS NULL`) | Row inserted; `audit_events` row written; `policy_revision` incremented and `netmap_outbox` row written per network (see section 16) in one transaction. |
| Root admin CLI | `enabled` or `disabled` | Effective UID 0 | `admin relay update` | Same `enabled` flag, updated metadata | Same atomic tx; agents receive updated entry on next outbox poll (`1 s`, `initial value`, ADR-070). |
| Root admin CLI | `enabled` | Effective UID 0 | `admin relay disable` | `disabled` (`enabled=0`, `removed_at IS NULL`) | Same atomic tx; relay omitted from subsequent maps; new tokens refused for this `relay_id`. |
| Root admin CLI | `disabled` | Effective UID 0 | `admin relay enable` | `enabled` (`enabled=1`, `removed_at IS NULL`) | Same atomic tx; relay advertised again; new tokens permitted. |
| Root admin CLI | `enabled` or `disabled` | Effective UID 0 | `admin relay remove` | `removed` (`enabled=0`, `removed_at=now`) | Terminal tombstone; row kept for audit/FK integrity; relay omitted from maps; new tokens refused. |
| Root admin CLI | Any | Duplicate name, invalid port/addr/TLS name, audit failure, or missing UID 0 | Denied / fault | Unchanged | Nonzero exit (`admin.go` codes `2..7`); zero partial mutation. |

### 5.2 Relay signing-key lifecycle

| Initiating actor | Prior state | Event | Resulting state | Observable output |
|---|---|---|---|---|
| Root admin CLI | No key | `admin relay-key generate` | New `key_id` is `active` | Private key written to root-only `0600` file outside SQLite; public key + `key_id` exported for relays; audit event written. |
| Root admin CLI | Key K1 `active` | `admin relay-key rotate` | New K2 `active`; K1 moves to `verify-only` with `overlap_until` | Controller signs immediately with K2. Relays accept K1 and K2 until `overlap_until`, then drop K1. |
| Root admin CLI | K1 `verify-only` (or compromised `active`) | `admin relay-key retire --key-id K1` | K1 removed (zero overlap) | Relays drop K1 with their next fetch. With `--compromised` they also end open sessions admitted under K1. |

### 5.3 Token issuance, admission, renewal, and failure flows

1. **Normal issuance:** After `Connect` authentication, eligibility check, on a protocol 1.1 stream (section 09), the agent requests tokens for one relay and up to 49 peers; the controller signs them with the `active` signing key and answers on the same stream.
2. **Normal admission:** The agent opens one TCP/TLS connection (`443`, `initial value`) to the named relay (ADR-039, ADR-164) and presents one token for each peer pair inside it (the frame belongs to P2-05). The relay checks size limit, canonical encoding, `version`, `key_id`, Ed25519 signature, `relay_id` match, `transport_scope` match, `not_before`/`expires_at` with skew tolerance, revocation list, and single-use `token_id` cache. On success, it inserts `token_id` into the replay cache, binds the session to `source_node_pubkey` (and `dest_node_pubkey` under pair binding), and schedules a hard session cutoff at `session_max_unix_s`.
3. **Renewal:** Before `expires_at_unix_s` (and before opening any new session), the agent uses a fresh token from the controller. The agent requests fresh tokens only when needed or at the renewal interval (`4 min`, `initial value`, i.e., `60 s` before the `5 min` expiry).
4. **Denied admission:** Any failed check closes/rejects admission without forwarding packets, without mutating the replay cache on malformed/bad-signature inputs, and without echoing token bytes (`AB-08`, `AB-21`).
5. **Interrupted or outage flow:** If the controller is unreachable, the agent cannot obtain new tokens. Section 19.1 describes the effect (ADR-165).
6. **Retry flow:** An admission rejected for replay (`token_id` already seen) cannot be retried with the same token. The agent must fetch or select an unused valid token.

## 06 — Functional requirements

| Requirement | P2-04 obligation | Observable result | Planned test |
|---|---|---|---|
| `FR-22` | Invalid, expired, replayed, revoked, or wrong-scope tokens and missing signing keys fail closed with no unauthenticated bypass. | Zero packets forwarded without a valid token; controller refuses to serve tokens without a valid signing key. | `TestAB08_*`, `TestAB10_*` |
| `FR-24` | Controller issues signed relay tokens only to authenticated active eligible nodes; relay verifies signature, audience, scope, expiry, single-use, and revocation on TCP/TLS. | A pair is forwarded only after a valid token. | `TestAB08_RelayToken_ReplaySingleUse` |
| `FR-25` | Controller stores operator-configured relays and distributes the relay map to opted-in agents. | Enabled relays appear in map; disabled/removed relays disappear after outbox poll + delivery. | `TestNetmap_RelayMapEligibilityAndVisibility` |
| `FR-26` | Relay receives only public verification keys and forwards ciphertext; controller never forwards user packets. | Relay has no signing private key and no WireGuard private key. | `TestRelayToken_SigningKeyCustody` |
| `FR-36` | Every relay-map, signing-key, and manual revocation mutation writes an audit event in the same transaction (for DB state) ; for key files, the key metadata and the audit event share the transaction, and a file without metadata is ignored. | Forced audit failure rolls back relay-map DB mutations. | `TestSQLite_RelayCRUD_AuditAndOutboxAtomic` |
| `FR-37` | Define relay resource contract matching `/api/v1/relays` (`GET`, `POST`, `PATCH`, `DELETE`) in [Management API](../../docs/API/01-MANAGEMENT-API.md); keep remote routes denied in P2 until P3 authorization exists (ADR-035). | Host CLI works for root; remote `/api/v1/relays` returns `403`. | `TestAB15_RelayMap_NonOwnerDeniedAndCrossNetworkIsolated` |

No existing functional requirement is weakened.

## 07 — Quality targets and measurement

Scale context (`Q-02`, ADR-126): `5` networks, `50` nodes per network (`250` nodes total, up to `49` peers per node), `20` concurrent relayed sessions (`target` / `initial target`).

Existing ADR-126 `target` values (unmeasured):
- Direct path setup p95: at most `10 s` (`target`).
- Netmap fan-out to all nodes of a network: at most `5 s` (`target`).
- Controller resident memory at Q-02 scale: at most `256 MiB` (`target`).

### 7.1 "Names the node pair": token count and renewal arithmetic

ADR-136 specifies that tokens live `5 minutes` (`300 s`, `initial value`), name the relay audience and the **node pair**, are used **once per session**, and end active sessions at lease or key expiry. This creates a structural interaction with the "one relay connection per node" model in [relay architecture](../../docs/ARCHITECTURE/06-RELAY.md) and with `49` peers per node (`controlproto.MaxPeersPerView`).

With **one relay connection per node** and **49 peers**, a single token that names one `(source_node_id, dest_node_id)` pair **cannot** by itself authenticate one connection for all 49 peers. Three architectures were compared; ADR-164 chose Model 2 with tokens on demand:

| Model | Relay connections per node | Token meaning | How 49 peers are served |
|---|---|---|---|
| **Model 1: Per-pair relay connection** | Up to `49` TCP/TLS (or UDP) sessions per relay | One single-use pair token opens one connection to one peer | Up to `12,250` connections across 250 nodes on 1 relay (`49 × 250`). Violates "one relay connection per node". |
| **Model 2: One connection + per-pair sub-tokens** | `1` connection per relay | Connection authenticates the node (or first pair); each additional peer pair submits a single-use pair token inside the connection to authorize that `(src, dst)` forwarding slot | Keeps 1 connection per node and preserves literal ADR-136 pair binding. Adds a pair-admission frame (owned by `P2-05`) and up to 49 pair tokens per node. |
| **Model 3: Node-scoped token (amends ADR-136)** | `1` connection per relay | One single-use token names `source_node_id`, `relay_id`, `network_id`, and optionally a bounded `allowed_dest_node_ids` list (at most 49 UUIDs = `784` raw bytes / `1,764` text bytes) or relies on relay-blind forwarding + receiving-agent ACL | `1` token per node per relay. Smallest token rate, lowest controller signing load. Requires amending ADR-136 if destination list is omitted or changed from "pair". |

Exact arithmetic for **Q-02 / ADR-126 scale** (`5` networks, `50` nodes/network = `250` nodes, `49` peers/node, `R = 1` relay, `20` concurrent relayed sessions). All renewal rates are computed for both `300 s` expiry (theoretical floor) and `240 s` renewal interval (`80%` lifetime, `60 s` margin, `initial value`). No CPU timing is assumed or claimed.

| Scenario | Active tokens per node | Active tokens per controller | Renewals per node (at `300 s` / `240 s`) | Renewals per controller (at `300 s` / `240 s`) | Raw token bytes per node (pair token ≈ `419 B` avg, ADR-176) |
|---|---|---|---|---|---|
| Eager directed pair tokens, all 49 peers, 1 relay | `49` | `12,250` | `0.163/s` / `0.204/s` (`9.8` / `12.3` per min) | `40.8/s` / `51.0/s` (`2,450` / `3,063` per min) | `~18.5 KiB` |
| Eager directed pair tokens, all 49 peers, `R = 3` relays | `147` | `36,750` | `0.490/s` / `0.613/s` (`29.4` / `36.8` per min) | `122.5/s` / `153.1/s` (`7,350` / `9,188` per min) | `~55.6 KiB` |
| Eager undirected pair tokens (conflict with single-use if shared by both ends!) | `49` (seen by each end) | `6,125` | `0.163/s` / `0.204/s` | `20.4/s` / `25.5/s` | `~18.5 KiB` |
| **On-demand** directed pair tokens, `20` active relayed sessions (both ends) | `0`–`49` (avg `0.16`) | `40` | `0`–`0.204/s` | `0.133/s` / `0.167/s` (`8.0` / `10.0` per min) | `~0.4 KiB`–`18.5 KiB` |
| **Node-scoped** token (1 per node per relay), `R = 1` relay | `1` | `250` | `0.0033/s` / `0.0042/s` (`0.20` / `0.25` per min) | `0.833/s` / `1.042/s` (`50.0` / `62.5` per min) | `~0.4 KiB` (or `~2.1 KiB` with 49-UUID allowlist) |

**Key queue-bound consequence:** `controlproto.MaxSubscriberQueueEntries` is `8` (`initial value`, ADR-046). Delivering `49` individual pair tokens as separate `NetmapDelta` or separate `ControllerMessage` envelopes immediately overflows the subscriber queue and closes the stream. Any per-pair delivery must therefore batch tokens into a single bounded message (e.g., up to `49` tokens ≈ `19 KiB`–`31 KiB`, well under the `1 MiB` control-message limit and `256 KiB` delta limit) or issue them strictly on demand.

**Measurement plan:** `P2-11` / `P5` must measure signing throughput, token-delivery latency, memory for the relay replay cache and revocation list, and reconnect-storm behavior at Q-02 scale, recording host, Go version, commit, and failure counts. No unmeasured capacity is claimed here.

## 08 — Architecture and trust boundaries

```text
+------------------------------------------------------------------------+
| zedhub-controller host (Linux, root-only admin CLI & key directory)    |
|  [Relay-Token Signing Private Key (Ed25519)]  <-- outside SQLite       |
|  [SQLite WAL: relays, relay_revoked_tokens, audit_events, outbox]      |
|  [Token Signer + Netmap Compiler]                                      |
+-------------------------------+-----------------------+----------------+
                                |                       |
    ControlService.Connect      |                       | Verification-key &
    TLS 1.3 (TCP 443; direct    |                       | revocation delivery
    or Cloudflare Tunnel)       |                       | (ADR-166, 13.8)
    Carries: relay map +        |                       | Public keys ONLY
    signed relay tokens         |                       | (never private key)
                                v                       v
+-------------------------------+---+   token   +-------+----------------+
| zedhubd (member node)             |---------->| zedhub-relay (Linux)   |
| Holds: machine/node/disco privkeys| TCP 443 / | Holds: pub verify keys |
| Receives: relay map + tokens      |           | + replay cache         |
| Never logs tokens                 |           | + revocation list      |
+-----------------------------------+           +------------------------+
                                                  Forwards WG ciphertext
                                                  only (AB-09 metadata)
```

Trust boundaries:
- **Signing authority:** Only `zedhub-controller` holds the Ed25519 relay-token signing private key. Relays and agents hold no copy.
- **Data-plane confidentiality:** WireGuard encrypts user traffic end to end. A compromised signing key allows unauthorized relay use (`AB-08`), not decryption of user traffic or bypass of receiving-agent ACLs (`AB-09`).
- **Controller membership trust:** The controller remains fully trusted for membership until optional Phase 5 network lock (Proposed ADR-019, `AB-24`).
- **Cloudflare Tunnel (`ADR-021`, `ADR-034`):** In the reference deployment, Cloudflare terminates control-plane TLS and can read/modify relay maps and tokens in transit. Relays do not sit behind Cloudflare Tunnel (ADR-021).
- **Relay metadata (`AB-09`):** Relays observe source IP, TLS SNI, packet sizes, timing, `source_node_id`/`source_node_pubkey`, and destination node key. This is residual risk, not anonymity.

## 09 — Control protocol contract

### 9.1 Strict unknown-field reality for Phase 1 agents

In the current codebase, **all** three validation layers on Phase 1 binaries reject unknown protobuf fields:
1. `internal/controlproto/prescan.go`: `prescanFields` checks every wire tag against `messageRules` and returns `ErrMalformedMessage` on any unknown field before `proto.Unmarshal` runs.
2. `internal/controlproto/validate.go`: `hasUnknownFields` rejects unknown fields in `AgentMessage`, `ControllerMessage`, `SubscribeNetmapRequest`, `NetmapEnvelope`, `NetmapSnapshot`, `SelfNode`, and nested messages.
3. `internal/netmapdigest/digest.go`: `hasUnknownFields` rejects unknown fields in `AuthorizationDigest` and `EnvelopeDigest`.
4. `internal/agent/control/client.go`: after authentication, the receive loop rejects any `ControllerMessage` payload other than `netmap` (or `keepalive` after the initial snapshot).

Consequently, sending **any** new field inside `NetmapSnapshot`, `NetmapDelta`, `SelfNode`, `PeerView`, or `NetmapEnvelope`, or sending **any** new `ControllerMessage` oneof variant, to an unmodified Phase 1 agent causes that agent to reject the frame and close the stream in a reconnect loop.

### 9.2 Version 1.1 (ADR-167)

- A Phase 2 agent offers `1.0..1.1`. A Phase 1 controller selects `1.0`, a Phase 2 controller selects `1.1`. A Phase 1 agent offers `1.0..1.0` and gets `1.0`.
- The selected version is already bound into the ADR-054 transcript, so the transcript layout and its golden vectors do not change.
- On a `1.0` stream both sides send and accept Phase 1 messages only. The message rules in `prescan.go` and `validate.go` therefore take the selected version; a Phase 2 field on a `1.0` stream is refused as unknown.
- On a `1.1` stream the fields below are allowed. No separate opt-in field is needed. Other unknown fields stay refused.
- `SupportedProtocolMinor` becomes a minimum and a maximum. Every check that compares the selected version with one constant (for example `internal/agent/netmap/receiver.go`) changes with it.

### 9.3 Proposed additive protobuf messages (`zedhub.control.v1`)

All additions stay inside `proto/zedhub/control/v1/control.proto`, reuse no field numbers/names, and must pass `buf lint` and `buf breaking` (ADR-086, Hard rule 16). Exact field numbers are proposed for review.

```protobuf
// RelayEntry describes one enabled operator-configured relay.
message RelayEntry {
  string relay_id = 1;           // 36-byte canonical lowercase RFC 9562 UUID (ADR-062)
  string hostname = 2;           // DNS name or literal host, 1..253 bytes
  string tls_server_name = 3;    // Exact TLS SNI / SAN name, 1..253 bytes
  uint32 tcp_port = 4;           // 1..65535 (initial default 443, ADR-039)
  uint32 udp_relay_port = 5;     // always 0 in Phase 2 (ADR-168)
  uint32 udp_stun_port = 6;      // 0 (disabled) or 1..65535 (initial default 3478, ADR-039)
  repeated string addresses = 7; // 0..2 numeric literals (at most 1 IPv4 + 1 IPv6, no port/zone)
}

message RelayMap {
  uint64 revision = 1;            // Monotonic non-zero relay-map revision
  repeated RelayEntry relays = 2; // 0..16 entries (initial value), sorted by relay_id
}

// Proposed addition to NetmapSnapshot (protocol 1.1 only):
// RelayMap relay_map = 4;

// Proposed addition to NetmapDelta (protocol 1.1 only):
// RelayMap relay_map_update = 5; // Absent = unchanged; present = full replacement
```

**Digest impact (ADR-088, ADR-171):**
- `RelayMap` is part of the netmap view on a 1.1 stream. On a 1.0 stream (`relay_map == nil`), `AuthorizationDigest` and `EnvelopeDigest` **must** produce identical bytes and SHA-256 outputs to the P1-08 golden vectors (domain strings unchanged when `relay_map` is absent).
- `AuthorizationDigest` never covers the relay map (ADR-171). The same policy has the same digest on 1.0 and 1.1 streams, so an agent that changes version keeps its stored digest comparison.
- When a relay map is present, which is possible only on a 1.1 stream, `EnvelopeDigest` uses a new domain string that ends in `/v2` and appends the canonical relay map (revision, entry count, then each entry in `relay_id` order with length-prefixed fields) after the Phase 1 content. New golden vectors cover it.
- The agent checks the relay map separately, in memory. Within one `history_epoch`, a lower relay-map revision, or the same revision with other content, is refused like a `policy_revision` conflict. A 1.0 snapshot in between and an expired lease do not reset this check; a restart does. The controller refuses to send such a change.

### 9.4 Token request and delivery

Tokens live 5 minutes and netmap views up to 24 hours, so tokens travel in their own messages on the `Connect` stream and never change `seq`, `policy_revision`, `history_epoch` or a digest.

```protobuf
message RelayTokenRequest {
  uint64 request_id = 1;            // non-zero, increases within the stream
  string relay_id = 2;              // canonical UUID
  repeated string dest_node_ids = 3; // 1..49 unique canonical UUIDs
}
message RelayTokenResult {
  string dest_node_id = 1;
  bytes token = 2;                  // empty when refused; else at most 659 bytes (ADR-176)
}
message RelayTokenResponse {
  uint64 request_id = 1;
  string relay_id = 2;
  repeated RelayTokenResult results = 3; // same peers as the request
}
// AgentMessage oneof: RelayTokenRequest relay_token_request (next free number)
// ControllerMessage oneof: RelayTokenResponse relay_token_response (next free number)
```

- The Phase 1 rule that any agent message after the subscription closes the stream stays for 1.0. On 1.1 only `RelayTokenRequest` is accepted after the subscription.
- One request may be open per stream. A second one before the answer, or more than `10` requests per minute (`initial value`), closes the stream.
- A refused peer (no grant, inactive, unknown, other network) and an unknown relay give the same empty token, so the answer reveals no other node (AB-12).
- The controller reads eligibility from the database at signing time, not from the last netmap view.
- The answer does not use the netmap subscriber queue. It has one slot of its own and the same write limit as other stream messages.

## 10 — Data plane and WireGuard

Not directly changed by `P2-04`. WireGuard peer keys, exact `AllowedIPs`, MTU (`1280`, `initial value`, ADR-092), and receiving-agent `inet zedhub_filter` rules remain unchanged until `P2-05` and `P2-06` route ciphertext over a relay path.

## 11 — Agent and local host integration

On Phase 2 agents (`zedhubd`):
- Validate `RelayMap` entries strictly before storing or passing to `P2-06` (canonical UUIDs, valid hostnames/TLS names without control characters or whitespace, ports in range, no zone IDs, no unspecified/multicast/4-in-6 literal addresses, bounded collection size).
- Hold relay tokens in memory only; **never** persist relay tokens to `stateDir`, `install.state`, `identity.json`, or `enrollment-pending.json`.
- Zero token byte slices after presentation or stream close where practical.
- Never include relay tokens, `token_id`, or `RelayMap` raw dumps in `zedhub status`, `slog` events, errors, or metrics (`AB-21`). Expose only bounded counts/states (e.g., `relay_count`, `relay_token_state`).
- Local socket permissions remain root/Administrators plus explicit operator group (`ADR-044`, `ADR-059`, `AB-20`).

## 12 — NAT traversal, roaming and path selection

Not directly implemented by `P2-04`. STUN discovery (`P2-01`), disco probes (`P2-02`), candidate exchange (`P2-03`), home-relay selection (`P2-06`), path selection/upgrade (`P2-07`), router port mapping (`P2-08`), and roaming recovery (`P2-09`) are specified in their own cards. Token re-admission behavior during roaming and controller outage is analyzed in section 19.

## 13 — Relay behavior and resource limits

### 13.1 Relay-token claims and canonical binary encoding (ADR-136, ADR-054 style)

Following the exact style of ADR-054 (`internal/controlproto/transcript.go`), the token uses a fixed binary layout with no padding, no NUL terminator, no trailing bytes, and big-endian integers. All variable strings use `u16be` length prefixes. Identifiers use canonical 36-byte lowercase hyphenated RFC 9562 UUID text rejected without normalization (ADR-062).

**Domain-separation string:** exact 30-byte ASCII `zedhub.relay.v1/relay-token/v1`. This cannot collide with `zedhub.control.v1/machine-challenge/v1` (38 bytes) or the netmap digest domains (`zedhub.netmap.v1/*`).

**Signature algorithm:** Raw RFC 8032 Ed25519 directly over the signed payload bytes below. No pre-hash, no Ed25519ph, no Ed25519ctx, no fallback algorithm (matching ADR-054).

**Signed payload (`RelayTokenPayload`, amended by ADR-176 before production use):**

| # | Field | Encoding | Bytes | Rule |
|---|---|---|---:|---|
| 1 | `domain` | ASCII `zedhub.relay.v1/relay-token/v1` | `30` | Exact match required |
| 2 | `version` | `u8` | `1` | Must equal `1`; reject any other value |
| 3 | `key_id` | Raw opaque bytes | `8` | First 8 bytes of `SHA-256("zedhub.relay.v1/key-id/v1" \|\| public key)`; bound inside signature |
| 4 | `token_id` | Raw CSPRNG bytes (`128` bits) | `16` | Unique per issued token; single-use replay-cache key |
| 5 | `controller_id` | `u16be` len + UTF-8 opaque ID | `2 + C` | `1 <= C <= 255`; valid UTF-8, no control chars (ADR-054) |
| 6 | `relay_id` | `u16be` len (`36`) + canonical UUID | `38` | Audience binding (ADR-136); relay must reject mismatch |
| 7 | `network_id` | `u16be` len (`36`) + canonical UUID | `38` | Tenant binding (ADR-010, AB-15) |
| 8 | `source_node_id` | `u16be` len (`36`) + canonical UUID | `38` | Presenting (sending) node UUID |
| 9 | `source_machine_pubkey` | Raw Ed25519 public key | `32` | Presenting node Ed25519 machine public key; must not be all zeros (ADR-176) |
| 10 | `source_node_pubkey` | Raw Curve25519 public key | `32` | Presenting node WireGuard public key |
| 11 | `dest_node_id` | `u16be` len (`36`) + canonical UUID | `38` | Authorized peer UUID (ADR-136); must differ from `source_node_id` |
| 12 | `dest_node_pubkey` | Raw Curve25519 public key | `32` | Authorized peer WireGuard public key |
| 13 | `transport_scope` | `u8` bitmask | `1` | `0x01` TCP/TLS. `0x02` UDP is reserved (PG-50). Phase 2 issues `0x01` only and rejects every other value (ADR-168) |
| 14 | `issued_at_unix_s` | `i64be` (two's complement UTC s) | `8` | Must be `> 0` |
| 15 | `not_before_unix_s` | `i64be` (two's complement UTC s) | `8` | Must satisfy `not_before_unix_s >= issued_at_unix_s` |
| 16 | `expires_at_unix_s` | `i64be` (two's complement UTC s) | `8` | Must satisfy `expires_at > not_before` and `expires_at - issued_at <= 300` (`5 min`, `initial value`, ADR-136) |
| 17 | `session_max_unix_s` | `i64be` (two's complement UTC s) | `8` | Active session hard cutoff: `min(lease_expires_unix_s, src_key_not_after - 300, dst_key_not_after - 300)`. Must satisfy `session_max >= expires_at` and `session_max - issued_at <= 86400` (`24 h`, `initial value`, ADR-045) |

The controller always issues the full 5 min. When `session_max` would fall below `expires_at`, it refuses instead of issuing a shorter token. A node whose key expires within 10 min therefore gets no new relay token.

**Wire token (`RelayTokenWire`):**

| Field | Encoding | Bytes | Rule |
|---|---|---:|---|
| `payload_len` | `u16be` | `2` | Must be in `339..593` and equal `len(raw) - 66` |
| `payload` | Exact `RelayTokenPayload` bytes | `338 + C` | Min `339` (`C=1`), max `593` (`C=255`) |
| `signature` | Raw Ed25519 signature over `payload` | `64` | Verified against the trusted public key selected by `key_id` |

**Size limits (all `initial value` except derived exact widths; updated by ADR-176):**
- Signed payload: min `339` bytes, max `593` bytes (`338 + 255`).
- Wire token: min `405` bytes (`2 + 339 + 64`), max `659` bytes (`2 + 593 + 64`).
- Hard parser cap before allocation: `MaxRelayTokenBytes = 659` bytes (`initial value`). Any trailing bytes or larger buffer is rejected before parsing.
- Do not add base64 wrapping on the binary relay wire protocol (`P2-05`). If a future JSON debug/API test fixture encodes a token, it must never log it (`AB-21`).

### 13.2 Golden payload vectors (synthetic public inputs)

All values below are public synthetic test inputs. No private key or real identity appears. Because Ed25519 signatures depend on a private test seed and must be generated and verified by executable code, the 64-byte signature values are **not** fabricated here; implementation tests derive and verify them from a fixed synthetic seed in `internal/relaytoken/token_test.go`.

**Vector 1 — standard TCP/TLS pair token (`controller_id = "controller.test"`, `C = 15`, payload = `353` bytes, wire = `419` bytes, ADR-176):**

| Field | Offset | Length | Hex value |
|---|---:|---:|---|
| `domain` | `0` | `30` | `7a65646875622e72656c61792e76312f72656c61792d746f6b656e2f7631` |
| `version` (`1`) | `30` | `1` | `01` |
| `key_id` | `31` | `8` | `0102030405060708` |
| `token_id` | `39` | `16` | `101112131415161718191a1b1c1d1e1f` |
| `controller_id_len` (`15`) | `55` | `2` | `000f` |
| `controller_id` (`"controller.test"`) | `57` | `15` | `636f6e74726f6c6c65722e74657374` |
| `relay_id_len` (`36`) | `72` | `2` | `0024` |
| `relay_id` (`"55555555-5555-4555-8555-555555555555"`) | `74` | `36` | `35353535353535352d353535352d343535352d383535352d353535353535353535353535` |
| `network_id_len` (`36`) | `110` | `2` | `0024` |
| `network_id` (`"11111111-1111-4111-8111-111111111111"`) | `112` | `36` | `31313131313131312d313131312d343131312d383131312d313131313131313131313131` |
| `source_node_id_len` (`36`) | `148` | `2` | `0024` |
| `source_node_id` (`"22222222-2222-4222-8222-222222222222"`) | `150` | `36` | `32323232323232322d323232322d343232322d383232322d323232323232323232323232` |
| `source_machine_pubkey` (`32 * 0x03`, ADR-176) | `186` | `32` | `0303030303030303030303030303030303030303030303030303030303030303` |
| `source_node_pubkey` (`32 * 0x01`) | `218` | `32` | `0101010101010101010101010101010101010101010101010101010101010101` |
| `dest_node_id_len` (`36`) | `250` | `2` | `0024` |
| `dest_node_id` (`"33333333-3333-4333-8333-333333333333"`) | `252` | `36` | `33333333333333332d333333332d343333332d383333332d333333333333333333333333` |
| `dest_node_pubkey` (`32 * 0x02`) | `288` | `32` | `0202020202020202020202020202020202020202020202020202020202020202` |
| `transport_scope` (`0x01`, TCP/TLS) | `320` | `1` | `01` |
| `issued_at_unix_s` (`1770000000`) | `321` | `8` | `0000000069800e80` |
| `not_before_unix_s` (`1770000000`) | `329` | `8` | `0000000069800e80` |
| `expires_at_unix_s` (`1770000300`) | `337` | `8` | `0000000069800fac` |
| `session_max_unix_s` (`1770086400`) | `345` | `8` | `0000000069816000` |

Wire prefix (`payload_len` = `353`): `0161`, followed by the `353`-byte payload above, followed by the `64`-byte Ed25519 signature (total `419` bytes).

**Vector 2 — key-expiry-capped session (`session_max == expires_at`):** identical to Vector 1 except:
- offset `345..353` (`session_max_unix_s` = `1770000300`): `0000000069800fac`
Payload length remains `353` bytes; wire length remains `419` bytes.

**Vector 3 — boundary sizes (no hex dump needed):**
- `controller_id` of length `1` (`"a"`): payload `339` bytes, wire `405` bytes (`payload_len` = `0153`).
- `controller_id` of length `255` (`255 * "a"`): payload `593` bytes, wire `659` bytes (`payload_len` = `0251`).

### 13.3 Clock skew handling

Relays and the controller run UTC host clocks (`ADR-125`). Initial skew tolerance is `MaxClockSkew = 30 s` (`initial value`, matching ADR-135's `30 s` window scale).

- **Admission check (wall clock at relay, `now_wall`):**
  - Reject if `now_wall + MaxClockSkew < not_before_unix_s`.
  - Reject if `now_wall - MaxClockSkew >= expires_at_unix_s`.
  - Reject if `now_wall >= session_max_unix_s` (**no positive skew grace on the hard lease/key cutoff** — mirrors ADR-045's rule that skew never extends a key past `not_after - 5 min`).
- **Active session duration (monotonic clock at relay):**
  - Upon admission, compute `remaining = min(session_max_unix_s - now_wall, 86400 s)`. If `remaining <= 0`, reject admission.
  - Convert to a monotonic deadline `mono_deadline = mono_now + remaining`. Within the process, enforce cutoff using monotonic time so a backward wall-clock jump at the relay cannot extend an active session (`ADR-045`).
  - A fast relay clock expires tokens and sessions early; it never extends them.

### 13.4 Single use per session and replay-cache state

- Every admitted `token_id` (`16` bytes) is recorded **once** in a bounded in-memory replay cache inside `zedhub-relay`, shared by every connection and by any later transport (`ADR-136`).
- Entry lifetime: retain `token_id` until `expires_at_unix_s + MaxClockSkew` (max `330 s`, `initial value`). After that instant, the expiry check already rejects the token.
- Validation order: check size, format, `version`, `key_id`, **Ed25519 signature**, `relay_id`, `transport_scope`, timestamps, and revocation list **before** inserting into the replay cache. An invalid or forged submission must never pollute or fill the cache (`AB-08`).
- Admission must be atomic (lock-protected check-and-insert) so concurrent presentations of the same `token_id` admit **at most one** session.
- **Capacity bound (`initial value`):** `MaxReplayCacheEntries = 65536` (`65536 × ~40 B ≈ 2.6 MiB` map payload). If the cache is full with unexpired entries, **reject new admissions** (`fail closed`); never evict unexpired entries to admit a new token (mirrors ADR-040's no-eviction rule).
- **Relay restart:** The replay cache is volatile (in memory only). After a relay restart, an unused token still inside its `<= 5 min` window could be presented once to the restarted relay — a limit accepted in ADR-165, **bounded** by the `5 min` window and the block list.

### 13.5 Renewal

- Renewal uses a **new** token with a fresh CSPRNG `token_id`. A relay never extends `expires_at_unix_s` or `session_max_unix_s` on an existing token or via keepalives (`docs/PROTOCOL/03-RELAY-PROTOCOL.md`).
- **Active sessions:** Under ADR-136, active sessions end at `session_max_unix_s` (ADR-045 lease or key expiry), **not** at the `5 min` token `expires_at_unix_s`. However, if an agent wants a replacement token ready for failover/reconnection, it renews proactively at `4 min` (`60 s` before expiry, `initial value`) while the controller is reachable.
- **Pair-slot / connection re-authentication:** When a session reconnects or hits `session_max_unix_s`, a fresh unused token is mandatory.

### 13.6 Small revocation list

Under ADR-136, revocation uses two layers:
1. ADR-045 lease and node-key cutoff (`session_max_unix_s`), enforced locally by the relay.
2. A **small revocation list** for faster cutoff of disabled, removed, expired, or compromised nodes before `session_max_unix_s`.

Each entry is `(node_id, network_id, revoked_before_unix_s, reason)`. The relay rejects a token that names this node as source or destination and whose `issued_at_unix_s <= revoked_before_unix_s`, and it ends matching open pairs at once. The controller writes no row per issued token. The list holds at most `4096` entries (`initial value`). When a disable or removal would exceed that, the mutation still succeeds, and the controller replaces the oldest entries by one installation-wide cutoff, which costs other nodes a new token but never drops a block.

A compromised signing key is not handled by a cutoff time. Whoever holds the key chooses the issue time, and a relay accepts the key until its next fetch, so a session could carry an issue time after the cutoff. The feed therefore names compromised keys (13.8, 14.2).

### 13.7 Relay-map limits (all `initial value`)

| Bound | Initial value | Rule |
|---|---|---|
| Enabled relays per installation | `16` | Bounds map size, latency probes, and memory |
| `name` | `1..64` bytes | `[A-Za-z0-9][A-Za-z0-9._-]*`; unique; not UUID-shaped (same rule as `validateNetworkName` in `internal/controller/admin/admin.go`) |
| `hostname` | `1..253` bytes | Valid DNS name (no scheme, path, query, port, whitespace, or control chars) or IP literal |
| `tls_server_name` | `1..253` bytes | Valid DNS name or IP literal matched against relay TLS cert SAN |
| `tcp_port` | `1..65535` | Default `443` (`initial value`, ADR-039) |
| `udp_relay_port` | `0` or `1..65535` | Must be `0` in Phase 2 (ADR-168) |
| `udp_stun_port` | `0` or `1..65535` | `0` = disabled; default `3478` (`initial value`, ADR-039) |
| `addresses` | `0..2` entries | At most `1` IPv4 literal and `1` IPv6 literal; no zone ID, unspecified, multicast, or 4-in-6 |
| Revocation list entries | `4096` max | Reject/alert on overflow; prune strictly after `expires_at + MaxClockSkew` |
| Compromised keys in the feed | `16` max | Kept for `25 h`: the `24 h` session limit, the `5 min` a relay may trust an old state, and a margin. A further `--compromised` retirement is refused until an entry expires |
| Signing keys in relay verifier set | `4` max | `1` active + bounded overlap/transition keys (`initial value`) |

### 13.8 Relay state feed (ADR-166)

- A separate service `zedhub.relay.v1.RelayControlService` with one bidirectional method `FetchState` runs on the controller endpoint. It shares no message with `ControlService`.
- The relay generates an Ed25519 identity key locally on first start (root-only file, same custody rules as section 14.1). `zedhub-relay --print-identity` prints the public half, and the administrator registers it with `admin relay add --identity-key`.
- Exchange: the relay sends `relay_id` and a version range; the controller answers with a 32-byte random challenge that is valid once and for `30 s` (`initial value`); the relay signs a canonical transcript with the domain `zedhub.relay.v1/relay-challenge/v1`, the controller ID, the relay ID, the challenge and the version; the controller answers with the state and closes the call. An unknown, disabled or removed relay and a wrong signature give the same `Unauthenticated` result.
- The state holds a non-zero revision, at most `4` verification keys (`key_id`, public key, `not_after`), at most `16` compromised `key_id` values, at most `4096` block entries, the optional installation-wide cutoff and the controller time. A compromised `key_id` never also appears as a verification key. It is at most `512 KiB` (`initial value`), parsed with the same prescan and unknown-field rules as control messages, and fuzzed.
- The relay validates the whole state before it replaces the old one. It refuses a revision lower than the last one it accepted in this process.
- It fetches every `30 s` (`initial value`) with a `10 s` deadline (`initial value`). Before the first success, and when the last success is more than `5 min` old (`initial value`, monotonic time), it refuses new admissions. Open sessions continue until their cutoff.
- The controller limits unauthenticated attempts with the same admission limits as `Connect` (ADR-046) in a separate budget, so relay attempts cannot use up the agents' budget.
- Outside the feed, a difference of more than `30 s` between controller time and relay time is logged as a fixed event without values.

## 14 — Keys, enrollment and lifecycle

### 14.1 Signing key generation, custody, and distinctness

- **Algorithm:** Ed25519 (RFC 8032), matching the project's signing primitive (ADR-006, ADR-054).
- **Distinctness:** The relay-token signing key MUST be generated independently with `crypto/rand`. It must never share key material or seed with:
  - Node Ed25519 machine keys, Curve25519 WireGuard node keys, or Curve25519 disco keys
  - Controller TLS certificate private key or origin mTLS key (ADR-084)
  - Pre-auth key verifier pepper (`ADR-076`)
  - Agent `install.state` HMAC key (`ADR-058`)
- **Custody on the controller host:** Mirrors `internal/controller/pepper` (`ADR-076`, `AB-21`):
  - Stored **outside** the SQLite database directory in a root-owned `0700` directory with mode `0600` regular files (no symlinks, verified by `HostGuard` on startup and on every `admin relay-key` command).
  - Never stored in SQLite, never placed in database backups (`ADR-160`), never transmitted to agents or relays, and never printed by CLI/logs/errors.
  - Wrapped in memory behind two pointer levels (same pattern as `pepper.Secret` in `internal/controller/pepper/pepper.go`) implementing `String`, `GoString`, `Format`, and `LogValue` returning `"[REDACTED]"`.
  - Only public verification keys (`32` bytes each) and `key_id` (`8` bytes) leave the controller host.
- **Startup fail-closed:** `zedhub-controller serve` refuses to start if relay-token signing is enabled and the key file is missing, wrong size, symlinked, world/group-accessible, or not root-owned (`ADR-076` style).

### 14.2 Rotation with bounded overlap

- **Routine rotation (`admin relay-key rotate`):**
  1. Write the file of `K2`, sync it, then record it in SQLite as `pending` with `activate_at = now + 2 min` (`initial value`), together with the audit event. A key file without a database row is ignored.
  2. Relays receive `K1` and `K2` with their next fetch.
  3. From `activate_at` the controller signs with `K2`. `K1` becomes `verify-only` for `10 min` (`initial value`), because relays check keys at admission only.
  4. After that the controller drops `K1` from the feed and deletes its file.
  A relay that missed the change refuses the new tokens until its next successful fetch.
- **Compromise / exposure response (zero overlap):**
  1. `admin relay-key retire --key-id K1 --compromised` generates `K2` immediately on the controller host.
  2. Switch controller signing to `K2`, remove `K1` from the verification keys (zero overlap) and list its `key_id` as compromised, in one transaction. A key that is already retired can still be marked.
  3. With their next fetch (`30 s`, 13.8) relays refuse `K1` and end every open session admitted under it, whatever its issue time. Sessions under other keys stay open.
  4. Record an audited `relay_key.retire` event with `reason="compromise"` and `key_id` (public metadata only).
  5. Assess exposure as unauthorized relay bandwidth and metadata access (`AB-08`, `AB-09`). WireGuard encryption and receiving-agent ACLs remain intact because relay signing keys cannot decrypt user packets or add peers.

### 14.3 Restore from backup (ADR-161)

- The signing private key is **excluded** from SQLite backups (same custody rule as the ADR-076 pepper).
- Under ADR-161 (`P5-03`), restoring a database backup sets every active node to `disabled` and revokes all pre-auth keys, admin sessions, and API tokens.
- To prevent pre-restore relay tokens (up to `5 min`) and pre-restore active relay sessions (up to `24 h`) from surviving a restore:
  1. The restore procedure MUST rotate the relay-token signing key with **zero overlap** (or emit a global revocation cutoff `revoked_before_unix_s = restore_unix_s` for every network).
  2. The restore procedure MUST raise `feed_revision` and the relay-map `revision` above every value used before the restore. A running relay refuses a lower feed revision (13.8) and would otherwise keep its old state until a restart.
  3. The restored `relays` table may resurrect a relay removed after the backup; the operator MUST review `zedhub-controller admin relay list` before re-enabling nodes (same review rule as ADR-161 for nodes and grants).

## 15 — Identity, admin authorization and network ACL

### 15.1 Eligibility for relay map and tokens

A node is **eligible** for relay data and tokens only when **all** of the following hold at issuance time:
1. Authenticated `ControlService.Connect` stream (valid TLS 1.3 + Ed25519 machine-key challenge proof, ADR-048/ADR-067).
2. `nodes.state == 'active'` (not `pending`, `expired`, `disabled`, or `removed`).
3. Node WireGuard key unexpired past the `5 min` ADR-045 margin (`expires_at - 300 > now`).
4. The stream selected protocol 1.1 (section 09).
5. Target `relay_id` exists in `relays` with `enabled = 1` and `removed_at IS NULL`.
6. `dest_node_id` is in the **same `network_id`**, is `active` with an unexpired node key, and has an **existing authorized grant** between `source_node_id` and `dest_node_id` (minimal reciprocal visibility, ADR-029 — either direction permits WireGuard packets between A and B; B still may not initiate echo under P1/P2 policy).

### 15.2 Visibility of relay data to nodes

- **Relay map:** Installation-global entries for `enabled = 1, removed_at IS NULL` relays only. Disabled and removed relays are omitted. Nodes never see `created_by`, audit metadata, revocation-list entries for other nodes, or signing-key private material. An eligible active node without peers receives the map too, because STUN discovery and `netcheck` need it before grants exist.
- **Relay tokens:** Strictly scoped to the requesting `source_node_id` and its `network_id`. A node never receives tokens for another node, another network, or an ungranted peer (`AB-12`, `AB-15`).
- **ACL boundary:** Relay authorization never replaces receiving-agent packet filtering (`Hard rule 5`). Every packet exiting the relay tunnel still passes WireGuard `AllowedIPs` and `inet zedhub_filter`.

## 16 — Data model, transactions and migration

Current repository state has migrations `1`–`7` (`docs/DATABASE/00-DATA-MODEL.md`). Next migration: **`00008_relays.sql`**, applied forward by `zedhub-controller serve` under the Goose migration lock (ADR-036, ADR-080). `zedhub-controller admin` refuses older, dirty, or newer schemas (ADR-080). All new tables use SQLite `STRICT`, 16-byte UUID `BLOB` IDs, constrained `INTEGER` booleans (`0`/`1`), and signed UTC Unix seconds (`INTEGER`), matching `00001`–`00007`.

```sql
-- +goose Up
-- P2-04: installation-global relay map (ADR-026 owner-only relay:manage, ADR-039 ports).
CREATE TABLE relays (
    relay_id BLOB PRIMARY KEY CHECK (length(relay_id) = 16),
    name TEXT NOT NULL UNIQUE CHECK (length(name) >= 1 AND length(name) <= 64),
    hostname TEXT NOT NULL CHECK (length(hostname) >= 1 AND length(hostname) <= 253),
    tls_server_name TEXT NOT NULL CHECK (length(tls_server_name) >= 1 AND length(tls_server_name) <= 253),
    tcp_port INTEGER NOT NULL CHECK (typeof(tcp_port) = 'integer' AND tcp_port >= 1 AND tcp_port <= 65535),
    udp_relay_port INTEGER NOT NULL CHECK (typeof(udp_relay_port) = 'integer' AND udp_relay_port = 0),
    udp_stun_port INTEGER NOT NULL CHECK (typeof(udp_stun_port) = 'integer' AND udp_stun_port >= 0 AND udp_stun_port <= 65535),
    ipv4_addr BLOB NULL CHECK (ipv4_addr IS NULL OR length(ipv4_addr) = 4),
    ipv6_addr BLOB NULL CHECK (ipv6_addr IS NULL OR length(ipv6_addr) = 16),
    identity_pubkey BLOB NOT NULL UNIQUE CHECK (length(identity_pubkey) = 32), -- relay Ed25519 identity (ADR-166)
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    removed_at INTEGER NULL,
    CHECK (removed_at IS NULL OR enabled = 0)
) STRICT;
CREATE INDEX relays_enabled_name ON relays(enabled, name) WHERE removed_at IS NULL;

-- Singleton monotonic relay-map revision (mirrors history_epoch in migration 6).
CREATE TABLE relay_map_state (
    singleton_key INTEGER PRIMARY KEY CHECK (singleton_key = 1),
    revision INTEGER NOT NULL CHECK (typeof(revision) = 'integer' AND revision >= 0),
    feed_revision INTEGER NOT NULL CHECK (typeof(feed_revision) = 'integer' AND feed_revision >= 0),
    revoked_before_unix_s INTEGER NULL -- installation-wide cutoff (section 13.6)
) STRICT;
INSERT INTO relay_map_state (singleton_key, revision, feed_revision, revoked_before_unix_s) VALUES (1, 0, 0, NULL);

-- Signing-key metadata; never private bytes. The file is named by key_id.
CREATE TABLE relay_signing_keys (
    key_id BLOB PRIMARY KEY CHECK (length(key_id) = 8),
    public_key BLOB NOT NULL UNIQUE CHECK (length(public_key) = 32),
    created_at INTEGER NOT NULL,
    activate_at INTEGER NOT NULL,
    verify_until INTEGER NULL, -- set when a newer key replaces this one
    retired_at INTEGER NULL,
    compromised_at INTEGER NULL, -- ends relay sessions admitted under this key
    CHECK (compromised_at IS NULL OR retired_at IS NOT NULL)
) STRICT;

-- Small revocation list (ADR-136, ADR-166): a cutoff per node.
CREATE TABLE relay_revocations (
    revocation_id BLOB PRIMARY KEY CHECK (length(revocation_id) = 16),
    network_id BLOB NOT NULL CHECK (length(network_id) = 16),
    node_id BLOB NOT NULL CHECK (length(node_id) = 16),
    revoked_before_unix_s INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN (
        'node_disabled', 'node_removed', 'node_expired', 'key_rotated', 'manual', 'restore'
    )),
    created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX relay_revocations_expiry ON relay_revocations(expires_at, revocation_id);
CREATE INDEX relay_revocations_node ON relay_revocations(node_id, revoked_before_unix_s);
```

**Transaction boundaries and `netmap_outbox` coupling:**
- Every relay-map mutation runs in one `BEGIN IMMEDIATE` transaction via `withWriteTx` (`internal/controller/store/sqlite/open.go`).
- Inside that single transaction: update `relays`, increment `relay_map_state.revision` (reject overflow at `2^63-1`, matching `store.MaxSignedRevision`), write `audit_events` (`network_id = NULL` since relays are global; ADR-087 allows nullable `network_id`), **and** because `netmap_outbox.network_id` is a `NOT NULL` foreign key to `networks`, increment `policy_revision` and insert one `netmap_outbox` row (`change_kind = 'relay_map.updated'`) **for every existing network** (bounded by `maxULACollectionNetworks = 4096`, `initial value`, ADR-141).
- Audit write failure rolls back the entire transaction (`Hard rule 8`).
- `relay_revocations` rows are inserted inside the **same** transaction as `node.disable`, `node.remove`, `node.expire`, or manual revocation, with `expires_at = now + 86400` (`24 h`, `initial value`, covering the maximum active session cutoff). Maintenance prunes rows strictly older than `expires_at + MaxClockSkew` in batches of at most `1000` rows (`initial value`, ADR-141).
- **Private signing key:** Never stored in any table.

**Rollback / downgrade:** Follow ADR-061: dirty migration halts startup until restored from a verified backup. Do not auto-downgrade schema 8 to schema 7.

## 17 — REST API, CLI and console

### 17.1 `zedhub-controller admin` commands (root-only, ADR-070, ADR-075)

Follows `internal/controller/admin/admin.go` conventions: `HostGuard.CheckAdminPrivilege()` requires Linux effective UID `0` before DB/key access; exit codes `0`–`7` (`ExitOK=0`, `ExitError=1`, `ExitUsage=2`, `ExitDenied=3`, `ExitConflict=4`, `ExitSchema=5`, `ExitBusy=6`, `ExitNotFound=7`); audit actor `"host command: admin <subcommand>"` (never `SUDO_USER`); fixed sentinel errors only in stderr (`AB-21`).

| Command | Audit action | Key flags and rules |
|---|---|---|
| `admin relay add` | `relay.add` | `--db`, `--name`, `--hostname`, `--tls-name`, `--tcp-port` (default `443`), `--udp-stun-port` (default `3478`), `--identity-key`, optional `--ipv4`, `--ipv6`. Prints `relay_id` and non-secret metadata. |
| `admin relay list` | none (read) | `--db`, `--limit` (`1..200`), `--cursor`, optional `--include-removed`. |
| `admin relay get <id\|name>` | none (read) | Alias: `inspect`. Prints non-secret fields. |
| `admin relay update <id\|name>` | `relay.update` | Updates mutable fields; rejects edits to removed relays (`ExitConflict`). |
| `admin relay enable <id\|name>` | `relay.enable` | Rejects removed relays (`ExitConflict`). |
| `admin relay disable <id\|name>` | `relay.disable` | Sets `enabled=0`; rejects removed relays. |
| `admin relay remove <id\|name>` | `relay.remove` | Terminal tombstone (`enabled=0`, `removed_at=now`). |
| `admin relay-key status` | none (read) | Prints `key_id`, state (`active`/`verify-only`), created/overlap timestamps. Never prints private key. |
| `admin relay-key generate` | `relay_key.generate` | Refuses if an active key already exists (`ExitConflict`). Writes `0600` file in root-only directory. Prints `key_id` and base64url **public** key only. |
| `admin relay-key rotate` | `relay_key.rotate` | Adds a `pending` key that becomes active after the lead time of section 14.2. Prints new/old `key_id` and new **public** key only. |
| `admin relay-key retire` | `relay_key.retire` | `--key-id <hex>` removes a key immediately (zero overlap); with `--compromised` it first creates the replacement. Refuses retiring the sole `active` key without `--force-no-signing`. |
| `admin relay-revoke add` | `relay_token.revoke` | Manual break-glass revocation (`--node <uuid>`). |
| `admin relay-revoke list` | none (read) | Lists active revocation entries (non-secret IDs and timestamps only). |

### 17.2 REST API and console

Per [Management API](../../docs/API/01-MANAGEMENT-API.md), planned routes are `GET /api/v1/relays`, `POST /api/v1/relays`, `PATCH /api/v1/relays/{relay}`, and `DELETE /api/v1/relays/{relay}`, authorized by `relay:read` and `relay:manage` (ADR-026). All `/api/v1/*` routes remain `403` until P3 authentication/RBAC exists (ADR-035). The embedded web console arrives in Phase 4 (`ADR-018`) and must use those exact REST routes with zero console-only shortcuts (`Hard rule 7`).

## 18 — Addressing, routing and DNS

Not changed by `P2-04`. IPv4/IPv6 overlay allocation, no-reuse reservations (`ADR-031`, `ADR-142`), subnet/exit routes (`P4`), and local DNS (`P3`) are outside this card's boundary.

## 19 — Failures, recovery and compatibility

### 19.1 Controller outage: ADR-045 (`24 h` lease) vs. ADR-136 (`5 min` token)

ADR-165 keeps ADR-136 strict. The effect:

- **ADR-045** grants up to **`24 h`** (`initial value`) of offline overlay continuity from the last authenticated full snapshot (bounded by node-key `not_after - 5 min`). A controller outage or restart must not drop established authorized tunnels.
- **ADR-136** sets relay token lifetime to **`5 minutes`** (`initial value`), single-use per session, with **"active sessions end at lease or key expiry."**

Exact behavior across three outage scenarios:

| Scenario during controller outage | Result under strict ADR-136 | Tension with ADR-045 |
|---|---|---|
| **A. Existing relay session already open before outage** | Session stays open until `session_max_unix_s` (up to `24 h` / `not_after - 5 min`). Token `expires_at` (`5 min`) is **not** re-checked on live sessions. | **Aligned** with ADR-045 for availability. Same residual revocation window (up to `24 h`) if the controller-to-relay revocation channel is also partitioned. |
| **B. Node needs a NEW relay session after `> 5 min` of controller outage** (relay dropped/restarted, node roamed networks, direct path failed with no open relay session, or agent restarted) | Cached `5 min` token is **expired**. Agent cannot fetch a fresh token from the unreachable controller. **Relay admission fails closed.** | **Direct conflict** with ADR-045: direct paths survive up to `24 h`, but new/reconnected relay sessions fail after `5 min`. (`docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md` already flags this: "do not assume relay access remains authorized".) |
| **C. Node disabled/removed during controller outage** | Controller cannot issue new tokens and cannot update the relay revocation list until reachable. An already-open session can continue up to `session_max_unix_s`. | Same worst-case window as ADR-045; not shortened until revocation list reaches relay. |

Scenario B is accepted: relay admission fails closed until the controller answers again.

### 19.2 Other failure classes

| Failure class | Specified behavior |
|---|---|
| Signing key missing, corrupt, or unsafe permissions | Controller refuses to start (`serve`) or refuses token issuance. Never falls back to unsigned tokens (`Hard rule 3`). |
| Relay cannot fetch the state feed (13.8) | Existing sessions continue up to `session_max_unix_s`; new admissions are refused once the state is older than `5 min` (`initial value`). |
| Relay restarts | Volatile replay cache resets (window bounded by `<= 5 min` token TTL); revocation list and public keys must be reloaded before accepting admissions. |
| Relay entry disabled or removed | Omitted from subsequent maps; new tokens refused immediately; active sessions terminate via revocation or `session_max_unix_s`. |
| Clock skew | `MaxClockSkew = 30 s` (`initial value`) on `nbf`/`exp`; zero positive grace past `session_max_unix_s`; monotonic timer enforces active-session cutoff. |
| Mixed versions | Any mix with a Phase 1 side selects 1.0 and runs without relay features (ADR-167). |

## 20 — Threats, abuse cases, controls and detection

| AB ID | Scenario in P2-04 | Preventive control | Detection / observability | Planned negative test |
|---|---|---|---|---|
| `AB-08` | Forged, truncated, oversized, expired, replayed, wrong-`relay_id`, wrong-`network_id`, wrong-pair, wrong-`transport_scope`, or revoked token; open-relay attempt. | Ed25519 signature over domain-separated canonical bytes; strict pre-allocation size cap (`659 B`, ADR-176); audience/pair/transport checks; atomic shared TCP+UDP replay cache; revocation list; `session_max_unix_s` cutoff (`SC-08`, `SC-09`). | Bounded relay counter `zedhub_relay_token_rejected_total{reason=...}` (no token bytes, IDs, or IPs; `DET-05`, ADR-124). | `TestAB08_RelayToken_*` (section 21) |
| `AB-21` | Token bytes, `token_id`, signing private key, or raw untrusted inputs leaked in logs, errors, metrics, CLI output, or test artifacts. | Two-pointer `Secret` wrapper returning `"[REDACTED]"`; fixed sentinel CLI errors; no raw error text in `slog`; bounded metric labels; synthetic canaries (`SC-11`). | Secret-pattern scan in test suite (`DET-08`, ADR-141). | `TestAB21_RelayToken_*`, `TestAB21_RelaySigningKey_*` |
| `AB-15` | Cross-network token request (`source` in net A, `dest` in net B), or non-owner calling relay management. | Controller binds `source_node_id` and `network_id` from authenticated session; rejects cross-network `dest_node_id`; `relay:manage` restricted to `owner`/root (`SC-10`, `SC-12`). | `auth_rejected` / audit denial categories (`DET-07`). | `TestAB15_RelayMap_NonOwnerDeniedAndCrossNetworkIsolated`, `TestAB08_RelayToken_NodePairCrossPeerDenied` |
| `AB-04` | Oversized token, oversized `RelayMap`, unknown fields, deep nesting, malformed UUIDs. | Pre-allocation byte cap (`659 B`, ADR-176), `prescanFields` rules, strict field validators, fuzz targets (`SC-08`, ADR-082). | Bounded rejection counters (`DET-02`). | `TestAB04_RelayTokenAndMap_SizeAndCollectionBounds`, `FuzzParseRelayToken`, `FuzzParseRelayMap` |
| `AB-10` | Missing signing key, stale P1 controller rejection, or expired token causing unauthenticated/plaintext relay fallback. | Fail closed everywhere; no unsigned token mode; no unauthenticated UDP bypass (`SC-01`, `SC-02`). | Fixed failure events (`DET-05`). | `TestAB10_RelayToken_NoUnauthenticatedOrPlaintextFallback` |
| `AB-13` | Pre-restore token or expired node key used to stay on relay after expiry or backup restore. | `session_max_unix_s` capped at `min(lease, not_after - 5m)`; zero-overlap signing-key rotation or global revocation cutoff on restore (`ADR-161`, `SC-04`). | Expiry/revocation counters (`DET-06`). | `TestAB13_RelayToken_RestoreInvalidatesPreRestoreTokens` |

Note on `AB-09`: relays still see source address, packet sizes, timing, and node keys/IDs. This specification makes no anonymity claim.

## 21 — Test plan, acceptance and evidence

Every test below is **planned** (none exists or has run). Synthetic keys, synthetic hostnames (e.g., `relay-1.zhlab.test`), and synthetic tokens only; production relay hosts remain `Q-03`. No CI exists (ADR-025): retain local `make check`, `make test`, `make test-abuse`, and `go test -fuzz` records with host, Go version, and commit.

### 21.1 Planned tests by layer

| Layer | Test / fuzz name | Covers |
|---|---|---|
| Unit (`internal/relaytoken`) | `TestRelayToken_GoldenVectors` | Exact byte offsets and hex of Vectors 1, 2, 3; pins real Ed25519 signatures from synthetic test seed. |
| Unit (`internal/relaytoken`) | `TestRelayToken_EncodeDecodeRoundTrip` | Valid tokens round-trip identically. |
| Unit (`internal/relaytoken`) | `TestRelayToken_NegativeBoundaries` | Truncation at every byte offset, trailing byte, wrong domain, `version != 1`, uppercase/non-UUID IDs, `src == dst`, `transport_scope` `0`/`2`/`3`/`4`, `exp - iat > 300`, `session_max < exp`, `session_max - iat > 86400`, little-endian lengths, `controller_id` `0`/`256`, invalid UTF-8/control chars. |
| Unit (`internal/relaytoken`) | `TestRelayToken_VerifySignatureAndKeyID` | Wrong/unknown `key_id`, mutated bit in every field, Ed25519ph/prehash rejected, retired key rejected. |
| Unit (`internal/relaytoken`) | `TestRelayToken_ClockSkewAndExpiry` | `nbf - skew`, `exp + skew`, zero grace past `session_max_unix_s`, monotonic cutoff against wall-clock rewind. |
| Unit (`internal/relaytoken`) | `TestRelayToken_SingleUseReplay` | Concurrent double use admits exactly one; cache-full refuses without live eviction; bad signature does not consume cache slot. |
| Unit (`internal/relaytoken`) | `TestRelayToken_RevocationList` | Revoked entry blocks admission and ends active session. |
| Unit (`internal/relaytoken`) | `TestRelayToken_SigningKeyCustody` | Missing/wrong-size/symlink/permissive file/dir refused; `Secret` `fmt`/`slog` redaction. |
| Unit (`internal/relaytoken`) | `TestRelayToken_KeyRotationOverlap` | Active + verify-only overlap, expiry removal, compromise zero-overlap immediate cutoff. |
| Unit (`internal/relaytoken`) | `TestRelayToken_ControllerOutageADR045Conflict` | Active session lives past `5 min` to `session_max`; unused token fails after `5 min`. |
| Unit (`internal/controlproto`, `internal/controller/netmap`) | `TestRelayMap_BoundsAndValidation` | Max `16` relays, ports `0..65535`, hostname/TLS name syntax, literals, duplicate names. |
| Unit (`internal/controller/netmap`) | `TestNetmap_RelayMapEligibilityAndVisibility` | Active/disabled/removed/expired eligibility; omitted on 1.0; P1 golden digests unchanged. |
| Protocol compat | `TestCompat_Phase1AgentWithPhase2Controller`, `TestCompat_Phase2AgentWithPhase1Controller`, `TestCompat_PrescanRejectsUnknownFields` | Verifies compatibility matrix below. |
| Repository (`internal/controller/store/sqlite`) | `TestSQLite_Migration8_RelaysAndRevocations` | Forward upgrade from schema 7, `STRICT` checks, constraints, indexes, dirty-migration stop. |
| Repository (`internal/controller/store/sqlite`) | `TestSQLite_RelayCRUD_AuditAndOutboxAtomic` | Forced audit failure rolls back relay row, `relay_map_state`, `policy_revision`, and all per-network outbox rows. |
| Repository (`internal/controller/store/sqlite`) | `TestSQLite_RelayRevocationPrune` | Expired rows pruned `<= 1000`/batch; live rows kept. |
| Admin CLI (`internal/controller/admin`) | `TestAdminRelay_SubcommandsAndExitCodes`, `TestAdminRelayKey_RotateAndNoSecretOutput` | All subcommands, exit codes `0..7`, zero private key output. |
| Abuse (`test/abuse`) | `TestAB08_RelayFeed_UnknownRelayWrongKeyReplayRefused`, `TestAB08_RelayFeed_StaleStateRefusesAdmission`, `TestAB05_RelayFeed_SeparateAdmissionBudget` | Relay state feed (ADR-166). |
| Fuzz (`go test -fuzz`, ADR-082: corpus + `60 s` `initial value` each) | `FuzzParseRelayToken`, `FuzzParseRelayMap`, `FuzzDecodeRelayTokenRequest`, `FuzzDecodeRelayState`, `FuzzDecodeSubscribeNetmapRequest`, `FuzzDecodeNetmapEnvelope`, `FuzzDecodeControllerMessage` | No panic, unbounded allocation, or trailing-byte acceptance. |
| Abuse (`test/abuse`) | `TestAB08_RelayToken_MissingForgedExpiredWrongScope`, `TestAB08_RelayToken_ReplaySingleUse`, `TestAB08_RelayToken_RevokedListAndActiveSessionCutoff`, `TestAB08_RelayToken_RotationOverlapAndCompromiseZeroOverlap`, `TestAB08_RelayToken_NodePairCrossPeerDenied` | Full `AB-08` matrix on TCP/TLS (`AC-10`). |
| Abuse (`test/abuse`) | `TestAB21_RelayToken_NoSecretInLogsErrorsOrMetrics`, `TestAB21_RelaySigningKey_NeverLoggedOrExported` | Canary token/key absent from logs, errors, metrics, CLI stdout/stderr (`AC-12`, `AC-18`). |
| Abuse (`test/abuse`) | `TestAB15_RelayMap_NonOwnerDeniedAndCrossNetworkIsolated`, `TestAB20_ControllerAdminRelay_UnprivilegedUserDenied` | Non-root CLI refused; cross-network token request denied (`AC-18`). |
| Abuse (`test/abuse`) | `TestAB04_RelayTokenAndMap_SizeAndCollectionBounds`, `TestAB10_RelayToken_NoUnauthenticatedOrPlaintextFallback`, `TestAB13_RelayToken_RestoreInvalidatesPreRestoreTokens` | Regression gates (`AC-10`, `AC-12`, `AC-24` prep). |

### 21.2 Compatibility matrix

| Agent / Relay | Controller | Expected result |
|---|---|---|
| P1 agent | P1 controller (`1.0`) | Pure P1 operation (unchanged). |
| P1 agent | P2 controller (selects `1.0`) | Controller omits all relay fields/messages; P1 agent receives pure P1 netmaps with unchanged digests. |
| P2 agent | P1 controller (`1.0`) | Selects `1.0`; Phase 1 behavior without relay features. |
| P2 agent | P2 controller (selects `1.1`) | Receives relay map and signed relay tokens. |
| P2 relay (`{K1: verify-only, K2: active}`) | P2 controller (signing `K2`) | Accepts `K2`; accepts `K1` only until overlap expiry; rejects `K1` immediately on zero-overlap retire. |
| P2 relay | P1 agent | Unsupported (P1 agent has no relay transport). |

## 22 — Delivery, operations, documentation and open decisions

### 22.1 Delivery, operations, and documentation notes

- **Delivery:** `P2-04` precedes `P2-05` (forwarding) and `P2-06` (home-relay selection). No Phase 3 work begins before Phase 2 exits.
- **Deployment:** Relay runs on Linux amd64/arm64 with its own TLS certificate and public IP (`ADR-021`, `ADR-039`, `Q-03`). Controller signing key directory sits outside SQLite and backups.
- **Documentation after approval:** Update [relay protocol](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md) with the approved token fields and golden vectors, [data model](../../docs/DATABASE/00-DATA-MODEL.md) with migration 8, and [observability](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) with bounded relay-token metrics. Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect (`Hard rule 15`).
- **Completion record:** Create a `MEMORY/records/` entry and update `TASKS/PROGRESS.md` and `TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md` in the implementation commit.

### 22.2 Settled choices

| ID | Choice | Decided by |
|---|---|---|
| `OD-01` | One connection per relay, one token per directed node pair, requested on demand | ADR-164 (owner) |
| `OD-02` | Tokens travel in their own stream messages, not in the netmap (9.4) | ADR-164 (owner) |
| `OD-03` | The block list holds a cutoff per node (13.6) | ADR-166 (owner) |
| `OD-04` | The relay fetches keys and block list from the controller (13.8) | ADR-166 (owner) |
| `OD-05` | `key_id` is derived from the public key | This specification |
| `OD-06` | Key metadata and audit event share one transaction; private bytes stay in the file | This specification |
| `OD-07` | New sessions fail closed during a long outage; the replay cache is in memory only | ADR-165 (owner) |
| `OD-08` | Protocol 1.1 | ADR-167 (owner) |
| `OD-09` | Limits and timings in section 13 are `initial value` until P2-11 measures them | This specification (SG-03) |
| `OD-10` | An active node without peers also receives the relay map | This specification |
| `OD-11` | The feed names compromised signing keys; a cutoff time alone cannot end their sessions (13.6, 14.2) | This specification |

### 22.3 Pre-readiness check

- All 22 sections are present; inapplicable sections (`10`, `12`, `18`) state why in one sentence.
- Unmeasured numbers are labelled `initial value` or `target`.
- No private keys, real tokens, or production hostnames appear.
- Ed25519 golden signature bytes are deferred to executable tests rather than fabricated.
- Proposed ADR-019 remains Proposed; no shared `docs/`, `TASKS/`, or `MEMORY/DECISIONS.md` file was modified.
