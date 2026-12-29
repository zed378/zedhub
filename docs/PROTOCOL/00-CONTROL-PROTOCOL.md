# 00 — Control Protocol

**Status:** Specified — baseline 2026-12-02; ADR-048, ADR-049, ADR-050, ADR-054 and ADR-060 accepted (specification).

This document defines the outbound agent-to-controller control contract: gRPC over TLS, machine-key authentication, enrollment, and a long-lived netmap subscription. The [P1 protobuf schema](../../proto/zedhub/control/v1/control.proto) defines the messages. ADR-005 and ADR-006 in [the decision register](../../MEMORY/DECISIONS.md) govern transport and key roles.

## Scope and authority

The controller is the coordination authority for one installation.
It holds membership, public keys, assigned addresses, and policy.
It does not hold node private keys or carry plaintext user traffic.
The management REST API is a separate administrative surface.
Its conventions are in [API standards](../API/00-API-STANDARDS.md).

Member nodes initiate outbound connections and need no public address.
Every node must reach the controller. The planned P2 relay deployment also requires access to at least one relay.
The reference deployment places the controller behind Cloudflare Tunnel on HTTPS/gRPC port 443 and the relay with STUN on its own public VPS (ADR-021). A controller on its own public address remains supported; Zedhub does not call a Cloudflare API.

## Transport

| Property | Required behavior |
|---|---|
| Client | zedhubd on Linux in P1. Windows and macOS are planned (ADR-133). |
| Server | zedhub-controller on Linux |
| Transport | gRPC over TLS 1.3, controller port 443 |
| Server authentication | Validate the configured controller identity and its certificate |
| Device authentication | Ed25519 signature of a controller challenge using the machine private key |
| Private material | Never transmitted, returned in errors, or logged |
| Subscription | Long-lived bidirectional-streaming RPC; reconnect with backoff |
| Failure | No plaintext, anonymous, or weaker-protocol fallback |

TLS server authentication and machine-key authentication serve separate purposes.
A successful TLS connection alone does not authorize a node.
Using port 443 does not guarantee that every proxy permits gRPC. The agent supports direct outbound TLS 1.3 and an explicitly configured HTTP CONNECT proxy for control connections. Relay TCP connections are planned for P2. After CONNECT, it validates the configured server identity and end-to-end TLS 1.3. TLS-inspection certificates are rejected (ADR-050). P1 proxy configuration is root-owned strict JSON with only `url` and `credentialsFile`, at most 4 KiB. Unknown or repeated fields are rejected. Authentication is none or Basic. A separate root-owned `0600` credentials file contains one `user:password` line, at most 1 KiB. Only the standard library parses it, with explicit repeated-key detection. When a proxy is configured, failure never falls back to direct connection (ADR-081, ADR-093). These bounds are `initial values`. P2 relay mechanisms remain PG-11.

Under [ADR-034](../../MEMORY/DECISIONS.md#adr-034--cloudflare-accepted-as-a-trusted-edge-for-the-control-plane-and-console), Cloudflare is an accepted trusted control-plane edge and trusted web origin for the ADR-021 deployment. It terminates TLS and can read and alter control messages, public keys, netmaps, enrollment pre-auth keys, console passwords, TOTP submissions, session cookies and SPA delivery. Node private keys and plaintext user traffic are not exposed. There is no inner encrypted channel. ADR-049 and ADR-084 require cloudflared to validate the origin certificate, the controller to authenticate a dedicated cloudflared client certificate, and the origin listener to accept only the tunnel host or network. These are deployment requirements, not verified tunnel capabilities. ADR-119 permits a first stream-only loopback experiment without origin mTLS; it cannot establish ADR-084 compliance or close SG-17. Under ADR-121 (PG-36), controller serve enforces a `5 s` shutdown timeout (`initial value`) and `64 KiB` maximum size on certificate and CA files (`initial value`); in Phase 1 a presented client certificate must chain to the private CA while a dedicated SAN identity check is deferred until after the real tunnel test shows whether cloudflared can present a client certificate (ADR-119), and client address headers (`CF-Connecting-IP`, `X-Forwarded-For`) remain untrusted (reconciling ADR-084's conditional trust with ADR-119 and ADR-121). HttpOnly cookies, TOTP, CSRF tokens and redaction do not protect against the TLS terminator. Machine signatures still prove possession but do not make a malicious edge harmless. Operators who cannot accept this boundary must run the controller on its own public address. Enrollment, replay, redaction and long-lived gRPC streams through the tunnel still require evidence under SG-17.

### Single-stream ordering and authority (ADR-067)

ADR-067 supersedes earlier connection-scoped/session-handoff wording. ADR-068 fixes lifecycle enum numbers; neither changes the ADR-054 signed transcript bytes.

The sole P1 control RPC is `ControlService.Connect(stream AgentMessage) returns (stream ControllerMessage)`. The session is this individual RPC stream, not its underlying TLS or HTTP/2 connection: concurrent streams on a shared cloudflared origin connection share no authentication authority. No unary hello, challenge, proof, enrollment or separate netmap RPC exists in P1. No session identifier in metadata, a request body or another call is accepted as authority; `attempt_id` identifies only a pending proof on its issuing stream. No bearer session token is returned.

| Stream state | Accepted agent message | Controller action / next state |
|---|---|---|
| New | Exactly one `AgentMessage.hello` (`VersionHelloRequest`) | Send `ControllerMessage.hello`; bind selected version to this stream. |
| Hello accepted | Exactly one `AgentMessage.challenge_request` (`IssueMachineChallengeRequest`) | Admit under ADR-040/060, bind immutable attempt and operation to this stream, send `ControllerMessage.challenge`. |
| Challenge issued, AUTHENTICATE | Exactly one `AgentMessage.proof` (`ProveMachineChallengeRequest`) | Consume and verify the stream's attempt, selected version and identity; check active membership and key expiry; send empty `ControllerMessage.proof_result` only on success. |
| Challenge issued, ENROLL | Exactly one `AgentMessage.enroll` (`EnrollRequest` containing the ENROLL proof) | Verify and consume proof first; then perform ADR-032/061 atomic credential redemption, identical retry, or (on protocol `1.3`) login/approval request creation (`ADR-205`, `ADR-206`). Send `ControllerMessage.enroll_result` and grant stream authority only after commit. When waiting or closed without a node (`1.3`), send `ControllerMessage.enroll_pending` and close the stream with no session. |
| Authorized | `AgentMessage.rotate_node_key` (`RotateNodeKeyRequest`, protocol `1.3` only, in place of `netmap_request`) | Only after `AUTHENTICATE` proof on an active, unexpired node (`not_after - 5 min`). Replaces both node and disco keys together without extending expiry (no operation ID); sends `ControllerMessage.rotate_node_key_response` and ends the stream (`ADR-208`). |
| Authorized | `AgentMessage.netmap_request` (`SubscribeNetmapRequest`, retained as an in-stream payload only) | Check current recipient/network authority; deliver `ControllerMessage.netmap` with a full snapshot, then consecutive deltas on this same stream. Last-seen counters are diagnostic, never a replay/session credential. |
| Authorized | `AgentMessage.netmap_request` with `accepts_keepalive=true` | After snapshot delivery, the controller may send an empty `ControllerMessage.keepalive` after 30 s (`initial value`) of send-idle time. Any netmap or keepalive send resets the interval. A request with the field false never receives keepalives. |
| Authorized (after snapshot, `1.5` only) | `AgentMessage.set_advertised_routes` (`SetAdvertisedRoutesRequest`, field `12`) | Replaces the node's complete list of offered subnet route prefixes (`ADR-214`). Controller answers with `ControllerMessage.set_advertised_routes_response` (field `15`). A refusal returns `0` and keeps the stream open. |
| Authorized (after snapshot, `1.6` only) | `AgentMessage.set_exit_offer` (`SetExitOfferRequest`, field `13`) | `ipv4` and `ipv6` replace the offer of the node to be an exit; neither withdraws it (`ADR-216`). Controller answers with `ControllerMessage.set_exit_offer_response` (field `16`, `accepted`). An offer has no effect before an administrator approves it. |

Before accepted proof (and committed ENROLL redemption), only the next message in this sequence is allowed. An early netmap request, a second hello, a repeated challenge request, a proof/ENROLL operation mismatch, an empty or unknown-only wrapper, or any other out-of-order message closes the stream without netmap disclosure or enrollment mutation. A proof for an attempt issued on another stream is rejected even on the same HTTP/2 connection, with identical identity and valid signature; neither stream gains authority from that submission. Apply ADR-040's atomic consumption rules to an eligible same-stream well-formed proof; no failure restores a consumed attempt.

After proof, the subscription request's `accepts_keepalive` bit opts in to empty `Keepalive` controller messages. It is false by default for older agents. The controller never sends this payload to a stream that did not opt in. A keepalive is accepted only after the subscription response; before then it is out of order and closes the stream. It has no authority and changes no netmap view, sequence, history epoch, policy revision, lease, gate, installation state, or status. It cannot extend lease validity, which is derived from authenticated netmaps only. The agent closes the stream if it receives more than six keepalives in any rolling 60 s window (`initial value`) or any other unexpected non-netmap payload. It also closes a stream on which 90 s (`initial value`, ADR-189) pass without any message after the first keepalive; without a keepalive this limit does not apply. The agent sends no keepalive to the controller; an unknown `AgentMessage` payload remains a protocol violation.

The controller schedules at most one keepalive after 30 s (`initial value`) without a netmap or keepalive send. Keepalives use the same bounded subscriber queue and write deadline as netmaps. If the queue is full, the controller skips the keepalive; it does not evict a netmap or close the stream solely for that skipped message. A stalled write still closes the stream under the existing deadline. The timer belongs to the stream goroutine and stops when that goroutine ends. Keepalive size is bounded by the existing 1 MiB complete-wrapper limit; the payload must be empty, including no retained unknown protobuf fields. The extended subscribe request remains subject to the same wrapper bound and strict validation. Parsers require fuzz coverage and size-limit tests (hard rule 9).

Measure the ADR-046 **15 s authentication deadline (`initial value`) from stream start to accepted proof**; hello, challenge, proof verification and any required enrollment commit must complete within that budget. Receiving another message never resets it. The separate `< 60 s` attempt TTL does not extend the handshake. The `10 s` unary limit remains an ADR-046 bound for any separately specified unary surface; it is not a per-message timer or a deadline for the long-lived `Connect` RPC. Apply the `1 MiB` serialized limit to the complete outer wrapper; netmap delta and queue accounting include wrapper overhead conservatively. Retain the `5 s` send deadline, stream/queue caps and full-jitter reconnect backoff from `1 s` initial to `60 s` maximum (all `initial values`).

Transport failure, cancellation, client stream closure, handshake deadline, malformed/out-of-order/failed proof, failed enrollment, membership disable/remove, queue overflow or send timeout closes the affected stream and ends its authority. A normal authenticated stream remains open for netmap delivery. Snapshot resynchronization/rotation closes the old stream and opens a new `Connect` with fresh hello, challenge and proof; it never transfers a session or authenticates a sibling stream. A node has one authenticated stream: when a new one has passed the proof, the controller ends the old one with `Canceled` (ADR-190). Established overlay traffic remains subject to the independent snapshot lease rules.

Errors terminate `Connect` with gRPC status codes under the existing failure/admission semantics (including resource-exhausted for exhausted admission); there is no typed rejection message because the documents do not fix a complete rejection payload/code table. Never put credentials, proofs or raw netmaps in status details. ADR-083 fixes P1 hello validation and support at 1.0 only. Multi-major selection remains PG-08. A client that closes its side before its netmap subscription is accepted receives `Canceled` with the fixed message `stream closed by client` (ADR-150).

Keepalive is an additive field/message under protocol 1.0 (ADR-139). The transcript and golden vectors remain unchanged. Older agents leave `accepts_keepalive` false and are not sent keepalives. ADR-139 requires older controllers to ignore the unknown request field and continue netmap delivery without sending keepalives. `buf breaking` remains required. P1-16 implements keepalives. The tunnel stream run passed on `be62601` (2026-12-22, ADR-156).

### Defined ENROLL payload and remaining bounds (ADR-032, ADR-054, ADR-061, ADR-067, ADR-072, ADR-205, ADR-206)

`EnrollRequest.proof` reuses `ProveMachineChallengeRequest` (operation ENROLL, requested network and empty node ID); `preauth_key` carries the ASCII string `zhpa_` plus unpadded base64url of 32 random bytes (48 bytes total) outside the signature transcript (`ADR-072`). Reject values over 128 bytes before verifier work and accept only the exact canonical form without normalization. On protocol `1.3` only, an empty `preauth_key` asks for an interactive login (requiring configured accounts and `--public-origin` on the controller; otherwise `FailedPrecondition`). `new_code` (field 6, `1.3` only, empty `preauth_key` only) asks the controller for a new short code; without it, the request only asks what became of an earlier code (`ADR-206`). `node_public_key` is the 32-byte WireGuard public key; `disco_public_key` is the optional 32-byte P2 slot; `client_op_id` carries the stable opaque retry bytes (1–128 bytes in the ADR-061 P1-01 DDL). No tag, approval, rotation, private-key or session-token field is added. Tags remain forbidden in the control protocol. `EnrollResponse.self` reuses `SelfNode` for the committed node ID, network, assigned addresses, public key, active state and key validity; it returns no secret or session handle. The subsequent authenticated snapshot supplies netmap lease metadata separately.

On protocol `1.3` only, when an `EnrollRequest` does not yet produce a node (waiting for login, waiting for approval, rejected, or expired), the controller sends `ControllerMessage.enroll_pending` (field 13, max `512` wire bytes) containing `EnrollPending`: `state` (`AWAITING_LOGIN`, `AWAITING_APPROVAL`, `REJECTED`, `EXPIRED`), `user_code` (at most `9` bytes `XXXX-XXXX`, sent once only when `new_code` was set on `AWAITING_LOGIN`; controller keeps no copy), `login_origin` (`https://host[:port]`, printable ASCII, max `267` bytes, set while `AWAITING_LOGIN`), and `expires_at_unix_s` (positive while open, `0` when closed). The controller then closes the stream with no session; the device holds no stream while waiting and sends the same `EnrollRequest` again every `20 s` (`initial value`, `EnrollPollInterval`) with `new_code = false`. Older agents (`1.0` to `1.2`) are refused in a network with `require_approval = true` (`FailedPrecondition`), cannot request a login (`InvalidArgument`), and cannot renew an existing node with a pre-auth key.

On protocol `1.3` only, `RotateNodeKeyRequest` (`AgentMessage.rotate_node_key = 11`) takes the place of `SubscribeNetmapRequest` after `AUTHENTICATE` proof (`ADR-208`). It carries `new_node_public_key` and `new_disco_public_key` (both always required, valid and distinct X25519 keys), with no operation ID; repeating the exact same keys returns the stored record without a second change. An expired, disabled, or removed node cannot rotate. There is no `ReauthRequest` message: logging in again sends `EnrollRequest` on the `ENROLL` path with new node and disco keys. On success, the controller sends `RotateNodeKeyResponse` (`ControllerMessage.rotate_node_key_response = 14`) and ends the stream; the node connects again with its new keys. Sending `rotate_node_key` on `1.0` to `1.2` returns `InvalidArgument`; sending it after `SubscribeNetmapRequest` returns `FailedPrecondition`.

The P1 parser rejects unknown fields, including tag extensions, and accepts only zero or 32 bytes for `disco_public_key`. This length check grants no discovery capability. Identical ADR-032 retry on a new stream still needs a fresh ENROLL challenge and returns the same committed non-secret identity/result only after tuple and current membership checks. `EnrollRequest`, `EnrollResponse`, and `EnrollPending` are payloads on `Connect`.

### Subnet route advertisement (protocol 1.5, ADR-214)

Subnet routes work on Linux agents only. Verified in the NAT lab only.

On protocol `1.5` (`controlproto.SubnetRoutesMinor = 5`), after authentication and the netmap subscription, an agent sends `SetAdvertisedRoutesRequest` (`AgentMessage.set_advertised_routes = 12`) with `repeated string prefixes` (field `1`). It replaces the node's complete list of offered prefixes. An empty list withdraws all routes. Each entry must be a canonical masked CIDR prefix in ascending order, with no overlaps, at most `16` entries (`initial value`), and at most `43` bytes per entry (`initial value`). Forbidden prefixes and overlay overlap rules are in [addressing and routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md#subnet-routers--phase-4).

The controller answers with `SetAdvertisedRoutesResponse` (`ControllerMessage.set_advertised_routes_response = 15`), carrying `uint32 accepted_count` (field `1`, at most `16`, `initial value`). It returns `0` when it refuses the list or when no route service is configured. A refusal does not end the stream, so a bad configuration entry does not cut the node's tunnel. The answer reveals nothing about other nodes or overlapping approvals.

The controller allows `1` request in flight per stream and `4` requests per minute (`initial values`), with a `5 s` storage deadline (`initial value`). Sending while one is in flight or exceeding the rate closes the stream with `ResourceExhausted`. When a stream ends, the stored list stays unchanged. Sending `set_advertised_routes` on protocol `1.0` to `1.4` closes the stream as malformed.

## In-stream operation catalog (ADR-067)

The P1 service and wrapper fields are in `proto/zedhub/control/v1/control.proto`. The ordering table above is normative. Existing `VersionHelloRequest`, `IssueMachineChallengeRequest`, `ProveMachineChallengeRequest` and `NetmapEnvelope` messages are payloads, not separate RPCs. `SubscribeNetmapRequest` survives only as a post-proof diagnostic request within `AgentMessage`; the `SubscribeNetmap` RPC is removed. Key rotation on protocol `1.3` uses `RotateNodeKeyRequest` in place of `SubscribeNetmapRequest` (`ADR-208`); recovery operations beyond `ENROLL` and `RotateNodeKeyRequest` need their own later reviewed contracts.

Pending, expired, disabled, and removed nodes are not ordinary active subscribers.
Their permitted recovery operations follow [node lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md).
Having a known machine public key does not by itself reactivate membership.

## Handshake and subscription

~~~text
zedhubd                              controller
   | outbound TLS 1.3, open Connect       |
   | hello ------------------------------>|
   |<---------------------- selected hello|
   | challenge_request ------------------>|
   |<--------------------------- challenge|
   | proof OR ENROLL -------------------->|
   |<-------- proof_result OR enroll_result|
   | netmap_request --------------------->|
   |<================ snapshot then deltas|
   |       SAME Connect stream throughout |
~~~

All arrows after transport establishment are messages on this one bidirectional RPC (ADR-067).
Enrollment is required before an unknown machine becomes a network member.
For an existing node, identity proof is followed by current membership checks.
Reconnects must not reuse a consumed authentication challenge.

Under ADR-040, the single controller admits challenge attempts into a volatile bounded ledger, and the first well-formed proof submission atomically consumes its attempt before signature verification, including when verification fails. Only a valid proof followed by current membership checks may lead to authorized operations. For `ENROLL`, the in-stream ENROLL submission redeems the pre-auth key before an authenticated node session is issued. A controller restart discards pending attempts, so agents retry with a fresh challenge (ADR-040).

## Challenge security

Reject reused, expired, malformed, or incorrectly signed challenges.
Concurrent verification must not allow the same challenge to succeed twice.
An authentication proof must not authorize a different device or controller context.
Under ADR-034, sign a canonical, domain-separated application transcript bound to a controller-created authentication-attempt/session identifier, rather than TLS channel binding. Client-to-Cloudflare TLS and the controller's origin connection are separate; an outer TLS exporter cannot supply this binding. Proof must be associated server-side with the authorized session and subsequent messages on the same Connect stream. Machine proof does not grant membership or protect against an actively malicious trusted edge.

Under [ADR-040](../../MEMORY/DECISIONS.md#adr-040--volatile-machine-key-challenge-attempt-ledger), the single controller (ADR-024) keeps challenge attempts in a volatile bounded in-memory ledger; no database write is required per challenge. Each attempt has a 32-byte CSPRNG nonce (`initial value`) and an independent 128-bit random attempt identifier (`initial value`). Acceptance requires an age of less than 60 seconds (`initial value`), measured by the controller's monotonic clock.

### Normative transcript bytes and validation (ADR-054)

Let `C` be controller-identity byte length and `K` be the complete context byte length. Offsets are zero-based. These widths are exact protocol constants (ADR-054); resource limits are labelled `initial value` below.

| Offset | Field | Bytes | Exact encoding |
|---|---|---:|---|
| 0 | domain | 38 | ASCII `zedhub.control.v1/machine-challenge/v1`, no NUL or prefix |
| 38 | nonce | 32 | Independent CSPRNG octets, ADR-040 (`initial value`) |
| 70 | attempt_id | 16 | Independent CSPRNG octets, ADR-040 (`initial value`); never interpreted as an integer |
| 86 | machine_pubkey | 32 | Raw Ed25519 public key |
| 118 | boot_epoch | 16 | Fresh CSPRNG octets at every controller process start; never persisted or reused |
| 134 | controller_id_length | 2 | `u16be(C)` |
| 136 | controller_id | C | Exact configured controller-identity UTF-8 bytes |
| 136+C | context_length | 2 | `u16be(K)` |
| 138+C | context | K | The nested table below, with no optional suffix |
| 138+C+K | operation | 4 | `u32be`, values in the operation table below |
| 142+C+K | selected_major | 4 | `u32be` of the explicit hello result |
| 146+C+K | selected_minor | 4 | `u32be` of the explicit hello result |

Total transcript length is exactly `150+C+K` bytes; reject any trailing bytes. The domain's `/v1` is the layout version; there is no extra layout-version field. P1 uses protocol major `1`, minor `0` as the **initial value**; encoders take the actually negotiated supported pair, never hard-code a default when hello is absent.

| Context offset | Field | Bytes | Exact rule |
|---|---|---:|---|
| 0 | network_id_length | 2 | `u16be(N)` |
| 2 | network_id | N | Lowercase hyphenated RFC 9562 UUID text, exactly 36 ASCII characters (ADR-062) |
| 2+N | node_id_length | 2 | `u16be(D)` |
| 4+N | node_id | D | Lowercase hyphenated RFC 9562 UUID text, exactly 36 ASCII characters (ADR-062), or empty for ENROLL |

`K = 4+N+D`. Bounds (ADR-054): `1 <= C <= 255`, `1 <= N <= 255`; AUTHENTICATE requires `1 <= D <= 255`, ENROLL requires `D=0` (**initial values** for the byte maxima). Thus `K <= 514` and total transcript `<= 919` bytes, derived limits rather than performance claims. Do not accept a longer context merely because `u16` could represent it. ADR-046's `1 MiB` serialized-message bound and `15 s` total handshake / `10 s` unary deadlines (all **initial values**) still apply independently.

Identity and validation rules:

- Network and node IDs always use canonical lowercase hyphenated RFC 9562 UUID text of exactly 36 characters in the transcript, API, CLI and netmap (ADR-062). Reject uppercase, missing-hyphen, malformed, or whitespace-padded forms; do not normalize. AUTHENTICATE carries a node ID in this form; ENROLL carries an empty node ID. The transcript length prefixes count the 36 ASCII bytes. The controller ID remains governed by the separate opaque UTF-8 rule below.
- `controller_id` is the configured controller identity referenced by P1-07 section 09, encoded by the same UTF-8/control-character rule. Both sides must compare it byte-for-byte to their configured value; an arbitrary challenge-provided replacement must not be accepted. No new installation UUID, certificate hash, URL rewriting or inferred hostname normalization is introduced. Certificate/server-identity validation remains separately mandatory. Exact configuration provisioning remains outside U50; deployments must agree on these bytes before signing.
- For AUTHENTICATE, the agent supplies its already-known network and node IDs. The ledger binds the request bytes; after proof, repository lookup must match `(machine_pubkey, network_id, node_id)` and current active membership and unexpired node key. Claimed IDs convey no authority.
- For ENROLL, `network_id` is the explicitly requested network and `node_id` is **always empty**, even on identity-bound retry. Never resolve and insert a known node ID into the challenge response. This keeps the response shape independent of machine existence (ADR-048). The new or recovered node ID is bound server-side only after ADR-032 redemption/retry commits. An unknown enrollment cannot sign a controller-assigned node ID that does not yet exist.
- The context has no pre-auth secret, credential verifier, password, WireGuard private key, endpoint, timestamp, node public key or `client_op_id`. P1-05 already keeps the pre-auth credential outside the transcript. Node public key and `client_op_id` remain in-stream ENROLL inputs validated in the atomic ADR-032 identity/retry transaction; this challenge is not presented as a detached signature of the entire in-stream ENROLL submission. The accepted trusted-edge boundary remains in force.
- Phase 2 widens the supported range to 1.0 and 1.1; Phase 2 fields are used only on 1.1 (ADR-167; in development, not released). The rest of this item describes Phase 1.
- Explicit hello occurs before challenge issuance. The agent sends minimum/maximum major and minor values; the P1 controller supports exactly version 1.0 (ADR-083). Reject an empty, zero-major or inverted range, or any range that excludes 1.0, before issuing a challenge. Golden vectors cover selection. Sign the selected 1.0 pair, not raw protobuf hello bytes or offered ranges. This does not independently protect negotiation against an actively malicious trusted edge.
- **TLS binding contributes zero bytes.** No exporter, TLS session ID, certificate fingerprint, Cloudflare request ID or source IP enters this layout. Bind issuance, proof and subsequent message authority server-side to its issuing Connect stream (ADR-067) and the immutable attempt context. After valid proof and authorization/commit, the exact 16-byte attempt ID becomes the stream-scoped session ID. It is never a portable bearer token. Restart rotates `boot_epoch` and discards pending attempts/sessions. A changed context consumes a structurally valid pending submission and fails closed; it never restores that attempt to pending (ADR-040).
- Reconstruct the bytes from the immutable attempt ledger and validated request context; do not verify an arbitrary caller-supplied opaque transcript as authority. Agent and controller reject unknown operations, invalid fixed lengths, inconsistent nested lengths, missing hello, disallowed empty fields and trailing bytes. Decoder fuzzing begins with implementation. Cryptographic validation does not replace membership checks.


### Operation values (ADR-054)

The proto enum is `MachineChallengeOperation`. Zero is an explicit proto3 sentinel and **always invalid on issuance and proof**. Sign `00000001` or `00000002` as four big-endian bytes. Reject every other numeric value in P1, including unknown proto3 enum integers and negative values before unsigned conversion. Do not allocate future rotation, recovery, approval or re-authentication values now; additive future assignments require a reviewed contract and negotiation, and never reinterpret or reuse 0/1/2. AUTHENTICATE cannot mutate keys or reactivate membership.

| MachineChallengeOperation | Numeric value | Signed u32be bytes | P1 behavior |
|---|---:|---|---|
| MACHINE_CHALLENGE_OPERATION_UNSPECIFIED | 0 | 00000000 | Reject issuance and proof |
| MACHINE_CHALLENGE_OPERATION_AUTHENTICATE | 1 | 00000001 | Existing active membership only |
| MACHINE_CHALLENGE_OPERATION_ENROLL | 2 | 00000002 | P1-05 atomic enrollment/retry |

### Direct signature input (ADR-054)

Use ordinary RFC 8032 Ed25519 with the raw complete transcript `T` as the message: signature input is exactly `T`, signature is 64 raw bytes, verification uses the exact 32-byte machine Ed25519 public key. In Go terms this means the ordinary `crypto/ed25519` signing/verification semantics, with no external hash, no Ed25519ph, no Ed25519ctx, no extra context string and no protobuf/JSON serialization between encoder and signer. Ed25519's internal hashing remains part of Ed25519. Only the locally retained machine private key signs; WireGuard Curve25519 material cannot substitute. No fallback algorithm is tried on verification failure.

Both exact golden vectors and the future test plan are in [P1-07 section 09](../../MEMORY/specs/P1-07-machine-key-challenge.md#09--control-protocol-contract) (ADR-054).


The first well-formed submission atomically consumes the attempt even when its signature fails; concurrent or later submissions cannot reuse it (ADR-040). Pending attempts are discarded on controller restart, and agents retry with a fresh challenge (ADR-040).

Outstanding-attempt limits are 4 per machine identity (`initial value`), 32 per trustworthy source address (`initial value`) and 4096 globally (`initial value`); issuance at capacity is rejected without evicting live records (ADR-040). Source address is an admission heuristic only, never an authenticated identity. Behind Cloudflare, trustworthy source metadata depends on SG-17; without it, only machine and global caps apply (ADR-040). Arbitrary forwarded headers and cloudflared's socket address must not be assumed to identify the agent.

After proof and membership checks, the attempt identifier becomes the session identifier and is bound server-side to the Connect stream, machine identity, node and network. It is valid only while that Connect stream lives (ADR-067); reconnect requires a fresh challenge. Disabling or removing a node ends its streams immediately, and a controller restart invalidates stream sessions (ADR-067) (ADR-048). ADR-060 admission/worker bounds apply independently of attempt-count caps; SG-03 measurement/evidence stays open. AB-02 evidence remains outstanding under SG-02 (ADR-040).

Authentication failures must avoid disclosing credential material.
Pre-auth keys are enrollment credentials, not machine keys.
Node keys authenticate WireGuard traffic; disco keys protect path-discovery messages.
Neither substitutes for the machine signature used by this protocol.
See [key management](../SECURITY/03-KEY-MANAGEMENT.md).

## Pre-authentication admission budgets (ADR-060)

Every numeric value below is **initial value**, not measured capacity.

| Budget | Per source | Global | Per machine identity |
|---|---|---|---|
| Concurrent TLS handshakes | 20 | 200 | none |
| TLS handshake rate | 10/s, burst 20 | 100/s, burst 200 | none |
| Hello and challenge requests, checked before parsing | 20/s, burst 40 | 200/s, burst 400 | 5/s, burst 10 |
| Hello and challenge handlers in flight | none | 64 | none |
| Ed25519 proof verifications | none | 100/s, burst 200, on 32 workers | 5/s, burst 10 |

Enforce handshake slots/rates before admitting TLS work, hello/challenge limits before parsing or issuing a challenge, and proof buckets plus bounded workers before Ed25519 verification (ADR-060). Per-machine limits apply when identity is known. Source buckets apply only when ADR-049's mandatory-tunnel and overwritten-header condition is verified; otherwise retain global and identity limits. Caller-forwarded addresses and a shared origin socket are not trustworthy per-agent identities.

Keep ADR-040's outstanding-attempt caps (4/machine, 32/trusted source, 4096/global, initial values). Consume a pending attempt on its first well-formed proof before verification; exhausted verifier admission never restores it to pending. Exhausted slots/buckets/workers reject newest work with resource-exhausted and bounded retry metadata, or close the connection. Do not issue a challenge, accept a proof, queue work or evict live ledger entries on exhaustion. ADR-046's 15 s total handshake and 10 s unary deadlines (initial values) still apply.

Record secret-free accepted/rejected counts by exhausted budget, handshake/handler/worker concurrency and ledger occupancy (ADR-060; ADR-124 sets Prometheus text exposition with `zedhub_*` names, bounded category labels only, `15 s` scrape interval and `initial value` buckets on an internal-only controller listener; metric entries and `AB-21` bounded-label tests are added with each metric). P1-13 measures CPU-seconds, peak goroutines, allocations, queue depth, response/rejection latency and accepted/rejected counts by budget, with and without trusted source attribution. Exercise synthetic TLS, hello/challenge and valid/invalid proof traffic separately under sustained overload; check burst/refill boundaries, spoofed headers, at most 32 workers, no unbounded queue and recovery (AB-04/AB-05). Record host/Go version, rate, concurrency and duration. Capacity targets require owner approval after measurement; SG-03 evidence stays open.

## State publication and authorization

Check every operation against the authenticated identity at the point of use.
A request body naming another node or network grants no authority over it.
Public-key updates require authorization and lifecycle validation.
P1 enrollment accepts no agent-supplied node name. The controller assigns `node-` plus the first 6 machine-public-key bytes in hex (ADR-095). On collision within the network it appends `-2`, `-3` and so on. An administrator can rename a node only to an unused name in that network (ADR-096).
In P1 a host administrator sets one numeric UDP endpoint per node through `zedhub-controller admin`, matched by an explicit agent UDP bind setting. The mutation, audit, revision and outbox commit together. Never infer the endpoint from a control connection address; disclose it only under existing grants and add no authorization (ADR-091). Agent candidate publication is P2.
Candidate publication is not proof of endpoint ownership or reachability.
Distribute candidates only within permitted peer relationships.
Candidate safety is also covered by [disco messages](02-DISCO-MESSAGES.md).

Administrative changes and their audit event commit in the same transaction.
A stream must not announce a state change that subsequently rolls back.
The controller polls the transactional outbox for committed changes (ADR-030, ADR-051, ADR-070).

## Reconnects and failure behavior

Reconnect with backoff rather than starting competing subscriptions.
Bound server admission, subscription counts, and update queues.
Slow consumers must not retain unbounded controller memory.
ADR-046 fixes initial backoff, jitter, deadlines and queue limits; ADR-060 fixes initial pre-auth admission and overload behavior. SG-03 measurement/evidence stays open.
An interrupted control session does not itself tear down established WireGuard tunnels.
Cached state remains subject to expiry and authorization rules; SG-01 resolves offline enforcement details.
See [failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md).

## Versioning and parser bounds

Control schemas live in `proto/zedhub/control/v1/`.
Before authentication, an explicit hello exchanges minimum and maximum major and minor versions. The P1 controller supports exactly 1.0; Phase 2 code offers 1.0 to 1.1 and uses every Phase 2 message and field on 1.1 only (ADR-167). Since P3-06 the controller supports 1.0 to 1.2, and 1.2 adds the compiled policy filter (ADR-202). Agents offer up to 1.2 since they enforce that filter (P3-07, ADR-204). Since round 88 of P3-08 (verified on the lab VM), the controller and agent support `1.0` to `1.3` (`MaxSupportedProtocolMinor = 3`): `1.3` adds `EnrollRequest.new_code`, `EnrollPendingState`, `EnrollPending`, and `ControllerMessage.enroll_pending` for interactive login, manual approval, and pre-auth renewal of an existing node (`ADR-205`, `ADR-206`). Round 89 (`ADR-208`, verified on the lab VM) adds `RotateNodeKeyRequest`, `RotateNodeKeyResponse`, `AgentMessage.rotate_node_key` (`11`), `ControllerMessage.rotate_node_key_response` (`14`), and single expired peer removal on the agent. Since round 90 of P3-09 (`ADR-209`, verified on the lab VM), protocol `1.4` (`controlproto.DNSMinor = 4`) adds `DnsConfig`, `SplitDnsRoute`, `SelfNode.node_name` (`7`), `PeerView.node_name` (`11`), `NetmapSnapshot.dns_config` (`6`), and `NetmapDelta.dns_config_update` (`7`). Since P4-04 (`ADR-214`, verified on the lab VM), protocol `1.5` (`controlproto.SubnetRoutesMinor = 5`, then the highest version) adds `SetAdvertisedRoutesRequest`, `SetAdvertisedRoutesResponse`, `AgentMessage.set_advertised_routes` (`12`), `ControllerMessage.set_advertised_routes_response` (`15`), `PeerView.routes` (`12`), `RouteRule`, `PolicyFilter.inbound_route_rules` (`3`), and `PolicyFilter.outbound_route_rules` (`4`). Since P4-05 (`ADR-216`, verified on the lab VM), protocol `1.6` (`controlproto.ExitNodesMinor = 6`, `MaxSupportedProtocolMinor = 6`) adds `SetExitOfferRequest`, `SetExitOfferResponse`, `AgentMessage.set_exit_offer` (`13`), `ControllerMessage.set_exit_offer_response` (`16`), `PolicyFilter.inbound_exit_rules` (`5`), and `PolicyFilter.outbound_exit_rules` (`6`). An empty, zero-major, inverted, or non-covering range is rejected before challenge issuance, and golden vectors cover selection (ADR-083). The selected version is bound into the challenge transcript and session (ADR-048). Within a major, only additive compatible changes are allowed; authentication or transcript changes require a new major.
Protocol changes are versioned and backward compatible within a major version.
The contract gate runs protobuf lint and buf breaking.
Removed field identifiers must not be reused.
Incompatible versions fail explicitly instead of falling back to unauthenticated behavior.
Support windows beyond 1.5 remain PG-08.

Every message parser has a size limit and a fuzz target.
Limits cover decoded collections as well as transport message sizes.
Malformed inputs must not mutate membership or expose secrets.
ADR-046/ADR-060 fix initial control/admission budgets. Remaining field bounds and SG-03 measurement/evidence are required before the affected parser ships.
No numeric performance measurement is asserted here.

### Single-stream abuse acceptance cases (ADR-067)

These are required runtime tests to implement with the P1-06/07/08 handlers; no executable runtime test or passing evidence is asserted here.

- `TestAB10_ControlStream_PreProofOrdering`: on fresh streams inject a netmap request, enrollment/proof before challenge, challenge before hello, empty/unknown-only wrapper and repeated challenge; assert stream closure, no snapshot, no authority, no enrollment transaction.
- `TestAB10_ControlStream_SecondHello`: send hello twice before proof and again after authentication; each second hello closes its stream and cannot renegotiate version or reset its deadline.
- `TestAB02_ControlStream_ForeignAttempt`: open two streams on one HTTP/2 connection and two on different connections; submit a correctly signed A-attempt proof on B (including ENROLL); reject B without granting authority, leaking a netmap or redeeming a key. Also replay a consumed attempt after reconnect; require a fresh challenge.
- `TestAB10_ControlStream_HandshakeDeadline`: advance a controlled clock across 15 s from stream start while delaying hello/challenge/proof/ENROLL commit; assert closure at the boundary, no deadline reset and no late authority, even with an unexpired 60 s attempt TTL (initial values).
- `TestAB01_ControlStream_EnrollCommitGate`: invalid ENROLL proof never redeems a credential; transaction rollback yields no enroll result, authority or snapshot; an ambiguous committed response retries only with fresh stream/hello/challenge and the identical ADR-032 tuple.
- `TestAB13_ControlStream_AuthorityEnds`: close/cancel the stream, disable/remove its node or restart the controller; reject copied attempt/session metadata on siblings/new streams, and require fresh authentication and a full snapshot before new authority.
- `TestAB04_ControlStream_WrapperBounds`: fuzz both outer oneof wrappers and nested messages; bound the complete serialized wrapper at 1 MiB and enforce ADR-046 send/queue limits (initial values), rejecting oversized, truncated and unknown-only inputs without unbounded allocation or disclosure.
- `TestAB26_ControlKeepalive_EmptyPayloadAndWrapperBounds`: accept only the empty keepalive payload, reject retained unknown fields, and enforce the existing complete-wrapper size limit.
- `TestAB26_ControlKeepalive_OptInIdleQueueAndDeadline`: verify opt-in delivery after send-idle, interval reset by netmap sends, old-style opt-out, queue-full skip without eviction/closure, timer stop at stream end, and the existing stalled-write deadline.
- `TestAB26_ControlKeepalive_AgentRateCapAndOrdering`: verify authenticated/post-subscription ordering, closure for pre-response keepalive and unexpected payload, and closure beyond six messages per rolling 60 s window (`initial value`).
- `TestAB26_ControlKeepalive_NoStateChangeOrPerMessageLog`: verify keepalive does not alter view, sequence, epoch, revision, lease, gate, install state or status and emits no per-message log.

## Verification evidence

| Evidence | Required phase | Abuse cases |
|---|---|---|
| Enrollment credential misuse and concurrent redemption | P1 | AB-01 |
| Consumed, expired, cross-context, and concurrent challenge replay | P1 | AB-02 |
| Oversized, malformed, and fuzzed control messages | P1 | AB-04 |
| Subscription flood, reconnect, and slow-consumer behavior | P1 | AB-05 |
| Local control-socket authorization | P1 | AB-20 |
| Error, trace, and log secret redaction | P1 | AB-21 |
| Cross-network and peer-visibility checks | P3 | AB-12, AB-15 |

The authoritative abuse catalog is [SECURITY/02](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md).
Fuzzing is required when a parser is introduced, even though Phase 5 also consolidates fuzz evidence.

## Unresolved contract work

| Reference | Required resolution |
|---|---|
| PG-08 | ADR-054 fixes transcript bytes, operation values, direct Ed25519 input and golden vectors. ADR-067 fixes `Connect` and its wrappers. ADR-083 fixes hello range validation and the P1 support window. ADR-205/206/208 add protocol `1.3` login, approval, and `RotateNodeKeyRequest` (verified on the lab VM). ADR-209 adds protocol `1.4` `DnsConfig` and `node_name` (verified on the lab VM). ADR-214 adds protocol `1.5` subnet routes and ADR-216 protocol `1.6` exit nodes (verified on the lab VM). Multi-major selection and later support windows remain open. |
| SG-02 | ADR-040 fixes ledger/expiry/consumption/capacity/restart rules, ADR-054 exact bytes and ADR-060 initial admission budgets. AB-02 evidence, SG-03 measurements and SG-17 trusted source/logical connection evidence remain open |
| SG-17 | The real tunnel stream test for P1-14 passed on 2026-12-22 (ADR-085, ADR-119, ADR-156). ADR-147 defers ADR-084 origin client-certificate verification and SG-17 to Phase 5. P1 evidence establishes neither origin authentication nor `CF-Connecting-IP` trust. |
| PG-09 | ADR-030 and ADR-051 specify snapshot/delta delivery and durable commit-to-stream ordering. Crash-ordering evidence remains under SG-16. |
| SG-01 | Cached authorization, key expiry, revocation, and clock skew during outages |
| SG-03 | ADR-046 and ADR-060 initial control/admission budgets decided; P1-13 measurements, AB-04/AB-05 evidence, remaining field limits and P2 budgets stay open |

These remaining details are open gaps in the [backlog](../../TASKS/BACKLOG.md); ADR-032, ADR-034 and ADR-040 settle only the directions identified above.
The related [netmap contract](01-NETMAP.md) defines the data distributed by the stream.
