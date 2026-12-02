# 00 — Control Protocol

**Status:** Specified — baseline 2026-12-02; ADR-048, ADR-049, ADR-050, ADR-054 and ADR-060 accepted (specification).

This document defines the outbound agent-to-controller control contract: gRPC over TLS, machine-key authentication, enrollment, and a long-lived netmap subscription. It specifies required behavior rather than an implemented protobuf schema. ADR-005 and ADR-006 in [the decision register](../../MEMORY/DECISIONS.md) govern transport and key roles; unresolved wire details remain plan gaps.

## Scope and authority

The controller is the coordination authority for one installation.
It holds membership, public keys, assigned addresses, and policy.
It does not hold node private keys or carry plaintext user traffic.
The management REST API is a separate administrative surface.
Its conventions are in [API standards](../API/00-API-STANDARDS.md).

Member nodes initiate outbound connections and need no public address.
The controller and at least one relay must nevertheless be reachable by every node.
The reference deployment places the controller behind Cloudflare Tunnel on HTTPS/gRPC port 443 and the relay with STUN on its own public VPS (ADR-021). A controller on its own public address remains supported; Zedhub does not call a Cloudflare API.

## Transport

| Property | Required behavior |
|---|---|
| Client | zedhubd on Linux, Windows, or macOS |
| Server | zedhub-controller on Linux |
| Transport | gRPC over TLS 1.3, controller port 443 |
| Server authentication | Validate the configured controller identity and its certificate |
| Device authentication | Ed25519 signature of a controller challenge using the machine private key |
| Private material | Never transmitted, returned in errors, or logged |
| Subscription | Long-lived server-streaming RPC; reconnect with backoff |
| Failure | No plaintext, anonymous, or weaker-protocol fallback |

TLS server authentication and machine-key authentication serve separate purposes.
A successful TLS connection alone does not authorize a node.
Using port 443 does not guarantee that every proxy permits gRPC. The agent supports direct outbound TLS 1.3 and an explicitly configured HTTP CONNECT proxy for control and relay TCP connections. After CONNECT, it validates the configured server identity and end-to-end TLS 1.3; TLS-inspection certificates are rejected. Proxy authentication is explicit and securely supplied. A proxy failure closes the connection without a weaker or unauthenticated fallback (ADR-050). The proxy configuration format remains PG-11.

Under [ADR-034](../../MEMORY/DECISIONS.md#adr-034--cloudflare-accepted-as-a-trusted-edge-for-the-control-plane-and-console), Cloudflare is an accepted trusted control-plane edge and trusted web origin for the ADR-021 deployment. It terminates TLS and can read and alter control messages, public keys, netmaps, enrollment pre-auth keys, console passwords, TOTP submissions, session cookies and SPA delivery. Node private keys and plaintext user traffic are not exposed. There is no inner encrypted channel. Under ADR-049, cloudflared validates the origin certificate, the controller requires a dedicated cloudflared client certificate, and the origin listener accepts only the tunnel host or network. The controller trusts Cloudflare's client-address header for per-source admission limits only when the tunnel path is mandatory and Cloudflare overwrites caller-supplied copies; otherwise machine-identity and global limits apply. HttpOnly cookies, TOTP, CSRF tokens and redaction do not protect against the TLS terminator. Machine signatures still prove possession but do not make a malicious edge harmless. Operators who cannot accept this boundary must run the controller on its own public address. Enrollment, replay, redaction and long-lived gRPC streams through the tunnel still require evidence under SG-17.

## Logical RPC catalog

These are responsibilities, not accepted protobuf service or method names.
Exact names, messages and field numbers remain PG-08; the session lifecycle and authentication operations below follow ADR-048.

| Logical operation | Caller state | Contract |
|---|---|---|
| Version hello | New connection | Exchange supported major/minor ranges and select the highest common minor within a common major; fail explicitly when no major overlaps |
| Obtain challenge | New or reconnecting agent | Return a fresh challenge with bounded validity, selected version and request context |
| Prove machine identity | Agent holding the machine private key | Verify the signature and consume the challenge without accepting replay |
| Enroll node (`ENROLL`) | Unknown agent proving machine identity | Bind the requested network and operation into the challenge; after valid proof redeem the pre-auth key with ADR-032's atomic identity-bound transaction; do not disclose whether the machine is known in the challenge response |
| Publish node state | Authenticated node | Accept only that node's authorized public-key and endpoint updates |
| Subscribe to netmap | Authenticated node | Stream only the requesting node's network view and policy |
| Publish candidates | Authenticated node | Accept bounded candidate updates for NAT traversal |
| Re-authenticate or rotate node key | Authenticated node plus required enrollment authorization | Apply lifecycle rules and invalidate superseded authority as specified |

Pending, expired, disabled, and removed nodes are not ordinary active subscribers.
Their permitted recovery operations follow [node lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md).
Having a known machine public key does not by itself reactivate membership.

## Handshake and subscription

~~~text
+----------+                              +------------+
| zedhubd |                              | controller |
+----+-----+                              +------+-----+
     | outbound TLS 1.3; validate server         |
     | version hello; select compatible version  |
     |----------------------------------------->|
     | request machine-key challenge            |
     |----------------------------------------->|
     | fresh challenge and authentication context
     |<-----------------------------------------|
     | machine-key signature                    |
     |----------------------------------------->|
     | identity result; membership checks       |
     |<-----------------------------------------|
     | subscribe to authorized netmap           |
     |----------------------------------------->|
     | snapshot, then ordered updates           |
     |<=========================================|
~~~

This diagram does not prescribe separate RPCs for every arrow.
Enrollment is required before an unknown machine becomes a network member.
For an existing node, identity proof is followed by current membership checks.
Reconnects must not reuse a consumed authentication challenge.

Under ADR-040, the single controller admits challenge attempts into a volatile bounded ledger, and the first well-formed proof submission atomically consumes its attempt before signature verification, including when verification fails. Only a valid proof followed by current membership checks may lead to authorized operations. For `ENROLL`, the enrollment RPC redeems the pre-auth key before an authenticated node session is issued. A controller restart discards pending attempts, so agents retry with a fresh challenge (ADR-040).

## Challenge security

Reject reused, expired, malformed, or incorrectly signed challenges.
Concurrent verification must not allow the same challenge to succeed twice.
An authentication proof must not authorize a different device or controller context.
Under ADR-034, sign a canonical, domain-separated application transcript bound to a controller-created authentication-attempt/session identifier, rather than TLS channel binding. Client-to-Cloudflare TLS and the controller's origin connection are separate; an outer TLS exporter cannot supply this binding. Proof must be associated server-side with the authorized session and subsequent RPCs. Machine proof does not grant membership or protect against an actively malicious trusted edge.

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
- The context has no pre-auth secret, credential verifier, password, WireGuard private key, endpoint, timestamp, node public key or `client_op_id`. P1-05 already keeps the pre-auth credential outside the transcript. Node public key and `client_op_id` remain enrollment-RPC inputs validated in the atomic ADR-032 identity/retry transaction; this challenge is not presented as a detached signature of the entire enrollment RPC. The accepted trusted-edge boundary remains in force.
- Explicit hello occurs before challenge issuance. Sign its **selected major/minor pair**, not raw protobuf hello bytes or offered ranges. Both agent and controller check the result against their offers and the ledger; the agent refuses a selection inconsistent with the highest common minor in the exchanged supported ranges. This does not independently protect negotiation against an actively malicious trusted edge. Exact hello message fields, range validation and selection between multiple common majors remain separate PG-08 work; P1 offers only major 1.
- **TLS binding contributes zero bytes.** No exporter, TLS session ID, certificate fingerprint, Cloudflare request ID or source IP enters this layout. Bind issuance, proof and subsequent RPC authority server-side to the ADR-048 connection and the immutable attempt context. After valid proof and authorization/commit, the exact 16-byte attempt ID becomes the connection-scoped session ID. It is never a portable bearer token. Restart rotates `boot_epoch` and discards pending attempts/sessions. A changed context consumes a structurally valid pending submission and fails closed; it never restores that attempt to pending (ADR-040).
- Reconstruct the bytes from the immutable attempt ledger and validated request context; do not verify an arbitrary caller-supplied opaque transcript as authority. Agent and controller reject unknown operations, invalid fixed lengths, inconsistent nested lengths, missing hello, disallowed empty fields and trailing bytes. Decoder fuzzing begins with implementation. Cryptographic validation does not replace membership checks.


### Operation values (ADR-054)

The future proto enum name is `MachineChallengeOperation`: `MACHINE_CHALLENGE_OPERATION_UNSPECIFIED = 0`, `MACHINE_CHALLENGE_OPERATION_AUTHENTICATE = 1`, `MACHINE_CHALLENGE_OPERATION_ENROLL = 2`. Zero is an explicit proto3 sentinel and **always invalid on issuance and proof**; it is not an implicit authenticate default. Sign `00000001` or `00000002` as four big-endian bytes. Reject every other numeric value in P1, including unknown proto3 enum integers and negative values before unsigned conversion. Do not allocate future rotation, recovery, approval or re-authentication values now; additive future assignments require a reviewed contract and negotiation, and never reinterpret or reuse 0/1/2. AUTHENTICATE cannot mutate keys or reactivate membership.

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

After proof and membership checks, the attempt identifier becomes the session identifier and is bound server-side to the TLS/gRPC connection, machine identity, node and network. It is valid only while that connection lives; reconnect requires a fresh challenge. Disabling or removing a node ends its streams immediately, and a controller restart invalidates connection sessions (ADR-048). ADR-060 admission/worker bounds apply independently of attempt-count caps; SG-03 measurement/evidence stays open. AB-02 evidence remains outstanding under SG-02 (ADR-040).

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

Record secret-free accepted/rejected counts by exhausted budget, handshake/handler/worker concurrency and ledger occupancy (ADR-060; metric names/labels remain PG-27). P1-13 measures CPU-seconds, peak goroutines, allocations, queue depth, response/rejection latency and accepted/rejected counts by budget, with and without trusted source attribution. Exercise synthetic TLS, hello/challenge and valid/invalid proof traffic separately under sustained overload; check burst/refill boundaries, spoofed headers, at most 32 workers, no unbounded queue and recovery (AB-04/AB-05). Record host/Go version, rate, concurrency and duration. Capacity targets require owner approval after measurement; SG-03 evidence stays open.

## State publication and authorization

Check every operation against the authenticated identity at the point of use.
A request body naming another node or network grants no authority over it.
Public-key updates require authorization and lifecycle validation.
Candidate publication is not proof of endpoint ownership or reachability.
Distribute candidates only within permitted peer relationships.
Candidate safety is also covered by [disco messages](02-DISCO-MESSAGES.md).

Administrative changes and their audit event commit in the same transaction.
A stream must not announce a state change that subsequently rolls back.
The database-to-stream consistency mechanism remains PG-09 and PG-12.

## Reconnects and failure behavior

Reconnect with backoff rather than starting competing subscriptions.
Bound server admission, subscription counts, and update queues.
Slow consumers must not retain unbounded controller memory.
ADR-046 fixes initial backoff, jitter, deadlines and queue limits; ADR-060 fixes initial pre-auth admission and overload behavior. SG-03 measurement/evidence stays open.
An interrupted control session does not itself tear down established WireGuard tunnels.
Cached state remains subject to expiry and authorization rules; SG-01 resolves offline enforcement details.
See [failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md).

## Versioning and parser bounds

Control schemas belong in the planned proto directory.
Before authentication, an explicit hello exchanges supported major and minor ranges. The highest common minor within a common major is selected; no common major fails explicitly. The selected version is bound into the challenge transcript and session. Within a major, only additive compatible changes are allowed; authentication or transcript changes require a new major (ADR-048).
Protocol changes are versioned and backward compatible within a major version.
The contract gate runs protobuf lint and buf breaking.
Removed field identifiers must not be reused.
Incompatible versions fail explicitly instead of falling back to unauthenticated behavior.
Support windows and exact hello message fields remain PG-08.

Every message parser has a size limit and a fuzz target.
Limits cover decoded collections as well as transport message sizes.
Malformed inputs must not mutate membership or expose secrets.
ADR-046/ADR-060 fix initial control/admission budgets. Remaining field bounds and SG-03 measurement/evidence are required before the affected parser ships.
No numeric performance measurement is asserted here.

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
| PG-08 | ADR-054 fixes transcript bytes, operation values, direct Ed25519 input and golden vectors. Exact protobuf services/hello fields, support windows and P3 key-rotation messages remain open; ADR-048 fixes connection-scoped sessions and explicit version selection |
| SG-02 | ADR-040 fixes ledger/expiry/consumption/capacity/restart rules, ADR-054 exact bytes and ADR-060 initial admission budgets. AB-02 evidence, SG-03 measurements and SG-17 trusted source/logical connection evidence remain open |
| SG-17 | ADR-034 trust direction and ADR-049 origin mTLS/listener/header condition decided. Concrete per-agent connection identity through Cloudflare (a shared origin HTTP/2 socket is insufficient), certificate issuance/rotation, header verification, deployment checks and tunnel enrollment/replay/redaction/stream evidence remain open |
| PG-09 | Snapshot/delta delivery and durable commit-to-stream ordering |
| SG-01 | Cached authorization, key expiry, revocation, and clock skew during outages |
| SG-03 | ADR-046 and ADR-060 initial control/admission budgets decided; P1-13 measurements, AB-04/AB-05 evidence, remaining field limits and P2 budgets stay open |

These remaining details are open gaps in the [backlog](../../TASKS/BACKLOG.md); ADR-032, ADR-034 and ADR-040 settle only the directions identified above.
The related [netmap contract](01-NETMAP.md) defines the data distributed by the stream.
