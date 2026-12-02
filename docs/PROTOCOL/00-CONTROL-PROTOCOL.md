# 00 — Control Protocol

**Status:** Specified — needs owner decision; baseline 2026-12-02.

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
Using port 443 does not guarantee that every proxy permits gRPC.
Proxy compatibility requires explicit tests.

Under [ADR-034](../../MEMORY/DECISIONS.md#adr-034--cloudflare-accepted-as-a-trusted-edge-for-the-control-plane-and-console), Cloudflare is an accepted trusted control-plane edge and trusted web origin for the ADR-021 deployment. It terminates TLS and can read and alter control messages, public keys, netmaps, enrollment pre-auth keys, console passwords, TOTP submissions, session cookies and SPA delivery. Node private keys and plaintext user traffic are not exposed. There is no inner encrypted channel. The origin path from cloudflared to the controller must be authenticated and encrypted; the exact origin authentication method remains open in SG-17. HttpOnly cookies, TOTP, CSRF tokens and redaction do not protect against the TLS terminator. Machine signatures still prove possession but do not make a malicious edge harmless. Operators who cannot accept this boundary must run the controller on its own public address. Enrollment, replay, redaction and long-lived gRPC streams through the tunnel still require SG-17 evidence.

## Logical RPC catalog

These are responsibilities, not accepted protobuf service or method names.
Exact names, messages, field numbers, and authenticated-session representation are PG-08.

| Logical operation | Caller state | Contract |
|---|---|---|
| Obtain challenge | New or reconnecting agent | Return a fresh challenge with bounded validity and request context |
| Prove machine identity | Agent holding the machine private key | Verify the signature and consume the challenge without accepting replay |
| Enroll node | Agent proving machine identity | P1 uses ADR-032 atomic pre-auth redemption and identity-bound retry; rejects tags and networks requiring approval; interactive login and manual approval remain P3 |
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

Under ADR-040, the single controller admits challenge attempts into a volatile bounded ledger, and the first well-formed proof submission atomically consumes its attempt before signature verification, including when verification fails. Only a valid proof followed by current membership checks may lead to authorized operations; proof-to-session issuance and enrollment handoff remain PG-08. A controller restart discards pending attempts, so agents retry with a fresh challenge (ADR-040).

## Challenge security

Reject reused, expired, malformed, or incorrectly signed challenges.
Concurrent verification must not allow the same challenge to succeed twice.
An authentication proof must not authorize a different device or controller context.
Under ADR-034, sign a canonical, domain-separated application transcript bound to a controller-created authentication-attempt/session identifier, rather than TLS channel binding. Client-to-Cloudflare TLS and the controller's origin connection are separate; an outer TLS exporter cannot supply this binding. Proof must be associated server-side with the authorized session and subsequent RPCs. Machine proof does not grant membership or protect against an actively malicious trusted edge.

Under [ADR-040](../../MEMORY/DECISIONS.md#adr-040--volatile-machine-key-challenge-attempt-ledger), the single controller (ADR-024) keeps challenge attempts in a volatile bounded in-memory ledger; no database write is required per challenge. Each attempt has a 32-byte CSPRNG nonce (`initial value`) and an independent 128-bit random attempt identifier (`initial value`). Acceptance requires an age of less than 60 seconds (`initial value`), measured by the controller's monotonic clock.

The signed transcript binds the protocol/domain identifier, controller identity, boot epoch, attempt identifier, nonce, machine public key, intended operation and enrollment/network context (ADR-040, ADR-034). Exact fields, canonical bytes, the literal domain separator and the unknown-machine enrollment representation remain PG-08; these required bindings do not approve an ad hoc wire encoding.

The first well-formed submission atomically consumes the attempt even when its signature fails; concurrent or later submissions cannot reuse it (ADR-040). Pending attempts are discarded on controller restart, and agents retry with a fresh challenge (ADR-040).

Outstanding-attempt limits are 4 per machine identity (`initial value`), 32 per trustworthy source address (`initial value`) and 4096 globally (`initial value`); issuance at capacity is rejected without evicting live records (ADR-040). Source address is an admission heuristic only, never an authenticated identity. Behind Cloudflare, trustworthy source metadata depends on SG-17; without it, only machine and global caps apply (ADR-040). Arbitrary forwarded headers and cloudflared's socket address must not be assumed to identify the agent.

Proof-to-session issuance, enrollment handoff, subsequent RPC binding and session lifecycle remain PG-08. CPU and any remaining timeout budgets remain SG-03; attempt-count caps alone do not bound verification CPU. AB-02 evidence remains outstanding under SG-02 (ADR-040).

Authentication failures must avoid disclosing credential material.
Pre-auth keys are enrollment credentials, not machine keys.
Node keys authenticate WireGuard traffic; disco keys protect path-discovery messages.
Neither substitutes for the machine signature used by this protocol.
See [key management](../SECURITY/03-KEY-MANAGEMENT.md).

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
Backoff, jitter, deadlines, queue limits, and overload responses are SG-03.
An interrupted control session does not itself tear down established WireGuard tunnels.
Cached state remains subject to expiry and authorization rules; SG-01 resolves offline enforcement details.
See [failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md).

## Versioning and parser bounds

Control schemas belong in the planned proto directory.
Protocol changes are versioned and backward compatible within a major version.
The contract gate runs protobuf lint and buf breaking.
Removed field identifiers must not be reused.
Incompatible versions fail explicitly instead of falling back to unauthenticated behavior.
Version negotiation and support windows are PG-08.

Every message parser has a size limit and a fuzz target.
Limits cover decoded collections as well as transport message sizes.
Malformed inputs must not mutate membership or expose secrets.
Exact budgets are SG-03 and are required before the affected parser ships.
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
| PG-08 | Protobuf services; exact canonical transcript fields/bytes, literal domain separator and unknown-machine enrollment representation under ADR-034/ADR-040; proof-to-session issuance, subsequent RPC binding, session lifecycle, enrollment handoff, rotation contract and version negotiation remain open |
| SG-02 | ADR-040 settles the volatile bounded ledger, nonce and attempt-identifier construction, monotonic lifetime, atomic first-submission consumption, capacity refusal and pending-attempt discard on restart; AB-02 evidence remains open, with exact transcript bytes in PG-08, CPU and remaining timeout budgets in SG-03, and trustworthy source metadata in SG-17 |
| SG-17 | ADR-034 trust direction decided; origin authentication method, trustworthy source metadata for ADR-040 per-source admission and tunnel enrollment/replay/redaction/long-lived-stream tests still open |
| PG-09 | Snapshot/delta delivery and durable commit-to-stream ordering |
| SG-01 | Cached authorization, key expiry, revocation, and clock skew during outages |
| SG-03 | Parser, subscription, deadline, reconnect, and resource budgets |

These remaining details are open gaps in the [backlog](../../TASKS/BACKLOG.md); ADR-032, ADR-034 and ADR-040 settle only the directions identified above.
The related [netmap contract](01-NETMAP.md) defines the data distributed by the stream.
