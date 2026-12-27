# 03 — Relay Protocol

**Status:** Specified for Phase 2 over TCP/TLS (ADR-136, ADR-164 to ADR-168, ADR-176 to ADR-179); implemented on Linux and verified in the NAT lab only (rounds 76 to 80), not released.

This document specifies authenticated access to zedhub-relay, ciphertext forwarding addressed by destination node key, and requirements for framing, keepalives, and resource limits. ADR-008 fixes the relay role and transports. The [P2-04](../../MEMORY/specs/P2-04-relay-tokens-and-map.md) and [P2-05](../../MEMORY/specs/P2-05-relay-forwarding-tcp-tls.md) specifications define the token claims, the wire format and proxy use. The UDP transport is PG-50.

## Deployment and trust

The relay runs on Linux beside the controller or on separate reachable hosts.
Agents open outbound connections to it.
At least one relay and the controller must be reachable by every member node.
Member nodes need no public IP address.
Hosting follows ADR-021 (Q-01) and relay certificates follow ADR-177; the domain name is not chosen yet. Regions and bandwidth follow Q-03 in [the backlog](../../TASKS/BACKLOG.md).

The relay forwards WireGuard packets already encrypted end to end.
TLS protects the agent-to-relay hop; WireGuard protects user traffic.
The relay cannot decrypt user traffic.
It observes connection metadata, sizes, timing, and destination node keys.
See [relay architecture](../ARCHITECTURE/06-RELAY.md) and [trust boundaries](../SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md).

## Transport catalog

| Transport | Baseline requirement | Unresolved contract |
|---|---|---|
| TCP with TLS on TCP 443 (`initial value`) | Outbound relay transport | TLS 1.3 only, ALPN `zedhub-relay/1`, operator certificate (ADR-177); an agent with a proxy uses HTTP `CONNECT` and never dials directly |
| Authenticated UDP on UDP 3479 (`initial value`) | Alternative relay transport, deferred beyond Phase 2 (ADR-168) | Session establishment, authentication and replay protection are PG-50 |
| STUN on UDP 3478 (`initial value`) | Discover reflexive agent addresses | Independently configurable and advertised; STUN never authorizes forwarding |

TLS on port 443 alone does not establish HTTP-only proxy compatibility; the lab must test it.
STUN responses do not authorize forwarding or membership.
UDP must not become an unauthenticated forwarding path.
Under ADR-039, the reference relay runs on its own VPS. Single-host installs bind controller TCP 443 (`initial value`) and relay TCP 443 (`initial value`) to separate addresses. TLS inspection breaks the certificate check, so the connection fails closed.

## Relay map and home relay

The controller distributes a relay map to authenticated agents.
Agents select a home relay by measured latency.
Map entries supply identity and endpoints sufficient for secure contact.
ADR-167 and the P2-04 specification define the fields and revisions.
A stale map or failed home relay does not justify disabling authentication.
Relays do not forward to each other: to reach a peer, an agent connects to the relay that the peer uses (ADR-178).
This document does not assume an unauthenticated relay-to-relay mesh.

## Authentication and tokens

Only nodes authenticated by the controller can use forwarding.
The relay verifies a controller-signed relay token before admitting a node.
A self-asserted public key is not adequate authorization.
No pre-auth key or node private key is sent to a relay.

| Concern | Required property | Phase 2 contract (ADR-136) |
|---|---|---|
| Signature | Only a trusted controller issuer authorizes forwarding | Controller-signed admission token; Ed25519 over a fixed binary payload (P2-04 section 13) |
| Subject and pair | A token cannot authorize an unrelated node identity or pair | Binds the node pair (SG-04, ADR-136); one relay connection carries the tokens of all pairs (ADR-164). The token names the machine key of its source, which must sign a proof bound to this TLS connection before the token is used (ADR-176) |
| Scope | Use cannot exceed intended network and relay authority | Names the relay audience and is used once per session (ADR-136) |
| Expiry | Reject expired authorization | `5 minutes` lifetime (`initial value`, ADR-136); active sessions end at lease or key expiry (ADR-045); a new session needs an unexpired token, so it fails while the controller is unreachable for longer (ADR-165) |
| Revocation | Stale credentials cannot restore revoked authority | Revoked via ADR-045 lease and key cutoff plus a small revocation list (ADR-136), which the relay fetches from the controller every `30 s` (`initial value`, ADR-166) |
| Transport parity | TCP and UDP enforce the same admission rules | A later UDP transport must enforce the TCP rules (`AB-08`, ADR-136, ADR-168) |

Do not claim replay resistance beyond the chosen construction.
Never log relay tokens, including on signature failure.

## Logical session flow

~~~text
agent                 controller                    relay
  | authenticate; request relay authority             |
  |---------------------->|                          |
  | signed relay token; approved relay map            |
  |<----------------------|                          |
  | outbound transport; relay authentication         |
  |------------------------------------------------->|
  | admit only after token validation                |
  |<-------------------------------------------------|
  | destination node key + encrypted WireGuard packet|
  |------------------------------------------------->|
  |                   ciphertext forwarded to peer  |
~~~

Tokens arrive on the existing 1.1 control stream (ADR-164, ADR-167).
Authentication completion precedes forwarding.
Any forwarding acknowledgement is not proof that a peer accepted user traffic.
WireGuard authentication and the receiving agent's ACL remain mandatory.

## Framing

TCP is a byte stream and needs an application frame boundary.
A single TCP read cannot be assumed to contain a complete frame.

| Logical frame responsibility | Required behavior |
|---|---|
| Protocol identification | Reject incompatible framing without fallback |
| Authentication | Validate controller authority before forwarding |
| Forwarding | Address ciphertext by destination node key |
| Keepalive or liveness | Maintain bounded state without new authority |
| Closure or error | End invalid sessions without disclosing credentials or other networks |

Every frame has a 4-byte header: version `0x01`, type, and a big-endian 16-bit payload length. The payload is at most 2048 bytes (`initial value`). `A` is the agent and `R` is the relay.

| Type | Name | Direction | Payload |
|---:|---|---|---|
| `0x01` | `CLIENT_HELLO` | A to R | Offered version range |
| `0x02` | `SERVER_HELLO` | R to A | Selected version, 32-byte nonce, relay ID |
| `0x03` | `CLIENT_AUTH` | A to R | First token and the machine-key proof |
| `0x04` | `SERVER_AUTH_OK` | R to A | Destination node key, session end |
| `0x05` | `PAIR_ADMIT` | A to R | Token for another pair, or a renewal |
| `0x06` | `PAIR_ADMITTED` | R to A | Destination node key, session end |
| `0x07` | `PAIR_CLOSED` | R to A | Destination node key, reason |
| `0x08` | `DATA_SEND` | A to R | Destination node key, WireGuard ciphertext |
| `0x09` | `DATA_RECV` | R to A | Source node key, WireGuard ciphertext |
| `0x0A`, `0x0B` | `PING`, `PONG` | Both | 8 opaque bytes |
| `0x0C` | `CLOSE` | Both | Reason |

Exact sizes, allowed phases and reason codes are in section 13 of the P2-05 specification.
Validate declared length before allocation or reading the body.
Define handling of partial reads, truncation, overflow, unknown types, and repeated invalid input.
Never interpret malformed framing as plaintext user traffic.

## Destination and flow authorization

Forwarding must not allow unauthenticated senders or recipients.
Do not route to arbitrary internet endpoints supplied in a packet.
Check membership and destination scope under the resolved token contract.
Network ACL enforcement remains on the receiving agent on every packet.
WireGuard AllowedIPs remain narrow when the path is relayed.
Relay access does not approve subnet routes or exit nodes.

## Keepalives and failure

Keepalives cannot extend token validity or bypass renewal.
ADR-179 sets the initial intervals and deadlines; UDP rebinding is PG-50.
Relay disconnection cannot corrupt a working direct WireGuard path.
If no direct path works, attempt an authorized relay path.
If neither secure path works, fail closed.
See [failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md).

## Limits and privacy

Bound frame and datagram sizes, per-node connections, queues, and authentication work.
Bound bandwidth and idle or incomplete sessions.
Prevent slow recipients from exhausting relay memory.
ADR-179 sets the initial values; P2-11 measures them (SG-03).
Do not claim measured overhead before [performance testing](../PERFORMANCE/00-TARGETS-AND-METHOD.md).
Retention is Q-10; routine telemetry must minimize peer metadata and exclude packet contents.

## Required evidence

| Test | Phase | Abuse cases |
|---|---|---|
| Malformed framing, fragmented reads, large lengths, fuzzing | P2 | AB-08, AB-10 |
| Missing, expired, forged, wrong-scope, revoked tokens | P2 | AB-08 |
| Unauthenticated bandwidth use and slow consumers | P2 | AB-08 |
| Metadata exposure and diagnostic minimization | P2 | AB-09 |
| Secure-path failure and forbidden plaintext downgrade | P2 | AB-10 |
| Secret-free errors, logs, traces, metrics | P2; baseline checks begin P1 | AB-21 |

Test intended HTTP-only egress and the TCP/TLS transport in [the NAT lab](../TESTING/01-NAT-LAB.md); UDP forwarding is deferred (ADR-168, PG-50).
Use [the abuse catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) for scenario scope.

## Gap handoff

PG-11 is specified for TCP/TLS by ADR-176 to ADR-179 and the P2-05 specification.
SG-01 covers expiry, revocation, and outages.
SG-03 covers limits and timing.
SG-04 direction is decided by ADR-136 (`5 minutes` `initial value` lifetime, relay audience and node-pair binding, single-use per session, revocation via ADR-045 lease/key cutoff plus small revocation list, TCP/UDP parity), ADR-164 to ADR-166, and ADR-176; the P2-04 specification has the exact token fields.
