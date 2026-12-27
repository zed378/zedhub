# 02 — Disco Messages

**Status:** Specified for Phase 2 (ADR-127, ADR-135, ADR-172 to ADR-175); implemented on Linux and verified in the NAT lab only (rounds 76 to 80), not released.

This document defines the semantics and security requirements for encrypted, authenticated path-discovery messages between permitted Zedhub peers. Disco establishes which endpoint pair works; WireGuard encrypts user traffic. ADR-007 fixes the traversal approach, ADR-172 to ADR-175 fix the envelope, the cryptographic construction and the hint transport. The byte layout and golden vectors are in section 12 of the [P2-02 specification](../../MEMORY/specs/P2-02-disco-keys-and-probes.md).

## Role and boundaries

Agents learn reflexive addresses from STUN on self-hosted relays.
They publish local, reflexive, and relay candidates to the controller.
The controller distributes candidates through each recipient's authorized netmap.
Peers probe candidate pairs concurrently and select the best working pair.
Relay is the fallback path from the first packet.
See [NAT traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md) and [netmap](01-NETMAP.md).

Member nodes need no public IP or manually forwarded port.
The controller and at least one relay still need reachability from every node.
Hosting follows ADR-021 (Q-01: controller behind Cloudflare Tunnel, relay with STUN on its own VPS); the domain name is not chosen yet.

## Key roles

| Key | Role | Disco boundary |
|---|---|---|
| Machine key | Ed25519 controller identity proof | Does not replace disco encryption |
| Node key | Curve25519 WireGuard peer identity | Data-plane identity; not a disco encryption key |
| Disco key | Curve25519 discovery key | Protects authenticated, encrypted discovery exchanges |

Private keys stay on the node that generated them.
Only public keys are distributed by the controller.
Phase 2 disco messages are sealed with XChaCha20-Poly1305 and a random 24-byte nonce. Each direction of a node pair has its own key, derived with HKDF-SHA256 from the X25519 agreement of the two disco keys and bound to the network and both nodes (ADR-172). A reply must repeat the transaction ID, and replays inside a `30 s` window (`initial value`) are rejected (ADR-135). Hints travel through the controller and probes travel over UDP.
A node registers its disco key at enrollment, or once over an authenticated 1.1 stream if it enrolled earlier. The controller refuses a different key later, a key of another node, and zero, low-order or non-canonical keys (ADR-173). Only peers that may see the node receive the key, on 1.1 only.
Do not invent a cipher suite or copy another VPN's discovery protocol.
Zedhub is wire-incompatible with other VPN projects.
See [key management](../SECURITY/03-KEY-MANAGEMENT.md).

## Logical message catalog

`Ping` and `Pong` are UDP datagrams of exactly 126 bytes that start with `ZHD1`, so a reply is never larger than its request (ADR-175). The hint is not a UDP message.

| Message | Sender intent | Receiver obligation |
|---|---|---|
| Ping | Test a candidate path to a permitted peer | Authenticate and decrypt before acting; correlate the bounded probe |
| Pong | Answer a valid ping and provide path evidence | Accept only when matching a live authenticated probe |
| Call-me-maybe style hint | Ask a permitted peer to refresh probing | Treat as a bounded hint, never proof of reachability |

A hint cannot grant membership, add a WireGuard peer, approve a route, or relax ACL.
It is the rate-limited `CallMeMaybeRequest` of the 1.1 control stream, which the controller forwards as `CallMeMaybeHint` only between active peers that may see each other. It carries a node ID and no addresses, and the sender gets the same answer in every case (ADR-175, AB-12).
Using this descriptive name does not adopt another project's schema.

## Probe flow

~~~text
agent A                  controller                 agent B
   | publish candidates       |                        |
   |------------------------->|<-----------------------|
   | permitted peer view      |      publish candidates|
   |<-------------------------|----------------------->|
   |                                                   |
   | authenticated encrypted ping over candidate pairs|
   |-------------------------------------------------->|
   | authenticated encrypted pong                      |
   |<--------------------------------------------------|
   | working pair selected; WireGuard remains encrypted|
   |<=================================================>|
   | relay carries ciphertext until direct path works  |
~~~

Discovery cannot bypass policy.
A successful probe proves limited reachability at that moment.
It does not authorize packets denied by the receiving agent's filter.

## Candidate admission

| Candidate | Source | Required validation |
|---|---|---|
| Local | Host interfaces reported by the authenticated agent | Bound syntax and count; prevent third-party probing abuse |
| Reflexive | STUN observation from a configured relay | Reachability evidence is not a new peer identity |
| Relay | Controller-distributed relay map | Authenticate relay access and destination identity |
| Port-mapped | UPnP-IGD, NAT-PMP, or PCP offered by the local router | Treat as a candidate; confirm the peer path |
| Learned | Source address of an accepted `Ping` (ADR-188) | Same address checks; at most `2` per peer; never published; confirm the peer path |

Endpoint policy must prevent reflection and scanning services.
Associate candidates with the correct authorized peer.
An IP address alone is not authenticated identity.
Filtering every private address would prevent legitimate LAN candidates.
Allowed address classes and third-party probe limits are defined by ADR-180 and ADR-182 (PG-10 is decided).
Controller validation does not replace the receiving agent's checks.

## Replay and path hijack resistance

Reject malformed, unauthenticated, or undecryptable messages without changing paths.
Unsolicited pongs cannot establish a path.
A received `Ping` cannot establish a path either. Its source address is only an address to probe (ADR-188).
A `Pong` counts only when it matches a live probe in peer, remote address, transaction ID, boot epoch and sequence. The address that it reports is an untrusted hint (ADR-175).
Bound outstanding probes and discard expired state (`4` concurrent probes, `250 ms` to `4 s` backoff, `25 s` keepalive, `initial value`, ADR-127).
Disco key rotation is planned for Phase 3 (ADR-173).
Authenticated messages from compromised members still require resource and policy checks.

## Scheduling and selection

Probe candidate pairs concurrently as specified in ADR-007.
Under ADR-127 (`initial value`, proved in the P2 NAT lab before ratification), agents publish at most `8` candidates, run at most `4` concurrent probes with `250 ms` to `4 s` backoff and `25 s` keepalive, switch from a relay to a direct path once it stays confirmed for `5 s` (ADR-170), switch between direct paths when the RTT is better by `20%` and `5 ms` for `5 s` (ADR-185), and detect roaming within `10 s`.
Path failure returns traffic to an authenticated relay without plaintext fallback.
Changing paths never changes WireGuard's encryption boundary.

Symmetric NAT with symmetric NAT, port-restricted NAT, or CGNAT (port-restricted inside) uses relay fallback (ADR-184).
There is no birthday-paradox port spraying in the baseline.
Attempt UPnP-IGD, NAT-PMP, and PCP when offered by the local router.
ADR-187 decides their order, consent, leases and cleanup.

## Roaming

An IP or interface change triggers candidate refresh and renewed validation.
Old candidates cannot remain permanent authority for an identity.
Working encrypted traffic may continue while a replacement path is established.
ADR-189 sets the roaming recovery targets (`15 s` over any path, `45 s` directly, both `target`); measurement follows Q-02 and [performance methodology](../PERFORMANCE/00-TARGETS-AND-METHOD.md).

## Rate and parser limits

| Budget | Safety purpose | Decision |
|---|---|---|
| Encoded message and decoded field size | Bound parser and allocation work | SG-03 |
| Candidate count and candidate pairs | Bound probe amplification | SG-03 |
| Concurrent and retained probes | Bound memory and goroutines | SG-03 |
| Authenticated messages per peer | Contain compromised-member floods | SG-03 |
| Unauthenticated work per source and globally | Bound CPU before identity is established | SG-03 |
| Retries, hint frequency, response size | Prevent reflection and retry loops | PG-10, SG-03 |

Initial numeric budgets are set by ADR-127, ADR-135, ADR-182, and ADR-183 (SG-03).
No measured rate or capacity is supplied by this baseline.
Fuzz parsers and test limit boundaries when the protocol is introduced.
Diagnostics may report aggregate outcomes, never private keys or sensitive payloads.

## Required evidence

| Test | Phase | Abuse cases |
|---|---|---|
| Spoofed pings, forged pongs, replay, path hijack attempts | P2 | AB-06 |
| Third-party candidates, reflection, hint floods | P2 | AB-07 |
| Path failure without plaintext or authentication downgrade | P2 | AB-10 |
| Log and diagnostic redaction | P2; baseline checks begin P1 | AB-21 |
| NAT combinations, relay fallback, direct upgrade, roaming | P2 | AB-06, AB-07, AB-10 |

Use [the NAT lab](../TESTING/01-NAT-LAB.md) for repeatable conditions.
The [abuse catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) supplies scenario definitions.
Phase 2 requires direct paths for lab combinations except symmetric with symmetric, port-restricted or CGNAT, which use relay (ADR-184).
That exit criterion is required evidence, not a claim about every real-world network.

## Gap handoff

PG-10 and SG-11: ADR-172 to ADR-175 and the P2-02 specification define the message schema, parser bounds and fuzz targets. ADR-187 and the P2-08 specification define the port-mapping lifecycle.
SG-03 covers resource and timing budgets.
All numeric constants above are `initial value` and require P2 lab verification and AB-06/AB-07 tests.
