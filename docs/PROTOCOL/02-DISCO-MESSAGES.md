# 02 — Disco Messages

**Status:** Specified: ADR-135 and ADR-127 directions accepted for Phase 2; exact wire schema specified in P2.

This document defines the semantics and security requirements for encrypted, authenticated path-discovery messages between permitted Zedhub peers. Disco establishes which endpoint pair works; WireGuard encrypts user traffic. ADR-007 fixes the traversal approach, while the disco envelope, cryptographic construction, and timing remain explicit plan gaps.

## Role and boundaries

Agents learn reflexive addresses from STUN on self-hosted relays.
They publish local, reflexive, and relay candidates to the controller.
The controller distributes candidates through each recipient's authorized netmap.
Peers probe candidate pairs concurrently and select the best working pair.
Relay is the fallback path from the first packet.
See [NAT traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md) and [netmap](01-NETMAP.md).

Member nodes need no public IP or manually forwarded port.
The controller and at least one relay still need reachability from every node.
Hosting and certificate details remain Q-01 in [the backlog](../../TASKS/BACKLOG.md).

## Key roles

| Key | Role | Disco boundary |
|---|---|---|
| Machine key | Ed25519 controller identity proof | Does not replace disco encryption |
| Node key | Curve25519 WireGuard peer identity | Data-plane identity; not a disco encryption key |
| Disco key | Curve25519 discovery key | Protects authenticated, encrypted discovery exchanges |

Private keys stay on the node that generated them.
Only public keys are distributed by the controller.
Under ADR-135 (PG-10, SG-11), Phase 2 disco messages are sealed with Curve25519 boxes between the peers' disco keys using a random nonce, bound to the node pair and a transaction ID that the reply must repeat, with replays inside a `30 s` window (`initial value`) rejected. Candidate hints travel through the controller, and probes travel over UDP. Exact binary wire encoding, parser limits, and fuzz targets are specified in Phase 2 (`P2`, AB-06 and AB-07 mandatory).
Do not invent a cipher suite or copy another VPN's discovery protocol.
Zedhub is wire-incompatible with other VPN projects.
See [key management](../SECURITY/03-KEY-MANAGEMENT.md).

## Logical message catalog

Labels describe semantics, not assigned type numbers or final schema names.
The envelope and payload encoding are PG-10.

| Message | Sender intent | Receiver obligation |
|---|---|---|
| Ping | Test a candidate path to a permitted peer | Authenticate and decrypt before acting; correlate the bounded probe |
| Pong | Answer a valid ping and provide path evidence | Accept only when matching a live authenticated probe |
| Call-me-maybe style hint | Ask a permitted peer to refresh probing | Treat as a bounded hint, never proof of reachability |

A hint cannot grant membership, add a WireGuard peer, approve a route, or relax ACL.
Its transport and whether it carries candidates or references existing candidates are PG-10.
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

Endpoint policy must prevent reflection and scanning services.
Associate candidates with the correct authorized peer.
An IP address alone is not authenticated identity.
Filtering every private address would prevent legitimate LAN candidates.
Address classes, provenance checks, and third-party address defenses need a concrete design under PG-10.
Controller validation does not replace the receiving agent's checks.

## Replay and path hijack resistance

Reject malformed, unauthenticated, or undecryptable messages without changing paths.
Unsolicited pongs cannot establish a path.
Under ADR-135, messages are sealed with Curve25519 boxes between disco keys using a random nonce, bound to the node pair and a transaction ID repeated by the reply, and replays inside `30 s` (`initial value`) are rejected.
Bound outstanding probes and discard expired state (`4` concurrent probes, `250 ms` to `4 s` backoff, `25 s` keepalive, `initial value`, ADR-127).
Exact wire framing and key-rotation overlap are specified in Phase 2 (`P2`, PG-10, SG-03).
Authenticated messages from compromised members still require resource and policy checks.

## Scheduling and selection

Probe candidate pairs concurrently as specified in ADR-007.
Under ADR-127 (`initial value`, proved in the P2 NAT lab before ratification), agents publish at most `8` candidates, run at most `4` concurrent probes with `250 ms` to `4 s` backoff and `25 s` keepalive, switch from a relay to a direct path once it stays confirmed for `5 s` (ADR-170), switch between direct paths when the RTT is better by `20%` for `5 s`, and detect roaming within `10 s`.
Path failure returns traffic to an authenticated relay without plaintext fallback.
Changing paths never changes WireGuard's encryption boundary.

Endpoint-dependent mapping at both ends uses relay fallback.
There is no birthday-paradox port spraying in the baseline.
Attempt UPnP-IGD, NAT-PMP, and PCP when offered by the local router.
Discovery details, consent settings, mapping leases, and cleanup are PG-10.

## Roaming

An IP or interface change triggers candidate refresh and renewed validation.
Old candidates cannot remain permanent authority for an identity.
Working encrypted traffic may continue while a replacement path is established.
Measure recovery against an agreed target, not an invented timeout.
Targets and conditions depend on Q-02 and [performance methodology](../PERFORMANCE/00-TARGETS-AND-METHOD.md).

## Rate and parser limits

| Budget | Safety purpose | Decision |
|---|---|---|
| Encoded message and decoded field size | Bound parser and allocation work | SG-03 |
| Candidate count and candidate pairs | Bound probe amplification | SG-03 |
| Concurrent and retained probes | Bound memory and goroutines | SG-03 |
| Authenticated messages per peer | Contain compromised-member floods | SG-03 |
| Unauthenticated work per source and globally | Bound CPU before identity is established | SG-03 |
| Retries, hint frequency, response size | Prevent reflection and retry loops | PG-10, SG-03 |

Select numeric budgets before shipping the parser.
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
Phase 2 requires direct paths for lab combinations except symmetric-to-symmetric, which uses relay.
That exit criterion is required evidence, not a claim about every real-world network.

## Gap handoff

PG-10 and SG-11 (direction decided by ADR-135, ADR-127): Phase 2 specifies the exact binary message schema, parser bounds, fuzz targets, port-mapping lifecycle, and HTTP-only egress details; none are implemented in Phase 1.
SG-03 covers resource and timing budgets.
All numeric constants above are `initial value` and require P2 lab verification and AB-06/AB-07 tests.
