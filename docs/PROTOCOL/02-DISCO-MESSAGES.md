# 02 — Disco Messages

**Status:** Specified — needs owner decision; baseline 2026-12-02.

This document defines the semantics and security requirements for encrypted, authenticated path-discovery messages between permitted Zerohub peers. Disco establishes which endpoint pair works; WireGuard encrypts user traffic. ADR-007 fixes the traversal approach, while the disco envelope, cryptographic construction, and timing remain explicit plan gaps.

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
Curve25519 alone does not define an encrypted message format.
Key agreement, KDF, authenticated encryption, nonce discipline, domain separation, and replay protection are PG-10.
Do not invent a cipher suite or copy another VPN's discovery protocol.
Zerohub is wire-incompatible with other VPN projects.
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
Bind probe correlation to the expected peer and candidate context.
Bound outstanding probes and discard expired state.
Identifiers, validity intervals, replay windows, and key-rotation overlap are PG-10 and SG-03.
Authenticated messages from compromised members still require resource and policy checks.

## Scheduling and selection

Probe candidate pairs concurrently as specified in ADR-007.
Bound concurrency and total work; candidate lists cannot grow without limit.
Measure working paths and select the best working pair.
Comparison metrics, ties, retries, and anti-flapping hysteresis are PG-10.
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

PG-10 covers cryptography, encoding, hint transport, candidate safety, scheduling, and mapping lifecycle.
SG-03 covers resource and timing budgets.
Both are open in the [backlog](../../TASKS/BACKLOG.md); disco freshness and replay binding are SG-11.
No cipher suite, numeric type code, or rate-limit value is accepted here.
