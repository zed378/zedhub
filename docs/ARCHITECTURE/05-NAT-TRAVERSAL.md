# 05 — NAT Traversal

**Status:** Specified

This document specifies how Zedhub agents discover and select encrypted peer paths at the 2026-12-02 baseline. ADR-007 selects STUN, controller-mediated candidate exchange, UDP hole punching, and available router port mapping; the exact messages belong in the [disco protocol](../PROTOCOL/02-DISCO-MESSAGES.md) and [netmap](../PROTOCOL/01-NETMAP.md).

## Reachability model

Member agents initiate outbound connections and probes.
They do not require public IP addresses or manually configured port forwards.
The controller and at least one relay must nevertheless be reachable by every node.
A VPS with a public address is the reference infrastructure; Q-01 leaves the actual deployment open.
Relay region and bandwidth availability are Q-03.

Some NAT combinations cannot produce a direct path using the baseline traversal method.
Those peers use the self-hosted relay without changing endpoint WireGuard encryption.
Endpoint-dependent mapping on both sides is the stated hard-NAT fallback case.
No birthday-paradox port spraying is in scope.

## Candidate catalog

The discovery flow below is P2. In P1 the host administrator sets a numeric UDP endpoint per node through `zedhub-controller admin`, matched by an explicit agent UDP bind setting. Endpoint changes commit atomically with audit, revision and outbox, are disclosed only under existing grants, are never inferred from control connection addresses and grant no authorization (ADR-091). Dynamic discovery remains P2.

| Candidate class | Source | Meaning and limit |
|---|---|---|
| Local | Agent's local network interfaces | Potentially reachable on a shared/routed local network; publication does not prove reachability |
| Reflexive | STUN binding response from a relay | Address observed by that STUN endpoint; another destination may receive a different NAT mapping |
| Relay | Controller relay map and authenticated relay association | Available ciphertext forwarding path; admission requires a controller-signed token |

Agents publish endpoint candidates to the controller and receive authorized peers' candidates in their netmap.
Candidate publication is scoped by membership and visibility policy.
A candidate is a proposed transport address, not proof of peer identity or permission to send unrestricted traffic to that address.
STUN supplies address observations, not trusted membership claims.

## Discovery flow

```text
 Node A                 Controller / relay infrastructure             Node B
   |                                  |                                 |
   |--- control authentication ------>|<------ control authentication --|
   |          (independent outbound controller sessions)                |
   |                                  |                                 |
   |--- STUN binding request --------->|<--------- STUN binding request --|
   |<-- observed endpoint ------------|----------- observed endpoint --->|
   |--- publish candidates ---------->|<---------- publish candidates ---|
   |<-- authorized peer candidates ---|--- authorized peer candidates -->|
   |                                  |                                 |
   |=== WireGuard ciphertext via authenticated relay ===================|
   |                                  |                                 |
   |<------------- encrypted authenticated disco probes ---------------->|
   |<------------- direct WireGuard when a pair works ------------------>|
```

Each node opens its own outbound authenticated control session to the controller.
The relay is fallback from the first packet while direct discovery runs.
No stage sends plaintext user packets to the controller or relay.

## Probing and path selection

Agents probe candidate pairs concurrently using authenticated, encrypted disco ping/pong messages.
The best working pair wins and may upgrade an active relayed flow to direct transport.
Call-me-maybe style coordination belongs to the disco contract; it does not authorize accepting unauthenticated path changes.
Disco uses Curve25519 key material distinct from the WireGuard node key (ADR-006).

| Condition | Required response |
|---|---|
| Candidate pair is untested | Treat it as a hypothesis; require authenticated probe evidence |
| Direct pair succeeds | Select a working pair according to the path-selection contract |
| Direct setup fails | Continue over an authenticated encrypted relay path if available |
| Current path stops working | Re-evaluate candidates and relay availability; no insecure fallback |
| Host moves to another network/IP | Refresh endpoint observations and candidate publication; recover the peer path |
| No secure path works | Fail closed and report connectivity failure |

Probe replay handling, response correlation, rate limits, and candidate validation must be specified in the disco contract.
The baseline does not give their numeric values; PG-13 records that gap.
Path success is not permission to bypass the receiving packet filter.

## Router port mapping

The agent attempts UPnP-IGD, NAT-PMP, and PCP port mapping when offered by the local router.
These attempts supplement STUN and hole punching; deployment must still work by relay when mappings are unavailable.
The baseline does not choose protocol preference, lease duration, retry timing, or cleanup behavior.
Those details are part of PG-13 and must be resolved before the port-mapping feature is built.
Manual router configuration is not a prerequisite for membership.

## Relay and restricted egress

`zedhub-relay` forwards WireGuard ciphertext over TLS on TCP 443 and over UDP.
Agents choose a home relay using measured latency.
TCP 443 is intended for restrictive egress environments, but a port number alone does not guarantee passage through every HTTP proxy or TLS inspection policy.
PG-13 must resolve the exact HTTP-only egress/proxy compatibility contract without claiming untested reachability.
Relay token admission and forwarding limits are specified in the [relay architecture](06-RELAY.md) and [protocol](../PROTOCOL/03-RELAY-PROTOCOL.md).

## Security and test catalog

| Abuse case | Required traversal evidence |
|---|---|
| AB-06 | Spoofed or replayed disco traffic cannot hijack an authenticated peer path |
| AB-07 | Candidate injection cannot turn probing into unrestricted reflection toward third parties |
| AB-08 | Unauthenticated or expired-token relay access is rejected |
| AB-09 | Relay metadata exposure is documented; ciphertext is not misrepresented as metadata privacy |
| AB-10 | Failed direct/relay paths never trigger plaintext or unauthenticated fallback |

The [NAT lab](../TESTING/01-NAT-LAB.md) specifies Linux namespaces and nftables profiles for full-cone, restricted-cone, port-restricted, symmetric NAT, and CGNAT.
P0 proves the lab with raw UDP; P1 proves direct WireGuard when one side is reachable.
P2 exit target: peers connect across every lab NAT combination, with direct paths except symmetric-to-symmetric, which uses relay.
That direct-connectivity statement is an acceptance target, not an observed property of all real NAT devices.
Roaming recovery time is a target to be defined through Q-02 and the [performance method](../PERFORMANCE/00-TARGETS-AND-METHOD.md).

## Unresolved contract

PG-13: define STUN/UDP listener ports, candidate publication limits and validation, probe concurrency/rate limits, retry/backoff/keepalive values, path ranking and switch hysteresis, roaming timing, port-mapping lifecycle, and HTTP-only egress compatibility.
All selected operational numbers must be labelled target or initial value until measured.
The gap is tracked in the [backlog](../../TASKS/BACKLOG.md); this list does not approve an unspecified probing algorithm.
