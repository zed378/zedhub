# 05 — NAT Traversal

**Status:** Phase 2 design. The agent implements STUN discovery, disco probes, candidate exchange, relay fallback, path selection, router port mapping, roaming, and netcheck on Linux (P2-01 to P2-03, P2-06 to P2-10), verified only in the NAT lab. Present-tense behavior below is required behavior, not connectivity evidence.

This document specifies how Zedhub agents discover and select encrypted peer paths at the 2026-12-02 baseline. ADR-007 selects STUN, controller-mediated candidate exchange, UDP hole punching, and available router port mapping; the exact messages belong in the [disco protocol](../PROTOCOL/02-DISCO-MESSAGES.md) and [netmap](../PROTOCOL/01-NETMAP.md).

## Reachability model

Member agents initiate outbound connections and probes.
They do not require public IP addresses or manually configured port forwards.
The controller and at least one relay must nevertheless be reachable by every node.
A VPS with a public address is the reference relay host (ADR-021, Q-01); the controller runs behind a Cloudflare Tunnel. The domain name is not chosen yet.
Relay region and bandwidth availability are Q-03.

Some NAT combinations cannot produce a direct path using the baseline traversal method.
Those peers use the self-hosted relay without changing endpoint WireGuard encryption.
Symmetric NAT with symmetric NAT, port-restricted NAT, or CGNAT (port-restricted inside) is the relay fallback case (ADR-184).
No birthday-paradox port spraying is in scope.

## Candidate catalog

The discovery flow below is P2. In P1 the host administrator sets a numeric UDP endpoint per node through `zedhub-controller admin`, matched by an explicit agent UDP bind setting. Endpoint changes commit atomically with audit, revision and outbox, are disclosed only under existing grants, are never inferred from control connection addresses and grant no authorization (ADR-091). Dynamic discovery is implemented in Phase 2 on Linux (NAT lab only); the administrator endpoint stays as an extra candidate (ADR-169).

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
The best working pair wins and may upgrade an active relayed flow to direct transport. ADR-170, ADR-185 and ADR-186 give the rules for the change to a direct path and back.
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

Probe replay handling, response correlation, rate limits, and candidate validation follow ADR-127 and ADR-135 in the Phase 2 disco and traversal specifications (all numeric constants below are `initial value`, not implemented in P1). Under ADR-135 and ADR-172, disco messages are sealed with XChaCha20-Poly1305 using directional keys derived from X25519 and HKDF-SHA256, with a random 24-byte nonce, bound to the node pair and a transaction ID repeated in replies, and reject replays within a `30 s` window (`initial value`). Candidate hints travel through the controller on the 1.1 stream (ADR-175), and probes travel over UDP.

Under ADR-127 (PG-13), the Phase 2 NAT traversal `initial value` constants (to be proved in the NAT lab before ratification) are:
- Published candidates: at most `8` per node (`initial value`).
- Probe concurrency: at most `4` concurrent probes (`initial value`).
- Probe backoff: `250 ms` to `4 s` (`initial value`).
- Keepalive interval: `25 s` (`initial value`).
- Relay to direct: a direct path that stays confirmed for `5 s` (`initial value`) replaces the relay, whatever its RTT (ADR-170).
- Between two direct paths: the other path wins when its RTT is better by `20%` and at least `5 ms` for `5 s` (`initial value`). Tested in the lab with `test/lab/multipath.sh`.
- The administrator's endpoint (ADR-091) is tried as an extra candidate and counts toward the limit (ADR-169).
- Roaming detection: within `10 s` (`initial value`); see [roaming](#roaming).
- Learned candidates: the source of an authenticated ping is probed too, at most `2` per peer, until `75 s` after its last ping (`initial value`, ADR-188). They are never published.

Path success is not permission to bypass the receiving packet filter.

## Router port mapping

The agent attempts UPnP-IGD, NAT-PMP, and PCP port mapping when offered by the local router.
These attempts supplement STUN and hole punching; deployment must still work by relay when mappings are unavailable.
ADR-187 sets the rules (`initial value`):

- On by default; `"portMapping": false` in the agent configuration turns it off. Only the WireGuard UDP port of the agent is mapped, over IPv4.
- PCP, then NAT-PMP, then UPnP-IGD, one at a time. The next one is tried only when the previous one is not offered. A refusal ends the attempt.
- Answers count only from the default gateway, and never authorize a peer or change what is forwarded.
- The lease is 1 hour, renewed at half its time and deleted when the agent stops or the network changes. Permanent mappings are refused.
- The external address is published as a reflexive candidate. Private, CGNAT and forbidden addresses are not published.
- After a failure the agent waits 1 minute, doubled up to 30 minutes.

A router keeps an existing flow on its old port when a mapping is added, and many UPnP routers forward only inbound packets. The mapped node then sees its peer at an address that the peer did not publish, and learns it from the peer's ping (ADR-188).

The gateway lookup exists for Linux only. On other systems the agent makes no mapping.
Manual router configuration is not a prerequisite for membership.

## Roaming

ADR-189 sets what happens when the host changes network (numbers are `initial value`):

- On Linux, kernel notifications about addresses and routes start a comparison after 250 ms of quiet, at most 1 s. Every 5 s the agent compares without a notification; other systems have only this check, for addresses.
- A change is another set of host addresses or another default route, or an address that was removed and came back. The overlay interface and link-local addresses do not count. The agent reacts at most once per 2 s.
- Reflexive and mapped addresses and unconfirmed learned addresses are dropped. STUN and the port mapping start again.
- Confirmed direct paths are checked at once. One that does not answer within 2 s gives its traffic to the relay. The 30 s wait after a lost path ends on the node that moved.
- A controller or relay connection is closed when its local address was removed, or when the host would now use another source address for it. The agent dials again after a random 0 to 1 s with the same TLS, proxy and token rules.
- The controller ends the old stream of the node once the new one has passed the machine-key proof (ADR-190).

While the controller is down, a moved node gets no new relay token and peers do not receive its new addresses. Its traffic may stop until the controller is back, unless a direct path still works or is learned from a ping (ADR-188, ADR-190).

## Diagnostics

`zedhub netcheck` starts one new STUN round to the relays of the installed view and reports what it saw (ADR-191): the public address and the mapping behavior for each address family, the answer and time of each relay, the home relay, and the router port mapping. It is an observation of the mapping only. It does not show which inbound packets the NAT lets through, and it proves nothing about other destinations.

`zedhub status` and `zedhub ping` name the kind of path to a peer: `direct`, `relay` or `none`, and `ping` also `mixed` when the path changed during the run. They show neither the address of the peer nor the relay.

## Relay and restricted egress

`zedhub-relay` forwards WireGuard ciphertext over TLS on TCP 443 only; UDP forwarding is deferred (ADR-168, PG-50). STUN over UDP stays.
Agents choose a home relay using measured latency.
TCP 443 is intended for restrictive egress environments, but a port number alone does not guarantee passage through every HTTP proxy or TLS inspection policy.
HTTP `CONNECT` proxy use is defined by ADR-050, ADR-081, ADR-093, and ADR-177. The lab runs one small proxy (`test/lab/proxy.sh`); other untested proxy and TLS-inspection deployments are not guaranteed.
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
P2 exit target: peers connect across every lab NAT combination, with direct paths except symmetric with symmetric, port-restricted or CGNAT, which use the relay (ADR-184).
That direct-connectivity statement is an acceptance target, not an observed property of all real NAT devices.
Roaming recovery: traffic works again over any path within `15 s`, and directly within `45 s` when the NATs allow it (both `target`, ADR-189).

## Unresolved contract

PG-13 is decided (ADR-127, ADR-180, ADR-182, ADR-183, ADR-185 to ADR-190); its numbers remain `initial value` or `target` until measured in P2-11. ADR-187 defines the port-mapping lifecycle, and ADR-050, ADR-081, ADR-093, and ADR-177 define HTTP `CONNECT` proxy use.
All selected operational numbers are labelled `target` or `initial value` until measured, and none are implemented in Phase 1.
The gap is tracked in the [backlog](../../TASKS/BACKLOG.md); this list does not approve an unspecified probing algorithm.
