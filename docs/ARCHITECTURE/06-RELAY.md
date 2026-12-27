# 06 — Relay

**Status:** Phase 2 design. Relay forwarding over TCP/TLS, STUN and relay fallback are implemented and verified only in the NAT lab. Present-tense behavior below is required behavior, not relay-operation evidence.

This document specifies the self-hosted relay's responsibilities, trust boundary, and relationship to direct connectivity. Baseline date: 2026-12-02. It describes the target system, with protocol details owned by the [relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md) and execution owned by [Phase 2](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md).

## Role and reachability

`zedhub-relay` runs on Linux amd64 or arm64 and forwards encrypted WireGuard packets between nodes that cannot connect directly. It also answers STUN binding requests.

Member nodes need no public IP address. The controller and at least one relay must nevertheless be reachable from every node. The reference deployment places the relay on its own VPS with a public address (ADR-021). Its TCP 443, STUN UDP 3478 and authenticated relay UDP 3479 listeners are `initial value`, independently configurable and advertised explicitly (ADR-039). Phase 2 builds the TCP 443 and STUN listeners only; the UDP relay is deferred (ADR-168, PG-50).

For an optional single-host deployment, controller and relay TCP 443 (`initial value`) bind separate addresses (ADR-039). Additional relays may run on separate hosts. Available regions, hosts, and bandwidth cost remain Q-03.

## Data path

```text
node A: zedhubd                         node B: zedhubd
  WireGuard encrypts                      WireGuard decrypts
          |                                      ^
          | outbound relay connection            |
          v                                      |
      +----------------------------------------------+
      | zedhub-relay                                 |
      | destination node key -> ciphertext forwarding |
      +----------------------------------------------+

Controller -> relay map and signed relay tokens -> agents
Controller does not carry the user data path.
```

The relay forwards packets addressed by destination node key. WireGuard encryption remains end to end between the member nodes, including when a relay transport uses TLS.

## Responsibilities

| Surface | Required behavior | Contract |
|---|---|---|
| Relay transport | Forward encrypted WireGuard packets over TLS 1.3 on TCP 443 (`initial value`), configurable and advertised. UDP 3479 is deferred (ADR-168, PG-50) | [Relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md) |
| Authentication | Verify a controller-signed relay token before allowing node use | [Key management](../SECURITY/03-KEY-MANAGEMENT.md) |
| STUN | Answer binding requests used to learn reflexive addresses | [NAT traversal](05-NAT-TRAVERSAL.md) |
| Relay map | Be discoverable through the controller-distributed relay map | [Netmap](../PROTOCOL/01-NETMAP.md) |
| Home relay | Allow agents to select a home relay by measured latency | [Agent](03-AGENT.md) |
| Failure handling | Permit path selection to recover through working authorized paths | [Failure modes](10-RELIABILITY-AND-FAILURE-MODES.md) |

Relay TCP 443 and STUN UDP 3478 are `initial value` (ADR-039); the relay on UDP 3479 is deferred (ADR-168, PG-50). STUN never authorizes forwarding. The operator provides the relay certificate and key as PEM files, which the relay reads again on SIGHUP (ADR-177). Both must be regular files owned by root or the service user: symbolic links, such as those in certbot's `live/` directory, are refused, so copy the files after each renewal. Single-host TCP 443 listeners require separate addresses (ADR-039).

## Relationship to direct paths

Relay is the fallback path from the first packet in Phase 2. Agents also exchange candidates through the controller and probe for a direct path.

When NAT traversal succeeds, agents select the best working candidate pair and upgrade from relay to direct. Symmetric NAT with symmetric NAT, port-restricted NAT, or CGNAT (port-restricted inside) uses the relay (ADR-184); the baseline does not use birthday-paradox port spraying.

Path timing, hysteresis, and recovery thresholds belong to the [NAT traversal specification](05-NAT-TRAVERSAL.md). This document supplies no unmeasured latency or throughput guarantee.

## Trust and authorization

| Actor or material | Trust boundary |
|---|---|
| Controller | Signs authorization for relay access and distributes relay information |
| Agent | Holds private keys and produces or consumes WireGuard ciphertext |
| Relay operator | Can observe relay metadata and availability; cannot decrypt user traffic |
| Relay token holder | Must be authenticated through a valid controller-signed token |
| On-path attacker | Must not cause plaintext or unauthenticated fallback |

Relay authorization does not replace network ACL enforcement. The receiving agent applies its packet filter to every packet, and WireGuard AllowedIPs remain restricted to assigned peer addresses and admin-approved routes.

A compromised controller is fully trusted for membership until the proposed Phase 5 network lock (direction approved in ADR-138, designed in Phase 5; ADR-019 remains Proposed until accepted). Relay encryption does not remove that membership risk; see ADR-019 in [decisions](../../MEMORY/DECISIONS.md).

## Limits and failure behavior

All network parsers require size limits and fuzzing. ADR-178 and ADR-179 set the Phase 2 TCP/TLS relay framing, keepalive, queue, and rate limits (`initial value`). Under ADR-136 (SG-04), Phase 2 relay tokens live `5 minutes` (`initial value`), name the relay audience and the node pair, are used once per session, are revoked via ADR-045 lease and key cutoff plus a small revocation list, and end active sessions at lease or key expiry; any later UDP relay must enforce the same rules as TCP (`AB-08`, ADR-168, PG-50). One relay connection per node carries one token per peer pair (ADR-164). A new session needs a reachable controller (ADR-165). The relay fetches verification keys and the block list from the controller and refuses new admissions when that state is more than `5 minutes` old (`initial value`, ADR-166).

TLS on TCP 443 (`initial value`) is the relay transport specified by ADR-039. Port selection alone does not establish support for every HTTP proxy or TLS inspection appliance; relay connections use explicit HTTP `CONNECT` from `proxyFile` with no direct fallback (ADR-050, ADR-081, ADR-093, ADR-177).

When a relay is unavailable, an already working direct path can continue. Agents must not send plaintext to preserve connectivity. Relay reconnection and alternate-relay behavior are specified with the [failure modes](10-RELIABILITY-AND-FAILURE-MODES.md).

## Verification obligations

| Abuse case | Required evidence | Phase |
|---|---|---|
| AB-08 | Unauthenticated and expired-token relay use is rejected | P2 |
| AB-09 | Metadata exposure and collection are documented and tested against the logging contract | P2 |
| AB-10 | Secure-path failure never selects plaintext or unauthenticated transport | P2 |
| AB-21 | Relay diagnostics contain no secrets | P1 baseline; exercised for relay in P2 |

The [NAT lab](../TESTING/01-NAT-LAB.md) must exercise relay fallback, direct-path upgrade, and relay loss. Performance measurements belong to [targets and method](../PERFORMANCE/00-TARGETS-AND-METHOD.md), with deployment scale pending Q-02.

## Plan gap

PG-11 is partly decided in the [backlog](../../TASKS/BACKLOG.md): ADR-050, ADR-081, ADR-093, and ADR-176 to ADR-179 define TCP/TLS relay framing, destination binding, cross-relay paths, keepalive, queue limits, and HTTP `CONNECT` proxy use; ADR-183 sets home-relay failover timing (`initial value`). UDP transport is deferred (ADR-168, PG-50). ADR-039 sets initial relay/STUN UDP ports and requires separate addresses for single-host TCP 443 listeners, and ADR-136 sets the Phase 2 relay token contract.

## Related decisions

ADR-007 specifies NAT traversal, ADR-008 specifies self-hosted ciphertext relaying, ADR-016 specifies platforms, and ADR-017 specifies deployment. Their records are in [decisions](../../MEMORY/DECISIONS.md).
