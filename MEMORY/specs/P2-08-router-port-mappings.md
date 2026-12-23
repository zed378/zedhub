# P2-08 — Router Port Mappings

**Status:** Implemented and verified in the NAT lab ([round 78 record](../records/2026-12-23-P2-08-round78-router-port-mappings.md)). Not tested with a real router.

This specification defines the target contract for Phase 2 card [`P2-08`](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md#p2-08--router-assisted-port-mappings): an agent asks its own router to forward one UDP port to its WireGuard socket, with PCP, NAT-PMP or UPnP-IGD. The mapped address becomes one more candidate for the authenticated probing of P2-03.

---

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | `P2-08`, Phase 2. Surfaces: `agent`, `lab`. Depends on `P2-03` (candidates and probing) and `P2-07` (path selection), both implemented. |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-23. |
| Decision status | Accepted: `ADR-007`, `ADR-127`, `ADR-182`, `ADR-183`, `ADR-185` to `ADR-188`. The owner settled `OD-P208-1` to `OD-P208-4` in `ADR-187`, and the use of ping source addresses in `ADR-188`. |
| Traceability | `FR-18`, `C-11`, `AC-11`; abuse cases `AB-04`, `AB-06`, `AB-07`, `AB-10`, `AB-21`; closes the port-mapping part of `PG-10` and `PG-13`. |
| Standards | PCP: RFC 6887. NAT-PMP: RFC 6886. UPnP: Device Architecture 1.0/1.1, WANIPConnection 1 and 2, WANPPPConnection 1. Written from the standards; no code of other projects (hard rule 17). |
| Review roles | Agent reviewer, security reviewer, NAT-lab operator. No named assignees. |

## 02 — Problem and intended outcome

Two nodes that are both behind a symmetric NAT, or one symmetric and one port-restricted, always use the relay (ADR-184). Many home and office routers can forward a port on request. A node with such a mapping is reachable at a fixed address, so the pair can use a direct path.

Success in the lab: a node behind a symmetric NAT reaches a peer behind a port-restricted NAT directly when its router grants a mapping, and over the relay when the router refuses.

## 03 — Scope, exclusions and dependencies

- **Included:** PCP `MAP`, NAT-PMP and UPnP-IGD clients for IPv4 UDP; the gateway lookup on Linux; the lifecycle of one mapping; the candidate; the configuration switch; lab responders.
- **Excluded:** IPv6 firewall openings, TCP, other ports, PCP `PEER` and `ANNOUNCE`, router announcements by multicast, chained NATs (only the first router is asked), the gateway lookup on Windows and macOS. There the agent makes no mapping and works as before.
- **Not a prerequisite:** enrollment, relay use and hole punching never wait for a mapping.

## 04 — Actors, ownership and permissions

The agent acts for its own host only. The host administrator controls the feature with `portMapping` in the agent configuration. The controller cannot request, see or forbid a mapping; it only receives a reflexive candidate as in P2-03. The router is an untrusted caller: its answers are data and never an authorization.

## 05 — User flows and state transitions

| State | Event | Next state | Output |
|---|---|---|---|
| idle | bind open, a gateway exists, own address is not public | trying | none |
| trying | a client grants a usable mapping | active | candidate set, event `active` |
| trying | no client is offered | waiting | event `not_offered` once |
| trying | the router refuses, or the grant is not usable | waiting | event `refused` or `unusable` once |
| waiting | back-off ends | trying | none |
| active | half of the lease is over | active (renewing) | the candidate keeps its address |
| active | renewal fails until the lease ends | waiting | candidate cleared, event `lost` |
| active | gateway, own address or port changes | trying | old mapping deleted, candidate cleared |
| any | the agent stops | idle | mapping deleted, event `removed` |

A repeated outcome of the same kind is not reported again until another outcome occurs.

## 06 — Functional requirements

| Requirement | Obligation | Test |
|---|---|---|
| `FR-18` | Attempts PCP, then NAT-PMP, then UPnP-IGD. The next protocol is tried only when the previous one gave no valid answer or does not support the request. A refusal ends the attempt, so the agent does not look for a protocol that says yes. | service and client tests, `portmap.sh` |
| `FR-18` | The request names only the agent's own address and its WireGuard UDP port. | client tests, abuse suite |
| `AC-11` | The mapping is not needed for enrollment, relay or hole punching. | `portmap.sh` refusal step |

## 07 — Quality targets and measurement

All values are `initial value` (ADR-187).

| Constant | Value |
|---|---|
| Requested lease | 3600 s |
| Shortest accepted lease | 120 s; a longer grant than requested counts as 3600 s |
| Renewal | at half of the remaining lease, never less than 60 s apart |
| UDP exchange (PCP, NAT-PMP) | sent at 0, 250 and 750 ms; ends at 1750 ms |
| SSDP search | 2 datagrams, ends after 3 s |
| One HTTP request | 3 s |
| One attempt over all protocols | 20 s |
| Deletion when the agent stops | 2 s |
| Back-off after `not_offered`, `refused`, `unusable` | 1 min, doubled up to 30 min |
| Gateway check | every 30 s and after a bind change |
| Shortest time between attempts after changes | 10 s |

P2-11 measures the effect on path setup. No performance claim is made here.

## 08 — Architecture and trust boundaries

```
 zedhubd
  discovery ──► candidate inventory ──► publisher ──► controller ──► peers
                     ▲ SetMapped                                      │ probe
  portmap.Service ───┘                                                ▼
   │ PCP/NAT-PMP 5351/udp, SSDP 1900/udp, HTTP            WireGuard UDP port
   ▼                                                                  ▲
  default gateway (untrusted) ── forwards external port ──────────────┘
```

Package `internal/agent/portmap` holds the clients and the service. It imports no key, control or WireGuard package. It gets the port and the gateway through functions and reports a mapped address through a callback.

## 09 — Control protocol contract

No change. A mapped address is sent as `CANDIDATE_CLASS_REFLEXIVE` within the limits of P2-03 (at most 8 candidates, 4 of them reflexive). The controller validates it like any other candidate.

## 10 — Data plane and WireGuard

No change to keys, `AllowedIPs`, the packet filter or the gate. Requests to the router use separate short-lived sockets, never the WireGuard socket. The mapped port delivers packets to the socket that already receives WireGuard, disco and STUN packets, and each of them is authenticated or matched to an open request as before.

## 11 — Agent and local host integration

- **Configuration:** optional boolean `portMapping`, default `true`. Any other JSON type is refused.
- **Gateway lookup (Linux):** reads at most 64 KiB of `/proc/net/route`, takes the default route with the lowest metric that has a gateway and is not on the overlay interface. The own address is the IPv4 address of that interface whose prefix contains the gateway.
- No mapping is tried when the own address is public, when there is no such route, or when the port is not open.
- The service runs beside discovery and is joined before the installer removes the device.

## 12 — NAT traversal, roaming and path selection

- The inventory holds at most one mapped address, first among the reflexive entries. It counts toward the limit of 4 and is stored once when STUN reports the same address.
- The mapped address is dropped when its lease ends, even without a signal from the service.
- Peers probe it like every candidate, and only a confirmed address becomes a path (ADR-185).
- An external address that is private, CGNAT (`100.64.0.0/10`), an overlay address or refused by `candidateaddr.Check` is `unusable`: the mapping is deleted and nothing is published.
- The full recovery after a network change belongs to P2-09.

## 13 — Relay behavior and resource limits

The relay is not involved. A mapping only adds a direct candidate, and the relay pair stays open (ADR-185).

## 14 — Keys, enrollment and lifecycle

No key is used or stored. The PCP mapping nonce is 96 random bits, kept in memory for the life of one mapping and never logged. It is not persisted: after a crash a strict PCP router can refuse a new mapping until the old lease ends.

## 15 — Identity, admin authorization and network ACL

No change. A mapping gives no peer access: the packet filter still denies by default, and a peer needs a grant to see the candidate.

## 16 — Data model, transactions and migration

Not applicable: nothing is persisted, in the agent or in the controller.

## 17 — REST API, CLI and console

No new command or route. `zedhub netcheck` (P2-10) can later show the state.

## 18 — Addressing, routing and DNS

The agent changes no route and resolves no name. A UPnP location with a host name is refused.

## 19 — Failures, recovery and compatibility

| Failure | Behavior |
|---|---|
| No router service, or malformed answers | `not_offered`, back-off; all other paths work |
| Refusal | `refused`, back-off, no other protocol in this attempt |
| Router restarts and forgets the mapping | Noticed at the next renewal; the path check of ADR-185 moves traffic away before that |
| Renewal gives another external address | The candidate changes; no gap in between |
| Agent crash | The lease ends after at most 1 hour |
| Clock changes | Leases use monotonic time |
| Older agents and controllers | See an ordinary reflexive candidate |

## 20 — Threats, abuse cases, controls and detection

| Case | Exposure | Control | Test |
|---|---|---|---|
| `AB-04` | Oversized or malformed router answers | PCP datagram 1100 B, NAT-PMP 16 B, SSDP 2 KiB, HTTP header 8 KiB, description 64 KiB, SOAP answer 16 KiB; XML depth 32 and 4096 elements, no DTD; every parser is fuzzed | fuzz targets, client tests |
| `AB-06` | A false mapped address is used as a path | The address is only a candidate; disco authentication is unchanged | abuse suite |
| `AB-07` | A malicious router names a third party, so that peers probe it | `candidateaddr.Check`, private and CGNAT refusal, probe limits of ADR-183. A router on the path can already falsify STUN answers, so this gives it no new power | abuse suite |
| `AB-07` | A device in the LAN answers instead of the router, or sends the agent to another host | PCP and NAT-PMP use a connected socket to the gateway, and PCP answers must repeat the nonce. SSDP answers count only from the gateway address. Location and control URL must be `http` with the gateway's numeric address and the same port; no redirect, no proxy, no DNS | client tests, abuse suite |
| `AB-06` | A captured ping is delivered from another address (ADR-188) | The address becomes a temporary candidate only: at most 2 per peer, the usual address checks and probe limits, removal after 75 s, no path without a pong to the agent's own ping | `test/abuse/ab_ping_source_test.go`, prober tests |
| `AB-10` | A failed mapping leads to an insecure path | Failure only removes a candidate | abuse suite, `portmap.sh` |
| `AB-21` | Addresses in logs | Events carry protocol and category only; types that hold addresses format as redacted | client and service tests |
| Exposed services | A router answer changes what is forwarded | The internal address and port always come from the agent. UPnP mappings are read back and must name the agent's address and port | UPnP tests |

Remaining risk: NAT-PMP and UPnP have no authentication. A device in the LAN that can forge the gateway's address can fake a mapping. The result is a candidate that no peer can confirm.

Event `port_mapping` with `protocol` (`pcp`, `nat_pmp`, `upnp`, `none`) and reason `active`, `not_offered`, `refused`, `unusable`, `lost`, `removed`.

## 21 — Test plan, acceptance and evidence

- **Clients:** responders on loopback for grant, renewal, deletion, refusal, wrong nonce, wrong port, short, long and random answers, silence, permanent-only leases, conflicts, redirects and foreign hosts.
- **Fuzz:** PCP answer, NAT-PMP answer, SSDP answer, device description, SOAP answer, route table.
- **Service:** order, stop at refusal, renewal times, lease end, network change, deletion within the time limit, back-off, event deduplication, with a synctest clock.
- **Abuse suite:** `test/abuse/ab_portmap_test.go`, `test/abuse/ab_ping_source_test.go`.
- **Lab:** `test/lab/portmap.sh` with `test/lab/cmd/portmapd` as the router service. Per protocol: the symmetric member becomes reachable directly, a renewal is seen or the lease is read back, and the mapping is deleted when the agent stops. A refusing router leaves the pair on the relay without packet loss. A flow from before the mapping does not keep one direction on the relay (ADR-188).
- Full gate of `AGENTS.md` before the push.

## 22 — Delivery, operations, documentation and open decisions

| Unit | Content | Files |
|---|---|---|
| Q0 | Contract | `portmap/portmap.go` |
| Q1 | PCP and NAT-PMP | `portmap/pcp*.go`, `portmap/natpmp*.go`, `portmap/udp*.go` |
| Q2 | UPnP-IGD | `portmap/upnp*.go`, `portmap/ssdp*.go`, `portmap/soap*.go` |
| Q3 | Lab router service | `test/lab/cmd/portmapd/` |
| Q4 | Service, gateway, inventory, configuration, wiring, events | `portmap/service*.go`, `portmap/gateway*.go`, `candidate`, `config`, `bootstrap` |
| Q5 | Abuse suite and lab script | `test/abuse/ab_portmap_test.go`, `test/lab/portmap.sh` |

Documents to update: `docs/ARCHITECTURE/05-NAT-TRAVERSAL.md`, `docs/ARCHITECTURE/03-AGENT.md`, `docs/PROTOCOL/02-DISCO-MESSAGES.md`, `docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md`, `test/lab/README.md`. No open decision remains.
