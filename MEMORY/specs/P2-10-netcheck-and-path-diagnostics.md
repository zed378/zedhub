# P2-10 — Netcheck and Safe Path Diagnostics

**Status:** Implemented in round 80 (ADR-191), see the [record](../records/2026-12-27-P2-10-round80-netcheck.md). Verified in the NAT lab only.

This specification defines what `zedhub netcheck`, `status` and `ping` report about connectivity and paths. Card: [`P2-10`](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md#p2-10--netcheck-and-safe-path-diagnostics).

---

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | `P2-10`, Phase 2. Surfaces: `cli`, `agent`, `lab`. Depends on `P2-01`, `P2-06`, `P2-07`, `P2-09`, all implemented. |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-27. |
| Decision status | Accepted: `ADR-044`, `ADR-099`, `ADR-152`, `ADR-181`, `ADR-185`, `ADR-187`, `ADR-191`. |
| Traceability | `FR-21`; abuse cases `AB-07`, `AB-09`, `AB-20`, `AB-21`. |
| Review roles | Agent reviewer, security reviewer. No named assignees. |

## 02 — Problem and intended outcome

An operator cannot see why a peer uses the relay, and `zedhub ping` always prints "via direct WireGuard". After this task the operator sees whether UDP works, what the NAT did to the own port, which relays answer, and which kind of path each peer uses.

## 03 — Scope, exclusions and dependencies

- **Included:** the local method `netcheck`; the field `path` in `status` and `ping`; the CLI output; a lab step.
- **Excluded:** probes to targets that a caller names; filtering behavior of the NAT; metrics and alerts (P4-08); a console view; Windows and macOS clients (P4).
- **Unchanged:** control protocol, relay protocol, REST API, database.

## 04 — Actors, ownership and permissions

Callers are root and the configured operator group, checked by the socket as before (ADR-044). `netcheck` grants nothing and changes no path.

## 05 — User flows and state transitions

| Step | `netcheck` |
|---|---|
| 1 | The agent accepts one `netcheck` at a time; a second one gets `BUSY` |
| 2 | Without a running overlay it answers `NOT_CONNECTED` |
| 3 | It starts one STUN round that begins after the request, within the limit of one start per second, and waits for its end |
| 4 | It reads the state of the port mapping, the home relay and the control stream, and answers |

A round without any answer is a result, not an error: `udp` is `unreachable`.

## 06 — Functional requirements

| Requirement | Obligation | Test |
|---|---|---|
| `FR-21` | Report UDP reachability, relay latency and mapping observations | unit tests, `netcheck.sh` |
| Card DoD | `ping` distinguishes direct and relayed delivery by actual state | handler tests, `netcheck.sh` |
| Card DoD | Probes are bounded and go only to the relays of the installed view | abuse suite |

## 07 — Quality targets and measurement

| Item | Value | Label |
|---|---|---|
| Longest STUN round | 3.75 s (P2-01) | initial value |
| Default CLI timeout of `netcheck` | 10 s | initial value |
| Concurrent `netcheck` calls | 1 | initial value |

## 08 — Architecture and trust boundaries

The path of a peer is the choice that the WireGuard bind uses for its next packet (`MuxBind.PeerPath`). It is not derived from probes. `discovery.Service.Check` runs the round on the WireGuard socket, so the observed mapping is the one that peers see. The socket trust boundary is unchanged.

## 09 — Control protocol contract

No change to the control protocol. The local protocol stays at version 1: the method `netcheck` was reserved, and `path` is a new field. The CLI accepts an answer without `path`, because an agent can be older than the CLI until its restart. Types: `NetcheckResult`, `PeerStatus.Path`, `PingResult.Path` in `internal/agent/localapi/protocol.go`.

## 10 — Data plane and WireGuard

Read only. A peer that the bind does not manage (Phase 1 configuration, ADR-181) uses its configured endpoint: its path is `direct` after a handshake, else `none`.

## 11 — Agent and local host integration

`ping` reads the path before and after its probes. Two different kinds give `mixed`. When the peer had no path at one of the two readings, the other one is reported, because only that path can have carried an answer. A change and a change back between the two readings is not seen.

## 12 — NAT traversal, roaming and path selection

`mapping` is the observation of two servers for one address family: `endpoint-independent`, `port-dependent`, `address-dependent`, or `indeterminate` with fewer than two answers. It says nothing about filtering, and the output says so.

## 13 — Relay behavior and resource limits

Targets are the STUN servers of the relay map, within the limits of P2-01. A relay that answered only a retransmission has no latency, because the time cannot be assigned to one packet. Behind a proxy the relay can work although `udp` is `unreachable`; `homeRelayState` shows that. An agent without peers keeps no relay connection, so its `homeRelayState` is `disconnected`.

## 14 — Keys, enrollment and lifecycle

No key is read or shown.

## 15 — Identity, admin authorization and network ACL

No change. `status` lists only peers of the installed view, as before.

## 16 — Data model, transactions and migration

Not applicable: nothing is persisted.

## 17 — REST API, CLI and console

```text
UDP: reachable
IPv4: 198.51.100.7:41641 (mapping: endpoint-independent)
IPv6: no address (mapping: indeterminate)
Home relay: <relay-id> (connected)
Relays (2):
  <relay-id>: 12.3 ms (home)
  <relay-id>: no answer over UDP
Port mapping: pcp, 198.51.100.7:41641
Controller: connected
These are observations of one check. They do not show which inbound packets the NAT lets through.
```

`--json` prints `NetcheckResult`. Exit code 0 when the check ran, also with `udp` `unreachable`; other codes as for `status`. `ping` prints `via direct WireGuard`, `via relayed WireGuard`, `via changing paths` or `without a path`. `status` adds `path: <kind>` per peer. There is no console view, so hard rule 7 needs no REST route.

## 18 — Addressing, routing and DNS

No change, and no name is resolved.

## 19 — Failures, recovery and compatibility

| Failure | Behavior |
|---|---|
| Overlay down or starting | `NOT_CONNECTED` |
| No relay in the view | `udp` is `unknown`, `relays` is empty |
| Caller ends or times out | `TIMEOUT`; a round that already started ends within its own limit |
| Network change during the round | The round reports what it observed |

## 20 — Threats, abuse cases, controls and detection

| Case | Exposure | Control | Test |
|---|---|---|---|
| `AB-07` | `netcheck` used to send packets to chosen targets or as a flood | No target in the request; relays of the view only; one call at a time; one round per second | abuse suite |
| `AB-09` | The diagnostics reveal more metadata than needed | Kind of path only; no peer address, no relay per peer | abuse suite |
| `AB-20` | A caller without permission | Socket authorization is unchanged and covers the method | abuse suite |
| `AB-21` | Addresses in logs or errors | Result type formats as redacted; no event contains an address | abuse suite |

The relay sees the public address of a node and which pairs exchange how much ciphertext, and the controller sees the published addresses. `netcheck` changes nothing about that and makes no claim of anonymity.

## 21 — Test plan, acceptance and evidence

- **discovery:** a check waits for a round that started after the call, joins concurrent callers, ends with its context, works without servers and after `Run` ended.
- **portmap:** current mapping, none after its end.
- **lifecycle, adapters:** path before and after a ping, `mixed`, unmanaged peers, busy, not connected.
- **cli:** text and JSON, answers of an older agent, refused values, fuzz target.
- **Abuse suite:** `test/abuse/ab_netcheck_test.go`.
- **Lab:** `test/lab/netcheck.sh`: endpoint-independent and symmetric NAT, blocked UDP, relayed and direct `ping`.
- Full gate of `AGENTS.md` before the push.

## 22 — Delivery, operations, documentation and open decisions

| Unit | Content | Files |
|---|---|---|
| C1 | CLI | `internal/cli` |
| C2 | One check on demand, current mapping | `discovery`, `portmap` |
| C3 | Lab | `test/lab/netcheck.sh`, `test/lab/lib/netcheck.sh` |
| C4 | Handler, path of a peer, wiring, abuse suite | `localapi`, `lifecycle`, `adapters`, `bootstrap`, `test/abuse/ab_netcheck_test.go` |

Documents to update: `docs/ARCHITECTURE/03-AGENT.md`, `docs/ARCHITECTURE/05-NAT-TRAVERSAL.md`, `docs/DEVOPS/03-RUNBOOKS.md`, `docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md`, `test/lab/README.md`. No open decision remains.
