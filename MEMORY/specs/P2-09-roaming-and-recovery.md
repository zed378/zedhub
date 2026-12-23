# P2-09 — Roaming and Secure Failure Recovery

**Status:** Implemented in round 79, verified only in the NAT lab (ADR-189, ADR-190).

This specification defines how an agent recovers encrypted peer traffic after its host changes network, or after a direct path, a relay or the controller fails. Card: [`P2-09`](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md#p2-09--roaming-and-secure-failure-recovery).

---

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | `P2-09`, Phase 2. Surfaces: `agent`, `lab`. Depends on `P2-07` and `P2-08`, both implemented. |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-23. |
| Decision status | Accepted: `ADR-045`, `ADR-046`, `ADR-057`, `ADR-127`, `ADR-139`, `ADR-183`, `ADR-185` to `ADR-190`. The owner settled the target, the detection, the old connections and the old addresses in `ADR-189`, and the replacement of the old control stream in `ADR-190`. |
| Traceability | `NFR-06`, `NFR-17`, `C-11`; abuse cases `AB-05`, `AB-06`, `AB-08`, `AB-10`, `AB-21`; closes the roaming part of `PG-13`. |
| Review roles | Agent reviewer, security reviewer, NAT-lab operator. No named assignees. |

## 02 — Problem and intended outcome

A laptop that moves from Wi-Fi to a mobile network keeps its keys and grants, but every address it used is gone. Today the agent looks at its addresses every 30 s, treats a relay connection as dead after 60 s, and does not notice a controller stream that went silent. Traffic can stop for more than a minute.

Success in the lab: traffic between two nodes works again within the targets of section 07 after one of them changes its address, its router or both.

## 03 — Scope, exclusions and dependencies

- **Included:** detection of network changes on Linux; closing of affected connections; fresh reflexive, mapped and learned addresses; a check of direct paths; the silence limit of the control stream; lab tests of the failure combinations in the card.
- **Excluded:** change notifications on Windows and macOS, where only the 5 s check runs; any change to the 24 h offline lease (ADR-045); use of a stored netmap after a restart (ADR-057); more than one active uplink at a time.
- **Controller:** a proven new stream of a node replaces its old one (ADR-190).
- **Unchanged:** the control protocol messages and the database.

## 04 — Actors, ownership and permissions

The agent reacts to its own host only. Kernel notifications come from the host and need no added privilege. A network change never grants anything: identity, grants, `AllowedIPs` and the packet filter stay as installed.

## 05 — User flows and state transitions

A **network state** is the set of host addresses outside the overlay plus the default route (interface and gateway) per family. A **change** is a different network state, or an address that was removed and came back.

| Step | Event | Action |
|---|---|---|
| 1 | Notification, or the 5 s check | Wait 250 ms for more notifications, at most 1 s, then compare |
| 2 | Change | Refresh local addresses; drop reflexive, mapped and unconfirmed learned addresses |
| 3 | Same moment | Close affected connections (section 08) and reset their back-off; reconnect after a random 0 to 1 s |
| 4 | Same moment | Start STUN, a new port mapping and a check of every confirmed direct path; retry unconfirmed candidates |
| 5 | A direct path does not answer in 2 s | Traffic of that peer moves to the relay (ADR-185) |
| 6 | New addresses known | Publish them; peers probe them, and the direct path returns after its trial |

Without a usable network the agent stays in step 1 and reports the lost paths. A state that equals the last one causes no action.

## 06 — Functional requirements

| Requirement | Obligation | Test |
|---|---|---|
| `NFR-06` | Recovery within the targets of section 07 | `roam.sh` |
| `NFR-17` | No plaintext and no unauthenticated path in any failure combination | `roam.sh` captures, abuse suite |
| Card DoD | Address, NAT mapping, local network, controller, relay and clock are changed in tests | `roam.sh`, unit tests |
| Card DoD | A single relay failure uses the other relay; loss of all relays without a direct path stops traffic | `relay.sh` steps 4 and 5 |

## 07 — Quality targets and measurement

| Item | Value | Label |
|---|---|---|
| Change until traffic works over any path | 15 s | target |
| Change until traffic is direct, when the NATs allow it | 45 s | target |
| Detection | 10 s (ADR-127) | initial value |
| Check without a notification | every 5 s | initial value |
| Quiet time after a notification | 250 ms, at most 1 s | initial value |
| Shortest time between two reactions | 2 s | initial value |
| Reconnect delay after a change | random 0 to 1 s | initial value |
| Silence limit of the control stream | 90 s (3 keepalives of ADR-139) | initial value |

The time runs from the change in the lab until the first answered ping. P2-11 repeats the measurement.

## 08 — Architecture and trust boundaries

Package `internal/agent/netmon` reads the network state and calls one function per change. It knows no peer, key or relay. The bootstrap package passes the change to discovery, port mapping, prober, path manager, relay client and control client.

A connection is **affected** when its local address was removed, or when the host would now use another source address for the same remote address. The second test opens a UDP socket to the remote address and reads its local address; this sends no packet. Behind a proxy the connection to the proxy is tested.

## 09 — Control protocol contract

No message changes. The agent closes a control stream when 90 s pass without any message. The limit applies only after the first `Keepalive` of that stream, so a controller that does not send keepalives (before ADR-139) keeps working.

The controller cannot see that a moved node lost its old stream. When a new stream of the same node has passed the machine-key proof, the controller ends the old one; an unproven stream changes nothing (ADR-190).

## 10 — Data plane and WireGuard

The WireGuard device, its socket, port, keys and sessions stay. The socket is not bound to an address, so it sends from the new one. `AllowedIPs`, the filter and the gate are not touched.

## 11 — Agent and local host integration

On Linux the agent opens a `NETLINK_ROUTE` socket with the groups for IPv4 and IPv6 addresses and routes. A message only starts a comparison; its content is read for one purpose, to notice a removed address. When the kernel reports lost messages, or the socket fails, the agent compares at once and goes on with the 5 s check. The overlay interface is ignored, so installing a view is no change. Link-local addresses are ignored.

## 12 — NAT traversal, roaming and path selection

- Reflexive addresses are dropped, because they belong to the old NAT. STUN starts again, within its limit of one start per second.
- A mapping of the old router cannot be deleted from the new network and ends with its lease (at most 1 h, ADR-187).
- Confirmed paths are checked, not dropped: one that still answers keeps its traffic.
- The waiting time after a lost direct path (30 s, ADR-185) ends on the node that moved. The peer keeps its own.
- The peer that did not move notices the change by relayed packets (ADR-186) or by a ping from the new address (ADR-188). This works without the controller.

## 13 — Relay behavior and resource limits

Relays do not change. Affected relay connections are closed and dialed again. A token works for one session only (ADR-136), so the agent first asks the controller for new ones. The home relay is measured again by the next STUN round. A reaction runs at most once per 2 s, and each reconnect has its random delay, so a flapping interface or many moving nodes cannot create a reconnect storm (`AB-05`). The limits of ADR-046 and ADR-060 apply unchanged.

## 14 — Keys, enrollment and lifecycle

No key changes. Node-key expiry and the offline lease use monotonic time and are not extended by a network change (ADR-045).

## 15 — Identity, admin authorization and network ACL

No change. New addresses are transport hints and never an identity.

## 16 — Data model, transactions and migration

Not applicable: nothing is persisted.

## 17 — REST API, CLI and console

No new command or route. `zedhub netcheck` belongs to P2-10.

## 18 — Addressing, routing and DNS

The agent changes no route. Names of the controller and the relays are resolved again on each dial.

## 19 — Failures, recovery and compatibility

| Failure | Behavior |
|---|---|
| Host changes network while the controller is down | No new relay token and no new candidates. Traffic of the moved node may stop until the controller is back, unless a direct path still works or is found through ADR-188 (ADR-190) |
| Relay token expired and controller down | No new relay connection; direct paths go on; otherwise traffic stops |
| All relays down and no direct path | Traffic stops, no other path is opened |
| Clock jumps | Timers use monotonic time; key expiry follows ADR-045 |
| Same private address in a new network | Noticed because the address was removed, even if it is back before the comparison |
| Older controller without keepalives | No silence limit on that stream |

## 20 — Threats, abuse cases, controls and detection

| Case | Exposure | Control | Test |
|---|---|---|---|
| `AB-02` | A stream without a valid proof ends the stream of a node | Replacement only after the proof (ADR-190) | abuse suite |
| `AB-05` | Flapping interface, or many nodes that move together | One reaction per 2 s, random delay, existing limits | netmon tests, abuse suite |
| `AB-06` | Old or forged path state survives the move | Old addresses are dropped; a path counts only after a new pong | prober tests, abuse suite |
| `AB-08` | An old relay token is used after its expiry | The token check is unchanged; an expired token is never sent | abuse suite |
| `AB-10` | Recovery opens an insecure path | Reconnects use the same TLS, proxy and token rules; no new kind of path exists | abuse suite, `roam.sh` |
| `AB-21` | Addresses in logs | Event `network` with reason `changed` or `monitor_degraded`, without address, interface or gateway | event tests |

Remaining risk: a local network attacker can cause changes, for example with false DHCP answers. The result is a reconnect, which that attacker can force anyway.

## 21 — Test plan, acceptance and evidence

- **netmon:** comparison, quiet time, rate limit, removed and returned address, lost notifications, overlay ignored, parser bounds and a fuzz target for netlink messages.
- **controller transport:** only a proven stream replaces another; the old cleanup does not remove the new one.
- **control, relayclient:** only affected connections close; back-off reset; silence limit only after a first keepalive.
- **candidate, discovery, prober, portmap, path:** old addresses dropped, paths checked, waiting time ended.
- **Abuse suite:** `test/abuse/ab_roaming_test.go`.
- **Lab:** `test/lab/roam.sh`: new address in the same network, new router with another NAT, a move while the controller is down with recovery after its start, a returned address, and a moved node whose peer has only the relay. Captures show no plaintext.
- Full gate of `AGENTS.md` before the push.

## 22 — Delivery, operations, documentation and open decisions

| Unit | Content | Files |
|---|---|---|
| N1 | Network monitor | `internal/agent/netmon/` |
| N2 | Affected connections, silence limit | `control`, `relayclient` |
| N3 | Address and path reaction | `candidate`, `discovery`, `portmap`, `prober`, `path` |
| N4 | Wiring and event | `bootstrap` |
| N6 | Replacement of the old stream (ADR-190) | `internal/controller/transport` |
| N5 | Abuse suite and lab | `test/abuse/ab_roaming_test.go`, `test/lab/roam.sh` |

Documents to update: `docs/ARCHITECTURE/03-AGENT.md`, `docs/ARCHITECTURE/05-NAT-TRAVERSAL.md`, `docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md`, `docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md`, `test/lab/README.md`. No open decision remains.
