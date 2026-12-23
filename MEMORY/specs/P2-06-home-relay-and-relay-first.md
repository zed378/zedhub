# P2-06 — Home Relay Selection and Relay-First Delivery

**Status:** Specified — ready for implementation. The product owner chose option (a) for every decision below on 2026-12-23 (ADR-180, ADR-181 and ADR-183). Nothing in this specification is implemented yet.

This specification defines the target contract for card [`P2-06`](../../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md): how an agent measures the relays of its map and chooses a home relay, how authorized peers learn that choice, and how WireGuard packets use the relay from the first packet. It joins the parts of [P2-04](P2-04-relay-tokens-and-map.md) (tokens and relay map) and [P2-05](P2-05-relay-forwarding-tcp-tls.md) (relay, relay client, path endpoints) in the running agent. [P2-03](P2-03-candidate-exchange-and-hole-punching.md) finds direct paths, and P2-07 switches to them.

## Owner decisions (all decided: option (a))

| ID | Question | Options | Recommendation and reason | Cost to change later |
|---|---|---|---|---|
| `OD-P206-1` | How does an agent measure a relay? The relay accepts no ping before authentication (ADR-178). | **(a)** The round-trip time of the STUN answer. A TCP connect time only for a relay that gives no STUN answer. With a configured proxy, the time until `CONNECT` succeeds, for every relay.<br>**(b)** TCP connect time only.<br>**(c)** STUN only. | **(a)** STUN already runs every 30 s, so it adds no traffic. The fallback covers networks that block UDP, and the proxy rule keeps ADR-177: never dial a relay directly when a proxy is set. | Low: inside the agent. |
| `OD-P206-2` | Where does the controller keep the home relay of a node? | **(a)** In memory, for as long as the node's stream lives. Agents publish it again on every new stream.<br>**(b)** In the database. | **(a)** It is network state and not an admin decision, like candidates in P2-03. No migration, no write for each change. Agents keep the last known value, so a controller restart does not cut relayed peers. | Low: no wire change. |
| `OD-P206-3` | When does an agent open relay pairs? | **(a)** At once for every visible peer that has a home relay.<br>**(b)** When the first packet for a peer appears. | **(a)** The first packet is not lost. With (b) the first WireGuard handshake is dropped and repeated after about 5 s. The cost is at most 49 pairs per node, inside the limits of ADR-179. | Low: inside the agent. |
| `OD-P206-4` | Until P2-07 exists, what happens to a peer that has both a relay path and an administrator's endpoint? | **(a)** Relay first. The administrator's endpoint is used while the relay pair is not usable.<br>**(b)** The administrator's endpoint stays fixed as in Phase 1, and the relay is only for peers without one. | **(a)** This is the order that ADR-169 and ADR-170 describe, so P2-07 only adds the switch to a confirmed direct path. A stale endpoint cannot block a peer. The cost is that development builds between P2-06 and P2-07 relay traffic that could go directly. Networks without a relay do not change. | Low, no release lies between the two cards. |
| `OD-P206-5` | Approve the `initial value` numbers of section 07? | **(a)** Approve and measure them in P2-11.<br>**(b)** Change single values. | **(a)** Each has a stated reason and is a named constant. | Low. |

## Settled choices

| ID | Choice | Reason |
|---|---|---|
| `SC-P206-1` | A peer is **path-managed** when the stream is 1.1, its `home_relay_id` is known and the agent has a relay map. Every other peer is configured exactly as in Phase 1. | Networks without a relay and peers on 1.0 keep their behavior (ADR-167). In particular, a peer without an endpoint still learns it from authenticated packets. |
| `SC-P206-2` | An empty `home_relay_id` means "not known now". The agent keeps the last value of that peer in memory while the peer stays visible and the relay stays in the map. | A controller restart empties the value for some seconds. Without this rule every peer would be removed and added again in WireGuard. |
| `SC-P206-3` | The agent connects to its own home relay whenever it sees at least one peer, even when no peer uses the same relay. | A token names a pair (ADR-164), so a connection needs one pair. ADR-178 delivers to a receiver that is connected, whatever pairs it holds. |
| `SC-P206-4` | Tokens for one relay are requested together. | The control stream allows 10 token requests per minute (`internal/controller/transport/stream.go`, `RelayTokenRequestsPerWindow`) and one at a time, while `relayclient` asks for one peer per request today. With 49 peers that would take about 5 minutes. |
| `SC-P206-5` | A change of home relay raises neither the policy revision nor the authorization digest. The envelope digest covers it. | Same rule as for endpoints, the relay map and disco keys (ADR-088, ADR-171, ADR-174). |
| `SC-P206-6` | P2-03 and P2-06 share one envelope digest domain, `v4` (`OD-P203-4`). | One change of golden vectors instead of two. |
| `SC-P206-7` | `internal/agent/path` is the only caller of `MuxBind.SetPeerPath`. | One place decides which path a peer uses. P2-07 extends it. |

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | P2-06, Phase 2. Surfaces: agent, controller, protocol, lab. Needs P2-04 and P2-05. |
| Baseline and authoring date | Baseline 2026-12-02; authored 2026-12-23. |
| Decision status | Uses ADR-029, ADR-045, ADR-046, ADR-050, ADR-051, ADR-088, ADR-091, ADR-127, ADR-164 to ADR-171, ADR-174, ADR-176 to ADR-179. `OD-P206-1` to `OD-P206-5` are decided in ADR-180, ADR-181 and ADR-183. ADR-019 stays Proposed and is not used. |
| Traceability | FR-25 (home relay by measured latency), FR-19, FR-22, FR-24. AC-10, AC-12. AB-08, AB-09, AB-10; regressions AB-04, AB-05, AB-12, AB-21. |
| Review roles | Agent and WireGuard, control protocol, security, lab operator. |

## 02 — Problem and intended outcome

The relay server, the relay client and the path endpoints exist and are tested, but the agent does not use them: `internal/agent/bootstrap/run_linux.go` starts no relay client, and nobody calls `MuxBind.SetPeerPath` outside tests. An agent also cannot know which relay a peer is connected to.

Intended outcome: two nodes behind symmetric NAT exchange their first application packet through a relay, without a public address and without a direct path. When no secure path exists, packets are dropped.

## 03 — Scope, exclusions and dependencies

| Included | Excluded |
|---|---|
| Measuring relays, choosing and changing the home relay | Direct path discovery (P2-03) and switching to it (P2-07) |
| Publishing the home relay and showing it to authorized peers | Recovery targets after a network change (P2-09) |
| Relay client in the daemon, relay path for peers | `zedhub netcheck` and path output of `ping` (P2-10) |
| Requesting tokens for several peers at once | UDP relay (PG-50), relay-to-relay forwarding (ADR-178) |

## 04 — Actors, ownership and permissions

| Actor | May do |
|---|---|
| Agent | Choose any relay of its map as home and publish it for its own node only |
| Controller | Check the relay and show the value to nodes that already see this node (ADR-029) |
| Administrator | Decide which relays exist (P2-04). There is no command that sets the home relay of a node |
| Peer | Read the value, and use it to open its own pair with its own token |

## 05 — User flows and state transitions

Home relay of an agent:

| State | Event | Next state | Effect |
|---|---|---|---|
| none | a measurement round ends with at least one result | selected | publish, connect when a peer is visible |
| selected | another relay passes the change rule (section 13) | selected (new) | open the new connection, publish, then close pairs that nobody needs |
| selected | connection down for 15 s, another relay answers | selected (new) | same |
| selected | the relay leaves the map | selected (new) or none | close its pairs at once |
| any | no relay answers | unchanged | keep trying with the back-off of ADR-046 |

Path of a path-managed peer:

| Relay pair (self to peer) | Administrator's endpoint | Path |
|---|---|---|
| admitted | any | `PathRelay` to the home relay of the peer |
| not admitted | present | `PathDirect` to that endpoint |
| not admitted | absent | `PathNone`: sends fail, nothing is queued |

An expired lease, a refused netmap or a removed peer closes the pairs and sets `PathNone` before anything else happens.

## 06 — Functional requirements

| Requirement | Obligation | Observable result | Test |
|---|---|---|---|
| FR-25 | Choose the home relay by measured time | The nearer of two lab relays is chosen; with a delay added to it, the other one | U2 unit, lab |
| FR-19, FR-24 | Relay delivery from the first packet | Ping between two symmetric NAT members works with direct UDP blocked | lab |
| FR-22 | No insecure fallback | With all paths blocked, a capture shows no packet of the peer | U4 unit, lab |

## 07 — Quality targets and measurement

All values are `initial value` until P2-11 measures them.

| Constant | Value | Reason |
|---|---|---|
| First choice after start | at the end of the first STUN round, at most 3.75 s | The retry schedule of P2-01 |
| TCP or `CONNECT` probe | timeout 3 s, at most 4 at a time, one per relay every 5 min | A probe costs the relay a connection slot |
| Change to a faster relay | faster by 20% and by 10 ms in 3 rounds in a row | 20% follows ADR-127; the 10 ms stop changes between near relays |
| Time between two changes for speed | at least 5 min | Each change goes to up to 49 peers |
| Home connection lost | change after 15 s | One reconnect attempt fits; a restart of the relay does not move every node |
| Publish rate on a stream | one per 10 s, burst 3 | Bounds the updates caused by one node (AB-05) |
| Controller collects changes | for 1 s, shared with P2-03 | One delta for several changes |

First-packet delivery after both nodes are connected is a `target` without a number until Q-02 gives one.

## 08 — Architecture and trust boundaries

```text
relay map (P2-04) --> selector --> home relay --> SetHomeRelay --> controller
STUN times (P2-01) ---^                                              |
                                        PeerView.home_relay_id <-----+  authorized peers only
                                                 |
                                                 v
 WireGuard <-> MuxBind path endpoint <-> internal/agent/path <-> relayclient <-> relay of the peer
```

No new place sees plaintext. The controller learns which relay each node uses. The relay learns nothing beyond P2-05 section 08.

## 09 — Control protocol contract

Protocol 1.1 only (ADR-167). Additive fields; `buf breaking` must pass:

```proto
message SetHomeRelayRequest { string relay_id = 1; }   // canonical UUID; empty clears the value
message SetHomeRelayResponse { bool accepted = 1; }

// PeerView:          string home_relay_id = 9;
// AgentMessage:      SetHomeRelayRequest set_home_relay = 9;
// ControllerMessage: SetHomeRelayResponse set_home_relay_response = 11;
```

- One request may be open per stream. A stream that sends more than the limit of section 07 ends with `ResourceExhausted`, as for disco messages.
- `accepted = false` when the relay is not enabled. The stream stays open, because a relay may be removed at the same moment.
- The same value again changes nothing and sends nothing to peers.
- `home_relay_id` in a netmap must name a relay of the relay map in the same view. The controller leaves the field empty when it does not. The agent treats an unknown relay as an empty field and does not refuse the netmap, because delta updates of the map and of a peer may arrive separately.
- A change produces a normal delta with the same policy revision. The controller compiles it from its memory and the last view sent to the recipient, under the lock of the subscriber (ADR-051). It does not read the database, so a path change can never change an authorization.
- When a stream ends, the value is removed from memory without a delta. A peer that is gone does not need to be announced, and peers keep the last value (`SC-P206-2`).

## 10 — Data plane and WireGuard

- `admission.WireGuardPeer` gets the flag `PathManaged`. For such a peer `wg.Manager.Apply` calls `MuxBind.RegisterPeerPath` and configures the synthetic address as the endpoint. `Verify` compares with the same address. Peers that left the view are unregistered after WireGuard dropped them.
- A peer that changes between the two forms is removed and added again (`peerConfig` does this for a pinned endpoint today). The WireGuard session of this peer restarts. `SC-P206-2` keeps this rare.
- A new peer starts with `PathNone` until the path code has set its path.
- `AllowedIPs`, routes, MTU 1280 and the packet filter do not change (hard rules 5 and 6).
- Each new device has a new `MuxBind`. The path code installs `SetRelaySender` and all paths again after every applied view.
- `relayclient.Config.AuthorizedPeer` answers from the last installed view. `MuxBind.EnqueueRelayPacket` drops packets of unregistered peers a second time.

## 11 — Agent and local host integration

`internal/agent/path` runs beside the discovery and disco services of the session and is joined before the device is removed. It gets the relay CA from `relayCAFile` and the proxy from `proxyFile` (ADR-177). Without a relay map it opens no connection and starts no probe.

No new command, socket operation or file. The synthetic address never appears in `zedhub status`, `zedhub peers`, logs or errors. New log categories: `home_relay` with `selected`, `changed`, `lost`, `refused`, and `relay_path` with `up`, `down`, without relay IDs, node IDs or addresses.

## 12 — NAT traversal, roaming and path selection

P2-06 uses STUN times only and sends no disco probe. P2-07 adds one input to `internal/agent/path`: a confirmed direct path from P2-03. After a change of the local network, STUN runs again and lost relay connections are opened again; P2-09 defines the recovery targets.

## 13 — Relay behavior and resource limits

- **Choice:** the smallest smoothed time wins. A tie goes to the smaller relay ID. The value of a relay is the minimum of the last three rounds, so one slow answer changes nothing.
- **Mixed measurements:** STUN and TCP connect both take one round trip, so they are compared directly. With a proxy only `CONNECT` times are used.
- **Pairs:** the agent holds the pair (self, peer) on the home relay of each path-managed peer, and at least one pair on its own home relay (`SC-P206-3`). The number of connections is at most the number of different home relays, 16 at most.
- **Packets back:** the answer of a peer arrives over the agent's own home relay. Both directions may use different relays.
- **Tokens:** `relayclient` collects the peers of one relay that need a token for up to 50 ms (`initial value`) and asks for up to 49 at once. Renewals use the same way.
- The limits of P2-05 section 13.7 stay as they are.

## 14 — Keys, enrollment and lifecycle

No new key. A disabled, removed or expired node loses its stream, and with it the published value. Its pairs end through the block list (ADR-166). A lease end closes all pairs of the agent (ADR-045).

## 15 — Identity, admin authorization and network ACL

The home relay is visible only in a `PeerView` that the recipient receives anyway (AB-12). It grants nothing: a token is still needed, and the controller issues it only for a visible peer. The receiving agent filters every packet.

## 16 — Data model, transactions and migration

No change: the home relay of a node lives in controller memory (ADR-180).

## 17 — REST API, CLI and console

No change in P2-06. P2-10 shows the path of a peer. A later API field for the home relay must follow hard rule 7.

## 18 — Addressing, routing and DNS

No change. The synthetic range `100::/64` stays inside the process and is refused as a peer address, endpoint or candidate.

## 19 — Failures, recovery and compatibility

| Failure | Behavior |
|---|---|
| Controller unreachable | Admitted pairs continue until their cutoff. No new pair and no published change (ADR-165) |
| Home relay lost, others available | New home after 15 s, published; peers open pairs there |
| All relays lost | Administrator's endpoint when present, otherwise `PathNone`. Attempts continue with back-off |
| Relay reports stale state | Treated like a lost relay |
| Token refused for one peer | Only this peer has no relay path |
| Peer on 1.0 | Phase 1 configuration |
| Agent moves from 1.1 to 1.0 | All peers return to the Phase 1 configuration |

## 20 — Threats, abuse cases, controls and detection

| AB | Scenario | Control | Test |
|---|---|---|---|
| AB-05 | A node changes its home relay all the time | Publish limit, collection for 1 s, small deltas | `TestAB05_HomeRelay_ChurnIsBounded` |
| AB-08 | A node names a relay that is unknown or disabled | Refused, nothing shown to peers | `TestAB08_HomeRelay_UnknownRelayRefused` |
| AB-08 | Token requests fail | No path through the relay, no other transport | `TestAB08_RelayPath_NoTokenNoPath` |
| AB-09 | Logs show who uses which relay | Fixed categories only | `TestAB09_HomeRelay_NoIdentifiersInEvents` |
| AB-10 | Relay and direct path both fail | `PathNone`; proxy failure opens no direct connection, also not for measuring | `TestAB10_RelayPath_FailsClosed`, `TestAB10_RelayProbe_NeverBypassesProxy` |
| AB-12 | A node without a grant learns the home relay of another node | Field exists only in authorized peer views | `TestAB12_HomeRelay_OnlyAuthorizedPeers` |

Residual risk: a peer that is allowed to see a node learns which relay it uses, and thereby roughly its region.

## 21 — Test plan, acceptance and evidence

| Unit | Files | Content | Tests first |
|---|---|---|---|
| U1 | `proto/`, `internal/controlproto`, `internal/netmapdigest` | Messages, limits, digest `v4` with room for P2-03 | 1.0 vectors unchanged, fuzz of the new messages |
| U2 | `internal/agent/relayselect` (new), a time output in `internal/agent/stunclient` | Measuring and choosing, no network access of its own except the probe | Rules of section 13 with a fake clock |
| U3 | `internal/controller/transport`, `internal/controller/netmap` | Storing in memory, limits, deltas | AB-05, AB-08, AB-12 |
| U4 | `internal/agent/path` (new), `internal/agent/wg`, `internal/agent/admission` | Path-managed peers, desired pairs, paths | AB-10, change between both forms |
| U5 | `internal/agent/relayclient` | Tokens for several peers in one request | 49 peers need one request |
| U6 | `internal/agent/control`, `internal/agent/netmap`, `internal/agent/bootstrap` | Publish call, last known value, wiring | Restart of the controller keeps paths |
| U7 | `test/lab/relay/` | Real controller, two relays, agents behind symmetric NAT | — |

U1 comes first. U2, U4 and U5 can then run in parallel, then U3 and U6, then U7. U1 and U3 share files with P2-03 and are built in one line of work.

Lab scenario U7: first packet over the relay for symmetric to symmetric; the nearer relay is chosen; stop of the home relay moves both nodes; stop of all relays gives no packet on the wire; a capture on the relay contains no canary text; an ungranted third member gets no token. This also covers P2-05 section 21.3.

The change touches the protocol, the netmap and the data plane, so it needs the full suites, `make test-lab` and the lab scripts for STUN, disco and relay.

## 22 — Delivery, operations, documentation and open decisions

| Area | Content |
|---|---|
| Order | P2-06 before P2-07. P2-03 may be built at the same time after U1 |
| Operation | Runbook entry "peer has no relay path". An operator with one relay sees no choice at all |
| Documentation | After approval: `docs/PROTOCOL/01-NETMAP.md` (field, unknown relay rule), `docs/ARCHITECTURE/05` and `06` (choice and change rules), `docs/ARCHITECTURE/03-AGENT.md` |
| Open decisions | Q-02 and Q-03 for targets and relay locations |
| Completion record | `MEMORY/records/`, `TASKS/PROGRESS.md` and the phase file in the implementation commit |
