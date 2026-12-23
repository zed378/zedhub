# Round 78: router port mappings

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Tasks | P2-08 |
| Commits | `797a911` (specification), `c744a41` to `16fb5e0` |
| Decisions | ADR-187 (port mappings), ADR-188 (source of a ping) |

An agent now asks its router to forward the WireGuard port, with PCP, NAT-PMP or UPnP-IGD. In the NAT lab this gives a direct path to a node behind a symmetric NAT, which needs the relay otherwise (ADR-184). No real router and no production deployment has been tested.

## What changed

- **Port mapping (`portmap`).** One mapping per agent, with a lease of 1 hour that is renewed at half its time and deleted when the agent stops. `"portMapping": false` turns it off. Agents on Windows and macOS make no mapping, because the gateway lookup exists only for Linux.
- **Candidate.** The mapped address is published as a reflexive candidate. The control protocol did not change.
- **Learned addresses (`disco`, `prober`).** The source address of an authenticated ping is probed too.
- **Event.** `port_mapping` reports the protocol and the result, without addresses.
- **Lab.** `test/lab/portmap.sh` runs the agents against `portmapd`, a router service written separately from the agent.

## New rule (ADR-188)

The first lab runs opened the direct path in one direction only. The mapped node had already sent a probe before the mapping existed. The router kept that flow on its old port, and the retries kept it alive. Packets of the peer then arrived from a rewritten port that nobody had published, so the mapped node stayed on the relay.

The agent may now probe the address from which an authenticated ping arrived, with at most 2 such addresses per peer. A ping still never confirms or changes a path; only a pong to the agent's own ping does. The owner accepted this as ADR-188.

## Defects found

- The agent asked for a mapping of the random port that it uses for a moment at start. It now waits for the configured port.
- A UPnP mapping was not deleted when the agent stopped while the request was still running. The agent also never deletes an entry that belongs to another device.
- After a restart, a peer waited up to 25 s before it tried the mapped address again. An accepted ping from a known address now starts the next probe at once.
- The lab script left processes and namespaces behind after a failure. Its cleanup now always runs to the end.

## Verification

Go 1.27.5.

- Windows: tests of the agent packages, selected abuse tests, and lint for Windows and Linux. Seven fuzz targets of `portmap` ran for about 6 s each before the last changes, without a finding.
- Lab VM, full gate on `82b1d9f`: `make check`, root tests and `make test-lab` passed. The race tests failed in one package, because the test clock of the lab router had no lock.
- Lab VM, `16fb5e0`, which changes only that test file: `make check` and the full race tests passed. The root tests and labs were not repeated.
- Lab VM, `82b1d9f`: the portmap, candidates, relay, upgrade and disco labs passed. Two steps of the relay lab are skipped because the relay offers no metrics or pair list.
- Lab VM, race detector: `prober`, `disco`, `portmap`, `candidate` and `bootstrap` passed 15 times.
- The candidates lab still finds symmetric NAT with port-restricted NAT and with CGNAT closed, as ADR-184 expects.
- Abuse cases covered: AB-06, AB-07, AB-10, AB-21.

## Lab observations

These come from the portmap lab on `82b1d9f` and are not performance claims.

| Event | Observed |
|---|---|
| Restart of the mapped agent until pings are direct both ways | 15.8 s with each protocol, and also with an old flow in the router (4 steps, one run) |
| Agent stop, including the deletion of the mapping | 130 to 192 ms |
| Upgrade lab: direct UDP blocked until pings returned over the relay | 10.2 s (one run) |

Most of the 15.8 s is probably the time that WireGuard waits before it replaces the session of a restarted peer. This was not measured separately.

## Not run

- Real routers. Only `portmapd` answered the agents.
- IPv6 firewall openings, chained NATs, and the gateway lookup on Windows and macOS are outside ADR-187.
- The gain of ADR-188 for symmetric NATs without a mapping was not measured.

## Next

P2-09 (roaming).
