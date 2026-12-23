# Round 77: relay traffic moves to direct paths

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Tasks | P2-07 |
| Commits | `7db5caa` (specification), `41b494d` to `7f5961f` |
| Decisions | ADR-186 (check after a relayed packet); implements ADR-170, ADR-184 and ADR-185 |

An agent now moves the traffic of a peer from the relay to a confirmed direct path, and back when that path fails. This works in the NAT lab. No production deployment has run it.

## What changed

- **Path choice (`path`).** Each peer has a small state machine for the trial, the change between direct paths and the waiting times of ADR-185. The relay pair stays open. The address of a path is checked again before use.
- **Path check (`prober`).** `CheckPath` probes one confirmed path at once. Without an answer in 2 s the path is dropped.
- **Traffic counters (`wg`).** The agent reads bytes per peer to notice traffic without answers.
- **Events.** `path_select` reports `upgraded`, `switched`, `fallback` and `direct_rejected` without addresses or identifiers.
- **Lab.** `test/lab/upgrade.sh` tests the whole sequence with real binaries.

## New rule (ADR-186)

ADR-185 checks a direct path when an agent has sent for 5 s and received nothing. That misses one case: the peer notices the dead path first and answers through the relay. This side then receives traffic and sees no stall, so it could keep sending into the dead path for up to 75 s.

A packet that arrives through the relay from a peer on a direct path now also starts a check, at most once per 5 s. The owner accepted this as ADR-186.

## Defects found

- A panic while the path manager updated its paths left its lock held, so the daemon would hang instead of ending. The lock is now always released.
- Reports about the home relay could arrive in the wrong order, so an old "down" replaced a newer "up". The agent could then leave a relay that works. Round 76 introduced this; a stress run found it. Reports are now sent one at a time with the current state.
- One prober test moved its fake clock while the prober was still busy and failed under load. Only the test was wrong.
- The lab NAT of the symmetric member sometimes reused its STUN port, and one run opened a direct path that a symmetric NAT does not allow. The fixture now uses a separate port.

## Verification

Go 1.27.5.

- Windows: tests of the changed packages, and lint for Windows and Linux.
- Lab VM, full gate on `7f5961f`: `make check`, race tests, root tests and `make test-lab` passed.
- Lab VM: the relay and upgrade labs passed on `7f5961f`, and the candidates lab on `023b7f7`. Two steps of the relay lab are skipped because the relay offers no metrics or pair list.
- Lab VM, race detector under load: `path` 20 and `prober` 16 times, the two tests that had failed 800 and 4000 times. `wg` and `bootstrap` passed 8 times on `023b7f7`.
- Upgrade lab, final version: all steps passed. Four earlier runs failed at a step because of the lab itself: two measured during a netmap change, one overlapped another run, one had the NAT fault above.
- Abuse cases covered: AB-03, AB-04, AB-05, AB-06, AB-07, AB-10, AB-12, AB-21.

## Lab observations

These come from the complete runs of the upgrade lab and are not performance claims. The run with the NAT fault counts only for the fallback.

| Event | Observed |
|---|---|
| Direct UDP opened until both agents used it, including the 5 s trial | 6.3 to 7.2 s, no ping lost (3 runs) |
| Direct UDP blocked until pings returned over the relay | 9.2 to 10.6 s (4 runs) |
| Fallback until the next change to direct | 35.7 to 37.0 s (3 runs) |

The fallback is about as long as the 10 s that ADR-127 sets for noticing a change, and in three runs slightly longer. The second agent adds its own 2 s check after the first. P2-11 has to measure this and decide about the values.

## Not run

- A change between two direct paths on the wire; only unit tests cover it.
- The kernel WireGuard backend, which cannot switch paths.
- No test with a real NAT outside the lab.

## Next

P2-08 (router port mappings) and P2-09 (roaming).
