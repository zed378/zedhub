# Round 76: agents publish candidates and use relays

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Tasks | P2-03, P2-06 |
| Commits | `7c85367` to `2104bf3` (without the P2-07 specification `7db5caa`) |
| Decisions | ADR-184 (relay for symmetric with port-restricted NAT and CGNAT); closes PG-52 |

Agents on protocol 1.1 now choose a home relay, publish it with their candidate addresses, and send traffic to a peer through its relay. They also find and confirm direct paths, but do not use them yet; that is P2-07. This works in the NAT lab. No production deployment has run it.

## What changed

- **Agent wiring.** The daemon starts the relay choice, the relay client, the path manager, the publisher and the prober, and stops them with the control session. A lost or refused view removes all paths at once.
- **Relay pairs.** The relay client reports admitted pairs and state changes. It keeps a relay token for 4 minutes (`initial value`).
- **Candidate lab.** `test/lab/candidates.sh` checks 45 NAT pairs, access to candidates, probe limits and forbidden addresses.
- **Specifications.** Corrected the differences listed in the round 75 record.

## Defects found

- After a reconnect, an agent without candidates published an empty list, and the controller sent its peers nothing. They kept the old addresses. The first publish of a stream now always reaches the peers.
- The controller logged `relay_feed` as failed when a relay closed the stream right after it received the state. It now uses the result of the send.
- Some relay tests depended on timing (token wiping, renewal deadline, one counter without synchronization). They failed in the race runs on `a36f3d7` and `aac66bd` together with the defect above, and are fixed.

## Finding: NAT pairs without a direct path

A symmetric NAT cannot open a direct path to a port-restricted NAT or a CGNAT without guessing ports. The owner accepted the relay for these pairs (ADR-184). In the lab 36 of 45 pairs open directly and 9 use only the relay, as expected.

## Verification

Go 1.27.5, on `2104bf3`.

- Windows: tests of the changed packages, and lint for Windows and Linux.
- Lab VM: `make check`, the race run of all packages, the root tests and the overlay lab passed.
- NAT labs on the VM, all passed: relay (41 s), candidates (54 s), STUN (13 s), disco (11 s).
- Relay lab, one run: first answer 30 ms after the peers saw each other; traffic returned 17.2 s after the relay in use stopped (limit 60 s). These are lab observations, not performance claims.
- Abuse cases covered: AB-05, AB-06, AB-07, AB-08, AB-09, AB-10, AB-12, AB-21.

## Not run

- The relay lab skips two checks, because the relay has no output for its metrics or its pairs.
- No test with a real NAT outside the lab.

## Next

P2-07: use the confirmed direct paths and return to the relay when they fail.
