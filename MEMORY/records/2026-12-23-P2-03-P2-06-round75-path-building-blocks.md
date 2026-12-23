# Round 75: building blocks for direct paths and the home relay

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Tasks | P2-03, P2-06 |
| Commits | `ffbbba9` to `95b011d` |
| Decisions | None new; implements ADR-180, ADR-181 and ADR-183 |

No Phase 2 capability exists yet. The controller accepts and shares the new values, but no agent sends them, and the three agent packages are not connected to the daemon.

## What changed

- **Controller.** A node can publish its home relay and its candidates over protocol 1.1. The controller keeps them with the stream, never in the database, and shows them only to authorized peers. It refuses unknown relays, drops forbidden and overlay addresses, and closes a stream that publishes too often. Peers get one delta per poll.
- **Home relay choice (`relayselect`).** Picks a relay from STUN round-trip times, or from TCP when UDP gives no answer. With a proxy it never dials a relay directly.
- **Relay tokens (`relayclient`).** Requests for up to 49 peers go out together, with one request open at a time.
- **Prober (`prober`).** Schedules disco probes with limits per peer, per destination and in total.

## Defects found before the merge

- The token batch window used the backoff hook `Config.Wait`. A caller that blocks backoff never got a token, and five relay abuse tests timed out. The window now has its own timer.
- Two home relay tests did real DNS lookups, and the package failed because of that. They now use a stub.

## Differences from the specifications

- P2-06 section 09 builds a path delta from the current database view. The code builds it from the last view sent to the recipient, so that a path change can never change an authorization.
- P2-03 expects a silent candidate to go dormant after 11.75 s. The prober needs about 19.75 s, because it also waits for each probe to time out.
- When the destination table is full, the prober refuses a new destination and does not evict the oldest one. Eviction would let a caller reset a limit.

The specifications still have to be corrected.

## Rules for the agent wiring

- When a peer's home relay or candidates become empty, the agent keeps the last known values. The end of a stream sends no delta.
- An address that is both local and reflexive must be published once; the controller closes the stream on a duplicate.
- `disco.Manager.SetPeers` and `prober.SetPeers` must get the same peers.

## Verification

Go 1.27.5.

- Windows, on `95b011d`: all packages passed, with lint for Windows and Linux.
- Lab VM, on `95b011d`: `make check`, the race run of all packages, the root tests and the overlay lab passed (later commits of this round change documents only).
- The new tests cover AB-05, AB-07, AB-08 and AB-12 in the controller, and AB-09 and AB-10 in the home relay choice.

## Not run

- The STUN and disco NAT labs.
- A lab with an agent that uses a real relay (P2-06 unit U7).

## Next

The agent wiring: P2-06 units U4 and U6, P2-03 units U3, U5 and U6, then the labs.
