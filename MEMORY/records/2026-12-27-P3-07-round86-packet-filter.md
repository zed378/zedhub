# Round 86: TCP and UDP rules in the Linux packet filter (P3-07)

Date: 2026-12-27. Decision: ADR-204, made by delegation of the owner, who can reopen it.

## What changed

- Linux agents enforce TCP and UDP rules next to ping, for IPv4 and IPv6, on every received packet and before every sent one. The rules are in the nftables table of the agent.
- Only the node that opens a connection keeps an entry for it. An answer passes when the rule is still in force and the entry exists. A removed rule stops its connections with the next packet, and other connections survive the update.
- Fragments, IPv4 options, IPv6 extension headers and headers that are too short are dropped.
- Agents ask for protocol 1.2, and the controller publishes TCP and UDP rules. The earlier refusal is removed.
- The agent reads the table structure and each permission set separately and never lists the connection entries.
- `test/lab/acl.sh` is a new lab for policies. S4 of the overlay lab now also counts forged and forbidden TCP and UDP packets.

## Limits of this round

- Only Linux agents have a packet filter.
- All ICMP errors are dropped. Subnet routers and exit nodes must look at this again.
- An agent before this change gets an empty view when a TCP or UDP rule concerns it, so it also loses ping until it is updated.
- A table left behind by a killed older agent has another layout. The new agent refuses it and does not start.
- The remaining consequences are in ADR-204.
- PG-55 is open and must close before the exit of Phase 3.

## Found and fixed

- The new checks first almost doubled the time of an update, from a median of 68 ms to about 128 ms on the lab VM. S6 of the overlay lab then lost two pings at one agent and failed. The S6 budget did not change. The agent now skips reads that only repeat the one before, builds the plan of one set instead of the whole table for each listing, and parses while other listings run. The full check before the gate opens is the same as before.
- The gate is now closed for a median of 45 ms in the same test, measured from the end of the closing command to the end of the opening one. The same figure was about 70 ms after the first of these changes. It was not measured before round 86, because the old code has no point to measure it.
- A review by a second agent found that a failed listing did not stop the following ones, that an error text contained an address, and that a single port given as a range was accepted. All three are fixed and tested.
- The overlay lab and one test double still expected the counters and the listing of the old table.

## Verification

Go 1.27.5.

- Lab VM, before the last test additions: `make check`, all race tests, the root tests and the overlay lab passed.
- The first gate of this round failed in the race, root and lab parts: one older test still expected protocol 1.1, and the test double and S4 still expected the old table. The second failed in S6 as described above.
- Eight more runs of the overlay lab on the final filter code: all passed. Three of them lost one ping while reconnecting, none lost two.
- `test/lab/acl.sh` passed over a relay and over a direct path, for IPv4 and IPv6. Allowed traffic passed, 70 packets sent past the filter of the sender were dropped, no packet with a forged source reached the filter, and a policy change closed only the removed port.
- 287 kernel packet tests passed on the lab VM and none was skipped. They include full TCP and UDP connection sets: a new connection is refused and an existing one goes on.
- 62 deliberate defects in the filter, the checks and the agent were tried. Tests caught all but five. Of these, four remove a check that a later one repeats, and one concerns a set name that never comes from outside.
- golangci-lint, staticcheck, gosec and `go vet` are clean for Windows and Linux.
- Abuse cases: AB-03, AB-04, AB-10, AB-11, AB-12 and AB-21, see the [coverage map](P3-ab-coverage.md).

## Not run

- The packet filter with a kernel or nftables version other than the one on the lab VM (nftables 1.1.6).
