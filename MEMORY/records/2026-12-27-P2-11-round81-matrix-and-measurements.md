# Round 81: NAT matrix, relay security and measurements

| Field | Value |
|---|---|
| Date | 2026-12-27 |
| Tasks | P2-11 |
| Commits | `71be934` to `be7d487`; documents after it |
| Decisions | ADR-192 (a working path that is no longer published), ADR-193 (Phase 2 targets) |

All 25 ordered NAT pairs of the lab connect as ADR-184 expects, and every measured value meets its target. Two defects were found and fixed. All results come from one Linux VM, not from real networks.

## Results on `be7d487`

Go 1.27.5, Linux 7.0.0-48, 8 processors, 23 GB memory, shared with other work.

| Measurement | Result | Target |
|---|---|---|
| NAT pairs with the expected path | 25 of 25: 20 direct, 5 relay | ADR-184 |
| Time to the direct path, 20 pairs | p50 7.0 s, p95 7.2 s | 10 s at p95 (ADR-126) |
| First secure traffic, 10 samples | p95 41 ms, highest 43 ms | 1 s at p95 (ADR-193) |
| Extra round trip through the relay, 200 pings per case | p95 0.3 ms (64 bytes), 0.5 ms (1200 bytes) | 5 ms at p95 (ADR-193) |
| Member uplink bytes per payload byte, 1200-byte packets | 1.158 | 1.25 (ADR-193) |
| Relay to direct, 5 samples | 6.5 s to 6.8 s | 10 s at p95 (ADR-193) |
| Direct to relay, 5 samples | 10.3 s to 10.5 s; 10.8 s in the upgrade lab | 12 s (ADR-193) |
| New address or router, any path | 3.5 s and 3.7 s | 15 s (ADR-189) |
| New address or router, direct path | 9.8 s and 11.1 s | 45 s (ADR-189) |
| Direct path after a controller restart | 11.9 s; 2.5 s and 6.8 s in two earlier runs | 45 s (ADR-189) |
| Change to 250 nodes, 20 changes | p95 1.3 s, highest 1.3 s | 5 s (ADR-126) |
| Controller memory with 250 nodes | 82 MiB | 256 MiB (ADR-126) |

Without a target: the relay used 0.26 s of processor time and 19 MiB for 500 echo pairs of 1200 bytes. The 250 nodes connected in 6.0 s, and in 3.9 s after a restart of the controller.

## Defects found and fixed

- **A direct path was lost after a controller restart.** Round 79 saw 42.8 s and 55.9 s. The first netmap after a restart has no peer addresses, and the agent dropped its working path and waited 35 s. It now checks the path and keeps it when the peer answers (ADR-192).
- **A change waited behind a burst.** The controller read the network once for each commit and each node. After 245 new grants, the next change took 10.1 s to reach every node. A pause of 20 s after the grants brought it to 0.7 s, which proved the cause. The controller now reads once for each poll batch, as ADR-154 allows. A revocation of the node itself is never combined.
- A change of the local addresses together with a netmap update was sometimes not noticed by the prober.

## Tests added

- Labs: `matrix.sh`, `perf.sh`, `capacity.sh` with the load tool `ctlload` ([lab README](../../test/lab/README.md)).
- Unit and abuse tests: size limits of the parsers (AB-04), bursts and revocation (AB-05, AB-13), a packet changed by a relay (AB-09), paths that are no longer published. An audit test requires a limit and a fuzz target for every Phase 2 parser. The [abuse map](P2-ab-coverage.md) lists AB-06 to AB-10.
- Fuzzing: 22 targets for 60 s each, no failure.

## Verification

On `be7d487`: `make check` (with gitleaks and `buf breaking`), the race tests of all packages, the root tests, `make test-lab`, and the matrix, roam, capacity, perf, relay, upgrade, netcheck, portmap, candidates, disco and stun labs passed. Six packages also passed ten race runs. The relay lab skips two checks, because the relay offers no metrics or pair list.

## Failed runs before the final one

- `matrix.sh` compared rule sets with packet counters in comments. The rules were equal.
- `perf.sh` had an unset variable. Later it changed the grant every 2 s and hit the limit of 10 relay token requests in 65 s. Samples are now further apart. A peer whose grant changes that often waits up to 65 s for a relay.
- `ctlload` treated the connection limit of the controller (ADR-060) as an error.
- The first fuzz list had Windows line ends, so no target would have matched. The run was stopped and repeated, and the script now fails when nothing was fuzzed.

## Limits

- The capacity lab runs with `--source-attribution none`, because all nodes share one address. Its change is a relay map update.
- `perf.sh` uses ICMP echo, the only traffic that the agent lets through before Phase 3.
- Not run: real networks and routers, an HTTP proxy in the lab, a switch between two direct paths on the wire, Windows and macOS.

## Next

P2-12, the exit review of Phase 2.
