# Round 123: the end of the offline lease with real tunnels

**Date:** 2026-12-31. **Tasks:** P1-13 (S7), PG-49 (a), PG-57 (a). **Decision:** ADR-241.

## What changed

- `test/lab/lease.sh` is new. It stops the controller and lets the signed lease of one node end while three nodes exchange traffic. No program and no clock is changed.
- No product code changed.

## Runs on the lab VM

Both runs used the programs of this commit and passed every step.

| Step | First run | Second run |
|---|---|---|
| Lease left when the controller stopped | 42.1 s | 43.1 s |
| Last packet that left A, from the end | -0.63 s | -0.69 s |
| Last answer from B to A, from the end | -4.6 s | -4.2 s |
| Answers from B to A before the end | 187 | 194 |
| Kernel gate and status of A closed | yes | yes |
| Answers from B to C in the next 10 s | 49 | 50 |
| B closed after a restart without the controller, lease still valid | yes | yes |
| A and C reach B after the controller returned | 11.3 s | 31.9 s |

"From the end" counts from the end of the lease in the status of A. Negative values are earlier.

## What the runs found

1. The first version changed the end of a key without a new policy revision. The agents refused that view and closed their gates, as ADR-051 asks. The product always raises the revision, so the script does it now too.
2. The second version expected traffic until the last second of the lease. It ended 3.7 s earlier, because B takes a peer out 5 s before the end of its key (ADR-205). The script now measures the packets that leave A, and the traffic with the 5 s taken into account.
3. After that outage of about 110 s, A and C needed 51 s to reach B again. An agent waits up to 60 s before it tries the controller again, so the script allows 90 s.

## Limits

- The lease was short because the key of A ended soon. The 24-hour limit uses the same deadline, but its own length is tested in the process only.
- A restart with a clock that was set back is tested in the process only. It needs a host whose clock may change (PG-49 (a)).
- One Linux VM, userspace WireGuard.

## Gates

Results for `ad0e711`:

- Lab VM: `make check`, `go test -race ./...`, the root tests of `test/abuse` and the agent, the packet tests in network namespaces, and the overlay lab passed.
- Windows laptop, site tests: Chromium 38, Firefox 14 and WebKit 14 passed. One layout test failed in WebKit while all three browsers ran at once. Its message was not kept. The complete WebKit suite passed when it ran alone.
