# Round 83: management API with roles (P3-04)

Date: 2026-12-27. Decisions: ADR-198 and ADR-199, made by delegation of the owner, who can reopen them.

## What changed

- The controller serves REST routes for networks, nodes, pre-auth keys, users, role bindings, relays and health, listed as implemented in the [route catalog](../../docs/API/01-MANAGEMENT-API.md). Before, only root on the controller host could manage these objects.
- The routes need configured accounts (`--totp-key-file` and `--public-origin`). Without them all of `/api/v1` answers `403` as before.
- The store checks the session, the roles and the object in the same transaction that reads or changes the data. A right that is lost while a change waits for the database stops that change.
- Changes of networks, users, relays and role bindings need the current `ETag`. Creating and acting requests accept an `Idempotency-Key`, except `POST /users`. Its records are in migration 11.
- A signed-in user has 120 reads and 30 writes per minute, and at most 32 requests run at once (`initial value` each).
- A member sees no nodes yet, because a node gets an owner only with interactive enrollment (P3-08).

## Found and fixed

- While the routes were written, their tests found that path IDs were always empty and that a repeated request gave an internal error. Both were corrected before the first commit.
- A fake controller in the agent tests could send on a closed channel, and the race run failed once. The fake now waits for its own answers. The agent did not change.

## Verification

Go 1.27.5.

- Lab VM, on the code of this round: `make check`, all race tests and the root tests passed. The overlay lab failed in S6 in both gate runs, see below. It passed completely in 18 of the 21 comparison runs on this code.
- S6 comparison: the overlay lab ran in turn on `37b05b1` (before this round) and on this code. The rule was fixed before the last 30 valid runs: this code may not fail clearly more often (one-sided Fisher test, p at least 0.10). `37b05b1` failed 3 of 15 and this code 1 of 15. The 12 runs that raised the question had 0 of 6 and 2 of 6 failures. A sample of this size shows only large differences. Runs that stopped before S6 because `/tmp` on the VM was full are not counted.
- 33 deliberate defects in the role, visibility, tag, replay, cursor and load checks were each caught by a test.
- Fuzzing of `If-Match`, the query and the cursor ran 15 s on the laptop without a finding.
- golangci-lint, staticcheck, gosec and `go vet` are clean for Windows and Linux.
- Abuse cases: AB-04, AB-14, AB-15 and AB-21, see the [coverage map](P3-ab-coverage.md).

## Known limits

- S6 of the overlay lab fails at times, with and without this round. An agent closes its gate for 50 to 120 ms while it installs a snapshot, and a ping in that time is lost. After a controller restart agent A and agent B install at different times, and one of them often gets one more update within a few seconds. S6 allows one lost ping while the agents reconnect and none afterwards (ADR-140). PG-54 asks the owner how to count.
- A restart of the controller ends open listings.

## Not run

- The routes with a real browser or through a real Cloudflare Tunnel.
- The load measurement of section 07 of the specification. The limits are untested as capacity figures.
- Restore of a backup with replay records (P5-03).
