# P1-13: Round 64, lab and build script hygiene

**Status:** Passed on the lab VM and on Windows. Phase 1 exit is not established.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-14 |
| Task | P1-13, with P1-03 and P1-01 (controller fixes), P1-06 (ADR-150) and P1-12 (ADR-151) |
| Author / reviewer | External agents (opencode) and Claude Code / not reviewed by the product owner |
| Outcome | Two controller bugs fixed; lab, tunnel and build scripts fixed; two owner decisions implemented |
| Commit | `8c32628` to `9d8a211` |

## Controller bugs found by the lab

1. **Controller stopped while an admin command ran.** At startup `serve` opened SQLite and then opened and closed `-wal` and `-shm` to check their permissions. On Linux, closing any descriptor of a file drops all POSIX locks the process holds on it, so the controller lost its `-shm` lock. The next admin command that closed the database took itself for the last user and removed the shared memory. The controller then failed with SQLite error 8714 (`IOERR_IN_PAGE`) and exited. The code dates from 2026-12-03 (`2593161`). Committed data could also have been at risk; no data loss was observed. The check now reads metadata only and refuses a wrong mode instead of changing it.
2. **False failure on a clean stop.** When shutdown cancelled a running transaction, `sql.ErrTxDone` was reported as a storage failure, so the controller sometimes exited 1. It is now reported as the cancellation.

Installations that ran `serve` beside admin commands before this fix should run `PRAGMA integrity_check` on the database once.

## Changes

Twelve units (U534 to U545) reviewed the lab, tunnel and build scripts. The main defect class was a check that passed when its own read failed: `! grep` and `grep ... || true` treat an unreadable file as "nothing found".

- Shared helpers `lab_grep_absent` and `lab_count_matches` in `test/lab/lib/common.sh` separate "no match" from a read error. A test refuses new `! grep` assertions in the lab scripts.
- NAT runner: cleanup deletes only exact names of the run, reports failed deletions, refuses a reused evidence directory, and writes `raw_udp=passed` only after the full run.
- Overlay runner: cleanup keeps the first failure status, waits are bounded, and the controller's shutdown status is checked.
- S4: helper exit codes are checked, waits are bounded, the injected barrier failure must have been consumed, and missing counters fail.
- S5: an empty listing no longer proves an empty set, the drop counter must exist, node counts compare whole fields, and the `up` output is scanned before it is saved.
- S6: a failed or early-ended ping worker fails the scenario, and every probe has a known phase. The ADR-140 loss budget is unchanged.
- Tunnel scripts: ownership flags, bounded waits and probes, and an empty `--token-file` is refused. These scripts were tested offline only.
- Build scripts: a failed `go env` query and a declared abuse test that does not run now fail. `scripts/negative-checks.sh` has 17 cases.
- Lab TLS probe (`labtls`): HTTPS is required, redirects are not followed, and a truncated body fails.
- ADR-150: a client half-close before the netmap subscription returns `Canceled` with a fixed message. ADR-151: `zedhub down` waits 25 s by default.
- Packet filter fixtures: the two synthetic amendments (U125, U361) equal fresh nftables 1.1.6 output. See `internal/agent/filter/testdata/U125-NOTES.md`.

## Verification

- Lab VM, Go 1.27.5, final tree: `make check`, `go test -race ./...` (54 packages, no race), root tests of `test/abuse` and the agent, and the overlay lab all passed.
- Overlay run `202612141845291549411`: S1 to S6, S8, the abandonment lifecycle and the P1-15 scenario passed. S7 and the live `abandoning` status stay pending. Host routes, links and nftables ruleset were unchanged.
- Privileged script checks as root: `negative-test.sh`, `regression-test.sh`, `interrupt-test.sh`, overlay `negative-test.sh` and overlay `interrupt-test.sh` passed.
- Windows: `go test ./...` passed; golangci-lint for Windows and Linux reported no issue.

- The new script tests fail on the previous scripts and pass on the fixed ones.
- Bug 1: with the real binary and a loop of admin commands on the lab VM, the old controller exited after 82 rounds and held no `-shm` lock; the fixed one ran 2681 rounds, kept both locks and stopped cleanly. `TestSidecarCheckKeepsSQLiteLocks` fails on the old code.
- Bug 2: `TestAB21_RunRoutesHTTPDiagnosticsThroughEvents` failed in 3 of about 190 controller stops before the fix and in none of 300 after it. `TestTransactionEndedByCancellationIsNotAStorageFailure` fails on the old code.
- The first full gate on this round failed (S2 timeout, bug 1); the results above are from the rerun.

## Open items

- PG-42: one failed maintenance pass stops the controller.
- The tunnel hostname is passed to local helper processes as an argument (`test/lab/tunnel/run-p1-14.sh`, `experiment.py`), so other local users could read it while the run is active. It is not logged.
- `zhlab_unrelated`, an nftables table in S4, uses an underscore because `lab_scoped_table` requires that prefix for tables. It exists only inside the S4 namespace.
- The overlay interruption test covers three of the four checkpoints; `during-overlay` is not covered.
- `TestServe_RequiresPepperAndTLS` allows 2 s for controller startup. It failed once on a loaded Windows host and passed five times alone.

## Limits

- U537 to U539 (S4 to S6) only listed gaps. The follow-up agents failed on provider outages; U546 left the S4 tests, and Claude Code wrote the fixes and the S5 and S6 tests.
- S7 stays covered in process only (ADR-115), and the live `abandoning` status is not observed.
- The tunnel exit run (ADR-147) is still outstanding. This does not establish Phase 1 exit.
