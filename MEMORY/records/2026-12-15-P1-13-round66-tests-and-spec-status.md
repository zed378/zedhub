# P1-13: Round 66, test additions and specification status

**Status:** Passed on the lab VM and on Windows. Phase 1 exit is not established.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-15 |
| Task | P1-13, with P1-16 (keepalive catalog), P1-01/P1-03 (audit and persistence tests) and P1-09/P1-10 (crash ordering) |
| Author / reviewer | External agents (opencode) and Claude Code / not reviewed by the product owner |
| Outcome | One test timeout explained and fixed, five new test files, keepalive counters registered in the metrics registry, specification and backlog status brought up to date |
| Commit | Tested tree on top of `8a52a16`; see the round 66 commit |

Round 66 took only work that does not depend on the open owner items (the tunnel hostname, PG-41, PG-42, PG-43, PG-45). None of them is decided here.

## The `TestAB01_AdminDuringServeCheckpoints` timeout

The test failed with its 85 s child timeout when the whole `test/abuse` package ran under heavy parallel load on Windows.

- Alone on an idle laptop the test takes about 5 s. With 32 busy shells on 16 logical CPUs it failed at about 91 s once and passed at 50 s and 15 s.
- Timers on each stage showed the time spread over opening the database, setting up WAL and running migrations, also with passive checkpoints and also in steps that take no lock. A control program doing 1 ms of plain arithmetic took up to 5.8 s under the same load. No deadlock or lock wait was found; the fixed limit for the whole run measured host overload.
- Fix: each admin command now has its own 2 minute limit (`adminCommandHangLimit`) instead of one 90 s limit for the run. The four child processes get the time left to the test less 30 s, instead of a fixed 85 s. The 40 rounds, two commands per round, four children and every assertion are unchanged. A hung command still fails the test; a slow run that keeps progressing now ends only at the `go test` timeout. The total time allowed is larger than before.
- A first version of the fix gave the children a fixed 9 minutes. Under 32 busy shells, with other test processes on the laptop, three runs took 511 s (pass), 574 s (failed at the 9 minute child limit, no command hung) and 395 s (pass). That fixed limit was then replaced by the remaining test time. With that change the test passed under the same load in 805 s, and in 9 s without load.

## New tests and code

| Unit | Files | What it covers |
|---|---|---|
| U561 | `internal/controller/transport/keepalive_catalog.go` and its test | `RegisterKeepaliveMetrics` registers the two catalog counters, `zedhub_control_keepalive_sent_total` without labels and `zedhub_control_keepalive_skipped_total` with `reason="queue_full"`, and returns an update function that adds only the increase since the last snapshot, so a snapshot read twice is not counted twice. `TestAB21_KeepaliveCatalogLabels` checks names and labels; `TestAB05_KeepaliveCatalogBoundedConcurrentUpdates` checks concurrent updates. No `component` label is added. No exporter calls it yet (PG-27). |
| U566 | `internal/agent/state/crash_order_linux_test.go`, `test/abuse/ab_crash_order_test.go` | `TestAB10_StateReplacementCrashOrder` (Linux) ends a child process before the rename and before the directory sync of a record replacement; afterwards the old or the new record is read, never a mix. `TestAB10_AB13_InstallationCrashOrder` stops an installation in process after the pending save, after the device change and after the committed save, then restarts the installer on the same store and checks the gate and revision floor. |
| U567 | `test/abuse/ab01_restart_persistence_test.go` | `TestAB01_DistinctEnrollmentRefusedAfterReopen`, `TestAB01_ReusableExpirySurvivesReopen`, `TestAB03_RemovedAddressesAndPolicyRevisionSurviveReopen`: consumed and expired keys stay refused, and removed addresses and the policy revision survive closing and reopening the database. |
| U568 | `internal/controller/store/sqlite/audit_fault_matrix_test.go` | `TestSQLite_AuditFaultMatrixAfterReopen`: 13 audited writers, each with an injected audit failure, roll back completely, checked again after reopening (36 combinations). |

U568 also lists four store writers without an audit event: `NextHistoryEpoch`, `PruneOutbox`, `PruneExpiredRetryBindings` and `PruneRemovedNodes`. They are housekeeping, not admin actions (ADR-114, ADR-061, ADR-141, ADR-142), so hard rule 8 does not apply to them. Recorded for review.

## Documents

- U562 and U563 rewrote the status, current state and open decision text of twelve Phase 1 specifications (P1-01 to P1-04, P1-06 to P1-12, P1-15). The old text still said "planned, not executed", "no process bootstrap" or "`agent.lock` not wired" for work that has since landed and passed on `9d8a211`. The cards keep their status; no card is promoted.
- U564 updated `MEMORY/records/P1-exit-checklist.md`: it now cites round 64 on `9d8a211` and adds a parser and fuzz inventory (104 `Fuzz*` functions). It names two inputs without a matching fuzz target: the `up` and `down` operation results in `internal/cli/output.go`, and the controller's handling of TLS certificate, key and client CA bytes in `internal/controller/admin/admin.go`. These are coverage observations, not defects.
- U565 added a dated evidence sentence to 17 backlog rows (PG-01, PG-04, PG-08, PG-09, PG-12, PG-14, PG-35 to PG-39, SG-02, SG-03, SG-06, SG-10, SG-13, SG-16). No row changes status.
- Claude Code checked every test and fuzz name cited in the changed documents against the Go declarations and every cited commit against the repository, and corrected one function name that does not exist (`CloseGateOnUnsupportedVersion` in the P1-09 specification).

## Verification

- Lab VM, Go 1.27.5, final tree: `make check` passed, including buf breaking against `proto/` of `8a52a16`. `go test -race -count=1 ./...` passed (54 packages). Root `go test` of `test/abuse` and `internal/agent` passed, including the Linux `TestAB10_StateReplacementCrashOrder`.
- Overlay run `202612150039202905418`: controller serve, S1 to S6, S8, the abandonment lifecycle and the P1-15 scenario passed. S6 lost no probe (`reconnecting_lost=0`, `max_consecutive_lost=0`). S7 and `abandon_pending_status` stay pending.
- Host after the run: routes, links and network namespaces were unchanged and no `zhlab` table or namespace remained. The nftables check hashed the ruleset with counters; that hash differed, and it also differs between two reads seconds apart with no lab running, because the Docker rules on this shared host count packets. A hash without counters (`nft -s`) was not taken before the run, so an unchanged ruleset is not shown by this run.
- `make check` first failed on the VM because `/usr/bin/gofmt` there is Go 1.26 and formats `internal/agent/hostlinux/host.go` differently. With the pinned Go 1.27.5 first in `PATH` it passed; Go 1.27.5 reports no formatting change.
- Windows, Go 1.27.5: `go test -count=1 ./...` passed (52 packages with tests), golangci-lint for Windows and for Linux reported no issue, gitleaks found no leak, `git diff --check` was clean, and nothing under `docs/PLAN` or `docs/SECURITY` changed.

## Open items

- A second flake was seen once under heavy Windows load: `TestAB10_ControlTransport_NoTLS12OrPlaintextFallback/wronghost` reported "connection failed without a TLS rejection". It was not reproduced; a reset hiding the TLS alert is possible, not shown.
- The whole `test/abuse` package needs more than 5 minutes under heavy load on Windows; give it `-timeout 15m` there.
- The two inputs without a fuzz target (above).
- Unchanged: PG-41, PG-42, PG-43, PG-45 and the tunnel hostname wait for the owner; S7 is covered in process only (ADR-115); the live `abandoning` status is not observed (ADR-143); the operator tunnel run (ADR-147) is outstanding.

## Limits

Steps used by the agents (limit 20): U561 9, U562 17, U563 20, U564 17, U565 4 then 15 on a rerun (the first run stopped to ask a question), U566 13, U567 14, U568 12. This record does not establish Phase 1 exit.
