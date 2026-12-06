# Rounds 34 and 35 record: ADR-106 close-only wiring, abandon through the daemon, overlay lab S4

**Date:** 2026-12-07.

## What changed

- U199: on a refused nftables version the installer now makes exactly one close-only `nft -f -` flush of `gate_open` once protected ownership of the table is established (ADR-106). No ownership, no flush. The lab step S4(e1) found that nothing called `CloseGateOnVersionRefusal` before this.
- U201: `up --abandon-pending` (ADR-117) is delegated through the bootstrap preparer decorator and `daemon.Supervisor`, so it reaches a real `zedhubd`. Test through the local socket (`ab_abandon_daemon_test.go`).
- Coordinator: `Managed.Down` now prefers an already finished operation over an expired deadline (a completed teardown was reported as a shutdown failure when the runtime timeout was zero); the enrollment deadline test accepts a gRPC `DeadlineExceeded` status (flake); fakes in the new tests were completed.
- A56: `serve.Config`/`serve.Run`, `EventLogger.HistoryEpoch` and `Shutdown`, early rejection logging in `cmd/zedhub-controller`. **Not wired into the live `serve` path**: `internal/controller/admin/admin.go` still runs its own `runServe`. Treat the controller event log as library code until that is wired.
- A55: documentation reconciliation (docs listed in the report) and the P1 card statuses.
- Lab scripts: `labinject -mode=init-db` (the product refuses admin commands on an uninitialized database, so the S4(e) sub-scenarios must create it), S4(e) daemon liveness registration, one-shot barrier fault.

## Evidence (lab VM, local only, no CI per ADR-025)

make check 0; make test 1807 pass, 47 skip, 0 fail (race); build-all 0; sudo test-abuse 0; test-lab 42; nft packets 31, matrix 61; wg packets 3; root agent suite 1 flaky failure in the control package, fixed and rerun 10 times with `-race` as root. Overlay lab: S1 to S3 and S4(a) to S4(d) pass (including S4(c) peer removal), S4(e1) passes after U199. No zhlab objects left, root namespace state hash unchanged.

## Not established

- S4(e2) fails: after an injected nft Step 2 failure the daemon logs a `canceled` apply failure, then `filter_unavailable`, exits with shutdown incomplete, and the WireGuard interface stays UP. ADR-055 requires the link down. U200 added an in-process test (`ab_barrier_failure_isolation_test.go`) but found no production fix; the origin of the cancellation (also seen in S4(c) before round 33) is still unknown. S4(e3), S5, S6 and S8 have not run. S7 is in process only (ADR-115).
- Intermittent admin `database is not initialized`: the S4(e) case was a script problem (fresh database); the earlier intermittent case during `serve` is not reproduced.
- Real Cloudflare Tunnel test (P1-14), origin mTLS (ADR-084) and SG-17 remain open.
