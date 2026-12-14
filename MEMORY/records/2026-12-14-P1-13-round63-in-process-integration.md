# P1-13: Round 63, in-process integration

**Status:** Local Windows gate and lab VM gate passed. The race gate passed after a test-only fix.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-14 |
| Task | P1-13 |
| Author / reviewer | External agents (opencode) with Claude Code coordinating / not reviewed by the product owner |
| Outcome | Tests added; no product code changed |
| Commits | `cb65e21`, `e977e62` |

## Changes

Twelve units (U522 to U533) looked for end-to-end flows that no test covered. Eleven added or extended a test; U532 found none missing in its packages. No unit found a product defect.

- Enrollment: a machine can enroll again after its tombstone is pruned at 90 days, and its old addresses stay reserved (ADR-142). An admin rename keeps the enrolled keys and addresses.
- Policy: removing one of two reciprocal grants keeps the peer and only the remaining direction. Removing the outbound grant cancels running probes. A revocation reaches a connected agent as a delta and a disconnected one through its next snapshot.
- Netmap: an endpoint withdrawal clears live echo state. Two real keepalive intervals change neither sequence, revision nor lease before a delta (ADR-139).
- Protocol: the negotiated version is the same in the session, the subscription and the first snapshot.
- Shutdown: a subscribed agent moves to backoff when the controller stops. A supervisor shutdown that uses part of both ADR-145 budgets ends contained.
- Test helper: `candidateToAdmissionView` in `test/abuse/ab_runtime_test.go` now clears lease timestamps on a delta, as the daemon does.

## Verification

- Windows: `gofmt`, `go vet` and golangci-lint (host and `GOOS=linux`), `go test ./...`, gitleaks: passed. One `test/abuse` run failed when `TestAB01_AdminDuringServeCheckpoints` hit its 85 s child timeout. The test passed three times alone in 4 to 6 s and in the next full package run; the cause was not established.
- Lab VM, Go 1.27.5, commit `cb65e21`: `make check`, root `test/abuse` and `internal/agent` tests, and the overlay lab passed. The race run failed on a fake in the new shutdown test. Commit `e977e62` fixes that fake; the full race run on it passed.
- Host routes, links and nftables rules were unchanged after the lab run, counters excluded.

## Open items

- The controller answers a client half-close during the handshake with status `Unknown` and message `EOF`. `docs/PROTOCOL/00-CONTROL-PROTOCOL.md` does not name a status. The test records the current behavior. Needs an owner decision.
- `zedhub down` has a 10 s default client timeout, shorter than the 20 s ADR-145 total. Needs an owner decision.
- `docs/API/01-MANAGEMENT-API.md` lists only bootstrap and networks as host CLI commands; node, preauth-key and grant exist too. Planned for round 65.

## Limits

- WireGuard and nftables are fakes in these tests, so they give no kernel packet evidence.
- U532 used 33 steps, over the limit of 20. The runner now stops an agent at step 21.
- This does not establish Phase 1 exit.
