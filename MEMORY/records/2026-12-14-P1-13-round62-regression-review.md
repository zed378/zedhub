# P1-13: Round 62, regression review of rounds 42 to 61

**Status:** Committed on `codex/r62`. Local Windows gate and lab VM gate passed on the code commit.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-14 |
| Task | P1-13 |
| Author / reviewer | External agents (opencode) with Claude Code coordinating / not reviewed by the product owner |
| Outcome | Implementation completed |
| Commit | `2cb638f` |

## Changes

Twelve units (U510 to U521) reviewed every change since round 41 in their packages and fixed what they reproduced, test-first.

- Shutdown (ADR-145): teardown gets its own `ShutdownTimeout` after a successful control join, and `Managed.Down` and the supervisor wait for both budgets. Before this, both callers stopped after one budget. `docs/ARCHITECTURE/03-AGENT.md` now describes the two budgets.
- CLI: truncated stdout or stderr returns exit code 1.
- Controller: a failed prune reports only committed rows, and the ULA collection limit has its own admin diagnostic.
- Diagnostics: redacted text that grows past the size limit is replaced by the redaction marker.
- Stream probe: a first snapshot that arrives after the startup timeout fails the probe.
- Tests: the refused UAPI connection must be closed, a missing Hello fails at the deadline, status after a detach is covered.

## Verification

- Windows: `gofmt`, `go vet` (host and `GOOS=linux`), `go test ./...`, golangci-lint, gitleaks (no leaks): passed. After the full test run, one dead assignment in `runtime.go` was removed for lint; the agent, command and abuse tests were rerun.
- Lab VM, Go 1.27.5, commit `2cb638f`: `make check`, race tests, root `test/abuse` and `internal/agent` tests, overlay lab: passed.

## Open items

- `deploy/systemd/zedhubd.service` sets `TimeoutStopSec=10s` (pinned by `test/abuse/ab_deploy_unit_test.go`). ADR-145 allows up to twice `ShutdownTimeout`, 20 s at the initial value, so systemd can kill the agent during containment. Needs an owner decision.
- `zedhub down` has a 10 s default client timeout, so the client can give up before a slow teardown ends.
- `docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md`, `docs/TESTING/01-NAT-LAB.md`, the P1-10 to P1-13 and metrics specifications, and `TASKS/BACKLOG.md` still describe one 10 s budget.
- U511: the client half-close case in `internal/controller/transport/stream_join_close_test.go:173` does not check the final status.
- U517: the synthetic nftables fixtures in `internal/agent/filter/testdata` have not been compared with fresh kernel captures.

## Limits

- The shutdown tests use virtual time and fakes; no slow control join was produced on the VM.
- This does not establish Phase 1 exit.
