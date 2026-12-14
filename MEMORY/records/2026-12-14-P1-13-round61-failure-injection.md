# P1-13: Round 61, failure injection

**Status:** Merged. Local Windows gate and lab VM gate passed on the final code commit.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-14 |
| Task | P1-13 |
| Author / reviewer | External agents (opencode) with Claude Code coordinating / not reviewed by the product owner |
| Outcome | Implementation completed |
| Commit | `ddbd382` |

## Changes

Twelve units injected failures at existing seams and fixed what they reproduced, test-first.

- Cancellation between steps: an ended context no longer occupies a challenge ledger slot, bootstrap skips `Run`, the installer records a saved revision floor before returning, a late ping reply is not reported as success.
- Short writes that return no error: CLI and admin output, serve help and relay version, the HTTP problem body, the proxy CONNECT request, local socket frames, the tunnel probe signal.
- Storage: SQLite pragma read errors keep their category and do not trigger a WAL switch; a stalled TLS file close no longer delays the ADR-141 timeout; netmap dispatch stops after a storage failure.
- Test fixtures that gitleaks reported are now built from split literals.

## Verification

- Windows: `gofmt`, `go vet` (host and `GOOS=linux`), `go test ./...`, golangci-lint, gitleaks (no leaks): passed.
- Lab VM, Go 1.27.5, commit `ddbd382`: race tests, root `test/abuse` and `internal/agent` tests, overlay lab: passed. `make check` passed on a rerun; two earlier attempts failed because the office DNS resolver did not resolve `vuln.go.dev`.

## Limits

- Several short-write cases use fake writers that break the `io.Writer` contract; no real socket failure was observed.
- The challenge fix covers a context that has already ended at the check, not cancellation during issuance.
- This does not establish Phase 1 exit.
