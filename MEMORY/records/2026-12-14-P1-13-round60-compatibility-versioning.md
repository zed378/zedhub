# P1-13: Round 60, compatibility and versioning hardening

**Status:** Merged. Local Windows gate and lab VM gate passed on the final commit.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-14 |
| Task | P1-13 |
| Author / reviewer | External agents (agy, opencode) with Claude Code coordinating / not reviewed by the product owner |
| Outcome | Implementation completed |
| Commits | `7e065f0` (9 units), `9b31e29` (6 units) |

## Changes

Fifteen units audited the code for hard rule 16 and fixed defects test-first.

- Store: migration 6 and goose state checks, and `UpdateNetwork` fails closed on address reservations and `require_approval`.
- Controller: nil and lifecycle checks after challenge verification, netmap session-version binding, unknown-field rejection in the netmap digest, `Allow` header on 405, relay version injection.
- Protocol and support packages: wire bounds, version validation, decoder cleanup, redaction and metrics nil safety.
- Agent: `history_epoch` zero and regression rejection, stored identity validation, stream version binding, exact nftables readback version (ADR-100), `UNIMPLEMENTED` for netcheck, unsupported install record versions reported before length limits (ADR-089), `controllerURL` omitted when empty (ADR-113), lone UTF-16 surrogates rejected in controller IDs.
- Release and tooling: checksum file names with spaces and the binary marker, the `buf breaking` self-test requires the `FIELD_SAME_TYPE` diagnostic, the build checker verifies ELF target and type.

## Verification

- Windows: `gofmt`, `go vet` (host and `GOOS=linux`), `go test ./...`, golangci-lint: passed.
- Lab VM, Go 1.27.5, commit `9b31e29`: `make check`, race tests, root `test/abuse` and `internal/agent` tests, overlay lab, `scripts/negative-checks.sh` (9 of 9): passed. The first `make check` attempt failed because `vuln.go.dev` did not resolve.

## Limits

- Keepalive compatibility with an older controller or agent binary is not verified; the matrix uses current generated types.
- Static PIE input to the build checker was not exercised.
- gitleaks still reports two test fixtures already on `main` (`internal/cli/exit_contract_test.go`, `internal/diag/scan_context_test.go`).
- This does not establish Phase 1 exit.
