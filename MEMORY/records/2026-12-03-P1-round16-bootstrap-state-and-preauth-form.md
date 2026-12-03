# P1: bootstrap state storage and pre-auth key wire form

**Status:** Implemented foundations; no CLI, enrollment or protocol runtime. Not a CI result (ADR-025).

| Field | Value |
|---|---|
| Record date | 2026-12-03 |
| Task | P1-01, P1-03 (storage only), P1-05 (key form only) |
| Author / reviewer | agy unit A21, Codex units U73 to U75; fix, checks and VM runs by Claude Code |
| Related ADRs | ADR-071 to ADR-074 |

## Delivered

- Migration 2 adds the single-row `installation` table. `BootstrapInstallation` writes it with a `system.bootstrap` audit event in one immediate transaction and returns a distinct error on repeat. The WAL initialization retry cites ADR-074 and stops on context cancellation.
- `internal/preauthkey`: generation and strict parsing of the ADR-072 form, with redacted formatting and logging, and a parser fuzz target.
- Review finding fixed: the first version of `Key` held the secret bytes inline, so `fmt` printed them when a `Key` sat in an unexported field (AB-21). The bytes are now behind two pointer levels, with a test that failed before the change. The zero `Key` yields an empty wire value.
- ADR-071 to ADR-074 applied to the documents and specifications.

## Verification (lab VM, Go 1.27.4, working tree on top of the ADR-074 commit)

| Command | Result |
|---|---|
| `make check` | exit 0 |
| `make test` (race) | exit 0 (222 `--- PASS`, 2 skips as non-root) |
| `make build-all` | exit 0 |
| `sudo make test-abuse` | exit 0; AB-01, AB-15, AB-20, AB-21, AB-23 mapped tests PASS |
| `FuzzParse` (`internal/preauthkey`), 60 s | exit 0 |
| `sudo make test-lab` | exit 0, 42 `=passed` lines; root nftables rules and links unchanged; no `zhlab-` namespace left |

Windows host: gofmt, vet, test, golangci-lint, staticcheck, gosec, govulncheck and gitleaks clean; the Linux build also passes vet, golangci-lint and gosec.

## Not covered

- P1-03 CLI and OS privilege check (PG-01), network lifecycle rules (PG-16), pepper operations (SG-05).
- P1-05 issuance, verifier wiring and the ENROLL path.
