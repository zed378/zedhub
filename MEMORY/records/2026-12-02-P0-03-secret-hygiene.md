# P0-03 — Secret hygiene and safe diagnostic harness

**Status:** REVIEW — local harness fixes verified on 2026-12-02; repository scanning and acceptance remain incomplete.

## Record metadata

| Field | Value |
|---|---|
| Date / task | 2026-12-02 / P0-03 |
| Author / reviewer | Round R2 unit U02; independent review pending |
| Outcome | Focused tests and gosec pass; 17 isolated scanner canaries detected without exposing their values; repository scan fails; full Go suite passes on final rerun after an earlier release-package failure |
| Specification | Not required by the card: test tooling only; runtime secret handling requires P1 specifications |
| ADRs | ADR-025: local evidence, no CI claim; no decisions changed |

## Purpose

Keep sensitive material out of diagnostics, fixtures, repository artifacts, and test reports. This record replaces stale scanner-availability statements with observations from the installed `.tools/bin/gitleaks.exe` and distinguishes AB-21 harness evidence from future runtime coverage.

## Scope and boundaries

Owned implementation paths are `.gitleaks.toml`, `internal/diag/**`, and `test/fixtures/**`. The fixture README and safe identifier JSON were inspected and left unchanged. P1 enrollment, authentication, telemetry, debug handling, panic handling, and lifecycle paths are not implemented or validated by these tests. No real credentials or user data were used.

## Specification and task references

- [P0-03 card](../../TASKS/PHASE-0-FOUNDATION.md#p0-03--secret-hygiene-and-safe-diagnostic-harness).
- [AB-21](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md#ab-21--secrets-in-telemetry).
- [Errors, logging, and context](../../docs/ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md).
- [Security baseline](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md).
- [Key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md).

The R2 brief limited this review to the card and AB-21 rather than rereading all security references. No architecture, credential format, or open gap was decided.

## Before and after

Round-1 code and tests were retained. Baseline diagnostic tests passed and baseline gosec returned zero. Isolated gitleaks cases initially missed `session_cookie` and bearer credentials. Regression tests then reproduced diagnostic redaction failures for `session_cookie` and `totp_secret` before the implementation changed.

The diagnostic assignment recognizer now includes session-cookie, TOTP-secret, and API-token field names. The existing assignment test also checks scanner rejection for each field. Test failures no longer interpolate captured output or potentially sensitive scanner errors. The gitleaks configuration adds session/password/TOTP and bearer rules and broadens keyword prefilters so supported hyphenated and unseparated key names reach their existing regexes. Default gitleaks rules remain enabled; no finding paths were allowlisted or ignored.

## Decisions and rationale

Changes address observed recognizer omissions without selecting production credential syntax. The string filter remains a defense-in-depth helper: callers must avoid serializing secrets. Scanner canaries were generated only in temporary directories outside the repository, using unmistakably synthetic values and deterministic non-operational key-shaped bytes. No generated private key, usable credential, or canary file was added to repository fixtures.

## Security and privacy

AB-21 harness coverage includes recognizable credential redaction, count-only scan errors, rejection of synthetic violations labelled as logs/errors/metrics/test reports, and safe synthetic identifier acceptance. Added assignment cases exercise session-cookie, TOTP-secret, and API-token omission. A final API-token regression first failed with `credential assignment was not detected`, then passed after the recognizer fix. Failure messages omit captured values even when an assertion fails.

The gitleaks negative controls covered PEM-shaped private-key text; WireGuard/node/machine/disco key assignments; pre-auth and API credentials; passwords; session cookies; TOTP secrets; bearer credentials; and six supported key-name spelling variants. Every one of 17 cases returned the expected finding exit code 1 and its captured output excluded the supplied value. The unchanged safe JSON fixture returned exit 0. This proves only those cases, not universal secret detection.

## Validation and evidence

Observed on Windows / PowerShell, 2026-12-02. Evidence is also summarized in `.codex-runs/R2/U02.md`.

| Check | Observed result |
|---|---|
| `.tools/bin/gitleaks.exe dir . --config .gitleaks.toml --redact --no-banner` | Exit 1, `WRN leaks found: 7` on initial scan. Later report-enabled scan after changes: exit 1, `WRN leaks found: 13`. Counts vary as concurrent agent transcripts grow. Neither is a clean repository scan. |
| `go test -count=1 ./internal/diag/...` baseline | Exit 0; package `ok`, 1.071s. |
| Same command with regression tests, before fix | Exit 1; `TestRedactKeyAssignments/session_cookie` and `/totp_secret` failed with `redacted diagnostic contains synthetic credential value`. |
| Same command after fix | Exit 0; package `ok`, 2.104s. |
| `.tools/bin/gosec.exe -quiet ./internal/diag/...` | Exit 0 before and after changes; no findings printed. |
| Isolated gitleaks canaries | All 17 exit 1, `output_redacted=True`; `canary_failures=0`. Safe fixture exit 0, `INF no leaks found`. |
| `gofmt -w internal/diag/redact.go internal/diag/redact_test.go` | Completed; formatting preserved. |
| `go test -count=1 ./...` | Exit 1; `TestEd25519VerifierRejectsOversizedArtifact` failed in `internal/release`: `oversized artifact error = invalid artifact signature, want artifact exceeds size limit`. Other packages printed as passing or having no test files. Shared-tree concurrent edits may affect this result; it remains a failed observed run. |
| `git diff --check -- .gitleaks.toml internal/diag test/fixtures` | Exit 0, no output; this does not validate untracked file diffs. |
| Make / race / NAT lab / runtime AB-21 | Not run by U02. GNU make is absent, and the Linux NAT lab cannot run on this host. No CI exists or is claimed. |

Two preliminary PowerShell harness attempts failed due to native stderr handling and an unavailable temporary-path marker across calls. Their results were discarded; the successful canary run created and scanned all of its temporary cases within one command.

Final verification after the API-token regression fix: `go test -count=1 ./internal/diag/...` exited 0 (`ok github.com/zerohub/zerohub/internal/diag 0.991s`); `.tools/bin/gosec.exe -quiet ./internal/diag/...` exited 0 with no diagnostics; `go test -count=1 ./...` exited 0, including `internal/diag 1.588s` and `internal/release 2.547s`. The earlier failed full-suite observation above is retained as history rather than erased. All test failure messages now omit captured errors and output values.
## Compatibility and operations

No public API, protocol, persistence model, key custody, or production policy changed. Existing redaction callers retain the same function signatures. Existing credential pattern restrictions remain; a passing negative control does not prove detection of arbitrary encodings or all secret formats. Temporary raw canaries were never copied into repository artifacts.

## Open questions and follow-up

No owner gap was decided. The final repository finding locations were `.codex-runs/R1/U01.log`, `.codex-runs/R1/U02.log`, `.codex-runs/R2/U02.log`, and `docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md:30`. Only rule IDs and locations were printed. The security-document line contains descriptive detection-table text rather than an assigned credential; any example change or narrowly scoped false-positive disposition belongs to the coordinator because the document is not owned by U02. Agent transcripts contain code and command text matching scanner patterns and need controlled coordinator review. No broad scanner exclusion was added.

P1-02 and P1-13 retain actual runtime AB-21 obligations. The earlier release-package failure was reported for U04; a later full-suite run passed without U02 modifying release files. P0-02 remains the card dependency and its acceptance belongs to its owner.

## Completion and limitations

Propose keeping P0-03 in REVIEW: focused harness fixes and isolated scanner behavior are verified, but repository-wide scanning remains nonzero. The first full Go test run failed outside U02; the final run passed. Independent review and coordinator integration remain outstanding. This record does not assert task completion, phase exit, runtime safety, race-test coverage, or CI results.

## Filing checklist

- [x] Updated the owned change record with fresh evidence and limitations.
- [x] Wrote the required R2 U02 report.
- [x] Preserved existing round-1 work and touched no other unit's implementation paths.
- [ ] Coordinator: integrate the record into `MEMORY/MEMORY-INDEX.md` and `MEMORY/CHANGELOG.md` and retain the card/progress REVIEW status with these findings.
- [ ] Coordinator: disposition repository scanner findings and re-run affected acceptance checks after concurrent edits settle.
