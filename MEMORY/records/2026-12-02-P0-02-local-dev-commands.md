# 02 — P0-02 Repeatable local developer commands

**Status:** Verification incomplete — command files are present, but P0-02 acceptance and Makefile execution are not demonstrated.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-02 |
| Task | P0-02 |
| Title | Repeatable local developer commands |
| Author / reviewer | Codex, Wave 2 Agent 5 (record and inspection); implementation authorship and independent reviewer not verified. |
| Outcome | Partial tooling files observed; shell and PowerShell syntax checks and non-race Go tests passed. GNU make acceptance and P0-02 completion remain unverified. |
| Specification status | Specified; implementation and verification outcome recorded separately below. |
| Related ADRs | Not applicable — this record documents local tooling and makes no product or architectural decision or deviation. |

## Purpose

P0-02 specifies shared local and CI entry points for setup, checks, tests, the privileged lab, abuse tests, and cross-platform builds. The current worktree contains a Makefile and supporting scripts, but this environment cannot run GNU make or confirm the pinned development tools. This record captures the files and the checks actually available without treating an unexercised target as complete.

## Scope and boundaries

The following files were present as untracked additions in the shared worktree when inspected. Their individual implementation authorship cannot be established from repository history.

| File | Observed role |
|---|---|
| [`Makefile`](../../Makefile) | Declares `setup`, `check`, `test`, `test-lab`, `test-abuse`, and `build-all`; selects Bash and defaults to `check`. |
| [`scripts/setup.sh`](../../scripts/setup.sh) | Verifies Go and pinned local tools, or installs the named Go modules in explicit `--install` mode. |
| [`scripts/check.sh`](../../scripts/check.sh) | Verifies setup, checks Go formatting, runs lint, vet, staticcheck, gosec, govulncheck, then invokes the P0-04 contract check. |
| [`scripts/check.ps1`](../../scripts/check.ps1) | PowerShell wrapper that forwards checks through Bash. |
| [`scripts/test-abuse.sh`](../../scripts/test-abuse.sh) | Requires executed and passing `TestABnn` coverage and fails on absent, empty, or skipped coverage. |
| [`scripts/build-all.sh`](../../scripts/build-all.sh) | Builds the listed Linux targets and requires owner-approved Windows/macOS architecture lists. |

The adjacent [`go.mod`](../../go.mod) declares `go 1.26.5`; it is an input created with the P0-01 module skeleton, not attributed here to P0-02. [`scripts/proto-check.sh`](../../scripts/proto-check.sh) and [`scripts/proto-check.ps1`](../../scripts/proto-check.ps1) are P0-04 contract tooling called by `check.sh`. The lab has [`test/lab/README.md`](../../test/lab/README.md), but the Makefile-required `test/lab/run.sh` is absent. The `test/abuse` directory is also absent. No VPN behavior, CI configuration, NAT lab, or AB-nn feature coverage is claimed.

## Specification and task references

- [P0-02 task card](../../TASKS/PHASE-0-FOUNDATION.md#p0-02--repeatable-local-developer-commands) — status remains TODO; its Definition of Done requires all six entry points to have documented behavior and propagate failures.
- [Local development](../../docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md) — planned command contract, pinned prerequisites, and dedicated Linux lab requirements.
- [Go standards](../../docs/ENGINEERING/00-GO-STANDARDS.md) — Go toolchain and static-check expectations.
- [Git and review conventions](../../docs/ENGINEERING/03-GIT-AND-REVIEW-CONVENTIONS.md) and [task conventions](../../TASKS/00-TASK-CONVENTIONS.md) — evidence and completion requirements.

No approved deviation or ADR change was found or made.

## Before and after

Before this worktree, the local-development document described the Makefile commands as planned and said no working Makefile existed. The worktree now contains the Makefile and scripts listed above. Static inspection shows the six entry-point names and their intended backing commands, but GNU make was unavailable, so the Makefile itself and its target failure propagation were not executed. The task card remains TODO; no P0-02 or phase completion is inferred.

## Decisions and rationale

The Makefile requires Bash, including on Windows through Git Bash or WSL. `go.mod` provides a patch-level Go version (`1.26.5`), which `setup.sh` treats as the expected version when no `toolchain` directive exists. The setup script declares exact module versions for golangci-lint `v2.6.2`, staticcheck `v0.6.1`, gosec `v2.22.10`, govulncheck `v1.1.4`, and Buf `v1.47.2`; those tools were not verified in the repository's ignored `.tools/bin` directory in this environment. The explicit install path uses `go install` with those versions; it was not run.

The build script leaves Windows and macOS architecture lists to owner-approved inputs. Q-09 and PG-30 remain open, so no target matrix was invented. No proposed ADR was treated as accepted and no unresolved question was silently resolved.

## Security and privacy

This is tooling work only: it adds no keys, identity, authorization, policy, protocol parser, routing, updater, or runtime packet behavior. No AB-nn feature tests apply directly. The abuse harness was invoked and failed closed with an incomplete-coverage result because `test/abuse` is absent; therefore no AB-nn case is reported as passed. No secrets or user data were used in the recorded evidence.

## Validation and evidence

| Check | Method / environment | Actual result | Non-sensitive evidence reference |
|---|---|---|---|
| Static document and file review | Read the task card, cited engineering documents, Makefile, and listed scripts in the Windows worktree | Reviewed; all six target names are present. This does not verify GNU make parsing or target execution. | `TASKS/PHASE-0-FOUNDATION.md`, `docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md`, `Makefile` |
| Bash syntax | `bash -n scripts/setup.sh scripts/check.sh scripts/build-all.sh scripts/test-abuse.sh scripts/proto-check.sh` under WSL Bash 5.2.21 | Passed for all five shell scripts. | Local command result; no output on success. |
| PowerShell syntax | PowerShell AST parser on `scripts/check.ps1` and `scripts/proto-check.ps1` | Passed for both wrappers; runtime forwarding was not tested. | Local parser result. |
| Go tests, without race detector | `go test -count=1 ./...` with Go `1.26.5` on Windows/amd64 | Passed for packages with tests; other listed packages reported no test files. This does not satisfy the Makefile's race-detector requirement. | Local command output; no generated repository files. |
| Go tests, with race detector | `go test -race -count=1 ./...` on Windows/amd64 | Could not run: Go reported `-race requires cgo; enable cgo by setting CGO_ENABLED=1`; `CGO_ENABLED` is `0` in this environment. | Local command result. |
| Setup verification | `bash scripts/setup.sh --verify` under WSL Bash | Failed at prerequisite detection: Bash could not find Go. Native Windows PowerShell can find Go `1.26.5`, but the WSL Bash environment cannot. The pinned tool checks were not reached. | Local command result. |
| Abuse harness | `bash scripts/test-abuse.sh` under WSL Bash | Failed as intended with `Incomplete: test/abuse is missing; no AB-nn coverage has passed.` | Local command result. |
| GNU make availability | `make --version` in PowerShell and lookup for `make`, `gmake`, and `mingw32-make` in WSL | GNU make and the checked alternatives were unavailable; no Makefile target or Makefile parser check could be run. | Local command results. |
| Test lab harness | File check for `test/lab/run.sh` | Not runnable: required script is absent; only the lab plan README exists. | `test/lab/README.md`; Makefile `test-lab` target. |
| Measurements | Not applicable | No performance or capacity measurements were made. | Not applicable — no runtime behavior was measured. |

## Compatibility and operations

No runtime or data compatibility changes apply. The command surface requires GNU make and Bash. The privileged `test-lab` target additionally requires a dedicated Linux host, root, `ip`, `nft`, and `test/lab/run.sh`; the runner is absent. `test-abuse` correctly reports absent coverage as incomplete. `build-all` writes binaries under `dist/` by default and cannot be accepted until Q-09's Windows/macOS architecture choices are supplied. Rollback is not applicable because no runtime deployment or persistent data changed.

## Open questions and follow-up

- Q-09 and PG-30 remain OPEN for the Windows and macOS architecture matrix; the build target must not imply those choices are settled.
- Q-12 remains OPEN for repository hosting and CI platform. It does not prevent documenting local commands, but CI parity is not evidenced here.
- Before P0-02 can be accepted, run the Makefile targets on a supported host with GNU make, the pinned Go toolchain, and the pinned tools installed; verify failure propagation. Later P0-06/P0-07 work must provide the lab runner, and AB suites must report their actual coverage.

## Completion and limitations

This record documents the observed Makefile, supporting scripts, syntax checks, one passing non-race Go test run, and the blocked/incomplete harness outcomes. P0-02 remains incomplete: GNU make did not parse or run the Makefile; setup could not reach tool-pin verification in WSL; the race-enabled suite could not run; abuse coverage and the lab runner are absent; and cross-platform build acceptance remains constrained by Q-09/PG-30. This record does not waive the task's acceptance criteria or the Phase 0 gate.

## Filing checklist

- All template sections are filled, with non-applicable areas explained.
- This record uses the requested `records/YYYY-MM-DD-<task-id>-<slug>.md` filename.
- The memory index and changelog were not modified because this task was explicitly limited to creating this record only.
- No ADR change was made.
- The record is not evidence that P0-02 or Phase 0 is complete.

## Round 2 review update (2026-12-02)

This update records the current Windows sandbox review. It supersedes earlier host-specific setup and race-test observations above only for the R2 commands listed here; the earlier runs remain historical evidence from the previous round.

| Check | Command | Observed result |
|---|---|---|
| Setup and check scripts | `bash scripts/setup.sh --verify; echo setup=$?; bash scripts/check.sh; echo check=$?` launched with the Git Bash executable | Not run: the shell process failed to start with exit `-1073741502` and no output. Neither script executed. A second launch attempt using the other Git Bash path had the same result. |
| WSL attempt | `wsl.exe -e bash -lc 'cd /mnt/c/Users/Zed/Documents/Project/zerohub; bash scripts/setup.sh --verify; echo setup=$?; bash scripts/check.sh; echo check=$?'` | Not run: WSL returned `Access is denied.` and `Wsl/E_ACCESSDENIED` (exit 1). |
| Race-enabled tests | `go test -race -count=1 ./...; "race=$LASTEXITCODE"` in PowerShell | Failed with `go: -race requires cgo; enable cgo by setting CGO_ENABLED=1` and `race=2`. |
| GNU make | Not run, as GNU make is unavailable in this host environment. No Makefile target was exercised. |
| Race-test prerequisites | `go env CGO_ENABLED`; PowerShell lookup for `gcc` and `make` | `CGO_ENABLED` printed `0`; neither `gcc` nor `make` was found on `PATH`. |
| Vulnerability database | `govulncheck ./...` | Not run: needs network access to the vulnerability database. The setup/check scripts did not start, so this check was not reached. |
| Installed gitleaks metadata | `go version -m .tools/bin/gitleaks.exe`; `.tools/bin/gitleaks.exe version` | Metadata identifies `github.com/zricethezav/gitleaks/v8 v8.28.0`; the executable reports `version is set by build process`. |

The R2 edits add gitleaks `v8.28.0` to the exact setup tool pins, using the module path reported by its installed executable. `check.sh` now labels vulnerability-database access as required and prints a failure message when `govulncheck` does not complete; this branch could not be exercised in this sandbox. No claim is made that setup, the checks, the Makefile, or the race-enabled suite passed in R2.

P0-02 remains in REVIEW. GNU make parsing and target failure propagation remain unverified; the WSL and Git Bash script runs could not start; race tests failed for the host's CGO configuration; and lab, abuse coverage, and Windows/macOS build-matrix acceptance remain incomplete or owned by dependent work.
