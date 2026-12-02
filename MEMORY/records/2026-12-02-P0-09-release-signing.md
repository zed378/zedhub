# P0-09 — Release signing and reproducibility skeleton

Date: 2026-12-02

## Changes

- Corrected the missing-signature case to submit the real artifact with an empty signature; tampered-artifact and wrong-key cases remain.
- Bounded the test verifier's buffered artifact read at an initial value of 64 MiB and added an oversized-input rejection test.
- Replaced direct variable-path reads with `os.Root`-scoped reads for caller-selected local artifact paths. File and root close failures are returned.
- Updated the specification to reflect ADR-023, remaining SG-09 policy, and the actual helper/command boundary. The verifier executable's location under `internal/release/cmd/verify` remains a proposed follow-up because commands are placed under `cmd/` by the repository structure contract.

## Local verification

- `go test -count=1 ./internal/release/...` — passed; package tests passed and the verifier command compiled.
- `.tools/bin/gosec.exe -quiet ./internal/release/...` — passed; `0 issues.`
- `.tools/bin/golangci-lint.exe run ./internal/release/...` — passed with no output.
- `gofmt -w internal/release/release.go internal/release/release_test.go` — exit 0.
- Test-first evidence: before adding the bound, the oversized-input test failed with `invalid artifact signature` instead of the expected size-limit error.

P0-03/P0-05 prerequisite evidence, repeat-build orchestration/evidence, and dependency-license discovery were not established by these checks. This record does not propose P0-09 acceptance.

## Round 3 — ADR-028, repeat builds and offline dependency inventory

- Moved the test-only verifier from `internal/release/cmd/verify` to `test/release-tools`, consistent with the documented `test/` tree for test tooling; updated `scripts/release-verify.sh`.
- Added an integration test that builds `./cmd/zerohub-controller` twice with `-trimpath` and identical build flags into separate temporary directories, then compares bytes. It skips with a clear message when `go` is absent from PATH.
- Added `scripts/release-sbom.sh` and a `release-tools sbom` command. The parser consumes `go list -m -json all`, reads only local module cache license files, accepts explicit SPDX identifiers and uses `unknown` otherwise.
- Updated the feature specification for ADR-028: one dedicated identity pinned by literal issuer/subject values (still open under SG-09), shipped Sigstore bundles, offline verification, fail-closed missing/invalid bundles, bounded future CI identity migration and the specified compromise response. Production cosign verification remains unimplemented.

### Local verification

- `go test -count=1 ./internal/release/... ./test/release-tools` — exit 0 — `ok  github.com/zerohub/zerohub/internal/release  33.165s`; test utility compiled with no test files. This includes the repeat-build test and the local SPDX/unknown inventory test.
- `.tools/bin/gosec.exe -quiet ./internal/release/... ./test/release-tools` — exit 0 — no output.
- `.tools/bin/golangci-lint.exe run ./internal/release/... ./test/release-tools` — exit 0 — `0 issues.`
- `gofmt -w internal/release/release.go` — exit 0 — no output.
- PowerShell attempt to generate an SBOM with `GOPROXY=off` and `GOSUMDB=off` — exit 1 before inventory execution — `go: golang.org/toolchain@v0.0.1-go1.26.9.windows-amd64: verifying module: checksum database disabled by GOSUMDB=off`. The local toolchain checksum metadata was unavailable; this path was not verified end to end and was not retried with network access.
- `scripts/release-sbom.sh` was not run because Bash/Git Bash is unavailable in this sandbox.

P0-03/P0-05 prerequisite evidence remains outstanding, and the SBOM command needs an offline-capable local Go toolchain checksum setup before end-to-end evidence can be recorded. P0-09 remains IN PROGRESS.
