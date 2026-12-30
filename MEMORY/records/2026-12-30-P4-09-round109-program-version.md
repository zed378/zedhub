# Round 109: programs report the version of their package (P4-09, PG-64)

Date: 2026-12-30. Specification: [P4-09](../specs/P4-09-packages-and-deployment.md), section 06 point 6. Verification status: tested on Windows 11; programs of packages not yet run on an installed host.

## What changed

- `scripts/build-version.sh` prints the version: the number of the one release tag on a clean commit, otherwise `0.0.0~dev.<commit>`. `build-all.sh` and the reproducibility check put it into all four programs.
- The build manifest records it with the other flags. Packaging derives the version itself and refuses programs whose manifest or content differs.
- A plain `go build` still reports `dev`.

## Verification

No CI exists (ADR-025). All 25 files of `make packages` were built and `go test ./test/packages` passed. `zedhub --version` and `zedhubd --version` from the Windows build show the commit. A test refuses a manifest of another version (AB-23).
