# Round 120: archive for Windows, npm packages in the SBOM and licenses

**Date:** 2026-12-31. **Tasks:** P4-09, P5-08. **Decision:** ADR-238.

## What changed

- `make packages` writes `zedhub_<version>_windows_amd64.zip` with `zedhubd.exe`, `zedhub.exe`, `wintun.dll`, the licenses and [`INSTALL.txt`](../../deploy/package/INSTALL.txt). It needs `make wintun` first. A DLL with a digest other than the one in the agent is refused. Without the DLL there is no archive.
- The SBOM of a controller with a built console lists the npm packages whose code is in the browser bundle. Before, it listed Go modules only.
- The controller packages hold the license texts of these npm packages (PG-59 (f)).

A controller with only the placeholder page holds no npm code, so nothing changes for it.

## Installation steps

A person did not follow `INSTALL.txt`, but its steps were run on the Windows 11 test machine in [round 119](2026-12-31-P5-round119-incident-drills-and-updater-host-run.md), with the same programs and not from the finished zip.

## Tests

The packages were built from `7397b91` with a real console and the real `wintun.dll`.

| Test | What it shows |
|---|---|
| `test/packages` | Paths, modes and contents of every package, the license texts of the npm packages, the SBOM, the zip archive, and a second build with the same bytes |
| `test/package-tools`, `test/release-tools`, `internal/release` | A wrong or missing DLL, a console without lock file or installed packages, an SBOM that does not match |

The first run of `test/packages` failed: it did not expect the npm licenses, because it had only met packages with the placeholder page. The packages were right. The test now compares these texts too.

## Open

- An MSI and a signature wait for a certificate (SG-09).
- The list of npm packages comes from one measured build. A test fails when the console imports an unknown package, but it cannot see what the build tools add.

## Who did the work

Two units were drafted by `agy` agents, then reviewed, corrected and run here.

## Gates

All results are for `7397b91`; later commits of this round change this record only.

| Check | Where | Result |
|---|---|---|
| `make check` | Lab VM | Pass |
| `go test -race ./...` | Lab VM | Pass |
| Agent and abuse tests as root | Lab VM | Pass |
| Overlay lab (`test/lab/overlay/run.sh`) | Lab VM | Pass |
| Package tests on the built packages | Windows laptop | Pass |
| Lint for Linux and Windows, gosec, govulncheck, gitleaks, protocol check, builds | Windows laptop | Pass |
| Playwright: Chromium 38, Firefox 14, WebKit 14 tests | Windows laptop | Pass |
