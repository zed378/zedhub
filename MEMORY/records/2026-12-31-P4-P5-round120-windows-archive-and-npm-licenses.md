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

@@TESTS@@

## Open

- An MSI and a signature wait for a certificate (SG-09).
- The list of npm packages comes from one measured build. A test fails when the console imports an unknown package, but it cannot see what the build tools add.

## Who did the work

Two units were drafted by `agy` agents, then reviewed, corrected and run here.

## Gates

@@GATES@@
