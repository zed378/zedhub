# P0-05 — Cross-platform build matrix

**Status:** Compilation evidence recorded; runtime support and full P0 acceptance remain incomplete.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-02 |
| Task | P0-05 |
| Title | Cross-platform build matrix |
| Author / reviewer | Codex U13; coordinator review pending. |
| Outcome | ADR-033 is applied to the build defaults and local-development contract. Every listed component compiled for Linux amd64/arm64/armv7, Windows amd64/arm64, and macOS amd64/arm64 in a single PowerShell loop with `CGO_ENABLED=0`, `-trimpath`, and `-buildvcs=false`. Compilation does not establish target-host runtime support. |
| Related ADRs | ADR-016, ADR-033 |

## Scope

The build matrix covers `zerohub-controller`, `zerohub-relay`, `zerohubd`, and `zerohub`. Controller and relay remain Linux amd64/arm64 targets; the agent and CLI also build for Linux armv7, Windows amd64/arm64, and macOS amd64/arm64. ADR-033 excludes Windows 386 and macOS universal binaries. Windows arm64 remains compile-only pending Wintun and WireGuard userspace verification; minimum Windows releases and packaging remain open under PG-30 and PG-15.

## Changes

- `scripts/build-all.sh` defaults `WINDOWS_ARCHES` and `MACOS_ARCHES` to `amd64 arm64`; nonempty environment values remain overridable.
- `docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md` cites ADR-033, records the resolved architecture matrix, and labels cross-compilation as non-runtime evidence.

## Validation and evidence

Command run from `C:\Users\Zed\Documents\Project\zerohub` in PowerShell on 2026-12-02:

```powershell
$ErrorActionPreference='Continue'; $specs='linux|amd64|','linux|arm64|','linux|arm|7','windows|amd64|','windows|arm64|','darwin|amd64|','darwin|arm64|'; $components='zerohub-controller','zerohub-relay','zerohubd','zerohub'; $failed=0; foreach($spec in $specs){ $parts=$spec.Split('|'); $env:GOOS=$parts[0]; $env:GOARCH=$parts[1]; $env:GOARM=$parts[2]; $env:CGO_ENABLED='0'; foreach($component in $components){ go build -trimpath -buildvcs=false -o NUL ('./cmd/'+$component); if($LASTEXITCODE -eq 0){ Write-Output ('PASS '+$component+' '+$parts[0]+'/'+$parts[1]+$parts[2]) } else { Write-Output ('FAIL '+$component+' '+$parts[0]+'/'+$parts[1]+$parts[2]+' exit='+$LASTEXITCODE); $failed=1 } } }; exit $failed
```

Observed result: exit 0; 28 `PASS` lines, covering all four components for each of the seven target tuples: Linux amd64, Linux arm64, Linux armv7, Windows amd64, Windows arm64, macOS amd64, and macOS arm64. No FAIL lines were observed. The command compiled with `-trimpath`; `-buildvcs=false` was included for deterministic local evidence. It wrote to Windows `NUL`, so no artifacts were retained.

The Bash script itself was not run in the Windows sandbox, but was subsequently executed via GNU `make build-all` on the Linux lab VM (`zed-research`, Ubuntu 26.04.1 LTS, kernel `7.0.0-38-generic`, `go1.26.9 linux/amd64`, snapshot commit `d8a886a`) on 2026-12-02 with exit code `0`. No CI result is claimed (ADR-025). No race, runtime, driver, installer, or end-to-end evidence was produced.

## Open items and follow-up

- PG-30: verify Wintun and WireGuard userspace integration on Windows arm64 and choose minimum Windows 10/11 releases to test.
- PG-15: define packaging.
- Run `make build-all` on a supported Bash/make host and retain its artifact matrix before card acceptance.

This record does not update `TASKS/PROGRESS.md`, phase files, the backlog, memory index, or changelog; the coordinating owner owns those shared files.
