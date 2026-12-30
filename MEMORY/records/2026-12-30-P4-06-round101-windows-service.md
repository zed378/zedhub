# Round 101: the Windows agent as a service (P4-06)

Date: 2026-12-30. Decision: ADR-220, made by delegation; the owner can reopen it. Specification: [P4-06](../specs/P4-06-windows-agent.md), round 4 of 5. Verification status: tests on Windows 11 without administrator rights, and the full gate on Linux. No test installed a service or created an adapter. The Windows agent starts, but nobody has seen it carry traffic yet.

## What changed

- **Shared composition:** Linux and Windows build the agent from the same files, now named `*_agent.go` in [`internal/agent/bootstrap`](../../internal/agent/bootstrap/run_agent.go). Exit nodes stay off on Windows (PG-62).
- **Service:** [`winservice`](../../internal/agent/winservice/winservice.go) runs, installs and removes the service, and writes the agent's event lines to the Windows event log.
- **Commands:** `zedhubd --install-service` and `--uninstall-service` ([`service_windows.go`](../../cmd/zedhubd/service_windows.go)).
- **Safe program:** `CheckProgram` in [`winfile`](../../internal/agent/winfile/winfile.go) refuses a program that other users can change.
- **Driver file:** [`scripts/wintun.sh`](../../scripts/wintun.sh) and `make wintun` download Wintun 0.14.1 and check the archive and both libraries. The expected values come from the source of the agent, so the two cannot disagree.
- **Guide:** [Windows agent](../../docs/DEVOPS/04-WINDOWS-AGENT.md) for administrators. It says first that the agent is not verified.
- **Tests:** most tests of the composition now run on Windows too. Three that would touch the resolver or the network of the computer stay on Linux.

## Verification

No CI exists (ADR-025).

| Check | Result |
|---|---|
| Tests on Windows 11, no administrator rights | `internal/agent`, `internal/cli`, `cmd` and `test/release-tools` with the code of `91cc48b`, without the race detector: 4428 passed, none failed, 2 skipped (they test systems without this support) |
| `CheckProgram` on installed programs of the same computer | Accepted Git, Go, .NET and 7-Zip under Program Files; refused a program in a user folder and programs with a second file name |
| `scripts/wintun.sh` with the real download | Both libraries and the license written; the values match the agent |
| Lint set on a clean checkout of `91cc48b` | Passed: gofmt, vet and golangci-lint for Linux and Windows, staticcheck, gosec for both, govulncheck, gitleaks, contract checks and build |
| Lab VM on `91cc48b`: `make check`, race tests, root tests, overlay lab | All steps passed on 2026-12-30 |

Abuse cases with new or newly shared Windows tests: AB-10, AB-20 and AB-21.

## Not verified

Everything in W-01 to W-08: the service itself, the adapter, addresses, routes, the DNS rule, traffic, and removal. These runs need a Windows machine with administrator rights that may lose its network for a while. The firewall rules in the guide are not tested either.
