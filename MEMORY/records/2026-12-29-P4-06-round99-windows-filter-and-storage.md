# Round 99: Windows packet filter, storage and local pipe (P4-06)

Date: 2026-12-29. Decision: ADR-218, made by delegation; the owner can reopen it. Specification: [P4-06](../specs/P4-06-windows-agent.md), rounds 1 and 2 of 5. Verification status: unit and integration tests on Windows 11 without administrator rights, and the full gate on Linux. The Windows agent does not start yet, and nothing here was tested with a network adapter.

## What changed

- **Packet filter:** [`pktfilter`](../../internal/agent/pktfilter/filter.go) applies the compiled policy in the process, with the rules, limits and lifetimes of the nftables table. It is closed until a verified policy opens it. It wraps the device that WireGuard reads and writes.
- **Protected files:** [`winfile`](../../internal/agent/winfile/winfile.go) opens files and folders without following links, and checks owner, access list, type and number of names on the open handle.
- **Keys, identity, state, identity reset, lock, configuration, CA bundle, proxy file and key file of the CLI** use it. Formats and the order of steps are those of Linux.
- **Local control:** the agent [serves a named pipe](../../internal/agent/localapi/server_windows.go) below a prefix that only administrators can use. `zedhub` checks who owns the pipe before it sends anything. Framing, limits and deadlines are one [shared server](../../internal/agent/localapi/server.go) for both platforms.
- **Settings:** offered routes, offered exits and the DNS modes of Linux are refused on Windows (PG-62).

## Verification

No CI exists (ADR-025).

| Check | Result |
|---|---|
| Tests on Windows 11 | `internal/agent`, `internal/cli` and `cmd` on `6c03162`, without the race detector: 4241 passed, none failed or skipped |
| `FuzzAB17_Packet`, 15 s | Passed, 212,893 runs |
| Lint set on a clean checkout of `6c03162` | Passed for Windows and Linux: gofmt, `go vet`, golangci-lint, staticcheck; gosec for Linux; govulncheck, gitleaks, contract checks and all cross builds |
| Lab VM on `6c03162`: `make check`, race tests, root tests, overlay lab | Passed |

Abuse cases with new Windows tests: AB-01, AB-04, AB-10, AB-13, AB-17, AB-20 and AB-21.

## Found on the way

- **Operators could have served the pipe.** The usual Windows right to write to a pipe includes the right to serve it. An operator could have collected the pre-auth key that an administrator types. Operators now get a narrower right, and the client asks for no more than that. A test runs the client with fewer rights than the server. It fails when the wider right comes back.
- **Folders that others can empty.** On the development laptop, other software gave a group the right to delete in the temporary folder. The agent refuses such a folder, so the tests use another one.

## Limits

- Everything that touches the network is missing: adapter, addresses, routes, notifications, DNS, service and uninstall.
- The access lists were tested with the account of the developer and a token with fewer rights, not with a second account (W-06).
- Crash safety of the files relies on NTFS. No power loss was simulated on Windows.
- The code for files and the pipe was compiled for macOS but does nothing there.
