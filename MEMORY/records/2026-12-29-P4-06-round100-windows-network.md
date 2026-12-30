# Round 100: Windows adapter, routes, DNS rule and sockets (P4-06)

Date: 2026-12-29. Decision: ADR-219, made by delegation; the owner can reopen it. Specification: [P4-06](../specs/P4-06-windows-agent.md), round 3 of 5. Verification status: tests on Windows 11 without administrator rights, and the full gate on Linux. No test created an adapter, an address, a route or a system DNS rule. The Windows agent does not start yet.

## What changed

- **WireGuard manager:** [`device_windows.go`](../../internal/agent/wg/device_windows.go) runs wireguard-go on Wintun behind the packet filter. It sets exact addresses and routes, reads them back, and removes them with the adapter. Subnet routes that meet a network of the computer are left out, as on Linux (ADR-214).
- **Driver check:** [`adapter_windows.go`](../../internal/agent/wg/adapter_windows.go) loads `wintun.dll` 0.14.1 only from the folder of the program, and only with the built-in SHA-256. The Authenticode signature of both files was valid (WireGuard LLC) when the values were taken.
- **IP Helper:** [`hostnet_windows.go`](../../internal/agent/wg/hostnet_windows.go) switches off router discovery, link-local addresses, forwarding and automatic settings on the adapter.
- **DNS rule:** [`hostdns_windows.go`](../../internal/agent/hostdns/hostdns_windows.go) writes and removes one rule in the Name Resolution Policy Table.
- **Network changes and gateway:** [`netmon`](../../internal/agent/netmon/netmon_windows.go) and [`portmap`](../../internal/agent/portmap/gateway_windows.go) read the routes through [`winroute`](../../internal/agent/winroute/winroute_windows.go).
- **Sockets outside the tunnel:** [`bypass`](../../internal/agent/bypass/interface_windows.go) ties the agent's own connections to an interface.
- **Ping** binds to the overlay address and the adapter.

The installer and WireGuard use the same filter object. A test checks that, because a second filter would look open and protect nothing.

## Verification

No CI exists (ADR-025).

| Check | Result |
|---|---|
| Tests on Windows 11, no administrator rights | `internal/agent`, `internal/cli` and `cmd` with the code of `0340d29`, without the race detector: 4324 passed, none failed, 1 skipped (a test for platforms without a tunnel) |
| `FuzzAB04_DeviceUAPI`, 10 s | Passed, 198,635 runs |
| Lint set on a clean checkout of `0340d29` | Passed for Windows and Linux: gofmt, `go vet`, golangci-lint, staticcheck; gosec for Linux, and for Windows on `internal/agent`; govulncheck, gitleaks, contract checks and all cross builds |
| Lab VM on `0340d29`: `make check`, race tests, root tests, overlay lab | Passed |

Abuse cases with new Windows tests: AB-04, AB-06, AB-10, AB-11, AB-17, AB-18 and AB-21.

## Found on the way

- **Interface option:** Windows takes the interface number for IPv4 sockets in network byte order and returns it in host byte order. A socket that was tied to an interface without a route failed to connect, so the option does what the agent needs.
- **Registry rights:** Windows checks the access list of a registry key, not the rights of the handle that led to it. A test that relied on a read-only handle proved nothing and now uses an access list.

## Not verified

Creating the adapter, addresses, routes and the DNS rule, the raw socket of ping, and everything in W-01 to W-08.
