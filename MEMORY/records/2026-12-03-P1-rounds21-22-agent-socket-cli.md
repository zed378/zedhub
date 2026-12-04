# P1-08 to P1-12: parallel rounds 21 and 22

**Status:** Partial. P1-08 to P1-12 are WIP. No binary runs the overlay. Not a CI result (ADR-025).

| Field | Value |
|---|---|
| Record date | 2026-12-03 |
| Task | P1-08, P1-09, P1-10, P1-11, P1-12 |
| Author / reviewer | Codex units U85 to U97; fixes, checks and VM runs by Claude Code |
| Related ADRs | ADR-044, ADR-055, ADR-056, ADR-059, ADR-089, ADR-093 |

U97 was stopped by the 20-command watchdog. U90 and U96 ended on the provider's per-session turn limit.

## Present in the tree

- P1-08: live-stream tests for delta delivery, revocation, disabled node and view isolation; receiver tests and fuzz target. Fixed: a lower-sequence snapshot in the installed history epoch was accepted.
- P1-09: packet tests on a veth pair for the nftables filter, IPv4 and IPv6; nftables manager lifecycle fixes (unowned table, oversized output, gate left open after a failed verification, nil dereference); cancellation now detaches in the installer; protected record refuses a lower revision floor on save; netlink parser and interface ownership guards.
- P1-10: new `internal/agent/config`, `internal/agent/runtime`, `internal/agent/ping`; control session tests.
- P1-11: new `internal/agent/localapi`.
- P1-12: CLI commands and `internal/cli/localclient`.

## Coordinator fixes

- `localapi` did not compile for Linux.
- Socket creation did not follow ADR-059 (path-based operations, directory mode 0755, lock file removed on close). Rewritten; a root test covers modes, the held lock, a symlinked path and a writable directory.
- A U89 test file was named so that it compiled into the package instead of running as a test. After renaming, it showed that bytes after a final netlink message were accepted; fixed.
- A boundary test with a wrong input, lint findings and two gitleaks false positives in test literals.

## Verification (lab VM, Go 1.27.4)

| Command | Result |
|---|---|
| `make check`, `make build-all` | exit 0 |
| `make test` (race) | exit 0 (806 `--- PASS`, 6 skips) |
| `sudo make test-abuse` | exit 0, includes `TestAB20_LocalSocket_FilesystemBoundary` |
| `sudo make test-lab` | exit 0, 42 `=passed` lines |
| `go test ./internal/agent/... ./internal/cli/...` as root | exit 0 |
| `TestLinuxNFTNamespaceSmoke` as root | exit 0 |
| `TestAB03_AB10_AB11_AB12_NFTPackets` as root | exit 0, all IPv4 and IPv6 subtests |
| Fuzz, 60 s per target | exit 0 for 14 targets: `FuzzLocalSocketDecode`, `FuzzParseReply`, `FuzzParseNetlinkPackets`, `FuzzParseAttrs`, `FuzzLocalClientResponse`, `FuzzCLIResult`, `FuzzCLISecretInput`, `FuzzCommandParsing`, `FuzzNetmapReceiverInput`, `FuzzTableReadback`, `FuzzProtectedRecord`, `FuzzParse` (config and preauthkey), `FuzzDecode` |

Root nftables rules, links and forwarding sysctls were unchanged and no `zhlab-` namespace remained. `make check`, `make test` and the root agent tests were rerun after the netlink fix; the other rows ran just before it. On Windows: gofmt, vet, tests, golangci-lint, staticcheck, gosec, govulncheck and gitleaks clean for Windows and Linux targets.

## Not finished

- Wiring: `zedhubd` does not construct the runtime, and no handler connects the local socket to it. CLI client types and server types are separate copies.
- The packet tests cover the filter on a veth, not either WireGuard backend.
- P1-06 defect: the proxy file parser reads a key=value form, not the strict JSON and one-line credentials of ADR-093.
- P1-09: crash and write-fault injection for the protected record; netlink and wgctrl calls do not honor caller cancellation; no total bound on multipart netlink dumps.
- P1-10: agent configuration field names, file limits and CA form are provisional; lease-check interval and shutdown deadline have no decided value.
- P1-12: full `status` and `ping` response schemas, the ping address-family option and hidden key prompting are not specified.
- `ping` (U97) passed its tests but has no review of its Linux socket path against SG-13.
- Queue defaults observed in the pinned wireguard-go (PG-14, not a decision): staged 128, outbound, inbound and handshake 1024.
