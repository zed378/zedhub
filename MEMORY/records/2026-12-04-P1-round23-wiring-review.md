# P1-01 to P1-13: parallel round 23, wiring and review

**Status:** Partial. P1-01 to P1-07 stay REVIEW, P1-08 to P1-12 stay WIP. No binary runs the overlay. Not a CI result (ADR-025).

| Field | Value |
|---|---|
| Record date | 2026-12-04 |
| Task | P1-01 to P1-13 |
| Author / reviewer | Codex units U98 to U109 and agy units A29 to A32; fixes, checks and VM runs by Claude Code |
| Related ADRs | ADR-044, ADR-046, ADR-055, ADR-059, ADR-061, ADR-084, ADR-089, ADR-093 |

U107 was stopped by the 20-command watchdog. A29 and A30 could not run any gate in their sandbox; the coordinator ran the gates for their changes.

## Fixed defects

- P1-05/P1-07: an exact ENROLL retry admitted a node whose key had expired.
- P1-06: the authentication deadline did not cover handler, database and send work.
- P1-06: the proxy files did not follow ADR-093. The configuration is now strict JSON with a one-line credentials file.
- P1-08: raw publisher and write errors reached the peer. Lease arithmetic could underflow, a delta base sequence could wrap, and IPv4-mapped, unspecified and multicast addresses passed validation, including in stored node endpoints. A replaced subscriber was not cancelled.
- P1-08/P1-09: a slow local clock could extend installed peer authority beyond the issued lease.
- P1-09: an IPv6 zone identifier could inject text into an nftables script. An over-long gate lifetime was refused only after `nft` had run. Netlink calls ignored cancellation and dumps had no total bound.
- P1-10: runtime shutdown could block on a stuck control session, and a timed-out session could run beside a new one. The daemon adapter panicked on a nil snapshot.
- P1-10/P1-12: `ping` had IPv4 header, ICMPv6 socket option, interface binding, short write and cancellation defects.
- P1-11: duplicate JSON fields were accepted on the local socket.
- P1-09: route verification rejected the host route that Linux installs for the interface IPv6 address, so neither WireGuard backend could pass verification on a real kernel. Found by the new packet tests.
- Tests: three committed netmap tests mixed the wall clock with a fixed clock and began to fail on 2026-12-04.

## Added

- `internal/agent/daemon`: composition of an already enrolled control client, receiver, installer and runtime.
- `internal/controller/serve`: validation of serve inputs at the command boundary. Composition stays in `internal/controller/admin`.
- Tests: protected record fault injection, WireGuard backend packet tests (`test/wgpacket`), netmap flood and compilation tests, filter, runtime and proxy abuse tests, CLI and local socket encoding conformance.
- `test/lab/overlay`: P1 scenario scaffold. It exits with "daemon scenario not implemented" and is not part of `make test-lab`.

## Verification

Lab VM (shared host), Go 1.27.4, final round tree:

| Command | Result |
|---|---|
| `make check`, `make build-all` | exit 0 |
| `make test` (race) | exit 0 (1063 `--- PASS`, 7 skips) |
| `sudo make test-abuse` | exit 0 |
| `sudo make test-lab` | exit 0, 42 `=passed` lines |
| `TestLinuxNFTNamespaceSmoke` as root | exit 0 |
| `TestAB03_AB10_AB11_AB12_NFTPackets` as root | exit 0, 31 `--- PASS` |
| `test/wgpacket` as root, wireguard-go and kernel | exit 0, 3 `--- PASS` |
| `go test ./internal/agent/... ./internal/cli/...` as root | exit 0 (619 `--- PASS`, 2 skips) |
| Fuzz, 60 s per target, 21 targets | all exit 0 |

Root nftables rules, links and forwarding sysctls were unchanged and no `zhlab-` object remained. The first VM run failed in `test/wgpacket` on both backends; the route verification fix above followed. The VM had rebooted before this round, not by these runs.

Fuzz targets: `FuzzProxyJSON`, `FuzzProxyCredentials`, `FuzzParseProxyConfig`, `FuzzParseControllerURL`, `FuzzParseHTTPConnectResponse`, `FuzzViewAdapter`, `FuzzNetlinkDump`, `FuzzParseNetlinkPackets`, `FuzzParseAttrs`, `FuzzServeConfiguration`, `FuzzNetmapDigests`, `FuzzTableReadback`, `FuzzLocalSocketDecode`, `FuzzParseReply`, `FuzzDecodeAgentMessage`, `FuzzDecodeControllerMessage`, `FuzzDecodeNetmapEnvelope`, `FuzzParseChallengeTranscript`, `FuzzValidateCanonicalUUID`, `FuzzProtectedRecord`, `FuzzNetmapReceiverInput`.

On Windows: tests, golangci-lint, staticcheck, gosec, govulncheck and gitleaks clean for Windows and Linux targets.

## Not finished

- `zedhubd` does not start an overlay. The key package has no handoff of the node private key to WireGuard, there is no loader or writer for enrollment identity state, the configuration has no controller, network, node or UDP bind field (PG-32), and no handler serves the local socket. ADR-097 to ADR-100, decided on 2026-12-04, settle part of PG-31 to PG-34; no code implements them yet.
- Controller serve (`internal/controller/admin`): publisher and shutdown errors are ignored, the server-return branch does not call shutdown, an empty controller identity is accepted by direct callers, and certificate files are read without a size bound.
- P1-08: `Hub.Run` discards poll errors.
- P1-11: denied peers are not logged (DET-09), shutdown waits for handlers without a bound, and real peer-credential, flood and slow-client abuse tests are missing.
- P1-09: `wgctrl.New` cannot be cancelled. The netlink dump ceiling is an implementation value (PG-35). Parsing of a netlink length on 32-bit targets has no check.
- Missing abuse cases are listed in the P1-13 inventory of unit A32; several P1 cards lack mapped tests.
- The 5 s controller shutdown timeout and the dedicated cloudflared certificate identity are not decided (PG-36).
