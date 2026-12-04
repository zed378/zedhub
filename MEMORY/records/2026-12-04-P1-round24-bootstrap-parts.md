# P1-05 to P1-13: parallel round 24, daemon bootstrap parts

**Status:** Partial. P1-01 to P1-07 stay REVIEW, P1-08 to P1-12 stay WIP. No binary runs the overlay. Not a CI result (ADR-025).

| Field | Value |
|---|---|
| Record date | 2026-12-04 |
| Task | P1-05 to P1-13 |
| Author / reviewer | Codex units U110 to U124 and agy units A33 to A36; fixes, checks and VM runs by Claude Code |
| Related ADRs | ADR-097 to ADR-103 |

U111 stopped without code because the identity state format was open; U122 implemented it after ADR-101. U116 was stopped by the 20-command watchdog.

## Added

- Node private key handoff from `internal/agent/keys` to the WireGuard backend, in a redacting holder.
- `internal/agent/identity` (ADR-101), `internal/agent/cafile` (ADR-102), the ADR-097 configuration fields and `internal/agent/lifecycle`, the handler for local up, down, status and ping.
- ADR-099 status and ping payloads in the local socket and CLI, round-trip summaries and address family selection in `ping`.
- Local socket peer denial log (DET-09) and shutdown bounded by the caller's deadline.
- ADR-100 nftables version gate and ADR-103 outbox poll recovery.
- Abuse tests for enrollment, challenge and agent reconnect, an nftables packet matrix, and further P1 overlay lab steps with an explicit failure where the daemon cannot start.

## Fixed

- Agent control client: backoff was not reset after a healthy stream, a client could run two streams, caller metadata reached the controller, and transport errors were returned unsanitized.
- Controller URL parsing accepted IPv6 zone identifiers.
- Netlink message lengths were converted to `int` before the bounds check.
- Controller serve ignored publisher and shutdown errors and accepted an empty identity from direct callers.
- Found by the coordinator: daemon composition always failed because it validated a device specification without own addresses, and a controller shutdown reported a failure when the listener was already closed.

## Verification

Lab VM (shared host), Go 1.27.4, final round tree:

| Command | Result |
|---|---|
| `make check`, `make build-all` | exit 0 |
| `make test` (race) | exit 0 (1206 `--- PASS`, 26 skips) |
| `sudo make test-abuse` | exit 0 (206 `--- PASS`, 0 skips), rerun after the last test fix below |
| `sudo make test-lab` | exit 0, 42 `=passed` lines |
| `TestLinuxNFTNamespaceSmoke` as root | exit 0 |
| `TestAB03_AB10_AB11_AB12_NFTPackets` as root | exit 0, 31 `--- PASS` |
| `TestAB03_AB11_NFTPacketMatrix` as root | exit 0, 43 `--- PASS` |
| `test/wgpacket` as root | exit 0, 3 `--- PASS` |
| `go test ./internal/agent/... ./internal/cli/...` as root | exit 0 (742 `--- PASS`, 4 skips) |
| Fuzz, 60 s per target, 27 targets | all exit 0 |

Root nftables rules, links and forwarding sysctls were unchanged and no `zhlab-` object remained.

Earlier VM runs failed on test code, fixed before the results above: the CLI test server returned a status payload that did not match ADR-099; the root local socket tests had never run because they needed an extra environment variable, and then failed on directory permissions and a cleanup wait; one of them read its log buffer while the server could still write it (data race).

Fuzz targets: `FuzzBundle`, `FuzzParseNFTVersion`, `FuzzParse` (identity, config, preauthkey), `FuzzParseFamily`, `FuzzProxyJSON`, `FuzzProxyCredentials`, `FuzzParseProxyConfig`, `FuzzParseControllerURL`, `FuzzParseHTTPConnectResponse`, `FuzzViewAdapter`, `FuzzNetlinkDump`, `FuzzParseNetlinkPackets`, `FuzzParseAttrs`, `FuzzServeConfiguration`, `FuzzNetmapDigests`, `FuzzTableReadback`, `FuzzLocalSocketDecode`, `FuzzParseReply`, `FuzzDecodeAgentMessage`, `FuzzDecodeControllerMessage`, `FuzzDecodeNetmapEnvelope`, `FuzzParseChallengeTranscript`, `FuzzValidateCanonicalUUID`, `FuzzProtectedRecord`, `FuzzNetmapReceiverInput`.

On Windows, before the last two Linux test fixes: tests, golangci-lint, staticcheck, gosec, govulncheck and gitleaks clean for Windows and Linux targets.

## Not finished

- `zedhubd` still does not start an overlay: no process bootstrap loads the configuration, identity, CA bundle, keys and managers, binds `internal/agent/lifecycle` to the local socket, or performs enrollment and saves the identity.
- `internal/agent/config` still checks `caFile` only by metadata; `internal/agent/cafile` is not called by any binary.
- When the nftables version is refused, the agent writes nothing, so a gate left open in the kernel is not closed by the agent; it expires with its timeout (PG-37).
- PG-36 (controller serve limits) and the hidden pre-auth key prompt (PG-33) are open.
- P1-09: the inbound Echo Request rules do not check that the 8-byte echo header is present. A 2 to 7 byte request from a granted peer passes the filter and is dropped by the kernel ICMP handler. The P1-09 specification requires the check in the filter.
- ADR-103 recovery has unit tests only.
- P1-13 stays unimplemented beyond the scenario scaffold.
