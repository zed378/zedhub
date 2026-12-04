# P1-02 to P1-12: parallel round 25, bootstrap seams

**Status:** Partial. P1-01 to P1-07 stay REVIEW, P1-08 to P1-12 stay WIP. No binary runs the overlay. Not a CI result (ADR-025).

| Field | Value |
|---|---|
| Record date | 2026-12-04 |
| Task | P1-02 to P1-12 |
| Author / reviewer | Codex units U125 to U138 and agy unit A39; fixes, checks and VM runs by Claude Code |
| Related ADRs | ADR-099 to ADR-110 |

U127, U129, U132 and U137 ended on the model provider's per-session turn limit with their code written; the coordinator ran the gates for it. A37, A38 and A40 stopped on the agy quota and were replaced by U139, U138 and U140.

## Added

- P1-09: inbound Echo Requests must carry the full 8-byte header. The read-back fixtures were edited by hand and then checked against nftables 1.1.6 by the packet tests.
- P1-10: the configuration loads the CA bundle through `internal/agent/cafile` (ADR-102); copied views of installed peers, barrier state and peer handshake times; a managed up and down seam in the runtime; a ping adapter bound to the owned interface.
- P1-05, P1-07: a one-shot agent enrollment call and the pending enrollment file (ADR-105).
- Tests: enrollment RPC abuse cases, netmap poll recovery over a real store and transport (ADR-103), local socket, lifecycle handler and CLI together, no network listener and unprivileged CLI denial (AB-20).
- Specifications P1-02, P1-08, P1-09 and P1-10 reflect ADR-101 to ADR-103.
- A bootstrap integration plan (unit U138).

## Fixed during integration

- The filter plan abuse test did not expect the new echo rules.
- The poll recovery test required a clean end of stream also for a subscription that was still initializing; such a subscription ends as canceled, as an existing unit test specifies. It failed only with race detection.
- Nil context cases, two secret scanner false positives and comparison helpers unused outside Linux.

## Verification

Lab VM (shared host), Go 1.27.4, round tree without the overlay harness and boundary review test:

| Command | Result |
|---|---|
| `make check` (with the committed schema baseline), `make build-all` | exit 0 |
| `make test` (race) | exit 0 (1317 `--- PASS`, 56 skips) |
| `sudo make test-abuse` | exit 0 (242 `--- PASS`, 0 skips), rerun after the last test change |
| `sudo make test-lab` | exit 0, 42 `=passed` lines |
| `TestLinuxNFTNamespaceSmoke` as root | exit 0 |
| `TestAB03_AB10_AB11_AB12_NFTPackets` as root | exit 0, 31 `--- PASS` |
| `TestAB03_AB11_NFTPacketMatrix` as root | exit 0, 59 `--- PASS` |
| `test/wgpacket` as root | exit 0, 3 `--- PASS` |
| `go test ./internal/agent/... ./internal/cli/...` as root | exit 0 (862 `--- PASS`, 4 skips) |
| Fuzz, 60 s per target: `FuzzParsePending`, `FuzzParse` (identity), `FuzzHandshakeNetlink`, `FuzzHandshakeFamily`, `FuzzHandshakeUAPI`, `FuzzTableReadback` | all exit 0 |

Only the targets new or changed in this round were fuzzed. Root nftables rules, links and forwarding sysctls were unchanged and no `zhlab-` object remained.

Earlier VM runs failed on the items under "Fixed during integration" and on one test that was skipped under root, which the abuse gate rejects; it now repeats itself in an unprivileged child process.

## Not finished

- `zedhubd` has no process bootstrap. The integration plan listed open contracts; ADR-107 to ADR-110, decided on 2026-12-04, settle the first network ID, the initial protected record, `down` and `up` success. PG-38 (process ownership) and PG-39 (peer names, pending abandonment) stay open. None of ADR-107 to ADR-110 is implemented.
- ADR-104 (interface name field) and ADR-106 (close-only command) are not implemented.
- The security review (U139) found that a failed enrollment leaves the pre-auth key in the decoded local request payload, contrary to P1-11 section 9. The defect is open; its test is not committed yet.
- P1-13 stays unimplemented beyond the scenario scaffold.
