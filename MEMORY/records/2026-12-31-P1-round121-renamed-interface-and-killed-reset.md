# Round 121: changed interface name after a crash, killed identity reset

**Date:** 2026-12-31. **Tasks:** P1-05, P1-09, P1-10 (PG-49 (g) and (h)). **Decision:** ADR-239.

## What changed

A killed Linux agent leaves its filter table. If the administrator then changed `interfaceName`, the next start refused that table and stopped. Now the start replaces it in one transaction. It does so only for an intact table of this agent, with its protected record, whose interface no longer exists.

## Tests

| Test | Where | What it shows |
|---|---|---|
| `TestAB10_ManagerReplacesTableOfRenamedInterface` | Any system | One transaction; no change without the record, with the interface present, with an unknown answer, or with a changed rule |
| `TestAB10_NFTRenamedInterface` | Linux, root, real nftables in a namespace | Refused while the old interface exists, replaced after it is gone, with an open gate in the old table |
| `TestAB10_ResetKilledAtEachStep` | Linux, root | A process killed with SIGKILL before each removal and sync leaves the marker or a finished reset; repeating completes it |

SIGKILL does not lose written data, so the reset after a power failure is not tested.

## Gates

All results are for `1126ee9`; later commits of this round change this record only.

| Check | Where | Result |
|---|---|---|
| `make check` | Lab VM | Pass |
| `go test -race ./...` | Lab VM | Pass |
| Agent and abuse tests as root | Lab VM | Pass |
| Packet tests of nftables and WireGuard in namespaces (`ZEDHUB_TEST_NFT_NETNS=1`, `ZEDHUB_TEST_NFT_PACKETS=1`, `ZEDHUB_TEST_WG_PACKETS=1`) | Lab VM | Pass |
| Overlay lab (`test/lab/overlay/run.sh`) | Lab VM | Pass |
| Lint for Linux and Windows, gosec, govulncheck, gitleaks, protocol check, builds | Windows laptop | Pass, on the same code |
