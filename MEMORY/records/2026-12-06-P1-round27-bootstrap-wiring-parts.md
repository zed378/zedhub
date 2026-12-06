# Round 26/27 record: enrollment preparer, lock-free parts of ADR-104 to ADR-111

**Date:** 2026-12-06. **Branch:** wip/round-26, merged to main after the gates below.

## What changed

- New `internal/agent/enrollflow` preparer: pending enrollment file (ADR-105), initial protected record (ADR-108), `--network` binding (ADR-107), key buffer erased on every path.
- Config field `interfaceName` (ADR-104); runtime, lifecycle, localapi and CLI carry the `network` field and the `NOT_CONNECTED` outcome (ADR-107, ADR-110).
- Filter close-only seam for a refused nftables version (ADR-106); installer uses it once.
- Daemon supervisor, adapter guards, receiver revision-floor seeding hooks, restart-continuity abuse tests, overlay lab scaffold.
- Receiver fix found by the new restart test: a snapshot from a lower `history_epoch` is now refused even when its revision is higher (AB-10).

## Evidence (VM infra lab host, root and non-root, local only; no CI, ADR-025)

| Gate | Result |
|---|---|
| make check | 0 (after one QF1001 fix) |
| make test (race) | 1517 pass, 44 skip, 0 fail |
| sudo make test-abuse | 321 pass, 0 skip |
| make build-all | 0 |
| make test-lab | 42 assertions |
| nft smoke / packets / matrix | ok / 31 / 61 |
| root agent suite | 988 pass, 4 skip, 0 fail |
| fuzz 60 s | config FuzzParse, FuzzLocalSocketDecode, FuzzUpPayload, FuzzResolvePeerSelector: pass |
| zhlab objects left, root state hash | 0, unchanged |

The first full run had 1 failing test (the epoch regression above) and the lint finding; both were fixed and the three affected gates rerun. The remaining gates were not rerun after those two small edits.

## Not established

`cmd/zedhubd` still has no process bootstrap, no `agent.lock` (ADR-111, PG-38), no overlay scenario S1 to S8 run. PG-39, PG-35, PG-36 stay open. Pending-key erasure on a failed enrollment is covered by TestAB21 but not by an end-to-end daemon run.
