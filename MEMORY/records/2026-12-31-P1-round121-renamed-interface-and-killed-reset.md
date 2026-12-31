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

@@GATES@@
