# Round 122: a retired relay key does not hand signing back

**Date:** 2026-12-31. **Tasks:** P2-04, P2-06 (PG-53 (d) and (f)). **Decision:** ADR-240.

## What changed

- A relay signing key signs only until its successor becomes active. Before, `relay-key retire --force-no-signing` within 10 minutes after a rotation made the previous key sign again.
- The two places that choose the signing key share one rule now (`RelaySigningKey.MaySign`).
- Task texts: Q-09 is shown as answered, and P5-07 and P5-10 name AB-26 too.

## Tests

| Test | What it shows |
|---|---|
| `TestAB08_ForcedRetirementLeavesNoSigningKey` | With a real database: nothing signs, the old key still verifies, and a new key can be made at once |
| `TestAB08_SelectNeverReturnsToASupersededKey` | The choice before the successor, at its activation, and until the end of the overlap |

## Gates

Results for `08207b2`:

- Laptop: the full lint passed.
- Lab VM: `make check`, `go test -race ./...`, the root tests of `test/abuse` and the agent, the packet tests in network namespaces, and the overlay lab passed.
