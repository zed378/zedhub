# Round 103: agent metrics and connection state (P4-08)

Date: 2026-12-30. Decision: ADR-221. Specification: [P4-08](../specs/P4-08-metrics-logs-alerts.md), round 2 of 3. Verification status: tests on Windows 11 and the full gate on Linux. No installed Windows agent has run the new command (P4-06).

## What changed

- **API:** nodes have `connected` and `lastSeenAt`, relays have `lastFetchedAt` ([meaning](../../docs/API/01-MANAGEMENT-API.md#connection-state)). The values come from the memory of the controller, so a restart clears them. The controller remembers at most 4096 nodes. Join requests have none of these fields.
- **Console:** the device and relay pages show these values. "Unknown" appears only when an older controller does not send the field.
- **Agent:** [`zedhub metrics`](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md#agent-catalog) prints Prometheus text through the local control socket, with the same access as `zedhub status`. The agent opens no listener.
- **Tests on Windows:** four tests in `test/abuse` still expected Windows to be unsupported, although it has protected storage and the pipe since round 99. Three of them failed there. They now test the real storage. The pipe test of an ordinary account can only check that nothing is left behind, because the pipe belongs to administrators.
- `TestAB20_WindowsPipeRefusesOthers` failed at times, because the test denied its own server the next pipe instance. The client now runs with a restricted token.

Opencode wrote the agent part and its tests; the coordinator reviewed and shortened it, and wrote the rest.

## Verification

No CI exists (ADR-025).

| Check | Result |
|---|---|
| Tests on Windows 11 | 8532 passed, 5 skipped, 2 failed. The two failures were the outdated tests above; after the correction `test/abuse` has 328 passed, 0 failed and 2 skipped, which need root on Linux |
| Console | `svelte-check` 0 errors, Vitest 80 passed, Playwright 130 passed against a real local controller |
| Lint set on a clean checkout | All eleven checks passed |
| Lab VM on `afce5ae`: `make check`, race tests, root tests, overlay lab | All steps passed, with Go 1.27.5: 101 packages in the race run and 40 in the root run |

Abuse cases with new tests:

- **AB-20:** the metrics need the same access as the status, on Linux and on the Windows pipe.
- **AB-21:** marked names, addresses and errors do not appear in the metrics of the agent.

## Not verified

- `zedhub metrics` against an installed service on Windows or macOS.
- The alerts against real failures (round 104).
