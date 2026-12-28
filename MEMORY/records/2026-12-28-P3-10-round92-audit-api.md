# Round 92: audit API, export and retention (P3-10)

Date: 2026-12-28. Decisions: ADR-210 and ADR-211, both by delegation of the product owner, who can reopen them. Verification status: passed on the lab VM.

## What changed

- `GET /api/v1/audit-events` lists audit events with filters and pages, and exports them as NDJSON ([routes](../../internal/controller/httpapi/auditroutes.go), [store](../../internal/controller/store/sqlite/repo_audit.go)).
- A catalog holds every audit action with the metadata keys that a reader may see ([audit.go](../../internal/controller/store/audit.go)). An action outside the catalog cannot be written.
- The controller removes audit events older than 365 days every hour and records that with the count and the limit.
- Deleting an account writes one `role.revoke` for each role that it loses. `session.revoke` holds the number of ended sessions. `grant.revoke` names the grant.
- The policy routes return `nodesWithoutPortFilter` (PG-55).
- No migration, no protocol change and no change in the agent or relay.

## Found by the review and fixed before the gate

An agy agent reviewed the code. These findings were real:

- The notice of PG-55 named every old node of the network. A node whose own rules are only for ping keeps its peers (ADR-202) and is not on the list any more.
- Pruning with a limit later than the time of its own event could delete that event in the next batch. The store refuses this now.
- A clock near the lowest possible time could wrap the limit around and delete all events. The controller prunes nothing with a clock before 1971.
- Someone without the right to read events could hold one of the two export places for a moment. The right is checked first now.
- `policyWarnings` was shown for unknown actions, and could be shown empty.

## Verification

No CI exists (ADR-025).

| Check | Revision | Result |
|---|---|---|
| Full gate on the lab VM, Ubuntu 26.04.1, kernel 7.0.0-48, Go 1.27.5 (`make check`, race tests, root tests, overlay lab) | `caedf4e` | passed |
| End-to-end test as root, then `test/lab/join.sh`, `test/lab/acl.sh`, `test/lab/dns.sh`, one after the other | `caedf4e` | passed, every step |
| `scripts/build-all.sh` | `caedf4e` | passed |
| All 16 fuzz targets of Phase 3, 60 s each, laptop | `caedf4e` | no finding |
| `BenchmarkQueryAuditEvents`, 100,000 events, laptop | same | one page 0.3 to 0.5 ms; a filter without a match 109 to 116 ms |

Tests: [audit_test.go](../../internal/controller/httpapi/audit_test.go) and the route table `TestAB15_RBACRouteMatrix` (HTTP), [audit_query_test.go](../../internal/controller/store/sqlite/audit_query_test.go) (visibility, filters, order, pruning, deleted accounts), [audit_test.go](../../internal/controller/store/audit_test.go) (metadata, catalog), `TestAuditRetentionSchedule` ([maintenance_test.go](../../internal/controller/serve/maintenance_test.go)). `TestSQLite_AccountAuditFaults` is new evidence for older code: it injects a failure into 15 account and session changes and compares every table.

## Limits

- The audit log is not tamper-evident for someone who can write to the database file.
- Retention follows the clock of the controller.
- Filters other than network and time read every event in their scope. That is fast enough for 100,000 events and not measured beyond.
- The Phase 3 exit is not decided in this round. See the [evidence map](2026-12-28-phase-3-exit-evidence.md).
