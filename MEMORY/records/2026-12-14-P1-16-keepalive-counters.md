# P1-16: Netmap keepalive counters

**Status:** Implementation completed 2026-12-14; Linux race, abuse and lab runs on this change are not recorded.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-14 |
| Task | P1-16 |
| Title | In-process sent and skipped counters for the netmap keepalive |
| Author / reviewer | Claude Code for the product owner / not reviewed yet |
| Outcome | Implementation completed |
| Specification status | Specified in the observability catalog and [P1-16](../specs/P1-16-netmap-keepalive.md) |
| Related ADRs | ADR-124, ADR-139, ADR-146 |

## Purpose

The observability catalog planned two keepalive counters, and no code recorded them. Operators could not tell whether idle streams received keepalives or lost them to a busy queue.

## Scope and boundaries

`AdmissionSnapshot` gains `KeepaliveSent` and `KeepaliveSkipped`, next to the existing admission counters. No metrics endpoint is added: no Prometheus exporter exists in the controller, and its contract is undecided (PG-27, [metrics specification](../specs/P1-xx-metrics.md)). Keepalive timing, queue behavior and the protocol are unchanged.

## Specification and task references

[P1-16 card](../../TASKS/PHASE-1-CORE-OVERLAY.md), [observability catalog](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md), [task conventions](../../TASKS/00-TASK-CONVENTIONS.md). No deviation from an accepted ADR.

## Before and after

Before, a delivered keepalive and a skipped keepalive left no count. After, a completed keepalive write increments `KeepaliveSent`. A due keepalive that finds no room in the subscriber queue increments `KeepaliveSkipped` once, however many times queue activity makes the sender recheck it.

## Decisions and rationale

- A failed or timed-out write is not counted as sent; the write deadline has its own counter.
- A pending queue entry counts as `queue_full`. The sender never queues a keepalive behind a pending netmap, so the remaining slots are not available to it. The catalog entry now says this.
- A queue that closes with its stream is not a skip.

## Security and privacy

AB-21: both values are unlabelled totals and counting writes no log line. AB-26: a stream that did not opt in changes neither counter. No key, identity, authorization or parser behavior changes.

## Validation and evidence

| Check | Method / environment | Actual result | Non-sensitive evidence reference |
|---|---|---|---|
| Full test suite | `go test -count=1 ./...`, Windows, Go 1.27.4 | Passed (51 packages ok) | Local run, 2026-12-14 |
| Mutation check | Count every recheck; count failed writes; disconnect the skip callback | Each made a new test fail | `keepalive_metrics_test.go` |
| Lint, vet, staticcheck | `scripts/check.sh` steps, Windows; `GOOS=linux go vet` on the controller and abuse packages | Passed | Local run |
| gosec | `scripts/check.sh` step, Windows | Failed on the existing Windows-only `serve/files_other.go` (G304); the changed package passes alone | Local run |
| govulncheck | `govulncheck ./...` | Failed: six Go 1.27.4 standard library advisories, fixed in 1.27.5; not caused by this change | GO-2026-7037, 7038, 7039, 7049, 7051, 7052 |
| Race detector | `go test -race` | Not run: no C compiler on this host | Not applicable |
| Linux abuse, race and overlay lab | Shared lab VM | Not run | Not applicable |

## Compatibility and operations

No protocol, storage or configuration change. Reverting the commit removes the counters without migration.

## Open questions and follow-up

PG-27 must be decided before an exporter publishes the counters under their catalog names. The operator tunnel run (ADR-119, ADR-147) remains on P1-14.

## Completion and limitations

The counters are implemented and covered by unit and Connect-level tests with a fake stream. `make check` does not pass as a whole on this host for the two reasons above. This record does not close P1-16 or Phase 1.
