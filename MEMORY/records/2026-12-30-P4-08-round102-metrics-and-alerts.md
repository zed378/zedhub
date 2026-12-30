# Round 102: metrics of the controller and the relay, alert rules (P4-08)

Date: 2026-12-30. Decision: ADR-221, made by delegation; the owner can reopen it. Specification: [P4-08](../specs/P4-08-metrics-logs-alerts.md), round 1 of 3. Verification status: tests on Windows 11 and the full gate on Linux. No alert has fired against a running installation yet.

## What changed

- **Registry:** [`internal/obs/metrics`](../../internal/obs/metrics/registry.go) got histograms, a limit of 512 series and totals that are copied from existing counters. [`server.go`](../../internal/obs/metrics/server.go) serves them on loopback only, with limits for connections, time and size.
- **Controller:** `--metrics-listen`, off by default. [`telemetry.go`](../../internal/controller/serve/telemetry.go) holds the catalog. A scrape reads memory only, never the database.
- **Relay:** `metricsListen` in the configuration, off by default. [`relaymetrics`](../../internal/relay/relaymetrics/metrics.go) copies the counters that the forwarder and the STUN server already had. The metrics listener closes before the workers stop.
- **Alerts:** 11 rules, an example configuration and tests in [`deploy/prometheus`](../../deploy/prometheus/zedhub-alerts.yml), and a [runbook section](../../docs/DEVOPS/03-RUNBOOKS.md#alerts) for each rule. All thresholds are initial values.
- **Checks against drift:** tests fail if a metric is missing in the [observability document](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md), or if a rule names an unknown metric or runbook section.

## Verification

No CI exists (ADR-025).

| Check | Result |
|---|---|
| Tests on Windows 11 | 3218 passed, 0 failed, 1 skipped (`TestServiceUnsupported`), in the packages of the controller, the relay, the CLI, the commands and the metrics. `test/abuse` was not part of this run; it has three older failures on Windows, because the tests still expect an unsupported system. Round 103 corrects them |
| `promtool` 3.17.0: configuration, rules and rule tests | Passed. The hash of the download was compared with the list of the release |
| Lint set on a clean checkout of `49285d5` | One finding: gosec G304 in the reader of open files (`process_linux.go`). `716e182` opens the folder by a fixed path; a full gosec run for Linux and golangci-lint on that package are clean there. The other ten checks passed |
| Lab VM on `716e182`: `make check`, race tests, root tests, overlay lab | All steps passed, with Go 1.27.5: 100 packages in the race run and 39 in the root run. An earlier run on `49285d5` failed in `make check` because of the gosec finding |

Abuse cases with new tests:

- **AB-21:** marked names, addresses, tokens and keys do not appear in the answers of a real controller and a relay with traffic.
- **AB-09:** two pairs give the same series as one pair.
- **AB-08:** refused tokens and proofs raise only their own values.
- **AB-05:** a refused label adds no series, silent collectors and large requests are cut off, and a stalled collector does not delay the shutdown.

## Not verified

- The alerts against real failures, and the relay throughput with and without scraping (round 3).
- The disk and open file values on anything but Linux; other systems do not export them.

## Left in P4-08

`zedhub metrics`, `connected` and `lastSeenAt` for devices, `lastFetchedAt` for relays, their columns in the console (PG-60), and the lab exercise.
