# Round 104: alert exercise in the lab (P4-08)

Date: 2026-12-30. Decision: ADR-221. Specification: [P4-08](../specs/P4-08-metrics-logs-alerts.md), round 3 of 3. Verification status: lab VM only, with real binaries in namespaces. No deployment has used the alerts yet.

## What changed

- [`test/lab/alerts.sh`](../../test/lab/README.md#alert-exercise-p4-08) runs a real Prometheus beside the controller and one beside a relay, causes one fault after the other, and measures when the alert starts and ends.
- `test/lab/relay.sh` reads the metrics of both relays. The two checks that it skipped since Phase 2 now run (PG-53 (b)).
- `test/lab/cmd/relayrefuse` offers refused tokens to a relay. It is a lab tool and in no release.

## Method

All windows of the rules are divided by 12, and Prometheus scrapes each second. The thresholds are the ones of [`deploy/prometheus/zedhub-alerts.yml`](../../deploy/prometheus/zedhub-alerts.yml). So the times below show that a fault leads to its alert. They are not the times of a deployment, which has the full windows and a scrape every 15 s. Every step also fails when an alert fires that the step did not cause.

## Verification

No CI exists (ADR-025). Lab VM, Go 1.27.5, Prometheus 3.17.0, second run:

| Fault | Alert | Started after | Ended after |
|---|---|---|---|
| None for 60 s | None | | |
| Refused relay tokens | `ZedhubRelayAbuse` | 6.1 s | 45.6 s |
| Low limit for open files | `ZedhubFilesNearlyExhausted` | 2.3 s | 1.7 s |
| Certificate that ends in a day | `ZedhubRelayCertificateExpiring` | 2.4 s | not measured |
| Locked database | `ZedhubDatabaseUnavailable` | 17.0 s | 1.7 s |
| Receiver of a pair stopped | `ZedhubRelayDrops` | 1.8 s | not measured |
| Relay stopped | `ZedhubComponentDown` | 11.6 s | 1.7 s |
| Controller stopped | `ZedhubComponentDown` | 11.6 s | not measured |
| Controller stopped, seen by the relay | `ZedhubRelayStale` | 298.4 s | not measured |

- The relay state becomes stale after its lifetime in the program, which the scaled rules do not shorten.
- TCP over the relay, two transfers each: 52.2 and 46.5 Mbit/s without a scrape, 46.1 and 46.3 Mbit/s with a scrape each second. Two samples are too few to tell a cost from noise. The lab shapes no bandwidth, so these numbers are no capacity.
- The first run failed in the throughput step, because the setup allows ping only. The script now publishes a policy for the test port. All alert steps of that run passed with similar times.
- `test/lab/relay.sh` passed all checks. Relay 1 carried nothing while relay 2 was nearer (0 and 23040 bytes), and no relay had more than the two directed pairs of A and B after C tried.
- Lint set on a clean checkout of `f7773ef`: all eleven checks passed. Lab VM gate on the same commit: `make check`, race tests (103 packages), root tests (42 packages) and the overlay lab all passed.

Abuse cases: AB-09 (the metrics count pairs and name none), AB-21 (no key or token in the evidence of both scripts), AB-08 (refused tokens raise an alert).

## Not verified

- `ZedhubNetmapDeliveryFailing`, `ZedhubAPIErrors`, `ZedhubLoginAbuse` and `ZedhubDiskNearlyFull` in the lab. The `promtool` tests cover their rules.
- Notification channels. The operator owns them (ADR-221).
- `zedhub metrics` on an installed Windows or macOS agent (P4-06, P4-07).
