# P4-08: Metrics, Logs and Alerts

**Status:** Accepted for implementation with ADR-221 on 2026-12-30, by delegation of the product owner. Where this text and ADR-221 differ, ADR-221 applies. Nothing in this document claims that an exporter, an alert rule or an API field exists.

This specification describes how the controller, the relay and the agent export their operating state, which alerts Zedhub ships, and what the management API says about connected devices and relays. It replaces the open parts of the [first metrics specification](P1-xx-metrics.md) and follows the [feature specification template](../../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md). All limits are initial values.

## 01 — Metadata and traceability

| Field | Value |
|---|---|
| Task and phase | P4-08, Phase 4; surfaces: controller, relay, agent, cli, console, infra |
| Preceding gate | Phase 3 exit accepted (ADR-212). The checks on Windows and macOS wait for P4-06 and P4-07 |
| Baseline | Specification of 2026-12-02 with ADR-001 to ADR-220; written 2026-12-30 |
| Decisions | ADR-221 (this task), ADR-124, ADR-125, ADR-130, ADR-139, ADR-144, ADR-166, ADR-190, ADR-195, ADR-210, ADR-220 |
| Traceability | [FR-43](../../docs/PLAN/02-REQUIREMENTS.md), [NFR-12, NFR-27](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md), [AC-23](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md); AB-05, AB-08, AB-09, AB-21; DET-02, DET-05, DET-07, DET-08 |
| Backlog | Answers PG-27, PG-28 and PG-60; fills the alert part of PG-23; closes PG-53 (b) for the relay metrics |

## 02 — Problem and intended outcome

The processes count much of what an operator needs, but nobody can read the counters. An operator learns about a stopped relay or a full disk from users. After this task the operator points a self-run Prometheus at the controller and the relays, loads the shipped alert rules, and finds a runbook step for each alert. The console shows whether a device is connected and when a relay last fetched its state.

## 03 — Scope, exclusions and dependencies

**Included:** a metrics listener in the controller and the relay, `zedhub metrics` for the agent, the metric catalog, alert rules with tests, runbook steps, and the fields of PG-60 in the API and the console.

**Excluded:** a built-in notifier (ADR-130), dashboards, traces, log shipping, push export, metrics per node, network or relay, and a stored history of connections.

**Dependencies:** no new Go module. The text format is written by [`internal/obs/metrics`](../../internal/obs/metrics/registry.go). `promtool` is only a test tool of the lab and is optional on a developer machine.

## 04 — Actors, ownership and permissions

| Actor | Access |
|---|---|
| Operator of the controller or relay host | Turns the listener on and runs the collector |
| Any local account on that host | Can read the metrics while the listener is on. They hold aggregates only |
| Administrator or operator group on a node | `zedhub metrics`, the same access as `zedhub status` |
| Accounts with `node:read` or `relay:read` | The fields of section 17, inside their networks |

## 05 — User flows and state transitions

| Event | Result |
|---|---|
| Process starts without the setting | No listener. Counting goes on in memory |
| Process starts with a loopback address | The listener serves `GET /metrics` |
| The address is not loopback, or the port is taken | The process refuses to start and names the setting, not the value |
| The listener fails later | One log line. The service itself continues |
| Process restarts | Counters start at zero, which Prometheus handles |
| Shutdown | The listener closes first. It gets no time budget of its own |

## 06 — Functional requirements

Labels are `outcome` and `reason` only, each with a fixed list of values. All series exist from the start. Names below omit the prefix `zedhub_`.

**Controller**

| Metric | Type, labels | Meaning |
|---|---|---|
| `controller_database_up` | gauge | 1 if the last maintenance pass reached the database |
| `controller_maintenance_failures_total` | counter | Failed maintenance passes |
| `controller_netmap_poll_failures_total` | counter | Failed reads of the change queue; streams end when this happens |
| `controller_streams_active` | gauge | Control streams of nodes, one for each connected node |
| `controller_streams_closed_total` | counter, `reason` | `queue_overflow`, `write_deadline`, `replaced`, `join_timeout` |
| `controller_rejected_total` | counter, `reason` | Refused before a stream exists: `tls_concurrency`, `tls_rate`, `tls_deadline`, `hello_rate`, `hello_slot`, `identity`, `proof_rate`, `proof_worker`, `stream_cap` |
| `controller_challenges_total` | counter, `outcome` | Results of challenge, proof, enrollment and key change |
| `controller_api_requests_total` | counter, `reason` | `ok`, `client_error`, `unauthorized`, `forbidden`, `rate_limited`, `server_error` |
| `controller_api_request_duration_seconds` | histogram | Time until the answer; exports of audit events are not counted |
| `controller_login_total` | counter, `outcome` | Completed logins and refused login steps |
| `controller_relays` | gauge, `reason` | Enabled relays: `current` or `stale` (no state fetched for 10 minutes) |
| `control_keepalive_sent_total`, `control_keepalive_skipped_total` | counter | As in the existing catalog |

**Relay**

| Metric | Type, labels | Meaning |
|---|---|---|
| `relay_connections_active`, `relay_pairs_active` | gauge | Connections and pairs |
| `relay_forwarded_bytes_total`, `relay_forwarded_frames_total` | counter, `reason` | `received` or `sent` |
| `relay_dropped_frames_total` | counter, `reason` | The drop reasons of the forwarder |
| `relay_rejected_total` | counter, `reason` | The refusal reasons of the forwarder |
| `relay_pairs_closed_total` | counter, `reason` | The close reasons of the forwarder |
| `relay_state_fresh` | gauge | 1 while the state from the controller is valid (ADR-166) |
| `relay_certificate_expiry_seconds` | gauge | Unix time at which the certificate in use ends |
| `stun_requests_total` | counter, `reason` | `served` and the refusal reasons of the STUN server |
| `stun_source_evictions_total` | counter | Sources dropped from the full rate limit table |

**Agent** (`zedhub metrics`)

| Metric | Type, labels | Meaning |
|---|---|---|
| `agent_control_connected` | gauge | 1 while the control stream is up |
| `agent_gate_open` | gauge | 1 while the packet filter admits traffic |
| `agent_peers` | gauge, `reason` | `direct`, `relay`, `none` |
| `agent_events_total` | counter, `outcome` | Event lines of the agent, by result |

**Every process:** `process_start_time_seconds`, `process_goroutines`, `process_heap_bytes`, and on Linux `process_open_files`, `process_max_files`. The controller adds `controller_disk_free_bytes` and `controller_disk_size_bytes` for the file system of its database.

## 07 — Quality targets and measurement

At most 512 series and 64 KiB of text for each process. The histogram has the bounds 0.005, 0.025, 0.1, 0.25, 1, 2.5 and 10 s. The scrape interval is 15 s (ADR-124). An update costs one lock or one atomic operation and allocates nothing after the start. The relay counts with the atomics that it has today, so forwarding gets no new work per frame. The lab compares relay throughput with and without scraping; the difference is recorded, not promised.

## 08 — Architecture and trust boundaries

```text
counters in the process --> registry --> loopback listener --> collector on the same host
public tunnel, overlay, other hosts --X--> metrics
```

A scrape reads counters that exist in memory. It never queries the database, a peer or the kernel filter. Values that need such a read (database, disk, relays) come from the maintenance pass and are at most one pass old. A registry function copies snapshot values such as `AdmissionSnapshot` and `forward.Stats` at scrape time.

## 09 — Control protocol contract

Unchanged. Metrics use a separate listener and never the port of the control protocol, so the tunnel cannot route to them.

## 10 — Data plane and WireGuard

Unchanged. No metric needs a hook on each packet of the agent.

## 11 — Agent and local host integration

`zedhub metrics` asks the running agent through the local control API and prints the Prometheus text. An administrator who wants it in Prometheus writes it to a file for the text collector of the node exporter with a timer. The agent opens no listener, so no other local account can read it.

## 12 — NAT traversal, roaming and path selection

`agent_peers` shows how many peers use a direct path or a relay. No metric holds an address, a NAT type or a relay name.

## 13 — Relay behavior and resource limits

The relay reads `metricsListen` from its configuration. The listener is separate from the forwarding port and the STUN port. Byte counts are totals for the whole relay, because a count per pair would show who talks to whom (AB-09).

## 14 — Keys, enrollment and lifecycle

Unchanged. The expiry time of the relay certificate is the only value that comes from key files, and it is public.

## 15 — Identity, admin authorization and network ACL

The metrics listener has no login. It accepts loopback addresses only, and the metrics hold no identity. The new API fields use the existing permissions; a user without access to a network sees nothing about its devices.

## 16 — Data model, transactions and migration

No migration. The time of the last contact is kept in memory and is unknown after a restart of the controller, until the device or relay connects again. Storing it would add a write for each reconnect of each device.

## 17 — REST API, CLI and console

| Surface | Change |
|---|---|
| Node objects | `connected` (boolean) and `lastSeenAt` (UTC time or `null`): now if connected, otherwise the end of the last stream since the controller started |
| Relay objects | `lastFetchedAt` (UTC time or `null`): the last time the relay fetched its state |
| `zedhub-controller serve` | `--metrics-listen 127.0.0.1:<port>`, off by default |
| `zedhub-relay` configuration | `metricsListen`, off by default |
| `zedhub` | `zedhub metrics`, no options |
| Console | A connection column for devices, the last contact for relays, and the note that the values start again with the controller |

`GET /metrics` answers `text/plain; version=0.0.4`. Every other path gives `404`, every other method `405`. The answer of an unavailable agent is the known error of the CLI.

## 18 — Addressing, routing and DNS

Unchanged.

## 19 — Failures, recovery and compatibility

| Failure | Behavior |
|---|---|
| Slow or silent collector | Read and write end after 5 s; at most 4 connections at a time |
| Large request | Headers above 8 KiB are refused; a body is not read |
| Failed maintenance pass | `controller_database_up` is 0; the old values stay |
| Clock step | Durations use the monotonic clock. `stale` uses the wall clock and can be wrong until the next fetch |
| Old console with a new controller | Unknown fields are ignored |
| Old collector rules | A renamed metric needs a changelog entry |

## 20 — Threats, abuse cases, controls and detection

| Case | Control | Test |
|---|---|---|
| AB-21: a secret or an identifier in a metric | Label values are constants; the registry refuses any other value | Run the controller, relay and agent with marked keys, tokens, names and addresses; search the whole answer for the marks and for UUID, address and key patterns |
| AB-05: growth or load through scraping | All series exist from the start; connection, time and size limits | Many strange requests leave the number of series unchanged; slow collectors do not delay a control stream or the shutdown |
| AB-09: the relay shows who talks to whom | Totals only | The answer of a relay with two pairs does not differ from one pair with the same traffic, except in totals |
| AB-08: misuse of the relay | `relay_rejected_total` with `auth` and `proof` | Refused tokens raise exactly these values and the alert |
| The metrics reach the public side | Separate loopback listener | `GET /metrics` on the public port returns no metrics; a public or unspecified address stops the start |

## 21 — Test plan, acceptance and evidence

- **Unit:** the exact catalog as a golden text, limits of the registry, histogram bounds, the mapping of every reason, configuration of the listeners.
- **Abuse:** the tests of section 20 under `TestAB05_`, `TestAB08_`, `TestAB09_` and `TestAB21_`.
- **Integration:** a real controller and relay on loopback, with scrapes while streams come and go, under the race detector.
- **Alerts:** each rule has a test file for `promtool`; a Go test checks that every rule names an existing metric and an existing runbook heading.
- **Lab:** stop the relay, make the database unavailable, replace a certificate with one that ends soon, and send refused tokens. Record which value changes and after how long.
- **Console:** Vitest and Playwright for the new columns; the contract test covers the new fields.

The task is done when these pass, the full gate is green, and the catalog in the [observability document](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) matches the golden text. The Windows and macOS runs stay open with P4-06 and P4-07.

## 22 — Delivery, operations, documentation and open decisions

Delivery in rounds: (1) registry, listeners, controller and relay metrics, alert rules and runbooks; (2) agent metrics, API fields and console; (3) the lab exercise.

**Alert rules** are in `deploy/prometheus/zedhub-alerts.yml`. First thresholds:

| Alert | Condition |
|---|---|
| Component down | No scrape for 2 minutes |
| Database unavailable | `controller_database_up` is 0 for 2 minutes |
| Netmap delivery failing | Poll failures or queue overflows in the last 5 minutes |
| API errors | Any `server_error` in the last 5 minutes. A failed audit write ends the change with this result |
| Relay stale | A `stale` relay for 5 minutes, or `relay_state_fresh` is 0 for 2 minutes |
| Relay certificate ends | Less than 14 days left |
| Relay drops | More than 1 % of the frames in 10 minutes |
| Login abuse | More than 30 failed logins in 10 minutes |
| Relay abuse | More than 30 refused tokens or proofs in 10 minutes |
| Disk nearly full | Less than 10 % free |
| Files nearly used up | More than 80 % of the limit |

**Open:** whether the owner wants metrics on an address of the overlay, so that one Prometheus can reach all hosts without another tool.
