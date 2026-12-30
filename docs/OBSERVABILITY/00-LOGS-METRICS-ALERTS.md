# 00 — Logs, Metrics, and Alerts

**Status:** Specified — baseline dated 2026-12-02.

This document specifies operational observability for the controller, relays, and agents. It provides operators with evidence about service health and failures while preserving private keys, credentials, and user traffic confidentiality.

## Principles

- Observability is for service operation and security detection; it is not a second store for application secrets or user traffic.
- The controller and relays forward or coordinate encrypted traffic and never observe plaintext user traffic.
- Logs, metrics, traces, and alert payloads contain no private keys, pre-auth keys, API tokens, session cookies, passwords, TOTP secrets, or plaintext user traffic.
- Events needed to account for administrative state changes are audit records, not ordinary operational logs. State and audit event commit atomically.
- Operational logs and audit records have separate access and retention policies. Under Q-10, audit events are retained for `1 year` and operational logs for `30 days` (both `initial value`).

See [security controls](../SECURITY/05-SECURITY-CONTROLS-BASELINE.md) and [detection and incident response](../SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md) for security requirements and response procedures.

## Operational logs

Components emit structured operational events with a timestamp, component identity, severity, event name, and safe diagnostic context. Events should describe outcomes and failure categories, not dump request bodies or protocol payloads. Errors returned to clients follow [API standards](../API/00-API-STANDARDS.md) and do not include internal stack traces.

The agent, controller, and relay must redact sensitive fields before logging. Log context must not include credentials, private key material, session identifiers, plaintext packets, or unbounded client-controlled strings. Where correlation is needed, use an explicitly designed non-secret correlation identifier; do not use a credential as a correlation value.

Diagnostic output must not turn packet capture or verbose protocol payload logging into a routine operational path. Troubleshooting guidance may request bounded, redacted metadata only. Under ADR-125 (PG-29), there is no sensitive diagnostic mode. Under ADR-141, `diag.ScanForSecretPatterns` takes a `context.Context` with a caller-set `5 s` deadline (`initial value`); cancellation and read failures return a fixed error without diagnostic content. The caller owns the reader and must arrange for any in-flight read to unblock.

Operational logs from `zedhubd` and `zedhub-controller` write to `stderr` as `slog` text using the fixed category fields defined below, with UTC timestamps from the host clock (ADR-125). Log rotation and retention belong to `journald` or the service manager, applying Q-10's `30 days` (`initial value`) retention policy for operational logs.

### Agent events (`zedhubd`)

*Status:* Implemented and wired in `internal/agent/bootstrap` (`events_agent.go`, `run_agent.go`). Unit tests for Linux and Windows (`internal/agent/bootstrap/events_agent_test.go`, `events_exit_agent_test.go`, `attempt_agent_test.go`), `test/abuse/ab_agent_events_test.go`, and overlay lab runs exercise it; in historical round-33 overlay lab S4(e1) failure output, `zedhubd` emitted `phase=recovery event=startup outcome=failure`, and the R39 coordinator reports S1 to S4 passing (including S4(e1) after `CloseGateOnVersionRefusal` wiring).

On Linux, `zedhubd` writes sanitized `slog` text lines to `Options.Stderr` (`io.Discard` when `nil`, normally `stderr` under systemd/`journald` per `ADR-125`) through a single mutex-serialized writer (`EventLogger`) shared with `attemptLogger` (`ControlAttempt`) and `ExitObserver` (`RuntimeExit`). Every line carries `time` (UTC from host clock, `ADR-125`), `level` (`INFO` on success or non-error state change; `ERROR` on failure or isolation failure), `msg="agent event"`, `component=zedhubd`, and fixed allowlisted fields only (never raw dependency errors, private keys, pre-auth keys, tokens, peer addresses, endpoints, node/network/session identifiers, configuration paths, or failure counters, `AB-21`). Whenever `err != nil` or `event == "apply"`, `emit` also appends `detail` from `eventErrorDetail(err)`. Log rotation and retention belong to `journald` or the service manager, and there is no sensitive diagnostic mode (`ADR-125`).

As a Windows service, the agent writes the same lines to the event log `Application` under the source `zedhubd` (ADR-220). Windows manages the size and age of that log.

| `event` | Fields | Allowlisted values and notes |
|---|---|---|
| `startup` | `phase`, `outcome`, `reason` (plus `detail` on failure) | `phase` is `config`, `ownership`, `identity`, `dataplane`, `recovery`, `composition`, `supervisor`, `shutdown`, or `unknown`; `outcome` is `success` or `failure`. Phases report completion (including `supervisor` completion, not socket readiness). |
| `enrollment` | `outcome`, `reason` (plus `detail` on failure) | Covers `PrepareUp` and session binding, including reuse of saved identity (`ADR-105`, `ADR-108`). |
| `control_state` | `state`, `outcome`, `reason` | Driven by `control.ClientConfig.StateObserver`; `state` is `disconnected`, `dialing`, `authenticating`, `connected`, `backoff`, `tls-error`, `dial-failed`, `stopped`, or `unknown`; `outcome=success`, `reason=none`. `tls-error` means that TLS refused the controller. A dial that fails for another reason, such as DNS, a refused connection, a proxy refusal or a timeout, gives `dial-failed`, and a stop request gives `disconnected` (ADR-157). |
| `control_attempt` | `outcome`, `reason`, `detail` | Failed attempts emit `outcome=failure`; `reason` and `detail` use the same fixed category: `tls_error`, `dial_failed`, `auth_failed`, `version_refused`, `sequence_divergence`, `stream_closed`, `keepalive_cap`, `keepalive_silence`, `canceled`, or `other`. `keepalive_cap` identifies exceeding the accepted keepalive rate; it is not a per-message log. `keepalive_silence` means that the stream was silent for 90 s after a keepalive (ADR-189). Classification uses error identity, typed causes and gRPC status codes, never error text. Ambiguous failures use `other`; nil errors emit nothing. |
| `runtime_exit` | `outcome`, `reason`, `detail` | Emitted via `ExitObserver` (`internal/agent/runtime`) when the supervision loop stops on its own (not on process shutdown). Emits `level=ERROR`, `outcome=failure`, `reason=runtime`, and `detail` set to `control_session_stopped`, `lease_check`, `shutdown_failed`, or `other`; nil errors emit nothing. |
| `apply` | `outcome`, `reason`, `detail` | Emitted for netmap installation outcomes, `OnIntegrityError`, and installer lease-check / `Down` failures. |
| `gate` | `state`, `reason` (or `cause`, `outcome`, `reason`, `detail` on isolation failure) | Normal transitions (`INFO`) emit `state` (`open` or `closed`) and `reason` (`startup`, `recovery`, `apply`, `apply_failed`, `integrity`, `lease_expired`, `lease_check_failed`, `down`, or `unknown`); repeated unchanged states are suppressed, and a control disconnect alone never closes or reports closure of a valid offline gate. When `IsolationFailed` is true, emits `ERROR` with `state=unknown`, `cause` set to the trigger reason, `outcome=failure`, `reason=isolation_failed`, and `detail=isolation_failed` (never claiming the kernel gate closed). |
| `disco_key` | `outcome`, `reason` | Answer of the controller to the disco key registration: `registered` or `refused`. |
| `disco_probe`, `disco_hint` | `outcome`, `reason` | Counters of the probe manager, at most one line per reason and minute. Probes: `none`, `malformed`, `rate_limited`, `unknown_peer`, `auth_failed`, `replay`, `mismatch`, `queue_full`, `other`. Hints: `accepted`, `cooldown`, `unknown_peer`, `other`. |
| `prober` | `outcome`, `reason` | Candidate probing, at most one line per reason and minute: `confirmed`, `dormant`, `stale_evicted`, `candidate_refused`, `probe_rate_limited`, `hint_requested`. |
| `candidate_publish` | `outcome`, `reason` | `accepted`, `rejected` (the controller kept fewer candidates), `rate_limited`, `unavailable`. |
| `home_relay` | `outcome`, `reason` | `selected`, `changed`, `lost`, `refused`, `published`. Never names a relay (AB-09). |
| `relay_path` | `outcome`, `reason` | `up` when the first relay pair of a peer becomes usable, `down` when the last one is lost. Pairs stay up while their peers use direct paths. |
| `path_select` | `outcome`, `reason` | A peer changed between relay and direct paths: `upgraded`, `switched` (to another direct path) or `fallback` (the direct path was lost). `direct_rejected` means that a confirmed address failed the last check. It never names the peer. |
| `port_mapping` | `outcome`, `reason`, `protocol` | State of the router mapping (ADR-187): `active`, `not_offered`, `refused`, `unusable` (the router gave a private or forbidden address), `lost` (the lease ended without a renewal) or `removed`. `protocol` is `pcp`, `nat_pmp`, `upnp` or `none`. It never holds an address or a port. |
| `network` | `outcome`, `reason` | `changed`: the host changed network and the agent reacts (ADR-189), at most once per 2 s. `monitor_degraded`: kernel notifications were lost or are unavailable, and only the 5 s check is left until they work again. It never holds an address, an interface or a gateway. |
| `dns` | `outcome`, `reason` | Internal DNS state and hot-path signals (ADR-209): `active`, `disabled`, `unavailable`, `host_failed`, `listen_failed`, `modified_externally`, `restore_failed`, `upstream_failed`, `upstream_loop`, `malformed`, `rate_limited` (anything else maps to `other`). Never contains query names, peer/network names, base domain, split-route domains, addresses, or raw wire bytes (`AB-21`). |
| `subnet_routes` | `outcome`, `reason` | Subnet route state on Linux agents (ADR-214): `accepted` (`outcome=success`, `INFO`), `refused`, `unsupported`, `refresh_failed`, `conflict`, `forwarding_off` (`outcome=failure`, `WARN`; anything else maps to `other`). Answer reasons fire when the controller's answer changes and the node offers at least one prefix. Condition reasons fire only when the condition begins. Never contains prefixes, routes, or identifiers (`AB-21`). |
| `exit` | `outcome`, `reason` | Exit nodes on Linux agents (ADR-216). As an exit: `accepted`, `refused`, `unsupported`, `forwarding_off`. As a client: `selected`, `cleared`, `revoked`. Failures: `choice_unreadable`, `routing_failed`, `save_failed`, `install_failed`, `clear_failed`, `refresh_failed`. Never contains the exit, an address or a resolver (`AB-21`). |

Allowlisted `reason` categories (`eventErrorClass`): `none`, `canceled`, `deadline`, `conflicting_duplicate`, `policy_integrity`, `sequence`, `identity`, `lease_expired`, `isolation_failed`, `filter_unavailable`, `credential`, `enrollment`, `identity_state`, `protected_state`, `binding`, `network_required`, `config`, `ownership`, `shutdown`, `startup`, `resource_exhausted`, `unauthenticated`, `permission_denied`, `unavailable`, `failure`. Arbitrary unmapped errors emit `failure`, unrecognized phase/reason/state inputs map to `unknown`, and `runtime_exit` emits `reason=runtime`.

Allowlisted `detail` categories (`eventErrorDetail`): `none`, `cause_stream_closed`, `cause_reconnect`, `cause_apply_failed`, `cause_shutdown`, `cause_view_revoked`, `cause_installer_teardown`, `cause_request_canceled`, `context_canceled`, `nft_timeout`, `context_deadline`, `nft_outcome_unknown`, `nft_command_failed`, `nft_readback`, `nft_version`, `nft_version_probe`, `wg_outcome_unknown`, `wg_verification`, `wg_isolation`, `isolation_failed`, `filter_unavailable`, `other`. (`control_attempt` and `runtime_exit` emit their own fixed `detail` sets listed in the table above.)

### Controller events (`zedhub-controller`)

*Status:* `serve.NewEventLogger` and `ObserveChallenge` (`internal/controller/serve/events.go`) are wired into `cmd/zedhub-controller/main.go`, `internal/controller/admin/admin.go`, and `internal/controller/serve/serve.go` for `start`, `history_epoch`, `listen`, `shutdown`, `challenge_rejected`, and `auth_rejected`, and tested on Linux in `test/abuse/ab_controller_events_test.go`, `test/abuse/ab_log_hygiene_test.go`, and `test/abuse/ab_round31_review_test.go`. `StreamOpen`, `StreamClose`, `Publish`, and enforcing-layer `Rejection` are implemented on `serve.EventLogger` and tested in `test/abuse/`, with production wiring into `transport` and `netmap` still pending (planned).

The sink writes mutex-serialized complete `slog` text lines to an
operator-owned writer; a nil writer disables output. Each line carries
`time`, `level`, `msg="controller event"`, `component=zedhub-controller`,
`event`, `outcome` (`success` or `failure`) and `reason`. INFO reports success;
ERROR reports failure. No request body, raw error text, credentials, private
keys, signatures, session/node/network identifiers, addresses, endpoints or
configuration paths are included (AB-21).

| `event` | Meaning and fixed categories |
|---|---|
| `start` | Startup completion/failure supplied by the process owner (wired in `cmd/zedhub-controller`, `admin`, and `serve`). |
| `history_epoch` | `ADR-114` durable history-epoch reservation outcome during `serve.Run` (wired in `serve`). |
| `console` | Whether the embedded console can be used, logged at the start when accounts are configured (ADR-215, wired in `serve`). `reason` is `not_built` or `invalid_build` on failure. |
| `listen` | Listener bind result, without an address or path (wired in `serve`). |
| `shutdown` | Controller server/publisher teardown outcome at the end of `serve.Run` (wired in `serve`). |
| `maintenance` | A failed maintenance pass, including audit pruning, or the first success after a failure (ADR-153, ADR-210). Ordinary passes and passes interrupted by shutdown are not logged. |
| `api_login`, `api_auth_*`, `api_me_*` | A login, or a refused request to that REST route (ADR-195, ADR-196, wired in `serve`). `reason` is a fixed word such as `authenticated` or the problem type. API events share a budget of `120` lines per minute (`initial value`); the last line is `api_events` with `suppressed`. No user name, address or credential. A missing session is not logged. |
| `api_audit-events` | Refused audit request before streaming starts. `reason` is the problem type suffix, for example `invalid-query` or `rate-limited`. `session-required` is not logged. |
| `api_audit_events_export` | The HTTP handler emits `audit_events_export`; `serve` adds `api_`. Both `outcome` and `reason` are `success` on a clean end, including truncation, or `failure` on an encoding, write or later batch error. No filters, cursor, event data or caller IDs (ADR-210). |
| `auth_rejected`, `challenge_rejected` | Wired through `ObserveChallenge` in `serve` (reports the available error class and preserves the handler result). Enforcing-layer `Rejection` accepts exact reasons `rate`, `capacity`, `identity`, `proof` (unknown phases/reasons map to `unknown`), implemented on the sink and planned for production enforcing-layer wiring. |
| `stream_open` | Planned production wiring (sink implemented): an actual admitted Connect stream, with `outcome=success`, `reason=none`; proof success or a subscription request alone is not stream admission. |
| `stream_close` | Planned production wiring (sink implemented): one admitted stream's end; cancellation and EOF are success outcomes, other non-nil errors are failures. |
| `netmap_publish` | Planned production wiring (sink implemented): actual enqueue/send outcome; subscription completion must not be labelled publication. |
| `transport_error` | HTTP/TLS server error log of the controller listener (ADR-146), or a stream worker not joined within `5 s` (`initial value`, ADR-144): fixed `outcome=failure reason=failure`, never the raw error text (AB-21, ADR-125). |

Error classification permits `none`, `canceled`, `deadline`, `eof`,
`resource_exhausted`, `queue_overflow`, `busy`, `unauthenticated`, `permission_denied`,
`invalid_argument`, `failed_precondition`, `unavailable`, `aborted`, and
`failure` for unmapped errors. ResourceExhausted does not distinguish rate
from capacity; Unauthenticated does not distinguish identity from proof.
Only the enforcing layer can supply those finer categories; never infer
them from error strings. Production hooks must preserve this boundary and
avoid duplicate decorator/branch rejection lines.

Per ADR-148 (amending ADR-144), the bounded stream-worker joiner starts as `Connect` returns, when gRPC cancels the RPC context and releases `Send`/`Recv`, so the handler's status code is kept. gRPC first writes the remaining data and the status, so the controller limits that write to the shorter of the write deadline and `2 s` (`initial value`, ADR-158) and then resets the stream. When the peer does not read its socket at all, the connection closes after the write deadline plus the 5 s that `crypto/tls` waits to send `close_notify`; a join timeout can be counted in that case.

These events are separate from transactional administrative audit records.
Under ADR-125 (PG-29), operational logs write `slog` text to `stderr` with UTC
host-clock timestamps, rotation and retention belong to `journald` or the
service manager, and there is no sensitive diagnostic mode.

## Audit records

The controller records administrative state changes in its audit store. Each record identifies the actor, action, target, time, and outcome, and is committed in the same transaction as the change. Audit records must not include secrets or private keys.

`GET /api/v1/audit-events` returns JSON pages or streams NDJSON with `format=ndjson` (P3-10, ADR-210). Each page or batch requires `audit:read`. Owners can read global and deleted-network events. Network admins and auditors see only events recorded in their networks. Both formats use the same per-action metadata allow-list. Reading or exporting writes no audit row.

Check the [final NDJSON line](../API/01-MANAGEMENT-API.md#audit-export) for completeness. A successful operational event can describe a truncated part. Resume with `nextCursor` until `truncated` is `false`. A missing end line means the download is incomplete, even after `200`.

The controller prunes events strictly older than `365 days`, oldest first, up to `1000` rows per due maintenance pass. A full batch continues next pass. A short or empty batch schedules the next check in `1 h` (Q-10, ADR-141, ADR-210, `initial values`). Each nonempty batch commits a global `audit.prune` event with the deletions. Its actor is `system:retention`; metadata gives `deletedCount` and the UTC cutoff `cutoffAt`. A failed pass retries after `1 s` to `30 s` (ADR-153, `initial values`).

## Metrics

Metrics describe component availability, request and stream outcomes, resource pressure, and relay/path operation at a level that supports diagnosis. They must not contain secret values, packet contents, or user traffic. Labels use bounded categories and must not use credentials, session identifiers, node names, raw endpoint addresses, or other per-user values as high-cardinality dimensions.

### Where metrics are served

*Status:* The controller and the relay serve metrics since round 102, the agent prints them since round 103. Seven of the eleven alerts were caused by real faults in the lab in round 104, with shortened windows. Netmap delivery, API errors, login abuse and disk space are covered by rule tests only.

The controller option `--metrics-listen 127.0.0.1:<port>` and the relay setting `metricsListen` turn on `GET /metrics` (ADR-221). Both are off by default and accept a loopback address only. There is no login, so every account on that host can read the values; they are totals without identities. To collect from several hosts, run a Prometheus or an authenticated proxy on each host. Never forward the port to the public tunnel.

Limits (initial values): `512` series for each process, `4` connections, `5 s` for a request, `8 KiB` of headers.

### Controller catalog

| Metric | Labels | Meaning |
|---|---|---|
| `zedhub_controller_database_up` | none | 1 if the last maintenance pass reached the database |
| `zedhub_controller_maintenance_failures_total` | none | Failed maintenance passes |
| `zedhub_controller_netmap_poll_failures_total` | none | Failed reads of the change queue. The control streams end when this happens (ADR-103) |
| `zedhub_controller_streams_active` | none | Control streams, one for each connected node |
| `zedhub_controller_streams_closed_total` | `reason`: `queue_overflow`, `write_deadline`, `replaced`, `join_timeout` | Streams that the controller ended |
| `zedhub_controller_rejected_total` | `reason`: `tls_concurrency`, `tls_rate`, `tls_deadline`, `hello_rate`, `hello_slot`, `identity`, `proof_rate`, `proof_worker`, `stream_cap` | Refused before a stream exists |
| `zedhub_controller_challenges_total` | `outcome` | Results of challenge, proof, enrollment and key change |
| `zedhub_controller_api_requests_total` | `reason`: `ok`, `client_error`, `unauthorized`, `forbidden`, `rate_limited`, `server_error` | Answers of the management API |
| `zedhub_controller_api_request_duration_seconds` | histogram | Time until the answer, without exports of audit events |
| `zedhub_controller_login_total` | `outcome` | Completed logins and refused login steps |
| `zedhub_controller_relays` | `reason`: `current`, `stale` | Enabled relays. `stale` means no state fetch for 10 minutes (initial value) |
| `zedhub_controller_disk_free_bytes`, `zedhub_controller_disk_size_bytes` | none | File system of the database, Linux only |

The in-process `AdmissionSnapshot` counter `StreamJoinTimeout` increments for each receive worker or tracked send-worker group still unjoined at the `5 s` bound (`initial value`, ADR-144), alongside the fixed `transport_error` failure line above. It is exported as `zedhub_controller_streams_closed_total{reason="join_timeout"}`.

The counter `StreamReplaced` in the same snapshot, exported with `reason="replaced"`, increments when a proven stream of a node ends an older one (ADR-190). A few follow each network change; many without one can mean that a machine key is used on two hosts.

P1-16 adds the following bounded controller counters. The controller counts them in process as `KeepaliveSent` and `KeepaliveSkipped` in `AdmissionController.Snapshot()` and exports them under the names below. Neither metric uses stream, node, network or session labels.

| Metric | Labels | Meaning |
|---|---|---|
| `zedhub_control_keepalive_sent_total` | none | Controller keepalive messages successfully sent on opted-in streams. |
| `zedhub_control_keepalive_skipped_total` | `reason="queue_full"` | Due controller keepalives skipped because the bounded subscriber queue had no room for one. A pending entry counts as no room, because a keepalive never queues behind a netmap (ADR-139). Each due keepalive counts at most once. |

### Relay catalog

Byte and frame counts are totals of the whole relay. A count for each pair would show who talks to whom (AB-09).

| Metric | Labels | Meaning |
|---|---|---|
| `zedhub_relay_connections_active`, `zedhub_relay_pairs_active` | none | Connections and directed pairs |
| `zedhub_relay_forwarded_bytes_total`, `zedhub_relay_forwarded_frames_total` | `reason`: `received`, `sent` | Forwarded ciphertext |
| `zedhub_relay_dropped_frames_total` | `reason`: `pair_queue_full`, `conn_queue_full`, `global_queue_full`, `dst_offline`, `pair_not_admitted`, `rate_node`, `rate_global` | Dropped frames |
| `zedhub_relay_rejected_total` | `reason`: `tls`, `version`, `malformed`, `oversized`, `auth`, `proof`, `state_stale`, `rate`, `capacity`, `timeout` | Refused connections and requests |
| `zedhub_relay_pairs_closed_total` | `reason`: `refused`, `expired`, `revoked`, `key_compromised`, `pair_limit`, `disconnect` | Closed pairs |
| `zedhub_relay_state_fresh` | none | 1 while the state from the controller is valid (ADR-166) |
| `zedhub_relay_certificate_expiry_seconds` | none | Unix time at which the certificate in use ends |
| `zedhub_stun_requests_total` | `reason`: `served`, `invalid_source`, `rate_limit_source`, `rate_limit_global`, `invalid_message`, `write_error`, `read_error` | Results of the STUN server |
| `zedhub_stun_source_evictions_total` | none | Sources dropped from the full rate limit table |

Metrics of a part that is not configured are absent. A relay that only answers STUN and has no controller exports no `zedhub_relay_*` metric.

### Agent catalog

`zedhub metrics` prints the values through the local control socket, with the same access as `zedhub status` (ADR-221). The agent opens no listener. To collect them, let a timer of an administrator write the output to a file for the text collector of the Prometheus node exporter. Write to a temporary file in the same folder and rename it, so that the collector never reads half a file.

| Metric | Labels | Meaning |
|---|---|---|
| `zedhub_agent_control_connected` | none | 1 while the control stream is up |
| `zedhub_agent_gate_open` | none | 1 while the packet filter admits traffic |
| `zedhub_agent_peers` | `reason`: `direct`, `relay`, `none` | Visible peers by the kind of path |
| `zedhub_agent_events_total` | `outcome` | Event lines that the agent wrote. A line without an outcome counts as `success` |

The command also works while the overlay is down. Connection, filter and peers are then 0.

### Process catalog

Controller, relay and agent export `zedhub_process_start_time_seconds`, `zedhub_process_goroutines` and `zedhub_process_heap_bytes`, and on Linux also `zedhub_process_open_files` and `zedhub_process_max_files`. None has a label.

Under ADR-124 (PG-27), metrics use Prometheus text exposition with names prefixed `zedhub_`. Labels are limited to bounded categories (`outcome`, `reason`, `component`) and must never carry an ID, address, key, or user value. The scrape interval is `15 s` (`initial value`), and histogram buckets are `initial value`. The agent exposes metrics only through a root-protected local path, and the controller exposes metrics only on an internal listener, never on the public tunnel. Each metric added in P1 or P4 (`P4-08`) requires an entry in this catalog and an `AB-21` test proving its labels stay bounded. Do not treat a metric as a service-level objective until the target and measurement method are specified in [performance targets and method](../PERFORMANCE/00-TARGETS-AND-METHOD.md).

## Alerts

Alerts should identify an actionable service or security condition and provide a runbook reference where one exists. The initial alert catalog must cover:

| Condition | Operator response |
|---|---|
| Controller health or database unavailable | Follow the controller and storage recovery procedure |
| Relay unavailable or forwarding failures increase | Check relay health and available relay paths |
| Control-session failures or repeated reconnects | Check controller reachability, TLS configuration, and agent connectivity |
| Netmap delivery failure or excessive distribution delay | Check controller stream health and database state |
| Disk, memory, or process resource pressure | Investigate component resource use and capacity |
| Authentication or authorization abuse indicators | Follow the relevant incident playbook |
| Audit write failure | Treat state-changing admin operations as failed and investigate storage integrity |

The rules are in [`deploy/prometheus`](../../deploy/prometheus/zedhub-alerts.yml), and the [runbooks](../DEVOPS/03-RUNBOOKS.md#alerts) have a section for each. No rule covers memory yet, because no measured limit exists.

Under ADR-130 (PG-28), Zedhub ships metrics and alert rule examples, while the operator runs Prometheus and Alertmanager and owns notification channels and escalation. The controller has no built-in notifier (avoiding an outbound request surface). Alert thresholds are `initial value` set from lab and deployment measurements, not invented as baseline facts.

## Access and retention

Access to observability data is limited to authorized operators. Access controls and export configuration must not create a path for secrets or plaintext traffic to leave the self-hosted installation. The baseline does not mandate a vendor or hosted observability service.

Q-10 sets separate retention periods for audit events (`1 year`) and operational logs (`30 days`, both `initial value`). A retention change requires an owner decision. Restrict downloaded files to authorized readers and follow the [export runbook](../DEVOPS/03-RUNBOOKS.md#export-and-check-audit-events).

Audit timestamps must not be interpreted as a total ordering across systems without a defined ordering mechanism.

## References

- [Assets and trust boundaries](../SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md)
- [Detection and incident response](../SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md)
- [Security controls baseline](../SECURITY/05-SECURITY-CONTROLS-BASELINE.md)
- [Deployment topologies](../DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md)
- [Performance targets and method](../PERFORMANCE/00-TARGETS-AND-METHOD.md)
- [Runbooks](../DEVOPS/03-RUNBOOKS.md)
