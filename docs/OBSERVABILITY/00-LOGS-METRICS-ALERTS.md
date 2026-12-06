# 00 — Logs, Metrics, and Alerts

**Status:** Specified — baseline dated 2026-12-02.

This document specifies operational observability for the controller, relays, and agents. It provides operators with evidence about service health and failures while preserving private keys, credentials, and user traffic confidentiality.

## Principles

- Observability is for service operation and security detection; it is not a second store for application secrets or user traffic.
- The controller and relays forward or coordinate encrypted traffic and never observe plaintext user traffic.
- Logs, metrics, traces, and alert payloads contain no private keys, pre-auth keys, API tokens, session cookies, passwords, TOTP secrets, or plaintext user traffic.
- Events needed to account for administrative state changes are audit records, not ordinary operational logs. State and audit event commit atomically.
- Operational logs and audit records have separate access and retention policies. Retention periods remain open under Q-10.

See [security controls](../SECURITY/05-SECURITY-CONTROLS-BASELINE.md) and [detection and incident response](../SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md) for security requirements and response procedures.

## Operational logs

Components emit structured operational events with a timestamp, component identity, severity, event name, and safe diagnostic context. Events should describe outcomes and failure categories, not dump request bodies or protocol payloads. Errors returned to clients follow [API standards](../API/00-API-STANDARDS.md) and do not include internal stack traces.

The agent, controller, and relay must redact sensitive fields before logging. Log context must not include credentials, private key material, session identifiers, plaintext packets, or unbounded client-controlled strings. Where correlation is needed, use an explicitly designed non-secret correlation identifier; do not use a credential as a correlation value.

Diagnostic output must not turn packet capture or verbose protocol payload logging into a routine operational path. Troubleshooting guidance may request bounded, redacted metadata only. Any future diagnostic collection mode that handles more sensitive data requires a separate specification and review (PG-29).

Operational logs are available to the installation operator through the deployment's configured logging destination. The baseline does not prescribe a specific log backend or retention period. Q-10 tracks the proposed operational log retention initial value of 30 days.

### Agent events (`zedhubd`)

*Status:* Implemented and wired in `internal/agent/bootstrap` (`events_linux.go`, `run_linux.go`). Linux unit tests (`internal/agent/bootstrap/events_linux_test.go`), `test/abuse/ab_agent_events_test.go`, and overlay lab S1 to S4(d) runs exercise it; in overlay lab S4(e1) failure output, `zedhubd` emitted `phase=recovery event=startup outcome=failure`.

On Linux, `zedhubd` writes sanitized `slog` text lines to `Options.Stderr` (`io.Discard` when `nil`) through a single mutex-serialized writer (`EventLogger`) shared with `attemptLogger`. Every line carries `time`, `level` (`INFO` on success or non-error state change; `ERROR` on failure or isolation failure), `msg="agent event"`, `component=zedhubd`, and fixed allowlisted fields only (never raw dependency errors, private keys, pre-auth keys, tokens, peer addresses, endpoints, node/network/session identifiers, configuration paths, or failure counters, `AB-21`). Whenever `err != nil` or `event == "apply"`, `emit` also appends `detail` from `eventErrorDetail(err)`. Operational log storage, rotation, and clock-sync policy remain open under `PG-29`.

| `event` | Fields | Allowlisted values and notes |
|---|---|---|
| `startup` | `phase`, `outcome`, `reason` (plus `detail` on failure) | `phase` is `config`, `ownership`, `identity`, `dataplane`, `recovery`, `composition`, `supervisor`, `shutdown`, or `unknown`; `outcome` is `success` or `failure`. Phases report completion (including `supervisor` completion, not socket readiness). |
| `enrollment` | `outcome`, `reason` (plus `detail` on failure) | Covers `PrepareUp` and session binding, including reuse of saved identity (`ADR-105`, `ADR-108`). |
| `control_state` | `state`, `outcome`, `reason` | Driven by `control.ClientConfig.StateObserver`; `state` is `disconnected`, `dialing`, `authenticating`, `connected`, `backoff`, `tls-error`, `stopped`, or `unknown`; `outcome=success`, `reason=none`. |
| `apply` | `outcome`, `reason`, `detail` | Emitted for netmap installation outcomes, `OnIntegrityError`, and installer lease-check / `Down` failures. |
| `gate` | `state`, `reason` (or `cause`, `outcome`, `reason`, `detail` on isolation failure) | Normal transitions (`INFO`) emit `state` (`open` or `closed`) and `reason` (`startup`, `recovery`, `apply`, `apply_failed`, `integrity`, `lease_expired`, `lease_check_failed`, `down`, or `unknown`); repeated unchanged states are suppressed, and a control disconnect alone never closes or reports closure of a valid offline gate. When `IsolationFailed` is true, emits `ERROR` with `state=unknown`, `cause` set to the trigger reason, `outcome=failure`, `reason=isolation_failed`, and `detail=isolation_failed` (never claiming the kernel gate closed). |

Allowlisted `reason` categories (`eventErrorClass`): `none`, `canceled`, `deadline`, `conflicting_duplicate`, `policy_integrity`, `sequence`, `identity`, `lease_expired`, `isolation_failed`, `filter_unavailable`, `credential`, `enrollment`, `identity_state`, `protected_state`, `binding`, `network_required`, `config`, `ownership`, `shutdown`, `startup`, `resource_exhausted`, `unauthenticated`, `permission_denied`, `unavailable`, `failure`. Arbitrary unmapped errors emit `failure`, and unrecognized phase/reason/state inputs map to `unknown`.

Allowlisted `detail` categories (`eventErrorDetail`): `none`, `context_canceled`, `nft_timeout`, `context_deadline`, `nft_outcome_unknown`, `nft_command_failed`, `nft_readback`, `nft_version`, `nft_version_probe`, `wg_outcome_unknown`, `wg_verification`, `wg_isolation`, `isolation_failed`, `filter_unavailable`, `other`.

The existing control-attempt line emitted by `attemptLogger` shares the same writer and prints `zedhubd: control attempt ended: <reason>` using the same allowlisted `eventErrorClass` category instead of raw error strings.

### Controller events (`zedhub-controller`)

*Status:* A portable sink and challenge-handler decorator exist in
`internal/controller/serve/events.go` (`NewEventLogger`, `ObserveChallenge`),
tested on Linux in `test/abuse/ab_controller_events_test.go` and
`test/abuse/ab_round31_review_test.go`. Production wiring into
`zedhub-controller serve` (`internal/controller/admin/admin.go` and
`cmd/zedhub-controller`) is still missing: `serve.NewEventLogger` has no callers
outside `test/abuse/`, so live controller event output is not emitted or
observed yet. This section documents the sink contract, not live controller
output.

The sink writes mutex-serialized complete `slog` text lines to an
operator-owned writer; a nil writer disables output. Each line carries
`time`, `level`, `msg="controller event"`, `component=zedhub-controller`,
`event`, `outcome` (`success` or `failure`) and `reason`. INFO reports success;
ERROR reports failure. No request body, raw error text, credentials, private
keys, signatures, session/node/network identifiers, addresses, endpoints or
configuration paths are included (AB-21).

| `event` | Meaning and fixed categories |
|---|---|
| `start` | Startup completion/failure supplied by the process owner. |
| `listen` | Listener bind result, without an address or path. |
| `auth_rejected`, `challenge_rejected` | Enforcing-layer `Rejection` accepts exact reasons `rate`, `capacity`, `identity`, `proof`; unknown phases/reasons map to `unknown`. The challenge decorator reports only the available error class and preserves the underlying handler result. |
| `stream_open` | An actual admitted Connect stream, with `outcome=success`, `reason=none`; proof success or a subscription request alone is not stream admission. |
| `stream_close` | One admitted stream's end; cancellation and EOF are success outcomes, other non-nil errors are failures. |
| `netmap_publish` | Actual enqueue/send outcome; subscription completion must not be labelled publication. |

Error classification permits `none`, `canceled`, `deadline`, `eof`,
`resource_exhausted`, `queue_overflow`, `unauthenticated`, `permission_denied`,
`invalid_argument`, `failed_precondition`, `unavailable`, `aborted`, and
`failure` for unmapped errors. ResourceExhausted does not distinguish rate
from capacity; Unauthenticated does not distinguish identity from proof.
Only the enforcing layer can supply those finer categories; never infer
them from error strings. Production hooks must preserve this boundary and
avoid duplicate decorator/branch rejection lines.

These events are separate from transactional administrative audit records.
PG-29 still governs operational destination, rotation, disk pressure and
clock policy; this section selects none of them.

## Audit records

The controller records administrative state changes in its audit store. Each record identifies the actor, action, target, time, and outcome, and is committed in the same transaction as the change. Audit records must not include secrets or private keys.

Audit access is authorized through the management API and follows role scope. Audit history is retained according to the installation policy; Q-10 tracks the proposed one-year audit retention initial value. A change to retention requires an owner decision.

## Metrics

Metrics describe component availability, request and stream outcomes, resource pressure, and relay/path operation at a level that supports diagnosis. They must not contain secret values, packet contents, or user traffic. Labels use bounded categories and must not use credentials, session identifiers, node names, raw endpoint addresses, or other per-user values as high-cardinality dimensions.

Initial metric families include:

| Component | Operational signals |
|---|---|
| Controller | API request outcomes and latency, active control sessions, netmap distribution outcomes, database health, and resource pressure |
| Relay | Authenticated session count, forwarding outcomes and byte counts, transport health, STUN request outcomes, and resource pressure |
| Agent | Control-session state, selected direct or relay path, path-change outcomes, and local interface health |

These are metric categories, not measured targets. Metric names, label schemas, buckets, export protocol, and collection interval remain plan gaps (PG-27). Do not treat a metric as a service-level objective until the target and measurement method are specified in [performance targets and method](../PERFORMANCE/00-TARGETS-AND-METHOD.md).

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

Alert thresholds, notification channels, and escalation ownership are not decided; track them as PG-28. They must be set from deployment measurements and the operator's response requirements, not invented as baseline facts.

## Access and retention

Access to observability data is limited to authorized operators. Access controls and export configuration must not create a path for secrets or plaintext traffic to leave the self-hosted installation. The baseline does not mandate a vendor or hosted observability service.

The operator selects storage and retention consistent with Q-10 and applicable deployment constraints. Log rotation, disk-pressure behavior, backup treatment, and audit export format require operational specification (PG-29).

The timestamp source, clock synchronization expectations, and behavior when component clocks disagree require specification (PG-29). Audit timestamps must not be interpreted as a total ordering across systems without a defined ordering mechanism.

## References

- [Assets and trust boundaries](../SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md)
- [Detection and incident response](../SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md)
- [Security controls baseline](../SECURITY/05-SECURITY-CONTROLS-BASELINE.md)
- [Deployment topologies](../DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md)
- [Performance targets and method](../PERFORMANCE/00-TARGETS-AND-METHOD.md)
- [Runbooks](../DEVOPS/03-RUNBOOKS.md)
