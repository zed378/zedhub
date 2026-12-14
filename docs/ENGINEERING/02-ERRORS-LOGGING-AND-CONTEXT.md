# 02 — Errors, Logging, and Context

**Status:** Specified

This document specifies error handling, diagnostic safety, and cancellation ownership across Zedhub. It applies to controller requests, planned relay connections, agent background work, and local CLI operations. The baseline date is 2026-12-02.

## Error boundaries

Keep internal causes useful to operators while exposing only the information a caller is authorized to receive. Transport adapters translate internal errors into their documented contract. Callers must not depend on parsing human-readable error strings.

| Boundary | Required representation | Authority |
|---|---|---|
| Go packages | Returned errors with operation context and preserved causes | [Go standards](00-GO-STANDARDS.md) |
| Management REST API | RFC 9457 problem details under `/api/v1` | [API standards](../API/00-API-STANDARDS.md) |
| Agent control RPC | Contract-defined gRPC status and safe details | [Control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md) |
| Local CLI | Actionable diagnostic and unsuccessful process outcome on failure | [Agent contract](../ARCHITECTURE/03-AGENT.md) |
| Relay framing | Protocol-defined rejection or disconnect | [Relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md) |

Exact CLI exit-code assignments and application error catalogs need a feature specification before implementation. They are not selected here.

## Classification

| Condition | Handling rule |
|---|---|
| Invalid input | Reject before state mutation; identify safe field context without echoing secrets. |
| Missing authentication | Reject; reveal no private membership or account details. |
| Denied authorization | Reject at the enforcing boundary even if a caller bypasses the console. |
| Conflict | Preserve existing state; use the documented API or protocol conflict response. |
| Cancelled operation | Stop owned work; distinguish expected cancellation from a system fault. |
| Dependency unavailable | Surface a safe failure; retry only where the contract permits. |
| Malformed or oversized message | Reject with bounded resource use; do not panic. |
| Internal invariant failure | Fail safely, preserve diagnostic correlation, and avoid returning internals. |

Do not convert a rejected secure operation into an unauthenticated retry. Do not report success after an audit transaction, route approval, packet-filter update, or signature verification fails.

## Go error handling

- Add operation context when propagating an error; preserve causes for `errors.Is` or `errors.As` where appropriate.
- Handle a failure at its owning boundary rather than logging it repeatedly in every layer.
- Do not ignore errors from persistence commits, socket writes, interface updates, or cleanup that affects security state.
- Do not use panic for untrusted input or ordinary disconnects.
- Keep client-facing messages separate from database errors, stack traces, and local paths.
- Include partial-state recovery requirements in the feature specification when an operation crosses system boundaries.

## Context ownership

```text
process lifetime
  +-- listener / worker lifetime
       +-- authenticated connection lifetime
            +-- request / stream / probe work
```

Cancellation flows downward. A short request must not cancel an established tunnel merely because its handler returns. Conversely, a disconnected netmap subscriber must not retain an active sender indefinitely.

| Work | Owner and termination |
|---|---|
| REST request | Request context; downstream database and external calls stop on cancellation. |
| Netmap stream | Authenticated stream lifetime; disconnect releases per-subscriber state. |
| Agent control reconnect | Agent lifetime; bounded backoff follows the control contract. |
| Disco probe | Path-discovery operation; completion or cancellation releases probe work. |
| Relay session | Authenticated relay connection; teardown releases forwarding state. |
| Shutdown | Process owner stops acceptance and joins owned work according to component contracts. |

Every blocking network operation requires a bounded wait or cancellable lifetime. Contract-specific timeouts, retry bounds, and shutdown deadlines must be specified before implementation; this baseline does not assign values.

## Diagnostic data policy

| Data | Logging rule |
|---|---|
| Private machine, node, or disco key | Never log, serialize to diagnostics, or transmit to controller or relay. |
| Pre-auth key, API token, cookie, password, TOTP secret | Never log, including hashes or fragments used as a substitute diagnostic identifier. |
| User traffic payload | Never log in controller or relay; no plaintext inspection path. |
| Untrusted names and error input | Bound and encode before logging; prevent multiline or structured-field injection. |
| Safe resource identifiers | Include only when authorized and needed; do not turn logs into a peer-directory export. |
| Endpoints and network metadata | Treat as sensitive operational metadata; follow the observability contract. |

Do not dump request bodies, authorization headers, configuration objects, key structures, or entire netmaps. Apply the same restrictions to traces, metrics labels, test output, and panic diagnostics.

## Audit versus operational logs

An operational log helps diagnose behavior. An audit event proves who requested an administrative state change and what changed. Logging a request does not replace its transactional audit event.

Every state-changing admin action writes audit in the same transaction as the change. Follow the [data model](../DATABASE/00-DATA-MODEL.md) and [observability contract](../OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) for fields and access controls.

[Q-10](../../TASKS/BACKLOG.md) sets initial retention values of one year for audit events and thirty days for operational logs. The operator manages rotation and retention of agent and controller operational logs through journald or the service manager (ADR-125).

## Verification

Test error paths with synthetic values and assert that secrets do not appear in logs, errors, metrics, or test output (AB-21). Exercise malformed input (AB-04), reconnect overload (AB-05), and secure-path failure (AB-10) where applicable. Use the exact scenarios from the [abuse catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md).
