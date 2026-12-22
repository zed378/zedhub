# P1-xx — First Phase 1 metrics

**Status:** Specified — needs owner decision on export details (PG-27); not implemented by this specification.

This document proposes the first agent and controller metric catalog under ADR-124. It describes future behavior, not a working exporter. Accepted decisions are distinguished from proposed catalog details and unresolved security contracts. All 22 sections follow the [feature specification template](../../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md).

## 01 — Metadata and traceability

| Field | Contract |
|---|---|
| Task and phase | P1 first metrics, provisional task identifier `P1-xx` as assigned in R38/U224; coordinator must allocate the implementation card. Extends operational evidence for P1-05 through P1-11; does not close their acceptance gates. P4-08 owns the broader operations catalog. |
| Baseline and authoring date | 2026-12-07, Round 38; source inspection of a concurrently edited working tree, not an immutable release audit. |
| Accepted decisions | [ADR-124](../DECISIONS.md) (first metrics), ADR-125 (fixed-category logs), ADR-098 (1 s lease check, initial value), ADR-145 (10 s each for control join and teardown containment, 20 s total, initial values), ADR-114 (ordered history epochs). ADR-019 remains Proposed. |
| Traceability | [FR-43](../../docs/PLAN/02-REQUIREMENTS.md) (first P1 subset authorized by ADR-124), FR-07/08/09/14; [NFR-12/13/14/16/20/27](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md); [AC-08/23](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md); AB-04/05/20/21, SC-08/11/14, DET-02/06/08/09. No new central requirement or abuse IDs are allocated. |
| Review roles | Implementer, security reviewer and operator reviewer; owner decides unresolved PG-27 contracts before exporter implementation. |
| Evidence baseline | [Round 27 record](../records/2026-12-06-P1-round27-bootstrap-wiring-parts.md), `.codex-runs/R27/U146.md`, `U149.md`, `U150.md`, and `.codex-runs/R25c/U138.md` describe earlier runtime, supervisor, receiver and composition limits. They are historical evidence, not current metrics tests. |

## 02 — Problem and intended outcome

Operators need to distinguish control reconnects, rejected netmaps, failed installation and lease-driven isolation without collecting node identities or error text. Fixed-category event sinks exist in [agent bootstrap](../../internal/agent/bootstrap/events_linux.go) and [controller serve](../../internal/controller/serve/events.go). Metrics must observe the same authoritative outcomes rather than parse stderr, infer state from log wording, or poll kernel state on each scrape.

Inspection found `serve.NewEventLogger(stderr)` in `internal/controller/admin/admin.go` and `events.ObserveChallenge` in `internal/controller/serve/serve.go`; the observability document's claim that production wiring is missing is stale relative to this working tree. This is source evidence only. No scrape endpoint, emitted metrics, lab metrics pass or performance result was established in U224.

## 03 — Scope, exclusions and dependencies

Include process-local, bounded agent counters and state gauges, controller challenge outcome counters, and a proposed local apply-duration histogram. Export Prometheus text with `zedhub_` names (ADR-124). The operator configures a 15 s scrape interval (documented as an initial value in the observability baseline).

Exclude relay/disco/path selection, API/console dashboards, per-node controller metrics, packet payload or flow accounting, push exporters, SaaS dependencies and built-in notifications. P4-08 expands resource, API and alert coverage; ADR-130 assigns Prometheus/Alertmanager operation to the operator. No Phase 2 or later functionality is built here. Export transport/access and serving limits remain PG-27 dependencies in section 22.

## 04 — Actors, ownership and permissions

The host administrator owns agent metrics access. ADR-124 requires a root-protected local path: the local control socket's optional operator-group permissions do not implicitly grant metrics access. No public or overlay-network agent listener is authorized. The exact path, file-versus-socket transport, and collector integration are undecided.

The controller operator owns the internal collector and listener boundary. Internal does not itself mean authenticated; bind scope, authentication and deployment filtering must be decided before implementation. Public tunnel routes must never expose it. Metrics confer no enrollment, network-admin or policy mutation powers; [RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) stays unchanged.

## 05 — User flows and state transitions

| Initiator / prior state | Authorization and event | Result / observable output |
|---|---|---|
| Administrator starts a process | Existing process ownership and configuration checks | New process registry; counters start at zero, state gauges reflect known state only. |
| Agent preparer finishes | Existing authorized `up` / startup path | Count preparation outcome, including reuse of saved identity; do not label it new server enrollment. |
| Control client changes state | Existing control state observer | Increment exactly one state notification counter and update the matching state gauge. |
| Installer attempts a view | Existing admission and barrier rules | Count one completed apply attempt; update gate state only from installer status; record duration locally. |
| Lease enforcement observes expiry | Existing lease check, not collector authorization | Count expiry once per valid-to-expired transition; gate telemetry follows actual isolation result. |
| Authorized collector scrapes | Root-local agent boundary or decided internal controller boundary | Read an in-memory snapshot; no protocol, policy or host-network mutation. |
| Unauthorized or slow caller | Export access/budget checks | Refuse or terminate bounded scrape; never delay shutdown or weaken the packet gate. Numeric serving budgets remain PG-27. |
| Process restarts / local `down` | ADR-109/111 | Restart resets process-local counters; `down` preserves registry while daemon lives and invalidates active-view gauges. |

No new node lifecycle states are introduced; pending, active, expired, disabled and removed retain their enrollment meanings.

## 06 — Functional requirements

The following names, enums and observation semantics are the proposed PG-27 catalog for review, not additional accepted ADRs. Each family is process-scoped. `component` has one fixed value per target (`zedhubd` or `zedhub-controller`). Only `component`, `outcome`, `reason` are application label keys; Prometheus histogram `le` is the sole generated exception. No `state`, `phase`, `detail`, version or user-supplied label is added. State categories use the bounded `reason` enum or separate family names.

| Metric name / type | Labels beyond component | Authoritative observation and meaning |
|---|---|---|
| `zedhub_agent_enrollment_preparations_total` counter | outcome, reason | Once on return of preparation/session binding, mirroring `Enrollment`; success includes existing identity reuse, not proof that a new node was created. |
| `zedhub_agent_control_state_changes_total` counter | reason = control state | Once per delivered state observer notification, including retries; not every scrape. Suppress identical consecutive notifications in the metrics observer. |
| `zedhub_agent_control_state` gauge | reason = control state | One-hot latest state, all other categories zero. Initial state `unknown` until observed. |
| `zedhub_agent_apply_total` counter | outcome, reason | Once when `ApplyView` returns; success means installer completion, not merely message reception. Integrity rejection and lease/Down errors are excluded from this family even though the current logger also calls them `apply`. |
| `zedhub_agent_integrity_rejections_total` counter | reason = agent error class | Once per receiver `OnIntegrityError` notification; no double count as an apply attempt. |
| `zedhub_agent_gate_state` gauge | reason = open, closed, unknown | One-hot reported installer state. Starts unknown; isolation failure is unknown, never closed. Control disconnect alone does not close a valid offline gate. |
| `zedhub_agent_lease_expirations_total` counter | none | One valid-to-expired lease transition, not one per 1 s check, repeated rejected message or gate event. A newly accepted valid lease rearms the transition. |
| `zedhub_agent_netmap_view_valid` gauge | none | 1 only while an installed view remains locally valid; 0 before installation, after Down/detach or known expiry/invalidation. Separate from unknown kernel isolation. |
| `zedhub_agent_netmap_sequence` gauge | none | Latest successfully installed view's sequence, never merely received sequence. |
| `zedhub_agent_netmap_history_epoch` gauge | none | Latest successfully installed history epoch; numeric observation, never a label. |
| `zedhub_agent_apply_duration_seconds` histogram | outcome | Monotonic elapsed time from entry to `ApplyView` through its return, including barrier/verification work on that attempt; excludes reconnect/enrollment and is not fan-out latency. |
| `zedhub_controller_challenge_issue_total` counter | outcome, reason | One result of `IssueChallenge`, including success (current rejection-only decorator needs a new hook). |
| `zedhub_controller_challenge_proof_total` counter | outcome, reason | One result of `VerifyAndConsumeProof`; no inference that a stream opened. |
| `zedhub_controller_enrollment_proof_total` counter | outcome, reason | One result of `VerifyAndEnroll`, including accepted idempotent retry; not a count of newly committed node rows. |
| `zedhub_control_keepalive_sent_total` counter (counted in process by P1-16; export planned) | none | Once per keepalive successfully sent on an opted-in controller stream. No per-stream or peer labels. |
| `zedhub_control_keepalive_skipped_total` counter (counted in process by P1-16; export planned) | reason = `queue_full` | Once per keepalive skipped because the bounded subscriber queue is full. This fixed reason is the only label value in this family. |

`outcome` is exactly `success` or `failure`. Agent error-class `reason` is frozen for this catalog as: `none`, `canceled`, `deadline`, `conflicting_duplicate`, `policy_integrity`, `sequence`, `identity`, `lease_expired`, `isolation_failed`, `filter_unavailable`, `credential`, `enrollment`, `identity_state`, `protected_state`, `binding`, `network_required`, `config`, `ownership`, `shutdown`, `startup`, `resource_exhausted`, `unauthenticated`, `permission_denied`, `unavailable`, `failure`. Unknown errors map to `failure` without reading `Error()`.

Control states are exactly `disconnected`, `dialing`, `authenticating`, `connected`, `backoff`, `tls-error`, `dial-failed` (ADR-157), `stopped`, `unknown`. Controller error-class reasons are exactly `none`, `canceled`, `deadline`, `eof`, `resource_exhausted`, `queue_overflow`, `unauthenticated`, `permission_denied`, `invalid_argument`, `failed_precondition`, `unavailable`, `aborted`, `failure`. Preserve classifier precedence for wrapped errors. Success uses `reason=none`. Retain only feasible label combinations or pre-register the finite Cartesian product; both must stay under the conservative bound below.

The enforcing layer's `rate`, `capacity`, `identity`, `proof` rejection events remain logs in this first catalog. Do not infer them from coarse gRPC status or add a second counter increment from `Rejection`; one challenge call has one metric outcome. New labels, reasons or families require a catalog revision and cardinality tests.

Netmap sequence and epoch are values, never series dimensions. Prometheus floating-point values can lose integer precision above 2^53; they are diagnostic trends, not revision floors, authentication state, exact rollback evidence or ordering authority. When `netmap_view_valid=0`, omit sequence/epoch samples rather than imply an active zero-valued view. Exact values remain internal to the receiver and protected state.

## 07 — Quality targets and measurement

Histogram buckets are **proposed initial values** in seconds: `0.001`, `0.005`, `0.01`, `0.05`, `0.1`, `0.5`, `1`, `5`, `10`, plus `+Inf`. Count and sum accompany buckets. The 10 s bucket is not a success deadline; ADR-098's shutdown deadline does not define apply latency. Scrape interval is 15 s (ADR-124; initial value per observability baseline).

For the frozen catalog, use at most 32 agent error reasons and 16 controller reasons as conservative test bounds (the actual enums above are smaller). The catalog acceptance ceiling is **207 agent series / 96 controller series** per process target, including histogram bucket/sum/count samples. The agent derivation in catalog order is `64 + 8 + 8 + 64 + 32 + 3 + 1 + 1 + 1 + 1 + 24 = 207`; controller is `3 * 2 * 16 = 96`. These are conservative derived limits, not measured capacity claims. No automatic Go/process collectors or exemplars are registered outside this catalog.

Measure CPU, allocations, resident memory and shutdown latency with metrics enabled/disabled under idle, 15 s scrapes, reconnect churn and failing apply, recording OS/architecture, Go version, hardware and workload under the [performance method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md). Overhead thresholds and serving byte/concurrency/time limits are unresolved PG-27; do not invent release acceptance numbers. Metrics must fit within ADR-145's two shutdown budgets. Control join and teardown containment each get one `ShutdownTimeout` (10 s each, 20 s total, initial values). Metrics must not delay ADR-098's 1 s lease checking (initial value). Histograms supply observations, not new SLOs.

## 08 — Architecture and trust boundaries

```text
typed lifecycle / receiver / installer outcomes -> bounded process registry
    agent registry -> root-protected local export -> authorized local collector
    controller registry -> internal listener -> authorized operator collector
public tunnel / untrusted callers --X--> metrics export
```

Observer updates touch bounded in-memory values and never invoke the log writer or collector. No scrape holds an installer/receiver/control lock while writing to a caller; take a bounded snapshot first. No per-peer/time-window maps, queues containing errors or background observer workers. Any transport-serving worker needs an explicit owner, context cancellation and join under the existing process shutdown deadline. Readiness and secure forwarding cannot depend on a collector being present.

Only numerical operational metadata crosses this boundary. Private keys stay on their generating nodes and controller/relay never see plaintext user traffic. [Trust boundaries](../../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md) remain intact; metrics do not mitigate a compromised trusted controller or implement Proposed ADR-019.

## 09 — Control protocol contract

No protobuf, TLS, challenge transcript, retry, sequencing, epoch or resubscribe contract changes. Existing TLS 1.3 authentication, deadlines and limits still apply under [control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) and [netmap](../../docs/PROTOCOL/01-NETMAP.md). Observers preserve original results and cancellation. Update netmap values only after installation commits, keeping the old values on rejection. A new epoch may reset sequence as already specified; no rate of change across epochs is an ordering check.

The exporter never parses control payloads or log text. Public control routing must not dispatch metrics requests. If the chosen export transport introduces an input parser, it needs explicit size/deadline limits, malformed/oversized tests and fuzzing before delivery (AB-04); transport details remain blocked on PG-27. Run `buf breaking` only if implementation later changes contracts; no such change is authorized here.

## 10 — Data plane and WireGuard

Observation cannot open/close the gate, change peer configuration or bypass a barrier. [AllowedIPs](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md) remain exactly each peer's assigned addresses plus approved routes. P1 is userspace-only under ADR-118. No packet payload, address, endpoint, peer key, packet capture or fallback path is added. Gate telemetry reports install status and explicitly preserves unknown isolation; no per-packet observer is required by this catalog.

## 11 — Agent and local host integration

The process owns one registry across repeated Up/Down; ADR-111 ownership acquisition remains before privileged mutation, with release last. Export lifetime is subordinate to daemon lifetime. On shutdown, close export admission and cancel/join serving work within the two existing budgets, with no third wait (ADR-145). Slow collectors cannot block typed outcome observers or shutdown. No disk persistence of counters is required.

ADR-124's root-protected local path is mandatory; its exact transport, path, ownership/mode verification, atomic file publication if applicable, stale-path cleanup and operator scrape mechanism remain PG-27. Do not reuse `agent.sock` or introduce configuration keys silently. Linux permissions and path substitution must be tested after this choice. Non-Linux runtime export is out of P1 scope; future unsupported configurations must fail explicitly rather than bind an unprotected TCP fallback.

## 12 — NAT traversal, roaming and path selection

No traversal, candidate, disco or roaming state is modified or newly implemented. P2 owns those metrics and limits; peer/candidate addresses are forbidden labels even in future additions. This specification cannot demonstrate NAT or relay performance.

## 13 — Relay behavior and resource limits

No relay exporter or forwarding change. Relay ciphertext-only and token rules remain [relay protocol](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md). Bounded registry storage follows section 07; serving resource budgets are an explicit PG-27 blocker, not an excuse for unbounded reads, queues or goroutines.

## 14 — Keys, enrollment and lifecycle

Machine, node and disco key generation/storage/rotation are unchanged. Never pass keys, proofs, pre-auth values or full enrollment inputs into metrics interfaces. Agent enrollment preparation is distinct from remote acceptance; controller enrollment-proof outcomes are distinct from creation counts. Retry is another observed call, not necessarily another resource. Lease expiry records an operational transition; it does not introduce reauthentication or extend validity. [Enrollment lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) and [key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md) remain authoritative.

## 15 — Identity, admin authorization and network ACL

No new admin action, role, ACL grant or peer visibility. Metrics are aggregate per process; no network/node selector or inventory export. The controller's internal listener must not inherit public anonymous reachability or expose tenant records. The root-only agent boundary is stricter than optional operator-group local control access; widening it needs an owner decision. Receiving-agent default deny and every existing authorization check remain unchanged; metrics failure cannot permit traffic.

## 16 — Data model, transactions and migration

No tables, SQL, migrations or persisted metrics history. Registry updates are not audit events and never substitute for transactional administrative audit. Challenge results must be counted after the handler returns, without changing its transaction or result. Export failure cannot roll back or retry a committed operation. Histories and collector retention belong to the operator; no local spool is authorized.

## 17 — REST API, CLI and console

No `/api/v1` route, JSON/CLI schema or console capability is introduced. Prometheus text is an operational export, not a management API. Do not add `GET /metrics` to the public controller tunnel by convention; the internal listener routing contract remains PG-27. Planned text output includes fixed HELP/TYPE strings, fixed names/enums and numeric samples only; no timestamps derived from user input, error text or exemplars. Detailed exposition compatibility/version and content type need selection under PG-27 before interoperability tests are frozen.

## 18 — Addressing, routing and DNS

No overlay addresses, routes, DNS records or resolver settings change. ID/address/hostname/interface/path labels are forbidden, including bounded hashes of those values. The internal metrics bind address is an operator security configuration still to be specified; no new port number, automatic firewall opening or tunnel rule is selected here.

## 19 — Failures, recovery and compatibility

| Failure | Required behavior |
|---|---|
| Controller loss | Control state reflects reconnect/backoff; valid offline gate remains open until existing lease/key cutoff. Metrics scrape availability is not control readiness. |
| Expired lease | Increment transition counter once; expose invalid view; retain unknown gate on isolation failure. Never reset revision floor. |
| Collector absent, blocked or disconnected | Core outcomes continue; bounded scrape is canceled; no persistent retry/spool or observer backlog. Export startup failure policy remains PG-27. |
| Restart / Down | Counter resets only with process restart. Down invalidates view samples; gate status follows teardown outcome. A fresh snapshot is required under existing restart rules. |
| Concurrent scrape/update | Race-free bounded snapshot; one-hot state samples coherent within a scrape. Metric reads cannot hold security-path locks across I/O. |
| Clock rollback | Counters and duration measurement use transitions/monotonic elapsed time; wall-clock changes never renew leases. |
| Mixed versions | Catalog additions are deliberate; consumers tolerate absent families. Existing protocol major-version rules unchanged. Metric values are never used to make authorization decisions. |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Scenario | Control and detection | Planned negative test |
|---|---|---|---|
| AB-21 | Raw wrapped error, key, credential, ID or endpoint leaks in labels, HELP, values, exemplars or scrape errors | SC-11; typed enums, no `Error()` classification, DET-08 sentinel scanning | Inject distinct synthetic canaries as each secret kind, unknown category and wrapped error; collect every exported byte and error/log output; assert none appear. |
| AB-05 | Attacker varies identities/errors to grow registry or floods scrapes | SC-08; fixed families/enums, finite series and decided serving limits; DET-02 | Thousands of unique synthetic attacker inputs leave series within 207/96 ceilings; slow readers and concurrent scrapes cannot stall observers or shutdown. |
| AB-20 | Non-root caller accesses agent export or substitutes its path | SC-14 plus ADR-124 root-only restriction; DET-09 | Root and unprivileged child-process tests, symlink/unsafe-parent/stale path refusal, operator-group-only caller denied metrics. |
| AB-04 | Hostile exporter request exhausts parser/resources | SC-08; chosen transport parser limits and DET-02 | Parser fuzz target and exact limit/limit+1 tests if request parsing is introduced; numeric transport limits await PG-27. |

No new DET threshold or notification channel is invented. Labels are sanitized by finite selection before registry access; relabeling or downstream redaction is not the control. No arbitrary string can create a series, even if it looks harmless.

## 21 — Test plan, acceptance and evidence

All tests below are planned, not added or run by U224. Write security tests before implementation with `TestAB21_`, `TestAB05_`, `TestAB20_` and `TestAB04_` names as appropriate. Synthetic canaries only.

| Layer | Required evidence |
|---|---|
| Unit catalog | Golden HELP/TYPE/name/schema output; exhaustive allowed enum cases; unknown values mapped safely; derive actual maximum series from descriptors and assert conservative 207/96 ceilings, including buckets/count/sum. Compare semantic samples without depending on ordering. |
| Unit observation | Preparation reuse/failure; one counter per successful/failed/canceled apply; integrity path separate; control transitions; no scrape-induced count; duplicate callback handling; valid-to-expired once across repeated checks and rearming; gate isolation unknown; installed-only epoch/seq. |
| Histogram | Inject monotonic elapsed observations around each bucket and +Inf; count/sum correct; initial-value buckets documented; no dependency on wall-clock ordering. |
| Concurrency / lifecycle | Concurrent updates/scrapes/Down/reconnect/restart under race detector; blocked collector and blocked log writer cannot delay observer progress or ADR-098 shutdown. No read of goroutine-written variables without synchronization. |
| Controller integration | Issue, normal proof and enrollment proof success/failure counted once despite decorators; unchanged errors/results and transactional semantics; coarse status does not infer rate/capacity/identity/proof. |
| Local / deployment | Root and ordinary-user abuse suites without skips; collector access and public-tunnel refusal proven on chosen export transport; all shared-VM objects confined to `zhlab-` namespaces with unchanged unrelated host networking. |
| Performance | Enabled/disabled comparison under section 07 workload; no overhead result or SLO claimed before measurement. |

AC-08 covers local privilege/secret regression; AC-23 supplies eventual operational/cardinality acceptance, not a claim of P4 completion. After implementation, record local `make check`, `make test`, `make test-abuse`, `make build-all`, and required `make test-lab` evidence for instrumentation touching control/netmap/enrollment paths, plus parser fuzz runs for any new parser. Native Go/vet/lint/staticcheck/gosec and Linux CGO-disabled checks are implementation gates, not documentation tests. No CI exists (ADR-025). U224 performs document structure/link checks only; runtime gates remain unrun.

## 22 — Delivery, operations, documentation and open decisions

| Area | Delivery contract |
|---|---|
| Phase work | Coordinator assigns a P1 metrics implementation card and approves catalog. Preserve P1 exit dependencies. P4-08 remains broader monitoring/alerts work. |
| Deployment / release | No new dependency, listener or config key approved here. Decide secure export integration before packaging. Existing signing and key custody rules remain unchanged. |
| Operations | Operator runs collector with 15 s scrapes; rotation/retention for ADR-125 stderr/journald logs remain service-manager responsibilities. Metrics counters reset on restart and do not replace logs or audit records. Metrics retention is unresolved. |
| Documentation | Integrate approved entries into `docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md`; correct stale controller wiring description there and reference current source without claiming live evidence. Update P1-10's PG-27/29 statements deliberately after review. No PLAN/SECURITY changes in U224. |
| Record | `.codex-runs/R38/U224.md` records this document-only unit; coordinator owns shared progress/index/changelog/record integration. |

Open questions remain under **PG-27**, with no invented ADR or local gap identifier:

- Agent: exact local path; file or socket export; ownership/mode and unsafe-path checks; collector privilege/integration; atomic file publication and freshness if files are chosen. Blocks local export implementation and AB-20 acceptance.
- Controller: exact internal bind/config/port and request path; collector authentication or equivalent access control; deployment firewall and tunnel exclusion checks. Blocks listener implementation and exposure acceptance; loopback alone is not silently chosen.
- Both exporters: request/response byte ceilings, concurrency and read/write deadlines; exposition version/content type; startup failure policy (abort versus continue without export); any permission/configuration parser limits. Blocks safe serving implementation and AB-04/05 gates.
- PG-27 catalog details: approve names, exact event counting semantics, finite enums and histogram buckets proposed here; numeric overhead acceptance and metrics retention remain unanswered. Do not turn initial values into measured performance.

These gaps stop the affected implementation, not this specification deliverable. No open gap is decided by default and no runtime capability is claimed.
