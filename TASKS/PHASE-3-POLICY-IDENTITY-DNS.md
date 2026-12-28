# 03 — Phase 3: Policy, Identity, and DNS

**Status:** Closed. The product owner accepted the Phase 3 exit on 2026-12-28 (ADR-212). All cards are DONE except the optional P3-03; remaining work is in PG-57.

This phase specifies work for administrator identity, receiving-agent authorization, node lifecycle enforcement, and internal DNS. The cards describe future work and required evidence; they do not report implemented capabilities. Task handling follows the [task conventions](00-TASK-CONVENTIONS.md), and phase order follows the [roadmap](../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md).

## Entry gate and scope

Phase 2 must meet its [exit criteria](PHASE-2-NAT-TRAVERSAL-AND-RELAY.md) before any implementation in this phase starts. Record the NAT matrix, relay fallback, and roaming evidence at the handoff. No card below overrides that gate.

This phase adds local accounts, required TOTP for global administrators, sessions, optional OIDC, administrative RBAC, network ACL policy, node-key expiry and re-authentication, approval and tags, internal DNS, and the audit log API. Console implementation remains in [Phase 4](PHASE-4-CONSOLE-ROUTING-PLATFORMS.md); session and CSRF controls must be testable through HTTP before the console exists.

| Decision or input | Treatment |
|---|---|
| Q-05: identity integration | Local accounts are in scope; optional OIDC integration depends on the owner answer. Do not select an in-house provider silently. |
| Q-10: retention | Audit and operational retention remain unresolved; the proposed periods are initial values, not accepted defaults. |
| Q-02: deployment scale | Load tests use labelled test parameters; they cannot establish production capacity without agreed targets. |
| ADR-006, ADR-011..ADR-014 | Follow the key, enrollment, identity, ACL, and DNS decisions in the [decision register](../MEMORY/DECISIONS.md). |

Open questions are tracked in the [backlog](BACKLOG.md). Any missing security-sensitive contract must be resolved through a feature specification before its implementation.

## Task catalog

Every card starts at TODO. Dependencies within this phase are additional to the phase entry gate. Each security-relevant card must have a task-specific specification under the [feature-specification workflow](../MEMORY/specs/README.md).

### P3-01 — Local accounts and TOTP

| Field | Plan |
|---|---|
| Status / surface | DONE 2026-12-27 (round 82) / controller, db |
| Depends on | Phase 2 exit gate |
| Specification required | Yes — identity, credential handling, and account data model |
| References | [Identity and sessions](../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), [key management](../docs/SECURITY/03-KEY-MANAGEMENT.md), [data model](../docs/DATABASE/00-DATA-MODEL.md) |
| Goal | Provide local accounts with Argon2id password verification and TOTP required for global administrators. |
| Definition of done | Account creation, login, credential changes, and TOTP enrollment follow the specified API. Credential material is protected at rest as specified and absent from responses, logs, metrics, and audit payloads. Brute-force controls have positive and negative tests; account changes and their audit events commit atomically. |
| Abuse cases / evidence | AB-25, AB-21; tests cover repeated password/TOTP failures, required TOTP enforcement, and secret redaction using synthetic credentials. |

### P3-02 — Sessions and CSRF protection

| Field | Plan |
|---|---|
| Status / surface | DONE 2026-12-27 (round 82) / controller, protocol |
| Depends on | P3-01 |
| Specification required | Yes — session lifecycle and browser authentication |
| References | [Identity and sessions](../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), [API standards](../docs/API/00-API-STANDARDS.md), [console](../docs/FRONTEND/00-CONSOLE.md) |
| Goal | Establish same-origin cookie sessions with CSRF protection for future console use. |
| Definition of done | Session creation, expiry, logout, and invalidation match the identity contract. Cookie protections are verified at the HTTP boundary; state-changing cookie-authenticated requests reject absent or invalid CSRF proof. A revoked or expired session cannot authorize an API request. No session value appears in telemetry. |
| Abuse cases / evidence | AB-14, AB-21, AB-25; HTTP integration tests include hostile-origin requests, stolen/revoked-session scenarios, and failed login throttling. Document the residual risk of a still-valid stolen session. |

### P3-03 — Optional OIDC integration

| Field | Plan |
|---|---|
| Status / surface | TODO — conditional on Q-05 / controller, db |
| Depends on | P3-01, P3-02; Q-05 owner answer |
| Specification required | Yes — provider trust, identity mapping, and login flow |
| References | [Identity and sessions](../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), [trust boundaries](../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md), [backlog](BACKLOG.md) |
| Goal | Support an owner-approved external OIDC provider when selected, while preserving the local-account baseline. |
| Definition of done | The owner answer and identity mapping are recorded. Tests reject invalid provider responses and unauthorized identity/role mapping; provider failure cannot create a bypass. If OIDC is deferred, record the owner disposition explicitly rather than claiming integration passed. |
| Abuse cases / evidence | AB-14, AB-15, AB-21; integration tests cover callback/session misuse, cross-network identity misuse, and sensitive response redaction. |

### P3-04 — Administrative RBAC at every API boundary

| Field | Plan |
|---|---|
| Status / surface | DONE 2026-12-27 (round 83) for the existing resources; later tasks add their routes with the same check / controller, db |
| Depends on | P3-01, P3-02 |
| Specification required | Yes — authorization and role data model |
| References | [Admin RBAC](../docs/AUTHORIZATION/01-ADMIN-RBAC.md), [management API](../docs/API/01-MANAGEMENT-API.md), [API standards](../docs/API/00-API-STANDARDS.md) |
| Goal | Enforce owner, network-admin, network-auditor, and member permissions with global or network scope as specified. |
| Definition of done | Every route group is mapped to permissions. Tests exercise authorized and denied roles, cross-network object identifiers, nested resources, and list results. State-changing admin operations commit their audit events in the same transaction; an audit failure rolls back the action. UI visibility is never used as authorization. |
| Abuse cases / evidence | AB-15, AB-14, AB-21; route/permission matrix tests and rollback tests demonstrate enforcement at point of use. |

### P3-05 — ACL policy parsing, validation, and assertions

| Field | Plan |
|---|---|
| Status / surface | DONE 2026-12-27 (round 84); TCP and UDP rules since round 86 (ADR-201, ADR-204) / controller, protocol, db |
| Depends on | P3-04 |
| Specification required | Yes — versioned policy schema and update contract |
| References | [Network ACL policy](../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md), [management API](../docs/API/01-MANAGEMENT-API.md), [controls baseline](../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md) |
| Goal | Accept versioned JSON policies containing user, group, tag, node-IP, destination, and port selectors with test assertions. |
| Definition of done | Invalid, oversized, or unsupported policy input is rejected without activating it. Assertions execute before activation; failed assertions preserve the previous accepted policy. Policy changes and audit events are atomic. Bounded parser tests and fuzz coverage accompany the parser. |
| Abuse cases / evidence | AB-11, AB-04, AB-15, AB-21; malformed-policy corpus, failed-assertion tests, unauthorized-update tests, and audit rollback tests. |

### P3-06 — Per-node compilation and peer visibility

| Field | Plan |
|---|---|
| Status / surface | DONE 2026-12-27 (round 85); agents use protocol 1.2 since round 86 (ADR-202, ADR-203) / controller, protocol |
| Depends on | P3-05 |
| Specification required | Yes — policy compilation and netmap authorization |
| References | [Network ACL policy](../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md), [netmap](../docs/PROTOCOL/01-NETMAP.md), [controller](../docs/ARCHITECTURE/02-CONTROLLER.md) |
| Goal | Compile policy into each node's authorized peer view and inbound filter. |
| Definition of done | Default deny holds for unmatched traffic. Compiler fixtures cover selector combinations, directional permissions, tags/groups, and network separation. Full snapshots and deltas disclose only authorized peers. Policy narrowing removes obsolete authorization according to the netmap contract. No node receives another node's private keys. |
| Abuse cases / evidence | AB-11, AB-12, AB-15, AB-21; compare compiled results with policy assertions and inspect synthetic netmaps for unauthorized peer disclosure. |

### P3-07 — Receiving-agent packet filter

| Field | Plan |
|---|---|
| Status / surface | DONE 2026-12-27 (round 86, ADR-204) / agent, lab |
| Depends on | P3-06 |
| Specification required | Yes — packet authorization and policy update application |
| References | [Agent](../docs/ARCHITECTURE/03-AGENT.md), [WireGuard data plane](../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [Network ACL policy](../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md) |
| Goal | Enforce the compiled inbound policy on every received packet, independently of sender cooperation. |
| Definition of done | A modified sending agent cannot bypass a receiver's ACL. IPv4 and IPv6, direct and relay paths, denied ports, and policy updates have lab tests. Peer AllowedIPs remain exactly assigned addresses plus approved routes. Missing or invalid authorization fails closed. |
| Abuse cases / evidence | AB-11, AB-03, AB-10; packet-level negative tests demonstrate denial at the receiving agent, including forged source addresses. |

### P3-08 — Expiry, re-authentication, approval, and tags

| Field | Plan |
|---|---|
| Status / surface | DONE 2026-12-28 (round 87: owners, tags, expiry in controller; round 88: join requests, approval, interactive login on protocol `1.3`, verified on the lab VM; round 89: key rotation, `zedhub up --reauth`, single expired peer removal on protocol `1.3`, verified on the lab VM; ADR-205 to ADR-208) / controller, agent, cli, db |
| Depends on | P3-04, P3-06, P3-07 |
| Specification required | Yes — enrollment, keys, and lifecycle transitions |
| References | [Node lifecycle](../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [key management](../docs/SECURITY/03-KEY-MANAGEMENT.md), [identity](../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), [reliability](../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md) |
| Goal | Enforce pending, active, expired, disabled, and removed states; require re-authentication at node-key expiry and admin approval where configured. |
| Definition of done | Tests cover permitted and denied transitions, pre-auth key restrictions, interactive enrollment, approval, tag assignment authority, key rotation, and re-authentication. The node-key expiry default is 180 days (initial value). Expiry/revocation enforcement and controller-outage behavior follow an explicit lifecycle contract; cached netmaps cannot silently bypass expiry. |
| Abuse cases / evidence | AB-01, AB-02, AB-13, AB-15, AB-21; clock-skew, offline-controller, unauthorized-tag, and existing-tunnel expiry tests use synthetic keys. |

### P3-09 — Internal DNS and split DNS

| Field | Plan |
|---|---|
| Status / surface | DONE (rounds 90 and 91, ADR-209; verified on the lab VM; `systemd-resolved` tested with a fake runner only, `PG-56`) / agent, controller, cli, db |
| Depends on | P3-06, P3-07, P3-08 |
| Specification required | Yes — DNS configuration and bounded message parsing |
| References | [DNS](../docs/ARCHITECTURE/08-DNS.md), [agent](../docs/ARCHITECTURE/03-AGENT.md), [test strategy](../docs/TESTING/00-TEST-STRATEGY.md) |
| Goal | Resolve `<node>.<network>.<base-domain>` locally and forward unrelated names to the host's previous resolver; support admin-configured split DNS. |
| Definition of done | The configurable installation-wide base domain uses `zedhub.internal` as its default initial value (ADR-209, replacing `zh.internal` of ADR-014). DNS is off per network by default. Tests cover authorized names, cross-network isolation, unauthorized configuration, malformed DNS messages, split routing, upstream failure, and host resolver restoration on shutdown. DNS results do not reveal peers hidden by policy. Parser bounds and fuzz tests are present. |
| Abuse cases / evidence | AB-17, AB-12, AB-04, AB-13, AB-15, AB-20, AB-21; verified on the lab VM ([record](../MEMORY/records/2026-12-28-P3-09-internal-dns.md)). |

### P3-10 — Audit API and phase acceptance

| Field | Plan |
|---|---|
| Status / surface | DONE 2026-12-28 (round 92: audit API, export and retention, ADR-210 and ADR-211; exit accepted by ADR-212, [evidence map](../MEMORY/records/2026-12-28-phase-3-exit-evidence.md)) / controller, db, lab, docs |
| Depends on | P3-01..P3-09; documented disposition for optional P3-03 |
| Specification required | Yes — audit access and data exposure |
| References | [Management API](../docs/API/01-MANAGEMENT-API.md), [observability](../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md), [abuse catalog](../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [acceptance criteria](../docs/PLAN/06-ACCEPTANCE-CRITERIA.md) |
| Goal | Expose authorized audit queries and assemble the Phase 3 security evidence. |
| Definition of done | Audit queries enforce RBAC and network scope, pagination, and redaction. Evidence maps each applicable abuse case to a passing test and each state-changing admin action to atomic auditing. Record test commands, failures resolved, unresolved owner decisions, and the phase handoff using the [memory workflow](../MEMORY/README.md). |
| Abuse cases / evidence | AB-01, AB-02, AB-11..AB-15, AB-17, AB-21, AB-25; repeat relevant Phase 1/2 regressions and include audit authorization tests. |

## Exit gate

All abuse cases for authentication, authorization, ACL bypass, and enrollment have passing tests. Specifically, the handoff includes AB-01, AB-02, AB-11, AB-12, AB-13, AB-14, AB-15, and AB-25, plus DNS AB-17 and relevant regression evidence from the cards. A TODO, skipped test, or unavailable environment is not a pass.

The audit API, DNS, lifecycle, and receiving-agent enforcement satisfy their card definitions of done. Optional OIDC has either passed its agreed tests or has an explicit owner deferral linked to Q-05. Unresolved contract gaps remain blockers for affected work. Only after this evidence is reviewed may [Phase 4](PHASE-4-CONSOLE-ROUTING-PLATFORMS.md) start.
