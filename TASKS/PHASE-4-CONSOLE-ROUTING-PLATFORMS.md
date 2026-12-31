# 04 — Phase 4: Console, Routing, and Platforms

**Status:** Active phase since 2026-12-28 (Phase 3 exit accepted, ADR-212); card states are in [PROGRESS](PROGRESS.md).

This phase specifies the embedded administrative console, scoped API tokens, approved subnet and exit routing, Windows and macOS agents, operational telemetry, and distributable packages. Its compact task cards define future implementation and evidence obligations, following the [task conventions](00-TASK-CONVENTIONS.md) and [roadmap](../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md).

## Entry gate and scope

Do not begin this phase until [Phase 3](PHASE-3-POLICY-IDENTITY-DNS.md) meets its exit gate. Carry forward the receiving-agent ACL tests, per-request API authorization, DNS isolation, session controls, and atomic audit guarantees. Controller and relay targets remain Linux amd64/arm64; agents target Linux amd64/arm64/armv7, Windows 10/11 with Wintun, and macOS with utun.

Member nodes require no public IP. The controller and at least one relay must nevertheless be reachable from every member; routing and packaging do not remove this requirement. Deployment location, domain, and certificate source remain Q-01 in the [backlog](BACKLOG.md).

| Decision or input | Treatment |
|---|---|
| Q-07 / ADR-018 | SvelteKit static SPA with TypeScript strict and `go:embed` is accepted (Q-07 answered 2026-12-02). |
| Q-09 | First-release platform selection needs an owner answer. This phase's specified exit still includes Windows and macOS E2E; narrowing it requires an explicit design change. |
| Q-03 | Relay inventory and bandwidth costs inform operations; do not invent regions or budgets. |
| Q-10 | Audit events are kept one year and operational logs 30 days (`initial values`, accepted 2026-12-02). |
| Q-08 / Q-13 | License and signing custody must be resolved for affected distribution work; packaging cannot imply permission to release. |

## Task catalog

Every card starts at TODO. Dependencies below supplement the entry gate. Security-sensitive cards require a feature specification through the [specification workflow](../MEMORY/specs/README.md).

### P4-01 — Scoped management API tokens

| Field | Plan |
|---|---|
| Status / surface | DONE 2026-12-28 (ADR-213, [specification](../MEMORY/specs/P4-01-scoped-api-tokens.md), [record](../MEMORY/records/2026-12-28-P4-01-round94-api-tokens.md)) / controller, db |
| Depends on | Phase 3 exit gate |
| Specification required | Yes — token lifecycle, authorization, and storage |
| References | [API standards](../docs/API/00-API-STANDARDS.md), [management API](../docs/API/01-MANAGEMENT-API.md), [admin RBAC](../docs/AUTHORIZATION/01-ADMIN-RBAC.md), [data model](../docs/DATABASE/00-DATA-MODEL.md) |
| Goal | Provide API tokens whose scopes cannot exceed their authorized role and network boundaries. |
| Definition of done | Issuance, use, revocation, and expiry follow the token contract; only token hashes are persisted. Tests cover scope escalation, cross-network use, revoked/expired tokens, and atomic audit on token administration. Raw tokens are excluded from logs, errors, metrics, and later read responses. |
| Abuse cases / evidence | AB-16, AB-15, AB-21; route-level tests cover token and session authentication separately, with synthetic token material. |

### P4-02 — Embedded console foundation

| Field | Plan |
|---|---|
| Status / surface | DONE 2026-12-28 (ADR-215, [specification](../MEMORY/specs/P4-02-console-foundation.md), [record](../MEMORY/records/2026-12-28-P4-02-round96-console-foundation.md)); rest work PG-59 / console, controller |
| Depends on | Q-07 (answered); Phase 3 exit gate |
| Specification required | Yes — browser trust and session integration |
| References | [Console](../docs/FRONTEND/00-CONSOLE.md), [identity and sessions](../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), [API standards](../docs/API/00-API-STANDARDS.md), [decisions](../MEMORY/DECISIONS.md) |
| Goal | Serve the agreed static SPA from the controller with same-origin cookie sessions and CSRF protection. |
| Definition of done | The accepted stack decision is recorded. Assets are embedded in `zedhub-controller`; login, logout, session expiry, unauthorized access, loading, empty, and error states use the specified API. Browser tests verify cookie and CSRF behavior. Accessibility checks follow the console specification. |
| Abuse cases / evidence | AB-14, AB-15, AB-21, AB-25; browser/HTTP tests include hostile-origin state changes and secret-free error rendering. |

### P4-03 — Console administration and API parity

| Field | Plan |
|---|---|
| Status / surface | DONE 2026-12-29 (round 98, ADR-217, [record](../MEMORY/records/2026-12-29-P4-03-round98-console-administration.md)) / console, controller |
| Depends on | P4-01, P4-02; routing screens depend on P4-04/P4-05 |
| Specification required | Yes — administrative actions and authorization mapping |
| References | [Console](../docs/FRONTEND/00-CONSOLE.md), [management API](../docs/API/01-MANAGEMENT-API.md), [admin RBAC](../docs/AUTHORIZATION/01-ADMIN-RBAC.md) |
| Goal | Cover networks, nodes, enrollment keys, policies, routes, users, roles, tokens, audit, relays, and health through the documented API. |
| Definition of done | A screen/action-to-endpoint matrix demonstrates every console capability is callable without the console and every specified admin capability is covered. Tests exercise role/network boundaries, policy validation feedback, approval, revocation, and audit visibility. The server independently authorizes every request and audits mutations atomically. |
| Abuse cases / evidence | AB-01, AB-11, AB-12, AB-13, AB-14, AB-15, AB-16, AB-18, AB-19; include keyboard, focus, accessible-name, and specified accessibility checks. |

### P4-04 — Approved subnet routes

| Field | Plan |
|---|---|
| Status / surface | DONE 2026-12-28 for Linux agents (ADR-214, [specification](../MEMORY/specs/P4-04-approved-subnet-routes.md), [record](../MEMORY/records/2026-12-28-P4-04-round95-subnet-routes.md)) / controller, agent, protocol, db, lab |
| Depends on | Phase 3 exit gate |
| Specification required | Yes — advertisements, approvals, route conflicts, and ACL enforcement |
| References | [Addressing and routing](../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md), [WireGuard data plane](../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [Network ACL policy](../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md), [netmap](../docs/PROTOCOL/01-NETMAP.md) |
| Goal | Allow subnet routers to advertise LAN prefixes that become effective only after authorized admin approval. |
| Definition of done | Unapproved routes never enter effective routing or peer AllowedIPs. Approved routes remain subject to ACL and network boundaries; withdrawal/revocation removes them according to the routing contract. Tests cover IPv4/IPv6, conflicting advertisements, source spoofing, and direct/relay transport. Do not invent route-precedence semantics if the specification leaves them open. |
| Abuse cases / evidence | AB-18, AB-03, AB-11, AB-15, AB-10; lab packet captures and route/filter assertions prove denial of unapproved prefixes. |

### P4-05 — Approved exit nodes

| Field | Plan |
|---|---|
| Status / surface | DONE 2026-12-29 for Linux (ADR-216, [specification](../MEMORY/specs/P4-05-approved-exit-nodes.md), [record](../MEMORY/records/2026-12-29-P4-05-round97-exit-nodes.md)) / controller, agent, cli, protocol, lab |
| Depends on | P4-04 |
| Specification required | Yes — default-route approval, selection, and failure handling |
| References | [Addressing and routing](../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md), [reliability](../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md), [threat actors](../docs/SECURITY/01-THREAT-ACTORS.md) |
| Goal | Support approved `0.0.0.0/0` and `::/0` advertisements as exit routes under ACL control. |
| Definition of done | Unapproved exits cannot attract traffic; selection, revocation, loss of the selected exit, and IPv4/IPv6 behavior follow an explicit routing contract. Tests prove fail-closed behavior without a plaintext fallback. Operator/user material explains that the selected exit is a traffic endpoint and can observe traffic leaving the overlay; the controller and relays still cannot decrypt WireGuard user traffic. |
| Abuse cases / evidence | AB-19, AB-18, AB-11, AB-10, AB-15; lab tests cover malicious advertisements, route removal, and exit failure. |

### P4-06 — Windows agent and local CLI

| Field | Plan |
|---|---|
| Status / surface | IN PROGRESS (ADR-218 to ADR-220, ADR-235; W-01 to W-08 pass on Windows 11 in round 117, start with Windows in round 119; open: Windows 10, sleep and resume) / agent, cli, infra, lab |
| Depends on | Phase 3 exit gate; P4-04/P4-05 for routing parity tests |
| Specification required | Yes — privileged platform integration, keys, socket, and DNS |
| References | [Agent](../docs/ARCHITECTURE/03-AGENT.md), [WireGuard data plane](../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [DNS](../docs/ARCHITECTURE/08-DNS.md), [test strategy](../docs/TESTING/00-TEST-STRATEGY.md) |
| Goal | Run `zedhubd` and `zedhub` on Windows 10/11 using Wintun with the same control and security contracts as Linux. |
| Definition of done | Enrollment, key custody, up/down/status/ping/netcheck, direct/relay paths, roaming, expiry, inbound ACL, and DNS pass platform tests. Local control access is limited to Administrators and an explicitly configured operator group. Service restart, uninstall, and failure tests verify route/DNS cleanup without weakening authorization. |
| Abuse cases / evidence | AB-03, AB-10, AB-11, AB-13, AB-17, AB-20, AB-21; test an unprivileged local client and a malicious remote peer. |

### P4-07 — macOS agent and local CLI

| Field | Plan |
|---|---|
| Status / surface | IN PROGRESS; code complete (rounds 105 and 107, ADR-223), platform runs M-01 to M-10 need a Mac / agent, cli, infra, lab |
| Depends on | Phase 3 exit gate; P4-04/P4-05 for routing parity tests |
| Specification required | Yes — privileged platform integration, keys, socket, and DNS |
| References | [Agent](../docs/ARCHITECTURE/03-AGENT.md), [WireGuard data plane](../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [DNS](../docs/ARCHITECTURE/08-DNS.md), [test strategy](../docs/TESTING/00-TEST-STRATEGY.md) |
| Goal | Run `zedhubd` and `zedhub` on macOS using utun with Linux-equivalent control and security behavior. |
| Definition of done | Enrollment, local CLI operations, direct/relay paths, roaming, expiry, receiving ACL, and DNS pass platform tests. The local socket permits only root and an explicitly configured operator group. Service restart, uninstall, and failed startup preserve host network safety and restore resolver state as specified. |
| Abuse cases / evidence | AB-03, AB-10, AB-11, AB-13, AB-17, AB-20, AB-21; include unprivileged socket access, hostile peer traffic, and key/log exposure tests. |

### P4-08 — Metrics, logs, and alerts

| Field | Plan |
|---|---|
| Status / surface | DONE 2026-12-30 (rounds 102 to 104; ADR-221; the platform runs of `zedhub metrics` belong to P4-06 and P4-07) / controller, agent, relay, infra |
| Depends on | Phase 3 exit gate; platform-specific verification follows P4-06/P4-07 |
| Specification required | Yes — sensitive metadata exposure and operational access |
| References | [Observability](../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md), [detection and response](../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md), [runbooks](../docs/DEVOPS/03-RUNBOOKS.md) |
| Goal | Expose the specified operational health, path, relay, and control-session signals with tested alerts. |
| Definition of done | Metrics/log access follows the observability contract; synthetic failures exercise alert rules and runbooks. No private keys, pre-auth keys, tokens, session cookies, passwords, TOTP secrets, or plaintext user traffic appear. Relay metadata exposure is documented. Retention remains tied to Q-10 rather than silently adopting proposed periods. |
| Abuse cases / evidence | AB-09, AB-21, AB-05, AB-08; redaction tests and alert fixtures distinguish measured observations from labelled targets. |

### P4-09 — Packages and reference deployment

| Field | Plan |
|---|---|
| Status / surface | IN PROGRESS (the Linux part is tested in amd64 containers; a zip archive for Windows exists since round 120, ADR-238; real hosts, ARM, MSI and pkg are open) / infra, agent, controller, relay, cli |
| Depends on | P4-06, P4-07; Q-08 and Q-13 for affected distribution decisions |
| Specification required | Yes — privileged installation and release trust boundaries |
| References | [CI/CD and release](../docs/DEVOPS/01-CI-CD-AND-RELEASE.md), [deployment topologies](../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md), [repository structure](../docs/ENGINEERING/01-REPOSITORY-STRUCTURE.md) |
| Goal | Package the specified binaries as deb/rpm/msi/pkg and controller/relay container images, with Compose and systemd deployment paths. |
| Definition of done | Clean-host install, upgrade, removal, and restart tests cover the target platforms. Controller/relay images target Linux amd64/arm64; agent builds retain the specified platform matrix. Artifacts have SBOM/license inventory and reproducibility/signing evidence under the release contract. Installation never installs a known tampered or unsigned update; full update adversarial validation remains in Phase 5. No Kubernetes or SaaS dependency is introduced. |
| Abuse cases / evidence | AB-20, AB-21, AB-23; package tests verify privileged file/socket permissions and integrity rejection, with Phase 5 tracking full AB-23 closure. |

### P4-10 — Cross-platform E2E and phase handoff

| Field | Plan |
|---|---|
| Status / surface | TODO / lab, console, infra, docs |
| Depends on | P4-01..P4-09 |
| Specification required | No — evidence aggregation; new contract changes require their own specification |
| References | [Test strategy](../docs/TESTING/00-TEST-STRATEGY.md), [NAT lab](../docs/TESTING/01-NAT-LAB.md), [acceptance criteria](../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), [memory workflow](../MEMORY/README.md) |
| Goal | Demonstrate console/API parity and interoperable Linux, Windows, and macOS agents. |
| Definition of done | The matrix covers mixed-platform direct and relay traffic, policy denial, DNS, enrollment, expiry, approved routing, roaming, and local privilege boundaries. Windows and macOS run real platform E2E; cross-compilation alone is insufficient. Record reproducible commands, artifact identities, unresolved decisions, and the console/API coverage matrix. |
| Abuse cases / evidence | AB-03, AB-10..AB-21 as applicable to the matrix, plus AB-01 and AB-25 regressions; link each required case to its result rather than treating a suite label as proof. |

### P4-11 — Public landing page (not part of the Phase 4 exit)

| Field | Plan |
|---|---|
| Status / surface | IN PROGRESS / docs, infra |
| Depends on | P4-03; the domain and the server of the owner (PG-63) |
| Specification required | No: static pages without keys, accounts, protocol, policy or data model. A form, analytics or a download needs a new decision |
| References | ADR-224, ADR-018, ADR-184, [claims](../site/CLAIMS.md), [design](../site/DESIGN.md), [product scope](../docs/PLAN/01-PRODUCT-SCOPE.md) |
| Goal | A visitor learns what Zedhub does, what was tested and what is missing, and can open the source code. |
| Definition of done | `site/` holds the English and the Indonesian page. Every statement has an entry with evidence in `site/CLAIMS.md`. `make site-check` passes. A screen reader run, a phone run and a review by a native Indonesian reader are recorded. The page goes public only after the owner approved copy, domain and host. |
| Abuse cases / evidence | None: no security behavior changes. The page names the trust limits of AB-09, AB-19 and AB-24 and must not call them prevented. |

## Exit gate

The console covers every administrative API capability and has no console-only capability. Windows and macOS agents pass the cross-platform E2E suite. All card definitions of done are satisfied with reviewed evidence, including scoped tokens, approved routing, telemetry redaction, and package validation. Q-07 has a recorded answer; Q-09 cannot silently waive the platform exit requirement.

Retain Phase 3 security behavior under the new routing, platform, and browser paths. Unavailable platforms and skipped tests remain outstanding work. Only after this gate passes may [Phase 5](PHASE-5-HARDENING-AND-RELEASE.md) implementation begin.
