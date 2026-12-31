# 00 — Documentation Map

**Status:** Specified — baseline dated 2026-12-02.

This index maps the Zedhub baseline specification by subject. `docs/` describes what must be true; [`../TASKS/README.md`](../TASKS/README.md) describes the order and completion of work; [`../MEMORY/README.md`](../MEMORY/README.md) records what was decided and done.

Present-tense descriptions in design documents specify required behavior; they do not establish shipped capabilities. Phases 1 and 2 are implemented for Linux and verified in a lab only (ADR-163, ADR-194). The controller has accounts, sessions and management routes with role checks (P3-01, P3-02, P3-04), tested on the listener. The console covers the whole management API (P4-02, P4-03). A network policy can allow ping, TCP and UDP ports (P3-05 to P3-07). Internal DNS works on Linux (P3-09), and so do subnet routes (P4-04) and exit nodes (P4-05). The Windows agent is tested on one Windows 11 computer (P4-06). Encrypted backup and restore work and were drilled in containers (P5-03). The updater for the Linux archive exists, but no signed release does (P5-08). The network lock is not part of 1.0 (ADR-233). The December 7 Cloudflare Tunnel checks cover transport only. The tunnel stream run passed on `be62601` (2026-12-22, ADR-156). ADR-147 defers origin mTLS verification (ADR-084) and SG-17 to Phase 5. Performance figures labelled `target` or `initial value` are not measurements.

## Project entry points

| Path | Purpose |
|---|---|
| [`../README.md`](../README.md) | Project overview, honest reachability caveat, scope, and target repository layout |
| [`../AGENTS.md`](../AGENTS.md) | Hard rules and working instructions |
| [`README.md`](README.md) | This document map |
| [`../SECURITY.md`](../SECURITY.md) | How to report a vulnerability |
| [`../site/README.md`](../site/README.md) | Landing page and documentation pages: how to change, check and publish them (ADR-224, ADR-226, ADR-228, ADR-229) |

## Plan: context, scope, requirements

| Document | Purpose |
|---|---|
| [`PLAN/00-PROJECT-CONTEXT.md`](PLAN/00-PROJECT-CONTEXT.md) | Product context and design baseline |
| [`PLAN/01-PRODUCT-SCOPE.md`](PLAN/01-PRODUCT-SCOPE.md) | Included and excluded product scope |
| [`PLAN/02-REQUIREMENTS.md`](PLAN/02-REQUIREMENTS.md) | Functional requirements (`FR-nn`) |
| [`PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md`](PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md) | Quality requirements and labelled performance targets |
| [`PLAN/04-CONSTRAINTS-AND-ASSUMPTIONS.md`](PLAN/04-CONSTRAINTS-AND-ASSUMPTIONS.md) | Constraints and assumptions (`C-nn`) |

## Plan: roadmap, acceptance, risks, templates

| Document | Purpose |
|---|---|
| [`PLAN/05-IMPLEMENTATION-ROADMAP.md`](PLAN/05-IMPLEMENTATION-ROADMAP.md) | Phase goals, sequence, and exit criteria |
| [`PLAN/06-ACCEPTANCE-CRITERIA.md`](PLAN/06-ACCEPTANCE-CRITERIA.md) | System acceptance criteria (`AC-nn`) |
| [`PLAN/07-RISK-REGISTER.md`](PLAN/07-RISK-REGISTER.md) | Product and delivery risks (`R-nn`) |
| [`PLAN/08-PRIOR-ART.md`](PLAN/08-PRIOR-ART.md) | Prior-art comparison and deliberate design differences |
| [`PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md`](PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md) | Feature-specification template for future work |
| [`PLAN/10-GLOSSARY.md`](PLAN/10-GLOSSARY.md) | Project terminology |

## Engineering and performance

| Document | Purpose |
|---|---|
| [`ENGINEERING/00-GO-STANDARDS.md`](ENGINEERING/00-GO-STANDARDS.md) | Go implementation standards |
| [`ENGINEERING/01-REPOSITORY-STRUCTURE.md`](ENGINEERING/01-REPOSITORY-STRUCTURE.md) | Package and directory structure |
| [`ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md`](ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md) | Error, logging, and context conventions |
| [`ENGINEERING/03-GIT-AND-REVIEW-CONVENTIONS.md`](ENGINEERING/03-GIT-AND-REVIEW-CONVENTIONS.md) | Branch, commit, and review conventions |
| [`ENGINEERING/04-LOCAL-DEVELOPMENT.md`](ENGINEERING/04-LOCAL-DEVELOPMENT.md) | Planned local setup and development commands |
| [`PERFORMANCE/00-TARGETS-AND-METHOD.md`](PERFORMANCE/00-TARGETS-AND-METHOD.md) | Performance targets and measurement method |

## Delivery and testing

| Document | Purpose |
|---|---|
| [`DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md`](DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md) | Reference and single-host topologies, no HA for 1.0 (ADR-024) |
| [`DEVOPS/01-CI-CD-AND-RELEASE.md`](DEVOPS/01-CI-CD-AND-RELEASE.md) | Local checks, release and artifact signing (no CI, ADR-025) |
| [`DEVOPS/02-BACKUP-AND-RESTORE.md`](DEVOPS/02-BACKUP-AND-RESTORE.md) | Backup and restore of the controller: setup, restore steps, measured drill |
| [`DEVOPS/03-RUNBOOKS.md`](DEVOPS/03-RUNBOOKS.md) | Operator runbooks |
| [`DEVOPS/04-WINDOWS-AGENT.md`](DEVOPS/04-WINDOWS-AGENT.md) | Installing and removing the Windows agent (tested on one Windows 11 machine) |
| [`DEVOPS/06-MACOS-AGENT.md`](DEVOPS/06-MACOS-AGENT.md) | Installing and removing the macOS agent (never run on a Mac yet) |
| [`DEVOPS/05-LINUX-INSTALLATION.md`](DEVOPS/05-LINUX-INSTALLATION.md) | Linux deb, rpm and tarball setup, backup before upgrade, removal and purge (tested in containers only; no signed release yet) |
| [`TESTING/00-TEST-STRATEGY.md`](TESTING/00-TEST-STRATEGY.md) | Test layers and release verification |
| [`TESTING/01-NAT-LAB.md`](TESTING/01-NAT-LAB.md) | Linux network-namespace NAT lab design |
| [`TESTING/02-ABUSE-CASE-EVIDENCE.md`](TESTING/02-ABUSE-CASE-EVIDENCE.md) | Which test covers which abuse case, and what is missing |
| [`TESTING/03-PARSER-INVENTORY.md`](TESTING/03-PARSER-INVENTORY.md) | Every parser of outside input, with its limits and fuzz targets |
| [`TESTING/04-ACCEPTANCE-EVIDENCE.md`](TESTING/04-ACCEPTANCE-EVIDENCE.md) | Which evidence exists for each acceptance criterion, and what is missing |

## Architecture

| Document | Purpose |
|---|---|
| [`ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md`](ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md) | System overview and component relationships |
| [`ARCHITECTURE/01-COMPONENTS-AND-BOUNDARIES.md`](ARCHITECTURE/01-COMPONENTS-AND-BOUNDARIES.md) | Component responsibilities and trust boundaries |
| [`ARCHITECTURE/02-CONTROLLER.md`](ARCHITECTURE/02-CONTROLLER.md) | Controller behavior and responsibilities |
| [`ARCHITECTURE/03-AGENT.md`](ARCHITECTURE/03-AGENT.md) | Agent behavior and responsibilities |
| [`ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md`](ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md) | WireGuard data plane |
| [`ARCHITECTURE/05-NAT-TRAVERSAL.md`](ARCHITECTURE/05-NAT-TRAVERSAL.md) | NAT traversal and path selection |
| [`ARCHITECTURE/06-RELAY.md`](ARCHITECTURE/06-RELAY.md) | Relay behavior and trust limits |
| [`ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md`](ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) | IPAM, routing, subnet routers, and exit nodes |
| [`ARCHITECTURE/08-DNS.md`](ARCHITECTURE/08-DNS.md) | Agent DNS and split DNS |
| [`ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md`](ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) | Enrollment and node lifecycle states |
| [`ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md`](ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md) | Availability and failure behavior |

## Protocol and database

| Document | Purpose |
|---|---|
| [`PROTOCOL/00-CONTROL-PROTOCOL.md`](PROTOCOL/00-CONTROL-PROTOCOL.md) | gRPC control services, authentication, and versioning |
| [`PROTOCOL/01-NETMAP.md`](PROTOCOL/01-NETMAP.md) | Netmap content, deltas, and sequence numbers |
| [`PROTOCOL/02-DISCO-MESSAGES.md`](PROTOCOL/02-DISCO-MESSAGES.md) | Authenticated NAT traversal messages and limits |
| [`PROTOCOL/03-RELAY-PROTOCOL.md`](PROTOCOL/03-RELAY-PROTOCOL.md) | Relay framing, tokens, keepalive, and limits |
| [`DATABASE/00-DATA-MODEL.md`](DATABASE/00-DATA-MODEL.md) | Tables, constraints, migrations, and storage backend notes |

## API, observability, and console

| Document | Purpose |
|---|---|
| [`API/00-API-STANDARDS.md`](API/00-API-STANDARDS.md) | REST conventions, pagination, idempotency, and errors |
| [`API/01-MANAGEMENT-API.md`](API/01-MANAGEMENT-API.md) | Management API resources and operations |
| [`OBSERVABILITY/00-LOGS-METRICS-ALERTS.md`](OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) | Logs, metrics, and alerts |
| [`FRONTEND/00-CONSOLE.md`](FRONTEND/00-CONSOLE.md) | Embedded console screens, states, and accessibility baseline |

## Security

| Document | Purpose |
|---|---|
| [`SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md`](SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md) | Protected assets and trust boundaries |
| [`SECURITY/01-THREAT-ACTORS.md`](SECURITY/01-THREAT-ACTORS.md) | Threat actors and capabilities |
| [`SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md`](SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) | Abuse cases (`AB-nn`), risks, controls, tests, and detection |
| [`SECURITY/03-KEY-MANAGEMENT.md`](SECURITY/03-KEY-MANAGEMENT.md) | Key types, storage, rotation, and expiry |
| [`SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md`](SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md) | Detection rules and incident playbooks |
| [`SECURITY/05-SECURITY-CONTROLS-BASELINE.md`](SECURITY/05-SECURITY-CONTROLS-BASELINE.md) | Security controls (`SC-nn`) |

## Authorization

| Document | Purpose |
|---|---|
| [`AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md`](AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) | Identity providers, login, and sessions |
| [`AUTHORIZATION/01-ADMIN-RBAC.md`](AUTHORIZATION/01-ADMIN-RBAC.md) | Administrative roles and API permission matrix |
| [`AUTHORIZATION/02-NETWORK-ACL-POLICY.md`](AUTHORIZATION/02-NETWORK-ACL-POLICY.md) | ACL schema, compilation, and assertions |

## Task plan

| Document | Purpose |
|---|---|
| [`../TASKS/README.md`](../TASKS/README.md) | Task board entry point |
| [`../TASKS/00-TASK-CONVENTIONS.md`](../TASKS/00-TASK-CONVENTIONS.md) | Task identifiers, card format, and specification requirements |
| [`../TASKS/BACKLOG.md`](../TASKS/BACKLOG.md) | Open questions, plan gaps, and security gaps |
| [`../TASKS/PHASE-0-FOUNDATION.md`](../TASKS/PHASE-0-FOUNDATION.md) | Foundation task cards |
| [`../TASKS/PHASE-1-CORE-OVERLAY.md`](../TASKS/PHASE-1-CORE-OVERLAY.md) | Core overlay task cards |
| [`../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md`](../TASKS/PHASE-2-NAT-TRAVERSAL-AND-RELAY.md) | NAT traversal and relay task cards |
| [`../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md`](../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md) | Policy, identity, and DNS task cards |
| [`../TASKS/PHASE-4-CONSOLE-ROUTING-PLATFORMS.md`](../TASKS/PHASE-4-CONSOLE-ROUTING-PLATFORMS.md) | Console, routing, and platform task cards |
| [`../TASKS/PHASE-5-HARDENING-AND-RELEASE.md`](../TASKS/PHASE-5-HARDENING-AND-RELEASE.md) | Hardening and release task cards |
| [`../TASKS/PROGRESS.md`](../TASKS/PROGRESS.md) | Status board for every task card |

## Project memory

| Document | Purpose |
|---|---|
| [`../MEMORY/README.md`](../MEMORY/README.md) | Memory directory conventions |
| [`../MEMORY/MEMORY-INDEX.md`](../MEMORY/MEMORY-INDEX.md) | Index of project records |
| [`../MEMORY/CHANGELOG.md`](../MEMORY/CHANGELOG.md) | Dated project change history |
| [`../MEMORY/DECISIONS.md`](../MEMORY/DECISIONS.md) | Architecture decisions and their status |
| [`../MEMORY/templates/CHANGE-RECORD-TEMPLATE.md`](../MEMORY/templates/CHANGE-RECORD-TEMPLATE.md) | Template for a change record |
| [`../MEMORY/templates/PHASE-SUMMARY-TEMPLATE.md`](../MEMORY/templates/PHASE-SUMMARY-TEMPLATE.md) | Template for a phase summary |
| [`../MEMORY/records/2026-12-02-DOC-baseline-specification.md`](../MEMORY/records/2026-12-02-DOC-baseline-specification.md) | Baseline specification record |
| [`../MEMORY/specs/README.md`](../MEMORY/specs/README.md) | Location and naming for feature specifications |

## Reading and change rules

The phase roadmap and acceptance criteria define sequence and completion; the task files turn that sequence into work cards. Security and authorization specifications define hard behavior for keys, enrollment, identity, policy, and API access. Proposed ADRs and unresolved owner decisions remain open until resolved in [`../TASKS/BACKLOG.md`](../TASKS/BACKLOG.md) and the decision record. See [`../AGENTS.md`](../AGENTS.md) for repository-wide hard rules.
