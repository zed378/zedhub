# 09 — Feature Specification Template

**Status:** Specified

This document defines the feature-specification structure for the Zerohub baseline dated 2026-12-02. Authors use the sections below to connect a planned change to product intent, protocol/data-plane behavior, security boundaries and testable completion. A feature specification describes a target contract and never implies that the feature is implemented.

## Use and placement

Create feature specifications under [MEMORY/specs](../../MEMORY/specs/README.md) using `<task-id>-<slug>.md`, following [task conventions](../../TASKS/00-TASK-CONVENTIONS.md). The feature document begins with `# NN — Title`, a `**Status:** Specified` line, and a purpose paragraph before its sections. Use `Specified — needs owner decision` or `Specified — optional` when applicable.

A specification is required for changes touching keys, authentication, ACL, protocol, data model, relay, enrollment or updater behavior. Keep all sections below; an inapplicable section states why and identifies the boundary proving it has no effect. Do not replace missing decisions with guessed defaults. Use an existing Q/PG/SG reference in the [backlog](../../TASKS/BACKLOG.md), or raise a gap for its owner to register before work begins.

This is an authoring template: prompts and example field names are intentional instructions, not a partially completed feature specification. Do not copy them into an approved feature as unresolved placeholders. Requirement IDs come from the central catalogs; authors must not allocate conflicting FR/NFR/AC or AB IDs locally.

## 01 — Metadata and traceability

| Field | Author supplies |
|---|---|
| Task and phase | P<phase>-<nn>, exact phase, affected surfaces and preceding gate evidence |
| Baseline and authoring date | Applicable specification revision and actual date |
| Decision status | Accepted specification ADRs, Proposed ADR dependencies and owner decisions required |
| Traceability | Links to FR/NFR/C/R/AC entries and AB cases, using existing IDs |
| Review roles | Implementation, security and operator review needs; no invented named assignees |

## 02 — Problem and intended outcome

Describe the concrete problem, affected operator or member action, and observable outcome. Separate current repository evidence from specified future behavior. State why this feature belongs in the named phase and how success can be demonstrated without marketing or unsupported performance claims.

## 03 — Scope, exclusions and dependencies

Catalog included behavior, excluded behavior, optional behavior and prerequisites. Preserve the [product scope](01-PRODUCT-SCOPE.md): L3 only, no mobile applications, no other VPN client/protocol compatibility, no SaaS dependency and no Kubernetes operators. Reference a Q/PG item when a scope boundary is undecided.

## 04 — Actors, ownership and permissions

Identify node owners, users, owner/network-admin/network-auditor/member roles, services and untrusted callers. State network versus global scope and who may mutate each resource. Link the [RBAC contract](../AUTHORIZATION/01-ADMIN-RBAC.md); UI hiding never supplies authorization.

## 05 — User flows and state transitions

Provide normal, denied, interrupted and retry flows. Use a transition table with initiating actor, prior state, authorization, event, resulting state and observable output. Enrollment-related features use pending, active, expired, disabled and removed from the [lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), rather than inventing conflicting lifecycle names.

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| Existing FR entry | Precise required action and rejection behavior | Operator, API or packet-level observation | Planned task test |

Link the [functional catalog](02-REQUIREMENTS.md). Explain any proposed requirement change explicitly; a feature specification cannot silently weaken an existing requirement.

## 07 — Quality targets and measurement

Link applicable [NFRs](03-NON-FUNCTIONAL-REQUIREMENTS.md) and the [performance method](../PERFORMANCE/00-TARGETS-AND-METHOD.md). Record target/estimate/initial-value labels, units, measurement boundaries, hardware, load, path type and failure reporting. Direct setup, relay overhead, netmap fan-out, memory, capacity and roaming limits remain PG-05 where no value is approved.

## 08 — Architecture and trust boundaries

Show the changed components and trust crossings using an ASCII diagram when useful. Identify plaintext locations, private-key holders and authorization authorities. The controller and relay never see plaintext user traffic; the controller remains fully trusted for membership unless the proposed network lock is approved and enabled. Link [architecture](../ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md) and [trust boundaries](../SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md).

## 09 — Control protocol contract

Specify affected gRPC services/RPCs, TLS 1.3 usage, machine-key challenge binding, authentication errors, message size limits, retries and cancellation. Describe netmap content/delta/sequence/resync effects and compatibility within a major version. Reference [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md) and [netmap](../PROTOCOL/01-NETMAP.md); use PG-08 for missing wire details. `buf breaking` must pass.

## 10 — Data plane and WireGuard

State encrypted packet flow, peer public-key mapping, IP routing, AllowedIPs and packet-filter placement. AllowedIPs equal assigned peer addresses plus admin-approved routes. Explain userspace wireguard-go behavior and Linux kernel use where available without claiming backend parity absent evidence. Link [data plane](../ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md); forbid plaintext or unauthenticated fallback.

## 11 — Agent and local host integration

Describe `zerohubd` ownership of interfaces, keys, routes, DNS and local privileged operations. Specify local socket permissions, `zerohub` command effects, cleanup, cancellation and platform behavior. Use [agent architecture](../ARCHITECTURE/03-AGENT.md). Restrict the socket to root/Administrators and an explicitly configured operator group; unresolved updater/platform details are PG-15.

## 12 — NAT traversal, roaming and path selection

Describe local/reflexive/relay candidate handling, controller exchange, authenticated encrypted disco probing, concurrent candidate pairs and relay-to-direct upgrade. Include network changes and UPnP-IGD/NAT-PMP/PCP attempts where applicable. No birthday-paradox spraying is in scope. Reference [traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md), [disco messages](../PROTOCOL/02-DISCO-MESSAGES.md) and PG-08 for unresolved limits.

## 13 — Relay behavior and resource limits

Specify ciphertext-only forwarding, destination node-key addressing, controller-signed token verification, TCP/TLS and UDP paths, relay-map changes and home-relay latency selection. Define bounds and failure outcomes without inventing timeout or quota values. Cite [relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md); PG-08 covers token/framing limits and PG-07 covers listener/proxy integration.

## 14 — Keys, enrollment and lifecycle

Separate machine Ed25519 identity, Curve25519 WireGuard node keys and Curve25519 disco keys. Define generation, public-key distribution, rotation, expiry, re-authentication, approval and revocation effects. Private keys never leave the generating node. Node-key expiry of 180 days is an initial value. Reference [key management](../SECURITY/03-KEY-MANAGEMENT.md), [enrollment](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) and SG-01 for offline validity.

## 15 — Identity, admin authorization and network ACL

State the request-level authorization decision and receiving-agent enforcement for every affected action/packet. Include network scoping, source selectors, destination/port matching, policy validation/assertions, minimized peer visibility and failure behavior. Link [identity/sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) and [ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md). Early-phase policy is PG-04; UI hiding is not a control.

## 16 — Data model, transactions and migration

Catalog tables/fields, constraints, indexes justified by access patterns, transaction boundaries and migration/rollback needs. Every persistent state-changing admin action and its audit event share a transaction. Store hashes rather than plaintext password/API-token material; never store node private keys. Reference [data model](../DATABASE/00-DATA-MODEL.md), Q-04 and conditional backend parity under ADR-004 Proposed.

## 17 — REST API, CLI and console

Describe `/api/v1` routes, JSON contract, pagination, idempotency behavior, RFC 9457 errors, session/API-token authorization and audit behavior where applicable. Map each console action to an API operation and include loading/empty/denied/failure states. Link [API standards](../API/00-API-STANDARDS.md), [management API](../API/01-MANAGEMENT-API.md) and [console](../FRONTEND/00-CONSOLE.md). Q-07 retains the stack decision.

## 18 — Addressing, routing and DNS

Describe stable per-network addresses, configurable IPv4 prefixes, IPv6 ULA, route conflict behavior, name visibility and resolver forwarding. Subnet/default-route advertisements need admin approval and ACL checks. Distinguish relay ciphertext from an approved router/exit's decrypted endpoint traffic. Reference [addressing/routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md), [DNS](../ARCHITECTURE/08-DNS.md) and PG-16 for selection/transit/rollback gaps.

## 19 — Failures, recovery and compatibility

| Failure class | Author specifies |
|---|---|
| Controller loss or partition | Last-netmap behavior, expiry boundaries, unavailable mutations and resynchronization; SG-01 |
| Relay/direct-path loss | Authenticated alternative path or secure failure; no downgrade |
| Host interruption | Cleanup, restart, state reconciliation and route/resolver recovery |
| Clock skew | Authentication, token and key-expiry behavior under the approved contract |
| Mixed versions | Supported major-version compatibility and explicit rejection behavior |

Use [failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md). Member nodes need no public IP, but their controller and at least one relay must be reachable. Missing deployment answers remain Q-01.

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset/actor/scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| Existing AB-01..AB-25 | Feature-specific exposure | Existing SC control or documented gap | Existing DET rule or documented gap | Executable attack assertion |

Use the [attack catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [control baseline](../SECURITY/05-SECURITY-CONTROLS-BASELINE.md) and [incident response](../SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md). Do not create alternate meanings for canonical IDs. Identify secret-redaction, local privilege, reflection, DoS and cross-network cases. Parser size limits/fuzzing start with the feature; PG-19 covers campaign evidence.

## 21 — Test plan, acceptance and evidence

Map unit, repository, protocol, NAT-lab, abuse, cross-platform and performance cases to existing AC IDs in [acceptance criteria](06-ACCEPTANCE-CRITERIA.md). Include valid/invalid, boundary, concurrency, interruption and recovery cases as relevant. Specify commands, fixtures and evidence to retain, but do not claim unrun tests pass. Use synthetic data only; credentials pasted into chat must never enter files or output.

## 22 — Delivery, operations, documentation and open decisions

| Area | Author supplies |
|---|---|
| Phase work | P<phase>-<nn> cards, dependencies and preceding exit evidence; never start the next phase early |
| Deployment/release | Configuration, packaging, certificate/port changes, signing and updater verification impacts |
| Operation | Sanitized logs/metrics/alerts, backup/restore effects and incident/runbook changes |
| Documentation | Deliberate target-spec changes versus completed-work records; no incidental PLAN/SECURITY edits |
| Open decisions | Q/PG/SG IDs, exact unanswered question, affected contract and when the answer is needed |
| Completion record | Evidence/rationale recorded through [MEMORY](../../MEMORY/README.md) after the work is done |

Before readiness review, remove accidental template text, validate relative links, confirm every measurement is labelled, preserve Proposed ADR statuses, and ensure no secret or invented implementation result appears. A required unanswered security contract blocks readiness rather than becoming an implicit implementer choice.
