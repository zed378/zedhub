# 00 — Task Index

**Status:** Specified. Baseline: 2026-12-02.

This directory defines what Zedhub work will be done, in which order, and how completion will be checked. The [document map](../docs/README.md) indexes what must be true; the [memory guide](../MEMORY/README.md) defines how completed work and decisions are recorded. The baseline is a specification only; no target implementation or phase completion is claimed.

## Start here

1. Read [Task Conventions](00-TASK-CONVENTIONS.md).
2. Read the current phase and its required specification references.
3. Check [Backlog](BACKLOG.md) for owner questions and blocking plan/security gaps.
4. Verify that every preceding phase meets its exit criteria.
5. Start a card only after its Definition of Ready is satisfied.

[PROGRESS.md](PROGRESS.md) is the status board for every card.

## Contents

| File | Purpose |
|---|---|
| [Task Conventions](00-TASK-CONVENTIONS.md) | IDs, statuses, full/compact cards, readiness, global DoD and deviation process |
| [Backlog](BACKLOG.md) | Q-01 through Q-13, plan gaps and security gaps requiring decisions |
| [Phase 0 — Foundation](PHASE-0-FOUNDATION.md) | Repository, toolchain, local checks, cross-builds, NAT lab, contract tools and signing skeleton |
| [Phase 1 — Core Overlay](PHASE-1-CORE-OVERLAY.md) | Controller core, SQLite (ADR-004), machine authentication and Linux overlay |
| [Phase 2 — NAT Traversal and Relay](PHASE-2-NAT-TRAVERSAL-AND-RELAY.md) | STUN, disco, candidates, punching, relay, roaming, port mapping and netcheck |
| [Phase 3 — Policy, Identity and DNS](PHASE-3-POLICY-IDENTITY-DNS.md) | Accounts, sessions, RBAC, ACL, approval, expiry, internal DNS and audit API |
| [Phase 4 — Console, Routing and Platforms](PHASE-4-CONSOLE-ROUTING-PLATFORMS.md) | Console, API tokens, subnet/exit routing, Windows/macOS, operations and packaging |
| [Phase 5 — Hardening and Release](PHASE-5-HARDENING-AND-RELEASE.md) | Backup, proposed network lock, review, fuzzing and release |

## Phase dependency map

~~~text
P0 -> P1 -> P2 -> P3 -> P4 -> P5
~~~

Phase N+1 does not start before Phase N meets its exit criteria. A useful prototype, a drafted specification or partial test success is not a phase exit.

ADR-024 drops HA and PostgreSQL for 1.0 (P5-01 and P5-02). Network lock remains Proposed under ADR-019. Optional scope requires its recorded decision; the sequence does not make every Proposed item accepted.

## Goals and exit evidence

| Phase | Goal | Required exit evidence |
|---|---|---|
| P0 | Establish the repository and verification foundation | Recorded local `make` checks (ADR-025, ADR-063) and a passing raw UDP test between two namespaces behind different NAT types |
| P1 | Establish core Linux WireGuard overlay | One NATed and one reachable Linux node exchange traffic; controller restart preserves established tunnels |
| P2 | Establish traversal and relay connectivity | Every lab NAT combination connects; direct except symmetric with symmetric, port-restricted or CGNAT, which use relay (ADR-184); roaming meets an approved labelled target |
| P3 | Enforce identity and policy | All applicable authentication, authorization, ACL and enrollment AB cases pass |
| P4 | Deliver management and platform coverage | Console/API parity and Windows/macOS cross-platform E2E evidence |
| P5 | Prove release readiness | All acceptance criteria pass and no critical/high security finding remains open |

The [roadmap](../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md) and [acceptance criteria](../docs/PLAN/06-ACCEPTANCE-CRITERIA.md) define the full gates. Numeric performance values remain targets or initial values, never measured claims. ADR-126 sets initial targets for the Q-02 scale. Roaming and relay overhead targets await the P2 lab (PG-05).

## Working a card

Use one permanent task ID across the card, branch, commit, review and memory record. Read the linked specification before coding; do not implement from the task title alone.

Full cards apply to P0 and P1. Compact cards apply from P2 onward and retain the same goal, dependencies, specification requirement, surfaces, DoD and abuse-case coverage.

Any task touching keys, authentication, authorization, ACL, protocol, data model, relay, enrollment or updater requires a feature specification using the [22-section template](../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md). Store it according to the [feature-specification guide](../MEMORY/specs/README.md).

| Responsibility | Required behavior |
|---|---|
| Implementer | Prove readiness; implement the referenced contract; run the card and global checks |
| Reviewer | Check evidence, phase dependencies, security coverage and scope |
| Product owner | Resolve owner questions and approve design changes |

## Security and audit gates

Every security-relevant task cites applicable IDs from the [abuse catalog](../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md). AB-01 through AB-26 have fixed meanings. Task authors must not renumber or redefine them.

Do not wait for Phase 5 to bound a new parser, protect a socket or prevent secret logging. Later hardening does not excuse violating a hard rule in an earlier phase. PG-01 and PG-04 record the early-phase authentication and default-deny planning gaps.

Every state-changing administrative action writes an audit event atomically with its state change. Tests must cover failure of that audit write, not just successful event creation.

## Completion and memory

A DONE card meets its own DoD and the global DoD. Its [change record](../MEMORY/templates/CHANGE-RECORD-TEMPLATE.md), memory index and changelog must explain what changed, what was verified and any approved deviation.

The [baseline record](../MEMORY/records/2026-12-02-DOC-baseline-specification.md) records documentation work. It does not prove that any implementation task is complete.

Do not create fictitious passing CI, abuse tests, benchmarks, releases or deployments to close a card. A blocked requirement remains visible in the backlog and task status.

## Questions and deviations

An unspecified answer is an open question or gap, not an invitation to choose a new product decision. Record the blocker, affected phase and required owner decision in [Backlog](BACKLOG.md).

Design changes follow the decision process in [Task Conventions](00-TASK-CONVENTIONS.md). Keep design intent in docs/PLAN and docs/SECURITY stable during feature work unless a deliberate approved document change is part of the task.
