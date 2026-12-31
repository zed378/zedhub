# 00 — Task Conventions

**Status:** Specified. Baseline: 2026-12-02.

This document defines how Zedhub tasks are identified, made ready, reviewed and closed. It applies to every implementation phase and preserves the separation between the target specification, planned work and completed-work records. The [task index](README.md) lists phase files; [Backlog](BACKLOG.md) records unresolved decisions.

## Task identifiers

~~~text
P<phase>-<nn>
~~~

Examples are P0-04 and P1-07. Task IDs are permanent and never reused. Keep a dropped task's ID and reason; do not renumber following tasks to hide its history.

The ID joins the phase card, branch, commit, review, feature specification and memory record. Each phase's author numbers that phase's cards. Do not invent dependencies on task IDs that have not been assigned.

The documentation baseline is recorded as baseline work. It is not evidence that P0 implementation cards are DONE.

## Statuses

| Status | Meaning |
|---|---|
| TODO | Not started; dependencies may still be unmet |
| BLOCKED | A named dependency, question or gap prevents progress |
| SPEC | The required feature specification is being drafted; no implementation yet |
| IN PROGRESS | Implementation is in progress after readiness is satisfied |
| REVIEW | Implementation is ready for review or awaiting verification results |
| DONE | Card DoD, global DoD and memory recording are complete |
| DROPPED | Deliberately cancelled with a reason and decision reference |

Document status and task status are different. A document marked Specified does not make any card DONE.

Initial card status is TODO unless explicitly BLOCKED. [PROGRESS.md](PROGRESS.md) is the single status board; keep it and the affected phase card consistent in the same change.

## Full task card

Use the following form for P0 and P1. Replace every template placeholder before a card becomes ready.

~~~markdown
### <task-id> — <Observable outcome>

| | |
|---|---|
| **Status** | TODO |
| **Size** | S / M / L / XL |
| **Depends on** | Existing task IDs, or none within this phase |
| **References** | Exact specification paths and applicable ADR IDs |
| **Specification required** | Yes/No, with reason |
| **Surface** | One or more approved surfaces |

**Goal** — The outcome an operator, caller or test can observe.

**Steps**
1. Describe the ordered work where order matters.

**Definition of Done**
- State objective checks, expected results and required evidence.

**Abuse cases tested** — Applicable AB-01..AB-25 IDs and tests;
or none, with a reason if no security behavior changes.
~~~

## Compact task card

From P2 onward, use a title followed by a metadata line in this order:

~~~text
Size: ... · Depends on: ... · References: ...
· Specification required: ... · Surface: ...
~~~

Follow it with Goal, DoD and Abuse cases tested. Include Status explicitly when BLOCKED or when changing the initial status. Compact form removes repeated layout, not completion requirements.

## Metadata meanings

| Field | Rule |
|---|---|
| Size | Relative estimate of effort/uncertainty, not a delivery promise |
| Depends on | Permanent IDs that must be DONE first; the phase gate also applies |
| References | Exact documents read for this task, plus relevant ADRs |
| Specification required | Yes for every required category below; otherwise explain No |
| Surface | Use only the catalog below, with multiple values when needed |
| DoD | Observable checks additional to the global DoD |
| Abuse cases tested | Fixed catalog IDs and automated evidence appropriate to the change |

| Surface | Scope |
|---|---|
| controller | Coordination, management service and controller administration |
| agent | zedhubd, interface integration, packet filter and local DNS |
| relay | zedhub-relay forwarding and STUN |
| cli | zedhub commands and local-agent interaction |
| console | Embedded administrative web interface |
| protocol | Control, netmap, disco and relay contracts |
| db | Repository interfaces, schemas, migrations and transactions |
| infra | Build, CI, deployment, signing and packaging |
| lab | NAT emulation and connectivity fixtures |
| docs | Specification and operator/user documentation |

## Feature specifications

Specification required is Yes for anything touching keys, authentication, authorization, sessions, ACL, protocol, data model, relay, enrollment or updater. A task that changes one of these through configuration still needs a specification.

Use all 22 sections of the [feature specification template](../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md). Store the result as MEMORY/specs/<task-id>-<slug>.md according to the [specification guide](../MEMORY/specs/README.md).

A section may say Not applicable with a reason. An unresolved security decision is a blocker, not Not applicable. Link it to a Q, PG or SG entry and identify which part cannot proceed.

## Definition of Ready

A task must not enter WIP unless:

1. The preceding phase meets its exit criteria and all card dependencies are DONE.
2. The implementer has read the actual referenced specifications.
3. Every required feature specification exists and covers all template sections.
4. No unresolved question or gap blocks the task's behavior.
5. Its DoD and applicable abuse tests describe checkable outcomes.
6. An XL task has been split into reviewable cards.

Proposed decisions remain Proposed. A phase title or planned backend does not approve ADR-004, ADR-018 or ADR-019.

## Global Definition of Done

Every card inherits these requirements in addition to its own DoD:

1. Tests at the appropriate layer cover the specified behavior; see [Test Strategy](../docs/TESTING/00-TEST-STRATEGY.md).
2. Every applicable AB case has automated evidence. Security behavior is not finished with only a happy-path test.
3. Changed APIs, permissions, protocol schemas, clients and documents agree. Version protocol changes compatibly within a major version; buf lint and buf breaking pass where applicable.
4. State-changing administrative operations and audit events commit in the same transaction, with failure-path tests.
5. No secrets, real keys or real user data enter source, fixtures, errors, logs, metrics or test output. Chat-pasted credentials are never written to files.
6. Private node keys stay on their node. Controller/relay paths never expose plaintext user traffic or add an unauthenticated fallback.
7. ACL remains default deny, receiving-agent enforcement applies on every packet, and AllowedIPs stay within assigned addresses and admin-approved routes.
8. Every new protocol parser has size bounds and fuzz coverage when introduced. Phase 5 broadens hardening; it does not defer this rule.
9. Data-model changes have migration and repository tests. Supported backends use the same behavioral suite; PostgreSQL scope remains subject to Q-04/Q-11.
10. Changed operational behavior has appropriate diagnostics, metrics and runbook coverage without sensitive data.
11. Required CI checks pass, including applicable formatting, lint/vet/staticcheck, gosec, govulncheck, tests, builds and contract checks.
12. Numeric performance claims identify measured results and method; unmeasured numbers say target, estimate or initial value.
13. A completed-work record exists, and the memory index/changelog reflect it. Record a decision when the accepted design changes.
14. The card, phase evidence and reviewer-owned progress board are consistent. No task or phase is closed on invented evidence.
15. Release/update changes prove the applicable reproducible-build, signature and verification requirements.
16. A change that makes a claim in [`site/CLAIMS.md`](../site/CLAIMS.md) false updates the claims and both landing pages (ADR-224).

Use the [change record template](../MEMORY/templates/CHANGE-RECORD-TEMPLATE.md). Phase completion also uses the [phase summary template](../MEMORY/templates/PHASE-SUMMARY-TEMPLATE.md).

## Deviation process

When reality conflicts with the specification:

1. Stop the affected implementation; name the conflict and impact.
2. Record it in the backlog and prepare a decision through [Decisions](../MEMORY/DECISIONS.md).
3. Present options and consequences to the product owner.
4. After approval, deliberately update the affected specification and task scope.
5. Implement and record the approved result with its verification evidence.

Do not alter docs/PLAN or docs/SECURITY as an incidental fix to make code appear compliant. L2, Kubernetes, a SaaS dependency or code copied from another VPN project requires an owner-approved ADR.

## Relative estimates

| Size | Meaning |
|---|---|
| S | Small, bounded change with a clear verification path |
| M | Several related changes within a known contract |
| L | Broad change or significant uncertainty; consider splitting |
| XL | Too large to enter WIP; split first |

These are estimates, not measured durations. Do not invent schedules or capacity from them.

## Branch, commit and review

- Branch example: feat/P1-07-machine-auth.
- Commit subject example: P1-07: add machine-key challenge validation.
- Review body: task ID, specification sections, tests run and results, unresolved limitations, approved ADRs, and rollback considerations.
- Keep unrelated work out of the card's change.

These names illustrate the join convention; they do not reserve P1-07. Follow [Git and Review Conventions](../docs/ENGINEERING/03-GIT-AND-REVIEW-CONVENTIONS.md) for the full review contract.

## Tracking decisions

Q IDs identify owner questions; PG IDs identify missing plans/contracts; SG IDs identify unresolved security requirements or enforcement details. Their canonical registry is [Backlog](BACKLOG.md).

Q-12 leaves repository hosting, CI and the issue tracker open. YouTrack availability is not a decision to adopt it. Whatever tracker is selected must preserve the task ID and must not replace the specification or completed-work record.
