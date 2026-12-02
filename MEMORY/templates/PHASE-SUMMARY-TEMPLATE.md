# 05 — Phase Summary Template

**Status:** Specified — template; baseline dated 2026-12-02.

Use this template when reviewing a phase against its specified exit criteria, recording delivered work, evidence, deviations, and unresolved items without treating a written summary as permission to start the next phase.

## Summary metadata

| Field | Value to supply |
|---|---|
| Review date | YYYY-MM-DD |
| Phase | P<phase> and its specified name |
| Review owner | Responsible contributor |
| Task file | Relative link to the applicable phase file |
| Outcome | Exit criteria met / not met, supported below |
| Review status | Actual review state; do not imply approval |

## Purpose and scope

State the phase goal from the [roadmap](../../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md).
State what the review covers and which environment produced the evidence.
Distinguish specified scope from delivered behavior.

## Entry conditions

Identify the preceding phase's exit evidence.
For Phase 0, explain that no earlier implementation phase exists.
If an entry condition was unmet, record that fact rather than normalizing the bypass.

## Completed task records

| Task | Completed outcome | Change record |
|---|---|---|
| Supply task ID | State evidenced result | Supply record link |

List only completed tasks as completed.
Keep incomplete tasks visible in the section below.
Follow the [task conventions](../../TASKS/00-TASK-CONVENTIONS.md).

## Exit criteria and acceptance evidence

| Criterion | Specification reference | Evidence / environment | Result |
|---|---|---|---|
| Copy the actual criterion | Link the authoritative document | Reference non-sensitive evidence | Met / not met / not assessed |

Use the actual exit criteria without weakening them.
Identify applicable AC-nn criteria from the [acceptance catalog](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md).
A missing result is not a pass.

## Security and abuse cases

| Abuse case | Required phase coverage | Actual result | Evidence |
|---|---|---|---|
| Supply applicable AB-nn | Describe required behavior | Passed / failed / not run | Reference evidence |

Use the [abuse-case catalog](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md).
Record open critical or high findings explicitly.
Do not include secrets, credentials, private keys, or real user data.

## Compatibility and operational checks

Describe migration, rollback, restore, protocol compatibility, and release checks that apply.
Report what was actually exercised.
Explain Not applicable entries rather than leaving gaps.

## Measurements

Reference the environment, method, and results.
Separate measured results from targets, estimates, and initial values.
Compare only against the [specified performance method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md).
Do not invent targets or deployment scale where Q-02 is unresolved.

## Decisions, deviations, and incomplete work

Link accepted or Proposed ADRs in the [decision log](../DECISIONS.md).
Identify incomplete tasks and explain their effect on exit criteria.
Reference unresolved Q-nn, PG-nn, and SG-nn through the [backlog](../../TASKS/BACKLOG.md).
Do not approve a design change inside a summary.

## Phase outcome and next action

State whether every exit criterion is met and who reviewed the evidence.
If any criterion is unmet or unassessed, the next phase must not start.
Identify the remaining work without changing phase order.
Use the [change record template](CHANGE-RECORD-TEMPLATE.md) conventions when filing and indexing the completed summary.
