# 04 — Change Record Template

**Status:** Specified — template; baseline dated 2026-12-02.

Use this template to record a completed task, its reasons, and its evidence. Replace field prompts in a copied record, preserve a numbered title and status line, and distinguish documentation completion from implemented or tested behavior.

## Record metadata

| Field | Value to supply |
|---|---|
| Record date | YYYY-MM-DD |
| Task | P<phase>-<nn>, or DOC for the baseline documentation record |
| Title | Short change description |
| Author / reviewer | Responsible contributor and actual reviewer, if reviewed |
| Outcome | Documentation completed / implementation completed / other evidenced outcome |
| Specification status | Specified; record implementation outcome separately |
| Related ADRs | Applicable ADR-NNN identifiers, or explained Not applicable |

## Purpose

State the problem and why this completed change was needed.
Do not repeat the task card without explaining the result.

## Scope and boundaries

Describe what changed and the affected surfaces.
Identify what was intentionally deferred or remains incomplete.
Do not claim work owned by another task.

## Specification and task references

Link the relevant task card and exact specification documents.
Use the [task conventions](../../TASKS/00-TASK-CONVENTIONS.md).
Identify any approved deviation and link its entry in the [decision log](../DECISIONS.md).

## Before and after

Describe the earlier state, then the resulting state.
For documentation, say which specification or record was drafted.
For implementation, describe only behavior supported by evidence.

## Decisions and rationale

Explain the important choices and why alternatives were not used.
Distinguish an accepted ADR from a Proposed ADR.
Do not convert an unresolved owner question into an implementation assumption.

## Security and privacy

Identify effects on keys, identity, authorization, policy, protocol parsing, routing, and updates.
Cite applicable AB-nn cases and their actual test outcome.
Use an explained Not applicable if the change has no relevant security behavior.
Never include secrets, real keys, credentials, or real user data.

## Validation and evidence

| Check | Method / environment | Actual result | Non-sensitive evidence reference |
|---|---|---|---|
| Supply the relevant check | Supply what ran | Passed / failed / not run | Supply a reference or explain absence |

Separate static document review, automated tests, manual checks, and measurements.
State when a test was not run.
Label unmeasured numbers target, estimate, or initial value.
Never infer a passing phase exit from a partial check.

## Compatibility and operations

Describe compatibility, migration, deployment, recovery, or rollback effects.
For documentation-only work, explain why runtime operations do not apply.

## Open questions and follow-up

Reference Q-nn, PG-nn, or SG-nn in the [backlog](../../TASKS/BACKLOG.md).
Record the owner decision needed without choosing it.
State Not applicable with a reason when nothing remains.

## Completion and limitations

State exactly what is completed and what evidence supports it.
List unresolved review items and limits of verification.
Do not use the record to waive task acceptance or a phase gate.

## Filing checklist

- Fill every section or explain why it is not applicable.
- Use `records/YYYY-MM-DD-<task-id>-<slug>.md` for the copied record.
- Add its row to the [memory index](../MEMORY-INDEX.md).
- Add a significant-change entry to the [changelog](../CHANGELOG.md).
- Include approved decision changes in the [decision log](../DECISIONS.md).
- Keep the record with the change it explains.
