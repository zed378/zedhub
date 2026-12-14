# 00 — Change Records and the Decision Log

**Status:** Specified — baseline dated 2026-12-02.

This directory records completed work and the reasons behind it. The target specification lives in [docs](../docs/README.md), planned work and completion order live in [TASKS](../TASKS/README.md), and this directory preserves the evidence connecting a change to its purpose.

## Starting state

Zedhub has no target implementation at the specification baseline.
An accepted specification decision is a design commitment, not evidence that code exists.
A document record must distinguish drafted material from implemented or tested behavior.
The [baseline record](records/2026-12-02-DOC-baseline-specification.md) describes this documentation change and its limits.

## Structure

| File | Purpose |
|---|---|
| [Memory index](MEMORY-INDEX.md) | One row per completed change record, newest first |
| [Changelog](CHANGELOG.md) | Dated summaries of user-visible or operationally significant changes |
| [Decision log](DECISIONS.md) | Architectural decisions, alternatives, and consequences |
| [Change record template](templates/CHANGE-RECORD-TEMPLATE.md) | Structure for a completed task record |
| [Phase summary template](templates/PHASE-SUMMARY-TEMPLATE.md) | Structure for evidence at a phase boundary |
| [Feature specification guide](specs/README.md) | Location and naming for specifications written before implementation |

## What gets a record

Every completed task gets a record under the [task conventions](../TASKS/00-TASK-CONVENTIONS.md).
Record the reason and evidence, rather than repeating the diff.

Also record:

- An accepted design change or deviation, with its ADR.
- A phase completion review, including unmet criteria and deferred work.
- An operational event with lasting consequences, such as a restore exercise or incident.
- A security review, release verification, or measurement that changes a decision.
- A rejected approach when its reason would otherwise be lost.

Work in progress belongs in its task.
Do not describe a task as completed merely because its record has been created.
A phase summary does not substitute for the phase exit evidence.

## Writing a change record

1. Copy the [change record template](templates/CHANGE-RECORD-TEMPLATE.md).
2. Use the filename pattern `records/YYYY-MM-DD-<task-id>-<slug>.md`.
3. Fill every section; use an explained “Not applicable” where appropriate.
4. Link the task, specification, ADRs, and non-sensitive evidence.
5. Add a row at the top of the [memory index](MEMORY-INDEX.md).
6. Update the [changelog](CHANGELOG.md) for a significant change.
7. Include the record with the change it explains.

Use `P<phase>-<nn>` task identifiers for implementation work.
The baseline record uses `DOC` as its documentation marker.
A record's status line describes specification status; its outcome section records whether implementation was completed.

## Writing a decision

Use the format block in the [decision log](DECISIONS.md).
ADRs use increasing `ADR-NNN` identifiers that are never reused.
Keep the context, decision, alternatives considered, and consequences, including disadvantages.
A later decision may supersede an earlier one; retain the earlier record and identify its successor.

The baseline decision maker is the Product owner.
Do not promote a Proposed ADR to Accepted without the owner's decision.
Unresolved questions remain in the [backlog](../TASKS/BACKLOG.md).
Do not silently resolve them in a record, template, or implementation note.

## Evidence and sensitive data

Use only non-sensitive evidence references.
Never store credentials, private keys, pre-auth keys, API tokens, session cookies, passwords, TOTP secrets, or real user data in records.
Credentials pasted into a conversation must never be copied into a file.
Describe a rotation or revocation by its outcome without reproducing the secret.

Label unmeasured performance numbers `target`, `estimate`, or `initial value`.
Record the environment and method for measurements.
Do not imply that a specified behavior passed a test that has not run.
Keep project files in English.

## Baseline limits

The baseline does not certify deployment, connectivity, security, performance, or release readiness.
The controller remains fully trusted for membership until the proposed network-lock option exists and is enabled.
Member nodes need no public IP. Each node must reach the controller and, from Phase 2, at least one relay.
ADR-021 answers [Q-01](../TASKS/BACKLOG.md). The reference deployment places the controller behind Cloudflare Tunnel and the planned relay on its own public VPS.
