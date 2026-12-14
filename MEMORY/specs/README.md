# 07 — Feature Specifications

**Status:** Specified — baseline dated 2026-12-02.

This directory holds task-specific feature specifications written before implementation, connecting an individual task to the target design without replacing the shared specification, task acceptance criteria, or completed-work records.

## Purpose and boundary

The [document map](../../docs/README.md) identifies what must be true of Zedhub.
The [task index](../../TASKS/README.md) defines planned work and completion order.
A feature specification explains how a particular task will meet those obligations.
The [memory guide](../README.md) explains how the completed result is recorded afterward.

A feature specification is design material.
Its presence is not evidence that its task was implemented or tested.
Use a change record after completion rather than rewriting a design as historical evidence.

## Naming

Use the filename pattern `<task-id>-<slug>.md`.
Use the exact `P<phase>-<nn>` identifier from the task card and a short descriptive slug.
Keep filenames stable when review comments refer to them.
Do not create unrelated task identifiers inside this directory.

Every specification starts with a numbered `# NN — Title`, a `**Status:** Specified` line, and a purpose paragraph.
Use `Specified — needs owner decision` when an unresolved owner choice blocks the design.
All project files are written in English.

## Authoritative template

Use the [feature specification template](../../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md).
It defines the required 22-section structure.
Do not duplicate or independently redefine that structure here.
Fill each applicable section; explain why a section is not applicable.

Adapt the template to Zedhub's control protocol, data plane, agent, and policy surfaces.
Do not import job, gate, or media concepts from a sibling project.

## When a specification is required

Follow the [task conventions](../../TASKS/00-TASK-CONVENTIONS.md).
A specification is required for work touching:

- Keys or authentication.
- Authorization or ACL policy.
- Control, disco, or relay protocols.
- The data model.
- Relays or enrollment.
- The updater.

This guide does not reduce any broader specification requirement in the task conventions.

## References and decisions

Link the exact task card and affected target documents.
Identify relevant FR-nn, NFR-nn, C-nn, AC-nn, AB-nn, and ADR-NNN identifiers where applicable.
Keep existing identifier meanings rather than assigning replacements.

Accepted baseline decisions are recorded in the [decision log](../DECISIONS.md).
ADR-004 and ADR-018 are Accepted. ADR-019 remains Proposed.
Unresolved decisions belong in the [backlog](../../TASKS/BACKLOG.md) as Q-nn, PG-nn, or SG-nn.
Reference an unresolved item instead of silently selecting an answer.

Do not change design intent in the plan or security documents as an implementation side effect.
Use the project's decision process when accepted design must change.

## Security and evidence

State the trust boundaries and applicable abuse cases.
Private node keys must remain on their generating devices.
The controller and relays must never receive plaintext user traffic.
Describe default-deny behavior and authorization at the point of use where relevant.
Use synthetic examples without secrets, real keys, or real user data.

Label unmeasured performance numbers target, estimate, or initial value.
Separate a proposed validation method from a test that has actually run.
The controller remains fully trusted for membership until the proposed network lock is approved, implemented, and enabled.

## Phase order and completion

Use the [implementation roadmap](../../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md) to check the task's phase.
A feature specification does not authorize starting a later phase before the preceding phase meets its exit criteria.
After completion, create a record using the [change record template](../templates/CHANGE-RECORD-TEMPLATE.md), then update the [memory index](../MEMORY-INDEX.md).
