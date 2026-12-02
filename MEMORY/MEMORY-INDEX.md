# 01 — Memory Index

**Status:** Specified — baseline dated 2026-12-02.

This index provides one entry per completed change record so a reader can find what changed, why it changed, and what evidence exists without confusing specification work with implementation.

## Records

| Date | Task | Record | Outcome |
|---|---|---|---|
| 2026-12-02 | DOC (owner answers) | [Owner answers to Q-01 to Q-13](records/2026-12-02-DOC-owner-answers.md) | Answers recorded; ADR-004/018 Accepted; ADR-021 to ADR-026 added; P5-01/02 dropped; SG-17 opened; no code |
| 2026-12-02 | DOC (baseline) | [Baseline specification](records/2026-12-02-DOC-baseline-specification.md) | Whole specification drafted by 14 Codex lanes and reviewed; gap IDs consolidated, RBAC and API routes proposed; no code |

## Maintenance

Add new records above existing entries.
Keep one row per record and retain historical entries.
Use the task identifier from the [task conventions](../TASKS/00-TASK-CONVENTIONS.md).
Use a short outcome that distinguishes documentation, implementation, and verification.
Do not include secrets or real user data in descriptions.

The [memory guide](README.md) explains when a record is required.
The [decision log](DECISIONS.md) preserves the reasoning behind architectural choices.
The [changelog](CHANGELOG.md) summarizes significant changes at a coarser level.
