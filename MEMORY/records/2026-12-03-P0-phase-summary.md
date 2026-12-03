# P0 — Foundation phase summary

**Status:** Phase 0 exit accepted by the owner on 2026-12-03. Every exit item is met or dispositioned (ADR-063); the last lab items are closed at 868c528 ([868c528 lab evidence](2026-12-03-P0-06-P0-07-lab-evidence-868c528.md)). P0-10 is DONE, and Phase 1 is the active phase.

## Summary metadata

| Field | Value |
|---|---|
| Review date | 2026-12-03 |
| Phase | P0 — Foundation |
| Review owner | Claude Code coordination; prepared by Codex unit U67 |
| Task file | [Phase 0 Foundation](../../TASKS/PHASE-0-FOUNDATION.md) |
| Outcome | Phase exit accepted; Phase 1 may start |
| Review status | Final; incorporates owner decisions ADR-063 to ADR-065 and the 868c528 lab evidence |

## Purpose and scope

This summary consolidates the P0 task evidence and owner dispositions for the Phase 0 exit review. It covers the foundation cards, recorded local and shared-VM verification, the accepted deferral of CI, and the remaining NAT-lab evidence. Evidence is from the Windows development host and the shared Linux owner VM; shared-VM evidence is accepted for the P0 exit under ADR-063. This record does not claim CI results or product runtime behavior.

## Entry conditions

Phase 0 has no preceding implementation phase. Its specified entry condition was the availability of the baseline documents with unresolved choices retained as backlog items; the baseline and owner-answer records document that starting point ([baseline](2026-12-02-DOC-baseline-specification.md), [owner answers](2026-12-02-DOC-owner-answers.md)).

## Completed task records

| Task | Completed outcome | Change record |
|---|---|---|
| P0-01 | DONE — repository and command skeletons recorded; clean-source build evidence is in the exit records. | [P0-01 repository skeletons](2026-12-02-P0-01-repository-skeletons.md) |
| P0-02 | DONE — local developer command contract and execution evidence recorded. | [P0-02 local developer commands](2026-12-02-P0-02-local-dev-commands.md); [lab-host evidence](2026-12-02-P0-02-to-P0-07-lab-host-evidence.md); [d74a0be exit evidence](2026-12-02-P0-evidence-d74a0be.md) |
| P0-03 | DONE — secret hygiene and diagnostic harness evidence recorded, including harness-level AB-21. | [P0-03 secret hygiene](2026-12-02-P0-03-secret-hygiene.md); [d74a0be exit evidence](2026-12-02-P0-evidence-d74a0be.md) |
| P0-04 | DONE — protobuf generation and compatibility-check evidence recorded. | [P0-04 protobuf checks](2026-12-02-P0-04-protobuf-checks.md); [d74a0be exit evidence](2026-12-02-P0-evidence-d74a0be.md) |
| P0-05 | DONE — cross-platform compilation matrix evidence recorded (compilation only). | [P0-05 build matrix](2026-12-02-P0-05-build-matrix.md); [d74a0be exit evidence](2026-12-02-P0-evidence-d74a0be.md) |
| P0-09 | DONE — release-integrity skeleton evidence includes signature verification, reproducible builds and SBOM verification. SG-09 and PG-06 carry into release work. | [P0-09 release signing](2026-12-02-P0-09-release-signing.md); [d74a0be exit evidence](2026-12-02-P0-evidence-d74a0be.md) |

## Cards closed at the exit, and the deferred card

| Task | Final state | Evidence record and remaining condition |
|---|---|---|
| P0-06 | DONE | [Lab-host evidence](2026-12-02-P0-02-to-P0-07-lab-host-evidence.md), [8b35bb5 exit evidence](2026-12-02-P0-exit-evidence-8b35bb5.md), [d74a0be evidence](2026-12-02-P0-evidence-d74a0be.md) and [868c528 lab evidence](2026-12-03-P0-06-P0-07-lab-evidence-868c528.md): 34 calibration assertions, including symmetric filtering and both CGNAT layers; missing-`nft` and missing-`ip` preflight negatives; interruption cleanup. |
| P0-07 | DONE | [868c528 lab evidence](2026-12-03-P0-06-P0-07-lab-evidence-868c528.md): raw UDP between members directly through two different NAT profiles after a scoped rendezvous, both directions. Symmetric to symmetric is P2 (ADR-047). |
| P0-08 | BLOCKED (deferred) | ADR-025 and ADR-063 keep CI deferred; recorded local `make` evidence is the verification basis. |
| P0-10 | DONE | This summary, the exit review findings it reconciles, and owner sign-off on 2026-12-03. |

## Exit criteria and acceptance evidence

| Criterion | Specification reference | Evidence / environment | Result |
|---|---|---|---|
| One Go module, pinned toolchain, repository skeleton, local tooling and build matrix | [P0 cards](../../TASKS/PHASE-0-FOUNDATION.md); [AC-01](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md#foundation-and-core-overlay) | R01, R02, R05, EV8B and EVD7; Windows host and shared Linux VM | Met for recorded foundation scope |
| Protobuf lint, generation drift and compatibility checks | [P0-04](../../TASKS/PHASE-0-FOUNDATION.md); [AC-03](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md#foundation-and-core-overlay) | R04, VM, EV8B and EVD7; local/VM checks | Met for recorded contract tooling; CI is deferred by owner decision |
| Reproducible NAT lab with distinct NAT profiles and two-member raw UDP exchange | [P0-06/P0-07](../../TASKS/PHASE-0-FOUNDATION.md); [AC-02](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md#foundation-and-core-overlay); [NAT lab](../../docs/TESTING/01-NAT-LAB.md) | Shared Linux VM, [868c528 lab evidence](2026-12-03-P0-06-P0-07-lab-evidence-868c528.md) | Met |
| Release-integrity skeleton and reproducible artifacts | [P0-09](../../TASKS/PHASE-0-FOUNDATION.md); [AC-03](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md#foundation-and-core-overlay) | R09 and EVD7; shared Linux VM, Go 1.27.4 | Met for skeleton scope; production release work remains |
| P0 exit accepted before P1 | [Phase 0 exit](../../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md#phase-contracts); [P0-10](../../TASKS/PHASE-0-FOUNDATION.md) | ADR-063 to ADR-065 and owner sign-off on 2026-12-03 | Met |

Owner decisions incorporated:

- [ADR-063](../DECISIONS.md#adr-063--phase-0-exit-gate-decisions) accepts shared owner-VM evidence for the P0 exit; keeps P0-08 deferred; permits P0-09 DONE with SG-09 and PG-06 carried to release work; and says a dedicated lab VM is not required before P2.
- [ADR-064](../DECISIONS.md#adr-064--release-signer-is-a-dedicated-github-account) selects the dedicated GitHub release account; the owner-provided exact e-mail remains open under SG-09 until before the first signed release.
- [ADR-065](../DECISIONS.md#adr-065--issue-tracker-is-github-issues) selects GitHub Issues for `zed378/zedhub`, while `TASKS/` remains authoritative for work status.

## Security and abuse cases

| Abuse case | Required phase coverage | Actual result | Evidence |
|---|---|---|---|
| AB-21 | Synthetic diagnostic redaction and secret-hygiene harness | Passed at harness level; not runtime product coverage | R03, VM, EV8B, EVD7 |
| AB-23 | Release verifier harness and rejection cases | Passed at harness level; not runtime product coverage | EV8B, EVD7 |
| Lab interruption cleanup (P0-06) | Cleanup across its three tested stages | Passed at d74a0be and again at 868c528 | EVD7, [868c528 lab evidence](2026-12-03-P0-06-P0-07-lab-evidence-868c528.md) |

No P0 record establishes runtime overlay security behavior; runtime obligations remain in later phases.

## Compatibility and operational checks

The recorded checks cover Go formatting, vet/tests, analysis and security tools, protobuf compatibility fixtures, the target build matrix, release verification, repeat builds and SBOM verification. The shared Linux VM lab runs used `zhlab-`-scoped objects and recorded root namespace preservation and cleanup. These are local/VM records, not CI. A dedicated lab VM is not required before P2 under ADR-063. Product deployment, migration, restore and protocol-runtime compatibility were not P0 runtime behaviors and are not asserted by this summary.

## Measurements

No product performance or capacity measurements were made for this phase. The shared VM environment for recorded lab evidence was Ubuntu 26.04.1 LTS, kernel 7.0.0-38-generic, GNU make 4.4.1, nftables 1.1.6 and Go 1.27.4 in the later EVD7 run. Build artifact counts and lab assertion counts are verification counts, not performance claims.

## Decisions, deviations, and incomplete work

ADR-063 to ADR-065 are accepted owner decisions. ADR-025 continues to defer CI; the owner accepts the shared-VM evidence for P0, and P0-09 is DONE as a skeleton. SG-09 (exact release signer identity and related production policy) must be resolved before the first signed release. PG-06 (trusted-root snapshot format, distribution and rollback protection) must be resolved before the updater in P5. P0-08 remains deferred. P0-06 and P0-07 closed with the 868c528 evidence. A dedicated lab VM is not required before P2.

## Phase outcome and next action

The owner accepted the Phase 0 exit on 2026-12-03. Phase 1 (core overlay) is the active phase. Its cards start test-first with their abuse cases, from the specifications in `MEMORY/specs/` and ADR-029 to ADR-062, and each card records local `make` and `test-lab` evidence. SG-09 and PG-06 carry to the release work, and P0-08 stays deferred.
