# P1-13: Round 65, document consolidation

**Status:** Completed. Documents only; no code, test or script changed. Phase 1 exit is not established.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-15 |
| Task | P1-13 |
| Author / reviewer | External agents (opencode) and Claude Code / not reviewed by the product owner |
| Outcome | Documents reconciled with the code and accepted ADRs |

## Changes

Twelve units (U549 to U560) compared their documents with the code and the decision register. Claude Code read every change, checked the riskier statements against the code, and edited the status documents.

- Replaced old lab results (rounds 33 to 39) with the passing runs.
- Marked relay, console, REST management, account login and the updater as planned where the text read as present.
- Described migrations 6 and 7, the durable history epoch and the version 2 agent state record as implemented.
- Gave the daemon shutdown its two 10 s budgets (ADR-145) and the Go version 1.27.5 (ADR-149) in the documents that state current values.
- Removed links to agent notes that are not in the repository.

## Verification

- Every relative link in the Markdown files was checked by script; none is broken. Link anchors were not checked.
- `git diff --check` and a secret scan passed.
- Round 64's test results cover the code, which this round does not change.

## Open items

- PG-43: two netmap points differ from ADR-051 (state record contents, deltas per commit).
- PG-44: two permission questions for P3-04.
- PG-45: overlap warning covers interface prefixes, not all host routes (ADR-078).
- Still open from before: PG-41, PG-42, the operator tunnel run (ADR-147), the live `abandoning` status (ADR-143), S7 live evidence (ADR-115), and name and machine-key reuse after pruning (ADR-142).
- The status paragraphs of P1-02, P1-08, P1-09 and P1-11 to P1-13 specifications were not all refreshed. The task board is the current source.
