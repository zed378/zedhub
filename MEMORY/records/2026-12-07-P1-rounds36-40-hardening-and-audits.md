# Rounds 36 to 40: hardening, audits and lab status

**Date:** 2026-12-07. **Branch:** `wip/round-30`, merged to `main` after the round 40 gate.

## What changed
- Controller: serve limits and bounded certificate loading (ADR-121), history epoch exhaustion refusal (ADR-114), event logger wired through `admin serve`, ready line no longer prints the address.
- Agent: runtime exit observer and `runtime_exit` event, `cause_*` diagnostics, `control_attempt` sanitized event replacing the legacy stderr line, `up` exit codes for disabled/expired/removed, equal netmap re-apply keeps live WireGuard peers and filter state (U233), non-Linux key-storage stubs.
- Tests and audits: log hygiene, goroutine leaks, context propagation, read bounds, fuzz seeds, abuse-case tests, DoD tests, coverage map, Phase 1 exit checklist (a working document, not an acceptance claim). First metrics registry slice (ADR-124), no listener.
- Lab scripts: barrier-aware waits, one-shot faults, S5/S8 consistent with S4/S6, runnable P1-14 tunnel script (not executed).
- ADR-120 to ADR-138 record the owner's answers to PG-35 and the other open questions.

## Evidence (lab VM, tree of the round 40 commit)
Gate: check, race tests (2125 pass, 47 skip, 0 fail), build, abuse as root, `test-lab` 42 assertions, nft smoke/packets/matrix, wg packets, root agent tests all pass; state hash unchanged, no `zhlab-` leftovers.

## Not done or not passing
- Overlay lab: S1 to S4 pass. S6 does not pass: after U233 the reconnect phase loses one probe (was about nine); the zero-loss assertion fails. Likely the ADR-055 gate closing during apply. Owner gap: a loss budget, or whether an equal re-apply may skip closing the gate (analysis in `MEMORY/specs/P1-13-s6-gate-window-analysis.md`). S5 and S8 were not run on the VM. S7 is in process only (ADR-115).
- P1-14 real Cloudflare Tunnel run not executed. ADR-084 origin mTLS and SG-17 stay open.
- Backup (P1-01b) blocked on SG-05 / PG-22: encrypted artifact format and size/time budgets.
- ADR-019 stays Proposed.
