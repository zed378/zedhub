# PROGRESS

A compact status board for every task card. **Start here** to see what is in scope now. Update it in the same commit as the work it reflects (global Definition of Done in [`00-TASK-CONVENTIONS.md`](00-TASK-CONVENTIONS.md)). Sizes are relative estimates (S, M, L); P3 to P5 cards get sizes when their phase starts.

> State on 2026-12-03: **Phase 0 exit accepted by the owner** (ADR-063 to ADR-065). P0-01 to P0-07, P0-09 and P0-10 DONE with recorded local and shared-VM evidence (latest lab evidence at 868c528). P0-08 BLOCKED (CI deferred, ADR-025, ADR-063). SG-09 and PG-06 carry to the release work. The active phase is **P1 — Core overlay**: each card starts test-first from its specification in `MEMORY/specs/`.

> Owner answers, 2026-12-02: Q-01 to Q-11 and Q-13 answered, Q-12 partly (no CI for now; tracker open), PG-02 accepted. See [`BACKLOG.md`](BACKLOG.md) and ADR-021 to ADR-034. P0 exit evidence is recorded local/VM runs, not CI (ADR-025); do not claim CI results.

> State on 2026-12-07 (through round 39, reconciled in round 40): Owner decisions run to ADR-138 (`PG-21`, `PG-35`, `PG-36` limits, `PG-37` to `PG-40` decided or directed; `P1-01b` specified). Rounds 30 to 35 lab VM gates passed; on the latest shared-VM overlay runs, S1 to S4 (`S4(a)` to `S4(e3)`) pass once lab scripts wait for the installation barrier to finish. S6 still fails its zero-loss assertion after U233: the R40 coordinator records one lost probe (`seq=9, rc=6`) during reconnect; S5, S8, and the `test/lab/tunnel/` run have not run; S7 stays in process only (ADR-115); current Linux full-suite/race gates and Linux `ExitObserver` validation remain unrecorded here.

> Latest S6 evidence: [R40 coordinator](../.codex-runs/R40/COORDINATOR.md) records the round 39 post-U233 run: exactly one probe (`seq=9, rc=6`) lost during reconnect; S6 is not passing. The loss budget and whether an equal re-apply may omit gate closure need an owner decision; gate closure remains required pending that decision. S1 to S4 pass, S5/S8 and the real tunnel test have not run, S7 is in process only (ADR-115), and ADR-084 origin mTLS verification and SG-17 remain open. This does not establish Phase 1 exit or authorize Phase 2.

## Summary

| Phase | File | Cards | TODO | WIP / REVIEW | BLOCKED | DONE | DROPPED | Exit card |
|---|---|---|---|---|---|---|---|---|
| P0 Foundation | [PHASE-0](PHASE-0-FOUNDATION.md) | 10 | 0 | 0 | 1 | 9 | — | P0-10 |
| **P1 Core overlay (active)** | [PHASE-1](PHASE-1-CORE-OVERLAY.md) | 15 | 1 | 14 | 0 | 0 | — | P1-14 |
| P2 NAT traversal and relay | [PHASE-2](PHASE-2-NAT-TRAVERSAL-AND-RELAY.md) | 12 | 12 | 0 | 0 | 0 | — | P2-12 |
| P3 Policy, identity, DNS | [PHASE-3](PHASE-3-POLICY-IDENTITY-DNS.md) | 10 | 10 | 0 | 0 | 0 | — | P3-10 |
| P4 Console, routing, platforms | [PHASE-4](PHASE-4-CONSOLE-ROUTING-PLATFORMS.md) | 10 | 10 | 0 | 0 | 0 | — | P4-10 |
| P5 Hardening and release | [PHASE-5](PHASE-5-HARDENING-AND-RELEASE.md) | 10 | 8 | 0 | 0 | 0 | 2 | P5-10 |
| **Total** | | **67** | **41** | **14** | **1** | **9** | **2** | |

The "Waiting on" column lists owner questions (Q-xx) and gaps (PG-xx, SG-xx) from [`BACKLOG.md`](BACKLOG.md) that must be answered before the card meets its Definition of Ready. A card whose blocker is still open when its dependencies are DONE moves to `BLOCKED`, naming the blocker.

## P0 — Foundation

| ID | Task | Size | Depends on | Waiting on | Status |
|---|---|---|---|---|---|
| P0-01 | Repository and component skeletons | S | — | — | DONE |
| P0-02 | Repeatable local developer commands | M | P0-01 | — | DONE |
| P0-03 | Secret hygiene and safe diagnostic harness | M | P0-02 | — | DONE |
| P0-04 | Protobuf generation and compatibility checks | M | P0-02 | — | DONE |
| P0-05 | Cross-platform build matrix | M | P0-01, P0-02 | — | DONE |
| P0-06 | NAT lab topology and lifecycle | L | P0-02, P0-03 | — | DONE |
| P0-07 | Raw UDP proof and lab evidence | M | P0-06 | — | DONE |
| P0-08 | CI checks and required lab execution | M | P0-02, P0-03, P0-04, P0-05, P0-07 | Deferred by owner (ADR-025, ADR-063) | BLOCKED |
| P0-09 | Release signing and reproducibility skeleton | M | P0-03, P0-05 | SG-09 and PG-06 moved to release work (ADR-063) | DONE |
| P0-10 | Foundation exit review | S | P0-01 to P0-09 (P0-08 deferred, ADR-025) | — | DONE |

## P1 — Core overlay

| ID | Task | Size | Depends on | Waiting on | Status |
|---|---|---|---|---|---|
| P1-01 | Repository interface, SQLite schema, and atomic audit | L | P0-10 | PG-12, SG-05 (P1-01b spec waits on PG-22) | REVIEW |
| P1-02 | Node key generation, local storage, and safe diagnostics | M | P0-10 | SG-10 | REVIEW |
| P1-03 | Controller bootstrap administration and network lifecycle | L | P1-01 | PG-01 (U220 Linux runs) | REVIEW |
| P1-04 | Stable IP allocation per network | M | P1-01, P1-03 | PG-16 | REVIEW |
| P1-05 | Pre-auth keys and enrollment | L | P1-02, P1-03, P1-04 | PG-08, PG-18, PG-39 (`--abandon-pending` lab check), SG-15, SG-17 | REVIEW |
| P1-06 | Bounded control protocol and TLS transport | L | P0-10, P1-02 | PG-07, PG-08, PG-11, PG-19, PG-36 (`cloudflared` identity check at P1-14), SG-03, SG-17 | REVIEW |
| P1-07 | Machine-key challenge authentication | M | P1-05, P1-06 | PG-08, SG-02, SG-03, SG-17 | REVIEW |
| P1-08 | Netmap snapshots, deltas, and reconnect control | L | P1-04, P1-07 | PG-09, SG-01, SG-03, SG-16 (S6 zero-loss failure; U204/U208/U213 Linux `-race` runs) | WIP |
| P1-09 | Authorized peer admission and narrow WireGuard configuration | L | P1-04, P1-05, P1-07 | PG-04, PG-09, PG-14, SG-13, SG-14, SG-16 (S5 lab run; U212/U213 Linux `-race` runs) | WIP |
| P1-10 | Linux agent lifecycle and direct connectivity | L | P1-02, P1-06, P1-08, P1-09 | PG-09, PG-14, PG-39 (`--abandon-pending` lab check), SG-01, SG-16 (Linux ExitObserver validation; S5, S6, S8 lab runs; U212/U213/U221 Linux `-race` runs) | WIP |
| P1-11 | Restricted Linux local control socket | M | P1-10 | SG-06, PG-39 (`--abandon-pending` lab check; U206/U219 Linux socket runs; S5, S6, S8 lab runs) | WIP |
| P1-12 | CLI up, down, status, and ping | M | P1-11 | SG-06, SG-13, PG-33 (hidden TTY prompt), PG-39 (`--abandon-pending` lab check; U206/U219 Linux socket runs; S5, S6, S8 lab runs) | WIP |
| P1-13 | Core overlay integration and abuse suite | L | P1-01 to P1-12 | S5, S6 (zero-loss assertion failing), S8 lab runs; R36/R37 Linux `-race` and root/non-root abuse runs; open items of P1-01 to P1-12 | WIP |
| P1-15 | `zedhub up --controller <domain>` | S | P1-05, P1-12 | Omitted-`controllerURL` real-controller lab run; U205/U221 Linux `-race` runs (PG-40 resolved, ADR-113) | WIP |
| P1-14 | Core overlay exit review | S | P1-13, P1-15 | P1-13 evidence, P1-15 lab evidence, ADR-085 / ADR-119 tunnel stream run, ADR-084 origin mTLS verification, SG-17 | TODO |

## P2 — NAT traversal and relay

| ID | Task | Size | Depends on | Waiting on | Status |
|---|---|---|---|---|---|
| P2-01 | STUN discovery and candidate inventory | M | P1-14 | PG-07, PG-13 | TODO |
| P2-02 | Disco keys and authenticated probe messages | L | P2-01 | PG-10, SG-11 | TODO |
| P2-03 | Authorized candidate exchange and concurrent hole punching | L | P2-01, P2-02 | PG-13, SG-03 | TODO |
| P2-04 | Controller-signed relay tokens and relay map | M | P1-14 | SG-04 | TODO |
| P2-05 | Relay forwarding over TCP/TLS and UDP | L | P2-04 | PG-11 | TODO |
| P2-06 | Home relay selection and relay-first delivery | M | P2-04, P2-05 | — | TODO |
| P2-07 | Path selection and relay-to-direct upgrade | L | P2-03, P2-06 | PG-13 | TODO |
| P2-08 | Router-assisted port mappings | M | P2-03, P2-07 | PG-10 | TODO |
| P2-09 | Roaming and secure failure recovery | L | P2-07, P2-08 | PG-13 | TODO |
| P2-10 | Netcheck and safe path diagnostics | M | P2-01, P2-06, P2-07, P2-09 | — | TODO |
| P2-11 | NAT matrix, relay security, and performance evidence | L | P2-01 to P2-10 | PG-05, PG-24 | TODO |
| P2-12 | NAT traversal and relay exit review | S | P2-11 | — | TODO |

## P3 — Policy, identity, DNS

| ID | Task | Size | Depends on | Waiting on | Status |
|---|---|---|---|---|---|
| P3-01 | Local accounts and TOTP | — | P2-12 | SG-07 | TODO |
| P3-02 | Sessions and CSRF protection | — | P3-01 | SG-07 | TODO |
| P3-03 | Optional OIDC integration (not required for P3 exit, Q-05) | — | P3-01, P3-02 | SG-12 | TODO |
| P3-04 | Administrative RBAC at every API boundary | — | P3-01, P3-02 | — | TODO |
| P3-05 | ACL policy parsing, validation, and assertions | — | P3-04 | PG-03 | TODO |
| P3-06 | Per-node compilation and peer visibility | — | P3-05 | SG-14, SG-16 | TODO |
| P3-07 | Receiving-agent packet filter | — | P3-06 | SG-13 | TODO |
| P3-08 | Expiry, re-authentication, approval, and tags | — | P3-04, P3-06, P3-07 | SG-01, SG-15 | TODO |
| P3-09 | Internal DNS and split DNS | — | P3-06, P3-07, P3-08 | PG-17 | TODO |
| P3-10 | Audit API and phase acceptance | — | P3-01 to P3-09 | — | TODO |

## P4 — Console, routing, platforms

| ID | Task | Size | Depends on | Waiting on | Status |
|---|---|---|---|---|---|
| P4-01 | Scoped management API tokens | — | P3-10 | SG-07, SG-15 | TODO |
| P4-02 | Embedded console foundation | — | P3-10 | PG-26 | TODO |
| P4-03 | Console administration and API parity | — | P4-01, P4-02 (routing screens: P4-04, P4-05) | — | TODO |
| P4-04 | Approved subnet routes | — | P3-10 | PG-16 | TODO |
| P4-05 | Approved exit nodes | — | P4-04 | PG-16 | TODO |
| P4-06 | Windows agent and local CLI | — | P3-10 | PG-15, PG-30, SG-06, SG-10 | TODO |
| P4-07 | macOS agent and local CLI | — | P3-10 | PG-15, PG-30, SG-06, SG-10 | TODO |
| P4-08 | Metrics, logs, and alerts | — | P3-10 | PG-23 | TODO |
| P4-09 | Packages and reference deployment | — | P4-06, P4-07 | PG-15 | TODO |
| P4-10 | Cross-platform E2E and phase handoff | — | P4-01 to P4-09 | — | TODO |

## P5 — Hardening and release

| ID | Task | Size | Depends on | Waiting on | Status |
|---|---|---|---|---|---|
| P5-01 | PostgreSQL backend and repository parity | — | P4-10 | — | DROPPED (no HA for 1.0, ADR-024) |
| P5-02 | Conditional HA controller | — | P5-01 | — | DROPPED (no HA for 1.0, ADR-024) |
| P5-03 | Backup, restore, and database theft response | — | P4-10 | PG-21, PG-22, SG-05 | TODO |
| P5-04 | Optional network lock | — | P4-10 | ADR-019 disposition, SG-08 | TODO |
| P5-05 | Parser fuzzing and protocol hardening campaign | — | P4-10 | PG-19 | TODO |
| P5-06 | Performance and capacity evidence | — | P4-10 | PG-05 | TODO |
| P5-07 | External review and security findings closure | — | P4-10, P5-05 | PG-19 | TODO |
| P5-08 | Reproducible signed releases and update verification | — | P4-10 | PG-06, SG-09, ADR-025 revisit (CI) | TODO |
| P5-09 | Operator/user documentation and response exercises | — | P5-03, P5-08 | — | TODO |
| P5-10 | Acceptance and 1.0 release gate | — | P5-03 to P5-09 | — | TODO |

## Updating this board

- Change a card's status here and in its phase file in the same commit.
- `DONE` requires the card's DoD, the global DoD, and a record in [`../MEMORY/records/`](../MEMORY/records/) listed in [`../MEMORY/MEMORY-INDEX.md`](../MEMORY/MEMORY-INDEX.md).
- When a backlog entry is answered, remove it from the "Waiting on" column and cite the decision (ADR or backlog row) in the commit.
- Add a dated line under the state note when a phase starts or passes its exit review. Do not claim CI, lab, or deployment results that were not observed.
