# DOC — Owner answers to Q-01 to Q-13

| | |
|---|---|
| **Date** | 2026-12-02 |
| **Task** | DOC (owner decisions, before P0 exit) |
| **Author** | Product owner (answers), Claude Code (recording) |
| **Document references** | `TASKS/BACKLOG.md`, `TASKS/PROGRESS.md`, `TASKS/PHASE-0-FOUNDATION.md`, `TASKS/PHASE-5-HARDENING-AND-RELEASE.md`, `MEMORY/DECISIONS.md`, `AGENTS.md`, `README.md`, `docs/AUTHORIZATION/01-ADMIN-RBAC.md`, `docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md`, `docs/PLAN/05-IMPLEMENTATION-ROADMAP.md` |
| **Related ADRs** | ADR-004 and ADR-018 (now Accepted), ADR-020, ADR-021 to ADR-026 (new) |
| **Specification** | Not applicable (documentation only) |

## What changed

The product owner answered the open owner questions as multiple choice. The answers are recorded in `TASKS/BACKLOG.md`, and the decisions with consequences became ADR-021 to ADR-026:

| Question | Answer | Recorded as |
|---|---|---|
| Q-01 | Controller behind Cloudflare Tunnel; relay with STUN on its own small VPS | ADR-021, new SG-17 |
| Q-02 | Small: 5 networks, 50 nodes per network, 20 relayed sessions | Backlog; PG-05 keeps the numeric targets |
| Q-03 | One relay on the relay VPS, bandwidth not metered | Backlog |
| Q-04 | SQLite default, PostgreSQL for HA | ADR-004 Accepted |
| Q-05 | Local accounts; OIDC optional later | P3-03 not required for P3 exit |
| Q-06 | Multi-network membership after 1.0 | Backlog, deferred scope |
| Q-07 | SvelteKit static | ADR-018 Accepted |
| Q-08 | Apache-2.0 | ADR-022 |
| Q-09 | Linux, Windows, macOS at 1.0 | Plan unchanged; per-OS CPU architectures still open |
| Q-10 | Audit 1 year, logs 30 days | Backlog |
| Q-11 | Single controller with backup and restore | ADR-024; P5-01 and P5-02 DROPPED; PG-20 closed |
| Q-12 | GitHub; no CI for now; tracker not answered | ADR-025; P0-08 deferred; Q-12 partly open |
| Q-13 | Sigstore cosign keyless | ADR-023; SG-09 narrowed; P0-09 back to TODO |
| PG-02 and REST conventions | Accepted as proposed | ADR-026; PG-02 closed |

## Why

The answers unblock P0-09 and settle storage, console, license, platform and HA scope before Phase 1 work starts.

## What to watch for

- **SG-17 (Cloudflare TLS termination).** Cloudflare can read pre-auth keys at enrollment, console passwords at login, session cookies, and netmaps. It must be decided before P1-05, P1-06 and P1-07: accept Cloudflare as a trusted party, or add an end-to-end layer inside TLS. The machine-key challenge cannot use TLS channel binding.
- **No CI (ADR-025).** The P0 exit criterion "CI green" is replaced by recorded local runs. No document may claim CI results. Revisit before P5-08.
- **Q-12 tracker** is still open.
- The `LICENSE` file is not added yet; ADR-022 requires it before the first public release.

## Tests

None. Documentation only.
