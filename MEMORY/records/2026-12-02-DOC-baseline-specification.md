# DOC — Baseline specification

| | |
|---|---|
| **Date** | 2026-12-02 |
| **Task** | DOC (baseline, before P0) |
| **Author** | Product owner, with Claude Code (coordination and review) and Codex CLI (drafting) |
| **Document references** | Every file under `docs/`, `TASKS/`, `MEMORY/`, plus `README.md` and `AGENTS.md` |
| **Related ADRs** | ADR-001 to ADR-020 |
| **Specification** | Not applicable (documentation only) |
| **PR / commit** | Initial commit of the repository |

## What changed

The repository went from empty to a complete baseline specification for Zerohub, a self-hosted L3 mesh VPN on WireGuard whose member nodes need no public IP. Nothing runs yet. What exists:

- `docs/`: 53 documents across plan, architecture, protocol, API, database, security, authorization, observability, console, DevOps, engineering, testing, and performance.
- `TASKS/`: conventions, a progress board, a backlog (Q-01 to Q-13, PG-01 to PG-29, SG-01 to SG-16), and six phase files with 66 task cards.
- `MEMORY/`: this record, the decision log with ADR-001 to ADR-020, templates, and the feature-specification folder.
- `README.md` and `AGENTS.md` at the root.

## Why

The product owner wants a self-hosted alternative to ZeroTier-style networks, without depending on a SaaS controller, where devices behind NAT and CGNAT can join without port forwarding. The design is written before any code so that implementation follows decided architecture, security rules, and phase gates instead of re-deriving them task by task. The structure follows the owner's sibling projects (`encoder`, `auth`, `Callibrator`): `docs/` says what must be true, `TASKS/` says what will be done, `MEMORY/` says what was done and why.

## How (only what the files do not make clear)

The owner made three choices at the start: Go for every component, an L3 overlay on WireGuard (not ZeroTier-style L2), and Codex CLI drafting with Claude Code reviewing.

1. Claude Code read the sibling repositories and wrote a design brief: product summary, component and binary names, ADR-001 to ADR-020, ID schemes, the 25 abuse cases with fixed numbers, 13 owner questions, phase goals, the hard rules, and the exact file list.
2. Codex CLI is limited to 20 turns per session by its provider, so the file list was split into 14 lanes of 3 to 8 files. All 14 ran with the same brief, 7 at a time, each writing only its own files. All exited successfully.
3. Claude Code then reviewed and integrated the output (next section).

## Alternatives tried or considered

- **One Codex session for everything**: impossible within 20 turns.
- **Three large lanes**: the first plan. Dropped when the turn limit became known, because each lane would have had about 20 files.
- **Letting lanes number their own gaps**: this happened, because the brief fixed abuse-case numbers but not gap numbers. Six lanes produced 39 PG/SG IDs with collisions (two lanes both used PG-31 to PG-37 for different things; two lanes both started SG-01). The fix was a deduplicated canonical list. A future multi-lane drafting run should fix the gap ID ranges in the brief, or forbid new IDs and collect gaps in each lane's summary instead.

## What was measured

Not measured: this is documentation. The static checks that were run:

| Check | Result |
|---|---|
| Relative Markdown links resolve | 0 broken after review |
| Gap IDs referenced in documents but not defined in `TASKS/BACKLOG.md` | 0 after review |
| Abuse-case IDs outside AB-01 to AB-25 | 0 |
| Marketing vocabulary scan (antislop list) | 0 hits |
| Task cards parsed into `TASKS/PROGRESS.md` | 66 of 66 |

## Tests

None. No code exists.

## Security and integrity behavior

The documents contain no credentials, real keys, hostnames, or user data. The threat model states the main trust limit plainly: until the optional network lock (ADR-019, Phase 5) exists, a compromised controller can add a rogue node to a network (AB-24). No abuse case is marked as passing.

## Operational impact

None. There is nothing to deploy or roll back.

## Deviations from the documents

None. These are the documents. Review changes made to the Codex drafts, for the record:

- **Gap IDs consolidated.** 39 lane-local IDs plus 7 ad-hoc IDs (`PG-API-*`, `PG-OBS-*`, `PG-CONSOLE-01`) were merged into PG-01 to PG-29 and SG-01 to SG-16, all defined in `TASKS/BACKLOG.md`. Topics recorded several times under different IDs became one entry. For example, offline key expiry and clock skew had six IDs and are now SG-01.
- **Drafting-process wording removed.** References to "the brief", "this lane", "B1 gap", and "the reviewer must" were rewritten. `docs/README.md` section headings had been grouped by lane name.
- **ADR alternatives written out.** Eight ADRs (002, 006, 009, 011, 013, 014, 018, 019) said the brief "records no other evaluated alternative". Each now lists the real alternatives and why they lost.
- **API made concrete.** `docs/API/01` had resource groups only. It now has a route catalog with methods, paths, permission per route, and phase. `docs/API/00` now specifies cursor pagination, the `Idempotency-Key` header, `ETag`/`If-Match`, and `Cache-Control: no-store`.
- **RBAC proposed.** The permission matrix had every cell `OPEN`. It now has a proposed default table plus grant, token, last-owner, and bootstrap rules, pending owner confirmation under PG-02.
- **Console accessibility target set** to WCAG 2.2 AA (target); browser matrix and localization stay open as PG-26.
- **`README.md` and `AGENTS.md` rewritten.** The README gained the rendezvous-point diagram, the join flow, the security model, the layout with state, and the roadmap. `AGENTS.md` gained the "where is the specification" table, planned commands, the task workflow, code style, PR rules, and hard rule 19.
- **`TASKS/PROGRESS.md` written** from the phase files, with a "Waiting on" column linking each card to the backlog entries it depends on.

## What to watch for

- **Card formats differ between phases.** P0–P1 use the full table form, P2 uses the one-line compact form, and P3–P5 use a field table without sizes. All carry the same information, and the conventions allow both forms, but sizes for P3–P5 have to be added when those phases start.
- **Everything marked "proposed" (the RBAC grants, ADR-004, ADR-018, ADR-019) and the API conventions written during review** are the reviewer's design choices, not owner decisions yet. They are the first things to confirm.
- **PG-04 and SG-14 are the most consequential open gaps.** Default deny applies from the first connection in P1, but the full ACL compiler arrives in P3. The interim mechanism must be decided before P1-09.
- **The NAT lab (PG-24) decides whether P2 can pass at all.** Plain Linux masquerade is not symmetric NAT; the lab must demonstrate the mapping behavior it claims.

## Follow-up

- Owner answers Q-01 to Q-13, starting with Q-01 (where the controller runs), Q-09 (first-release platforms), Q-12 (CI and tracker), Q-13 (signing key custody).
- Owner confirms or amends the proposed RBAC table (PG-02).
- Start P0-01 once the repository is in place.
