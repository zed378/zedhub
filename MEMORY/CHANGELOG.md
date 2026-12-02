# 02 — Changelog

**Status:** Specified — baseline dated 2026-12-02.

This changelog summarizes significant recorded changes to Zerohub and links their evidence; the baseline entry describes documentation only and does not announce an implemented product.

## 2026-12-02 — Owner answers to Q-01 to Q-13

- Owner answered Q-01 to Q-11 and Q-13; Q-12 partly (GitHub, no CI for now; tracker open). PG-02 (RBAC table) and the REST conventions accepted.
- ADR-004 and ADR-018 Accepted. New ADR-021 (controller behind Cloudflare Tunnel, relay on its own VPS), ADR-022 (Apache-2.0), ADR-023 (cosign keyless), ADR-024 (no HA for 1.0), ADR-025 (no CI for now), ADR-026 (RBAC and REST conventions).
- P5-01 and P5-02 DROPPED; P0-09 no longer waits on Q-13; P0-08 deferred. New security gap SG-17 (Cloudflare terminates TLS on the control path).

Evidence: [owner answers record](records/2026-12-02-DOC-owner-answers.md).

## 2026-12-02 — Baseline specification

- First version of the full specification: `docs/` (plan, architecture, protocol, API, database, security, authorization, observability, console, DevOps, engineering, testing, performance), `TASKS/` (66 cards in six phases, progress board, backlog), `MEMORY/` (ADR-001 to ADR-020, templates), `README.md`, `AGENTS.md`.
- ADR-004, ADR-018 and ADR-019 are Proposed; the rest are Accepted (specification).
- Open for the owner: Q-01 to Q-13, PG-01 to PG-29, SG-01 to SG-16. The RBAC permission table is a proposed default (PG-02).
- No implementation, test run, deployment, or measurement.

Evidence: [baseline change record](records/2026-12-02-DOC-baseline-specification.md).
