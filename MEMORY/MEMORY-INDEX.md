# 01 — Memory Index

**Status:** Specified: baseline dated 2026-12-02; updated 2026-12-14 through round 59. Phase 1 exit is not established.

This index provides one entry per completed change record so a reader can find what changed, why it changed, and what evidence exists without confusing specification work with implementation.

## Records

| Date | Task | Record | Outcome |
|---|---|---|---|
| 2026-12-14 | P1-16 | [Netmap keepalive counters](records/2026-12-14-P1-16-keepalive-counters.md) | Sent and skipped keepalives counted in process; tests pass on Windows; Linux race, abuse and lab runs not recorded; export waits for PG-27 |
| 2026-12-08 | P1-01 to P1-16 (R41–59) | [ADR-141 to ADR-148 and lab evidence](records/2026-12-08-P1-rounds41-57-adr141-148-and-lab.md) | Landed work and revision-specific local evidence; S5/S6/S8 pass on `ea60464` under ADR-140; check passes on `4ed4b45`, Linux race on `4ed4b45` and `615a4b8`; P1-15 lab scenario passes on `615a4b8`; tunnel/operator run outstanding; no Phase 1 exit |
| 2026-12-07 | P1-05 to P1-14 | [Rounds 34 and 35](records/2026-12-07-P1-rounds34-35-version-refusal-abandon-lab.md) | ADR-106 close-only wired, `--abandon-pending` through daemon, S1 to S4(e1) pass, S4(e2) fails; S5, S6, S8 not run |
| 2026-12-07 | P1-08 to P1-15 | [Rounds 30 to 33](records/2026-12-07-P1-rounds30-33-epoch-controller-abandon.md) | Durable `history_epoch`, `--controller`, `--abandon-pending`, ping selector, containment, lab VM gates; tunnel not run |
| 2026-12-06 | P1-08 to P1-15 | [First overlay lab run (round 29)](records/2026-12-06-P1-round29-overlay-s1-s3.md) | Real `zedhubd` and controller pass S1 to S3 on lab VM; S4 to S8 not passing; ADR-113 and P1-15 recorded |
| 2026-12-06 | P1-10 to P1-13 | [zedhubd process bootstrap (round 28)](records/2026-12-06-P1-round28-zedhubd-bootstrap.md) | `agent.lock`, bootstrap, `hostlinux`, systemd unit, lab VM gates; no overlay S1 to S8 run |
| 2026-12-06 | P1-02 to P1-12 | [Bootstrap wiring parts (round 27)](records/2026-12-06-P1-round27-bootstrap-wiring-parts.md) | Enrollment preparer, `interfaceName`, ADR-106/107 seams, lab VM gates; `zedhubd` not wired |
| 2026-12-04 | P1-02 to P1-12 | [Bootstrap seams](records/2026-12-04-P1-round25-bootstrap-seams.md) | Lab VM gates, packet tests, 6 fuzz targets; no card closed |
| 2026-12-04 | P1-05 to P1-13 | [Daemon bootstrap parts](records/2026-12-04-P1-round24-bootstrap-parts.md) | Lab VM gates, packet tests, 27 fuzz targets; no card closed |
| 2026-12-04 | P1-01 to P1-13 | [Wiring and review round](records/2026-12-04-P1-round23-wiring-review.md) | Lab VM gates, WireGuard and nft packet tests, fuzzing; no card closed |
| 2026-12-03 | P1-08 to P1-12 | [Agent runtime, socket and CLI, partial](records/2026-12-03-P1-rounds21-22-agent-socket-cli.md) | Lab VM gates, nft packet tests and 14 fuzz targets; cards WIP |
| 2026-12-03 | P1-05, P1-08, P1-09 | [Exact read-back and node names](records/2026-12-03-P1-round20-readback-and-node-names.md) | Lab VM gates and nft namespace smoke; cards not closed |
| 2026-12-03 | P1-08, P1-09 | [Netmap and admission, partial](records/2026-12-03-P1-round19-netmap-and-admission-partial.md) | Lab VM gates on partial code; cards WIP |
| 2026-12-03 | P1-05, P1-07 | [Enrollment and challenge](records/2026-12-03-P1-round18-enrollment-and-challenge.md) | Lab VM gates; transport race fix; cards REVIEW |
| 2026-12-03 | P1-03, P1-04, P1-06 | [Admin, IPAM, control transport](records/2026-12-03-P1-round17-admin-ipam-control-transport.md) | Lab VM gates and fuzz runs; cards REVIEW |
| 2026-12-03 | P1-01, P1-03, P1-05 | [Bootstrap state and pre-auth form](records/2026-12-03-P1-round16-bootstrap-state-and-preauth-form.md) | Migration 2, key wire form, lab VM evidence |
| 2026-12-03 | P1-02 | [Node keys](records/2026-12-03-P1-02-node-keys.md) | Key storage, AB-20/AB-21, lab VM evidence; card REVIEW |
| 2026-12-03 | P1-01 | [Repository](records/2026-12-03-P1-01-repository.md) | SQLite repository and atomic audit; card REVIEW |
| 2026-12-03 | P0-06, P0-07 | [Lab evidence at 868c528](records/2026-12-03-P0-06-P0-07-lab-evidence-868c528.md) | Member-to-member raw UDP through two NATs, 34 calibration assertions, missing-tool negatives; no CI result |
| 2026-12-03 | P0-10 | [P0 phase summary](records/2026-12-03-P0-phase-summary.md) | Phase 0 exit accepted 2026-12-03; P0-01..P0-10 evidence, ADR-063..065, deferred release work |
| 2026-12-02 | P0 evidence | [P0 evidence at d74a0be](records/2026-12-02-P0-evidence-d74a0be.md) | Go 1.27.4 recorded local checks, lab interruption evidence and d2e7027 SBOM addendum; no CI result |
| 2026-12-02 | P0 exit evidence | [P0 exit evidence at 8b35bb5](records/2026-12-02-P0-exit-evidence-8b35bb5.md) | Recorded clean-source local and shared-VM checks, including build and earlier NAT-lab evidence; no CI result |
| 2026-12-02 | P0-02 to P0-07 | [Lab-host evidence](records/2026-12-02-P0-02-to-P0-07-lab-host-evidence.md) | Shared-VM calibration, harness and rename evidence; review-era profile limitations remain recorded |
| 2026-12-02 | P0-05 | [Cross-platform build matrix](records/2026-12-02-P0-05-build-matrix.md) | ADR-033 applied (`amd64`/`arm64` defaults for Windows/macOS); 28-target PowerShell loop and Linux VM `make build-all` (`zed-research`, `d8a886a`) exited 0; compilation evidence only |
| 2026-12-02 | DOC (owner answers) | [Owner answers to Q-01 to Q-13](records/2026-12-02-DOC-owner-answers.md) | Answers recorded; ADR-004/018 Accepted; ADR-021 to ADR-026 added; P5-01/02 dropped; SG-17 opened; no code |
| 2026-12-02 | P0-04 | [Protobuf generation and compatibility checks](records/2026-12-02-P0-04-protobuf-checks.md) | 22-section spec, `buf.yaml`, `buf.gen.yaml`, `control.proto` placeholder, and `proto-check` scripts created; `buf` execution pending `.tools/bin` install |
| 2026-12-02 | P0-03 | [Secret hygiene and safe diagnostic harness](records/2026-12-02-P0-03-secret-hygiene.md) | `.gitleaks.toml`, `internal/diag` redaction/scanner, AB-21 harness tests, and synthetic fixtures added; `go test`/`go vet` pass, `gitleaks` CLI not installed |
| 2026-12-02 | P0-02 | [Repeatable local developer commands](records/2026-12-02-P0-02-local-dev-commands.md) | `Makefile` and `scripts/*.sh`/`ps1` created and syntax/failure-verified; GNU `make` and `.tools/bin` pinned tools not yet installed |
| 2026-12-02 | P0-01 | [Repository and component skeletons](records/2026-12-02-P0-01-repository-skeletons.md) | `go.mod` (Go 1.26.5), `.gitignore`, 4 command skeletons, `internal/` packages, and placeholder dirs created; `go test`/`go vet`/`go build` pass |
| 2026-12-02 | DOC (baseline) | [Baseline specification](records/2026-12-02-DOC-baseline-specification.md) | Whole specification drafted by 14 Codex lanes and reviewed; gap IDs consolidated, RBAC and API routes proposed; no code |

## Feature specifications (post-baseline)

New task specifications added after the 2026-12-02 baseline (a specification defines target design only and does not claim implementation or verification):

| Date | Task | Specification | Status |
|---|---|---|---|
| 2026-12-07 | P1-01b | [Controller backup and restore](specs/P1-01b-backup-restore.md) | Specified, needs owner decision on section 22 contracts (PG-22, SG-05, PG-12); no implementation or restore drill |
| 2026-12-06 | P1-15 | [zedhub up --controller <domain>](specs/P1-15-controller-flag.md) | Specified (reconciled for rounds 30 to 33); unit and abuse tests exist, omitted-`controllerURL` lab run pending |

## Maintenance

Add new records above existing entries.
Keep one row per record and retain historical entries.
Use the task identifier from the [task conventions](../TASKS/00-TASK-CONVENTIONS.md).
Use a short outcome that distinguishes documentation, implementation, and verification.
Do not include secrets or real user data in descriptions.

The [memory guide](README.md) explains when a record is required.
The [decision log](DECISIONS.md) preserves the reasoning behind architectural choices.
The [changelog](CHANGELOG.md) summarizes significant changes at a coarser level.
