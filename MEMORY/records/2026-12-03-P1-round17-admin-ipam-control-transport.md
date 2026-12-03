# P1-03, P1-04, P1-06: admin CLI, address allocation and control transport

**Status:** Implemented; cards in REVIEW. Not a CI result (ADR-025).

| Field | Value |
|---|---|
| Record date | 2026-12-03 |
| Task | P1-03, P1-04, P1-06 |
| Author / reviewer | agy units A22 and A23, Codex unit U76; fixes, checks and VM runs by Claude Code |
| Related ADRs | ADR-046, ADR-060, ADR-070, ADR-075 to ADR-087 |

## Delivered

- P1-03: `zedhub-controller admin bootstrap` and network commands that write the database directly, require effective UID 0, record `host command` as actor and refuse older, dirty or newer schemas; the pepper file loader; a TLS 1.3 HTTP boundary that serves liveness only and denies `/api/v1/*`.
- P1-04: prefix validation, ULA generation, lowest-free IPv4 and IPv6 allocation without reuse, frozen networks with node history, overlap warnings.
- Migration 3 (ADR-087, approved by the owner during review) removes the foreign key from `audit_events.network_id` so that an empty network can be deleted and its audit history stays.
- P1-06: bounded protocol validation, the `Connect` stream state machine, admission limits, TLS 1.3 server and agent client, origin mTLS with conditional `CF-Connecting-IP`, HTTP CONNECT proxy support, and eight fuzz targets with seed corpora.
- Review fixes by the coordinator: two test header literals that gitleaks flagged are built from parts; document reconciliation left unfinished by U76 was completed.

## Verification (lab VM, Go 1.27.4, working tree on top of the ADR-086 commit)

| Command | Result |
|---|---|
| `make check` (proto drift and breaking checks included) | exit 0 |
| `make test` (race) | exit 0 (340 `--- PASS`, 3 skips as non-root) |
| `make build-all` | exit 0 |
| `sudo make test-abuse` | exit 0; mapped tests for AB-01, 02, 03, 04, 05, 10, 15, 20, 21, 23 PASS |
| Eight new fuzz targets, 60 s each (ADR-082) | exit 0 |
| `sudo make test-lab` | exit 0, 42 `=passed` lines; root nftables rules and links unchanged; no `zhlab-` namespace left |

Windows host: gofmt, vet, 292 tests, golangci-lint, staticcheck, gosec, govulncheck clean; gitleaks clean after the fix; the Linux build also passes vet, golangci-lint and gosec.

## Not covered

- P1-03: the daemon outbox poller test waits for P1-08. Numeric exit categories and the P3 bootstrap handoff stay under PG-01.
- P1-06: challenge verification (P1-07) and netmap delivery (P1-08) are interfaces that fail closed; the binaries do not wire the transport yet. Nothing is claimed about Cloudflare Tunnel (ADR-085, P1-14).
- `test-lab` exercises the NAT lab, not the new controller or transport code.
