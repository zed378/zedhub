# P1-09 exact nftables read-back, ADR-096 node names, one P1-08 cutover test

**Status:** Partial; P1-08 and P1-09 stay WIP, P1-05 stays REVIEW. Not a CI result (ADR-025).

| Field | Value |
|---|---|
| Record date | 2026-12-03 |
| Task | P1-05, P1-08, P1-09 |
| Author / reviewer | Codex units U82 to U84 (agy units failed twice on a quota error without changes); fixture capture, fixes, checks and VM runs by Claude Code |
| Related ADRs | ADR-055, ADR-056, ADR-095, ADR-096 |

## Delivered

- Read-back verification now compares every chain, rule, rule order and set with a canonical form built from the trusted table and interface names, and rejects missing, extra, duplicate, altered and unknown objects. This closes the round 19 defect where a table without rules was accepted.
- Fixtures in `internal/agent/filter/testdata` are real `nft -j` output of nftables 1.1.6, captured in a temporary `zhlab-` namespace on the lab VM with synthetic addresses.
- The namespace smoke test now drives the real manager: closed, replace sets, open gate, close, delete, with verification after each step.
- ADR-096: migration 5 makes node names unique per network; enrollment appends a numeric suffix on collision; rename to a used name is rejected.
- One P1-08 test: a commit during snapshot cutover on a file-backed WAL database arrives as one ordered delta.

## Coordinator fixes

- Node names were read before the pre-auth key was verified; the read now follows verification (AB-04).
- Tests still expected schema version 4, and one test did not compile; both corrected. U83 observed no test results.

## Verification (lab VM, Go 1.27.4)

| Command | Result |
|---|---|
| `make check`, `make build-all` | exit 0 |
| `make test` (race) | exit 0 (664 `--- PASS`, 4 skips) |
| `sudo make test-abuse` | exit 0 |
| `sudo make test-lab` | exit 0, 42 `=passed` lines |
| `TestLinuxNFTNamespaceSmoke` as root | exit 0 |
| `FuzzTableReadback` 60 s | exit 0 |

Root nftables rules and links were unchanged and no `zhlab-` namespace remained. Other fuzz targets were not rerun this round. On Windows: gofmt, vet, tests, golangci-lint, staticcheck, gosec, govulncheck and gitleaks clean for Windows and Linux targets.

## Not finished

- P1-09: no packet-level tests on either backend (so rule behavior is not shown, only rule identity); packet-level AB-03/10/11/12/13/21; protected-record fault injection and crash tests; ownership, teardown and netlink limit review; backend queue defaults (PG-14); not wired into `zedhubd`.
- P1-09: the expected listing follows nftables 1.1.6. Another version that lists the same rules differently is rejected, so the agent would stay closed. Supported versions are not decided (PG-31).
- P1-08: poller-driven delta and revocation on a live stream, view isolation from unrelated grants, slow-consumer isolation, remaining AB-05/10/12/13/21 coverage.
