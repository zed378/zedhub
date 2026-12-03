# P1-05 and P1-07: pre-auth keys, enrollment and machine-key challenge

**Status:** Implemented; cards in REVIEW. Not a CI result (ADR-025).

| Field | Value |
|---|---|
| Record date | 2026-12-03 |
| Task | P1-05, P1-07 |
| Author / reviewer | agy unit A24; fixes, checks and VM runs by Claude Code |
| Related ADRs | ADR-032, ADR-040, ADR-048, ADR-054, ADR-072, ADR-076 |

## Delivered

- Host admin commands for pre-auth keys and node lifecycle; atomic identity-bound enrollment with address allocation and identical retry.
- The ADR-054 transcript codec with golden vectors, the volatile bounded attempt ledger, Ed25519 verification behind the admission gate, agent authenticators, and transport wiring in `zedhub-controller serve`. Netmap delivery stays fail-closed (P1-08).

## Review findings fixed by the coordinator

- Data race between `transport.Server.Serve` and `Shutdown` (code from round 17), found by the race detector on the lab VM once `serve` used it. A `Shutdown` before `Serve` could also be missed. The stop context now exists from construction and a mutex orders the wait group; `TestServerShutdownRacingServe` covers both orders.
- A struct field name triggered the gitleaks pre-auth rule (false positive); renamed, rule unchanged.

## Verification (lab VM, Go 1.27.4, working tree on top of the ADR-094 commit)

| Command | Result |
|---|---|
| `go test -race -count=20 -run "Shutdown\|Serve"` on transport and admin | exit 0 |
| `make check` | exit 0 |
| `make test` (race) | exit 0 (379 `--- PASS`, 3 skips as non-root) |
| `make build-all` | exit 0 |
| `sudo make test-abuse` | exit 0 |
| `FuzzParseChallengeTranscript`, 60 s | exit 0 |
| `sudo make test-lab` | exit 0, 42 `=passed` lines; root nftables rules and links unchanged; no `zhlab-` namespace left |

Windows host: gofmt, vet, tests, golangci-lint, staticcheck, gosec, govulncheck and gitleaks clean; the Linux build also passes vet and golangci-lint.

## Not covered and open

- `EnrollRequest` has no node name, while the repository requires one. The controller assigns `node-<first 6 machine key bytes in hex>`; an administrator can rename. Needs an owner decision (PG-08).
- `test-lab` exercises the NAT lab, not enrollment.
