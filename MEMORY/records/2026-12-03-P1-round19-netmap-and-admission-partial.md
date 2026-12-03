# P1-08 and P1-09: netmap delivery and peer admission (partial)

**Status:** Partial; both cards stay WIP. Nothing here is a working overlay. Not a CI result (ADR-025).

| Field | Value |
|---|---|
| Record date | 2026-12-03 |
| Task | P1-08, P1-09 |
| Author / reviewer | agy units A25 and A26 (cut off by a quota error, no reports); Codex units U78 to U81; fixes, checks and VM runs by Claude Code |
| Related ADRs | ADR-042, ADR-043, ADR-051, ADR-055 to ADR-058, ADR-088 to ADR-095 |

## Present in the tree

- P1-08: netmap digests with byte tables and golden vectors, controller view compilation and hub, outbox poller and streamer wired into `serve`, strict content bounds, admin grant and endpoint commands, migration 4, agent-side receiver.
- P1-09: protected state record, admission validation, installation barrier, nftables ruleset plan and manager, WireGuard kernel and userspace configuration, Linux netlink. No binary wires these packages.
- ADR-088 to ADR-095 applied to the documents.

## Verification (lab VM, Go 1.27.4, working tree on top of the WireGuard module pin)

| Command | Result |
|---|---|
| `make check`, `make build-all` | exit 0 |
| `make test` (race) | exit 0 (482 `--- PASS`, 4 skips) |
| `sudo make test-abuse` | exit 0 |
| `sudo make test-lab` | exit 0, 42 `=passed` lines |
| `TestLinuxNFTNamespaceSmoke` as root (nft inside a `zhlab-nft-` namespace) | exit 0 |
| Fuzz 60 s: protected record, table read-back, admission prefixes, three control decoders | exit 0 |

Root nftables rules and links were unchanged and no `zhlab-` namespace remained.

Windows host after coordinator fixes (format, unused code, gosec annotations with reasons, one gitleaks false positive): gofmt, vet, tests, golangci-lint, staticcheck, gosec, govulncheck and gitleaks clean for Windows and Linux targets.

## Not finished, must be closed before REVIEW

- **P1-09, security-relevant:** `ParseAndVerifyTableJSON` checks chain and set metadata and counters but not rule expressions or order, and does not reject unexpected or duplicate chains and sets. It can accept a table without rules. Do not rely on it as deny-barrier verification.
- P1-09: nft timeout units and set schema not compared with captured output of the lab nft version beyond the smoke test; no packet-level tests on either backend; no filesystem fault injection or crash tests for the record; ownership, teardown and netlink limit paths not reviewed.
- P1-08: concurrent-commit cutover tests, poller-driven delta and revocation over a live stream, endpoint audit/revision/outbox rollback assertions, reciprocal-view isolation from real grants, slow-consumer isolation, and part of the AB-05/10/12/13/21 coverage.
- Open: node name collision behavior (ADR-095, PG-08); exact backend queue defaults (PG-14); SG-01 revocation convergence evidence.
