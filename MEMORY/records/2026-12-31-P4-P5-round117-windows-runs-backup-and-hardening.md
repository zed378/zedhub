# Round 117: first Windows runs, backup and restore, and the start of Phase 5

Date: 2026-12-31. Tasks: P4-06, P5-03, P5-05 to P5-08, PG-61, PG-66. Decisions: ADR-230 to ADR-235, made by delegation. Verification status: see [Gates](#gates). The owner has accepted no phase exit.

## The Windows agent on a real computer (P4-06)

One virtual machine with Windows 11 Pro, build 26200, amd64. The controller, a relay and a Linux peer ran in containers on the lab VM. All programs were built from the round.

| Run | Result | What was seen |
|---|---|---|
| W-01 service | Passed | Install, start, stop and uninstall. Refused: a second install, an install without configuration, and a folder that users can change. With a missing or changed `wintun.dll` the service starts, but `up` fails and the file is not loaded |
| W-02 commands | Passed | Enrollment, `status`, `ping`, `netcheck` against Linux |
| W-03 addresses and routes | Passed | `/32` and `/128` addresses, MTU 1280, only the expected routes, no forwarding |
| W-04 paths | Passed in part | Relay, direct path, and a lost network: ping was back 1.7 s after the link. The virtual machine cannot sleep, so **sleep and resume did not run** |
| W-05 hostile peer | Passed | A Linux peer without its own filter reached only the two allowed ports. Forged sources, fragments, IP options and four other ports did not arrive |
| W-06 local access | Passed | Refused: a normal user, an administrator without elevation, a user outside the group. An operator can use `status`, `up` and `down`, but cannot read the files or serve the pipe |
| W-07 lifecycle | Passed | Killed process, key rotation, expiry, renewal, removal, new enrollment. After a restart without the controller the tunnel stays closed (ADR-057) |
| W-08 DNS | Passed | Internal names and split DNS. Other names work during and after a crash. The rule is gone after a stop and after an uninstall that follows a crash |

Three faults were found and fixed in `b21582b`:

1. Windows refuses the link-local setting of ADR-219, so the adapter never came up.
2. After a stop or crash, Windows can keep the entry of the removed adapter for minutes. The agent took it for the adapter of another program and did not start again. After the correction it recovered from a kill in 3.0 s and 10.9 s, and ten restarts had no adapter error. Some were slow because of the rate limit of the controller, which is intended.
3. `zedhub` without permission returned the general exit code. It now returns 3 and says what is missing.

`TestRealAdapter` covers the first two. It needs `ZEDHUB_REAL_ADAPTER=1`, because it changes the network of the computer.

For the direct path the test needed a firewall rule for inbound UDP 51820, because the peer was behind the NAT of the container host.

**Open:** Windows 10 22H2, sleep and resume, the start of the service with Windows, two Windows computers with each other, a home router, arm64.

## Backup and restore (P5-03)

`zedhub-controller admin backup` and `admin restore` follow ADR-232. A shared lock keeps a restore away from a running controller, a marker makes an interrupted replacement visible, and the restored state disables all nodes and revokes sessions, tokens and keys.

`test/packages/install/pair.sh` removes the controller host and builds a new one from the packages, the encrypted backup and the separately kept secrets. On packages of `80f1de7` every check passed: **110 s** from the loss to two connected nodes. The database held one network and two nodes, so this number says nothing about a large installation. Four faults in the script were fixed first (`db90b4e`); none was in the product.

Open: the exercise for a stolen database, a relay and an agent that accept a restored controller in one process test.

## Other work of Phase 5

| Card | Result | Open |
|---|---|---|
| PG-61 | The maintenance pass removes old rows of the update queue | None |
| PG-66 | S6 allows one lost probe for each installed update (ADR-231) | None |
| P5-05 | A [list of all parsers](../../docs/TESTING/03-PARSER-INVENTORY.md) that a test compares with the code, six new fuzz targets, `scripts/fuzz.sh` | The campaign of 60 s for each target. Six findings: two reads of kernel files without a limit, and no fuzz target for the DNS files of Linux, the DNS files of macOS, the signature bundle and the relay identity |
| P5-06 | `test/lab/memory.sh` | It has not run in the lab yet |
| P5-07 | A [map](../../docs/TESTING/02-ABUSE-CASE-EVIDENCE.md) from the abuse cases to their tests | The listed gaps and the external review |
| P5-08 | `internal/update` verifies a signed manifest, the version and the files (ADR-234). 18 of 18 programs of `0af5a7b` were identical when built on Windows and on Linux | Installation, and the signer (SG-09). Nothing is signed or published |

The network lock is not part of 1.0 (ADR-233).

## Secret scan

The scan reported five findings in new files. All are false: empty PEM blocks as fuzz seeds, an invalid `age` identity as a refused input, and a field name. They are listed one by one in `.gitleaksignore`. A path in the allowlist of `.gitleaks.toml` was tried first and dropped, because `gitleaks dir` then skips the whole file. Newly made keys, placed in copies of the same three files, are still reported. The older allowlist entry for the detection table in `docs/SECURITY/04` has the same weakness.

## Who did the work

Units were drafted by `agy` agents and reviewed, corrected and run here. The provider refused all five units for opencode, and this was not worked around.

## Gates

On `db90b4e`, which holds all program code of the round:

| Check | Result |
|---|---|
| Lint for Windows and Linux, `gosec`, `govulncheck`, protocol check, build of all targets | Passed |
| Secret scan | Passed after the review above |
| Lab VM: checks, race tests, root tests, overlay lab | Passed |
| Site: Go tests, and Playwright in Chromium (38), Firefox (14) and WebKit (14) | Passed |
| Windows: tests of the changed packages | Passed |

An earlier gate on `6da45c7` failed in lint; `80f1de7` corrected it. The commits after `db90b4e` change documents, the site and `.gitleaksignore` only.
