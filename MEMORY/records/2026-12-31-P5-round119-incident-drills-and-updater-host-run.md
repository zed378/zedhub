# Round 119: incident drills and the updater with a real service

Date: 2026-12-31. Tasks: P4-06, P5-05, P5-07, P5-08, P5-09, P5-10. Decision: ADR-237, made by delegation. Verification status: see [Gates](#gates).

## Updater with a real service (P5-08)

`test/packages/install/update.sh` runs `zedhubd --update` in containers of Debian 13 and Fedora 43 with a real systemd and a synthetic signer. It covers a program that belongs to a package, a changed file, a version that does not start, a program of another version, a stopped command, an updater killed after the exchange, and a good version.

**Fault found:** a new version that crashed at once used up the start limit of systemd, 5 starts in 10 s. systemd then refused to start the previous version too, and the agent stayed down. The updater now clears that state before each restart. All cases pass on both systems.

The program with the compiled policy refuses every source, because no signer is set (SG-09), and writes nothing.

**Not verified:** a real host and a real signature.

## Commands for an incident (P5-09, ADR-237)

- `admin session revoke-all` and `admin api-token list`, `revoke` and `revoke-all` on the controller host.
- Audit events of an enrollment, a new sign-in and a join request name the pre-auth key. Without that, the runbook step "remove the nodes that joined with it" was impossible.
- New [runbooks](../../docs/DEVOPS/03-RUNBOOKS.md) for a leaked pre-auth key, a compromised node and a compromised relay.

## Start together with Windows (P4-06, W-01)

The owner allowed a restart of the test machine (Windows 11 Pro, build 26200, amd64). The service was installed from programs of `64d9821`, and the node was enrolled and reachable by ping from a Linux node through a relay. Then Windows restarted, and nobody signed in until the ping was back.

| Moment | Time |
|---|---|
| Last ping lost after the restart command | 7 s |
| Service process started, in session 0 | 15.2 s after the start of Windows |
| Packet gate open | 19 s after the start of Windows |
| Ping from the Linux node back | 44 s after the restart command |

One restart was measured. The removal steps left no service, folder, adapter or DNS rule. The Wintun driver stays, as documented.

## Tests

| Test | What it shows |
|---|---|
| `TestAB01_LeakedPreAuthKeyRunbookExercise` | The key stops working, and the audit log leads to all three nodes that used it |
| `TestAB13_CompromisedNodeRunbookExercise` | The steps of the runbook for a compromised node |
| `TestAB08_AB09_CompromisedRelayRunbookExercise` | The steps of the runbook for a compromised relay |
| `TestAB23_LeakedReleaseIdentityRunbookExercise` | The response to a leaked release identity, with synthetic identities |
| `TestAB20_LiveWALSHM_ProtectedWhileOpen` | Another user cannot read the database files during an open transaction (Linux, as root) |
| `TestAB21_KeyRotation_PrivateKeysNeverLeaveNode` | No private key in the traffic, database or log of a key rotation |

The drills run in process. No person followed them on real hosts.

## Fuzz campaign (P5-05)

All 198 fuzz targets ran for 60 s each on the lab VM (`scripts/fuzz.sh`, 4 targets at a time, 2 workers each): about 800 million executions on the code of round 118. The time is a test setting, not proof that the parsers have no fault.

| Result | Targets | Cause |
|---|---:|---|
| Pass | 175 | |
| Fail, fault of the runner | 20 | `scripts/fuzz.sh` also ran the unit tests, outside the folder of their package |
| Fail, outdated property in the test | 2 | The tests expected an older protocol minor version, and prefixes that were not masked. The product was right |
| Fail, fault of the product | 1 | `diag.Redact` replaced a quoted value but left text joined to its closing quote: `password="abc"def` kept `def` |

All four causes are corrected in `9c63458`. The redaction has a regression test (`TestAB21RedactTextJoinedToQuotedValue`) and the failing input as a seed. The 23 targets and one more of the same package ran again for 60 s each on the corrected code: 24 of 24 passed, about 79 million executions. The 175 targets that passed did not run again.

## Acceptance map (P5-10)

[The map](../../docs/TESTING/04-ACCEPTANCE-EVIDENCE.md) lists the evidence for AC-01 to AC-30: 6 met in the tested scope, 20 in part, 2 not met (AC-28 and AC-30), and 2 not in 1.0 by decision. It is not a release decision.

## Who did the work

Four units were drafted by `agy` agents, then reviewed, corrected and run here.

## Gates

All results are for `9c63458`. Later commits of this round change documents and pages of the site only.

| Check | Where | Result |
|---|---|---|
| `make check` | Lab VM | Pass |
| `go test -race ./...` | Lab VM | Pass |
| Agent and abuse tests as root | Lab VM | Pass |
| Overlay lab (`test/lab/overlay/run.sh`) | Lab VM | Pass at the first run |
| Lint for Linux and Windows, gosec, govulncheck, gitleaks, protocol check, builds | Windows laptop | Pass |
| Playwright, with the final pages: Chromium 38, Firefox 14, WebKit 14 tests | Windows laptop | Pass |
