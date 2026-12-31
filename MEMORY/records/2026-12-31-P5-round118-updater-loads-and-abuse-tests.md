# Round 118: updater, first load run and tests between networks

Date: 2026-12-31. Tasks: P5-03, P5-05, P5-06, P5-07, P5-08. Decision: ADR-236, made by delegation. Verification status: see [Gates](#gates).

## Updater (P5-08, ADR-234)

`zedhubd --update SOURCE` takes a local folder or an `https` address. It checks in this order: root, signer, lock, package ownership, folder rights, signature, version, and each file while it is written. Then it exchanges `zedhubd` and `zedhub`, restarts the service and waits up to 60 s for the new version on the local socket. Without that answer the old files return and the service restarts again. A journal lets the next run repair a crash at any point.

`zedhub status` has a new field with the version that runs, because the updater needs it.

The review of the first draft found six faults, all corrected before the commit:

1. Stopping the command while it waited left the new version running with the old files.
2. After a crash the files came back, but the service was not restarted.
3. Every file of the release for this target was installed, also the controller.
4. The lock was in `/run/zedhub`, which systemd removes when the agent stops.
5. The `umask` of the operator decided who can run the new programs, and nobody checked who can change the folder.
6. A failed way back was hidden behind a milder message.

**Not verified:** no run on a real host, with a real service or a real signer. The signer is not set (SG-09), so the program refuses every source today, before it writes anything.

## First run of the load lab (P5-06)

`test/lab/memory.sh` on the lab VM (8 CPUs, 23 GiB), programs of `31d0822`, one complete run after the corrections:

| Measurement | Result | Target |
|---|---|---|
| Agent without peers, resident | 43 MB | 128 MiB with 49 peers (ADR-236) |
| Agent with one peer and traffic | 55 MB | as above |
| Agent with 49 visible peers | 64 MB | as above |
| Controller, highest value during the reconnect of 250 nodes | 71 MB | 256 MiB (ADR-126) |
| 50 %, 95 % and 100 % of 250 nodes back after a restart | 0.4 s, 0.9 s, 1.7 s | None |
| Relay, 50 MB in 1200-byte packets, both directions | 7.5 s of CPU, 21 MB, no loss | None |

The 250 nodes are test clients in one process, not real agents, and the network has no delay. 273 connection attempts were refused by the rate limits and repeated, which is intended.

Two faults were in the script. One command did not name the database. And a flood ping lost 16 % of its packets: the packet filter of the agent remembers at most 2048 echo requests for 5 s and drops the others (ADR-055). That limit is intended, so the load now stays below it, and the step fails above 1 % loss.

## Tests

| Test | What it shows |
|---|---|
| `TestAB15_CrossTenantIDOR_User`, `..._APIToken` | For every management route, an ID of another network gets the same answer as an ID that does not exist, and the database stays the same. A new route without a case fails. Checked by removing the network from three queries: both tests failed |
| `TestAB13_AB15_AB22_RestoredControllerOneProcess` | A relay and agents that know newer state accept a restored controller. Old tokens, sessions and keys do not work, and nodes stay disabled until an administrator enables them. Checked by removing the revision advance: it failed |
| `TestAB22_StolenDatabaseRunbookExercise` | After the steps of the runbook, nothing from a stolen copy opens the original |
| `TestRunbookCommandsExist` | Every command and option in the [runbooks](../../docs/DEVOPS/03-RUNBOOKS.md) exists in the code |
| Six new fuzz targets | DNS files on Linux and macOS, signature bundle and relay identity, 20 s each, no finding in the product |

Two reads of kernel files now have a limit.

The runbook names four commands that do not exist, for example one that ends all sessions at once.

## Who did the work

Five units were drafted by `agy` agents, then reviewed, corrected and run here.

## Gates

The first gate ran on `87aa2b6`. Its `make check` failed with lint findings (two unused names and one gosec finding), corrected in `1776ed9`. All results below are for `1776ed9`; later commits of this round change documents only.

| Check | Where | Result |
|---|---|---|
| `make check` | Lab VM | Pass |
| `go test -race ./...` | Lab VM | Pass |
| Agent and abuse tests as root | Lab VM | Pass |
| Overlay lab (`test/lab/overlay/run.sh`) | Lab VM | First run failed, repeat passed |
| Lint for Linux and Windows, gosec, govulncheck, gitleaks, protocol check, builds | Windows laptop | Pass |
| Playwright: Chromium 38, Firefox 14, WebKit 14 tests | Windows laptop | Pass |

The first lab run failed in its last check: the network of the host had changed during the run. The saved lists show one Docker interface that existed only at the start. It belonged to a container build that ran at the same time. The repeat ran without one.
