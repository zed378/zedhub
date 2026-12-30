# Round 116: stalled clients and a scan for secrets with live traffic

Date: 2026-12-31. Closes PG-49 (b) and the last test gap of PG-57 (e) that needs no special host. Verification status: the lab script passed on the lab VM; the test passed on Windows and on the lab VM, also with the race detector.

## Many stalled clients (PG-49 (b))

`TestAB05_ControlTransport_ManyStalledSubscribers` connects 200 authenticated clients over TLS that stop reading, and one healthy client in the same network. The write deadline is that of the product, 5 s.

| Measurement on the lab VM, 5 runs | Result |
|---|---|
| Memory for each stalled client | 103 to 112 KB, controller and test client together. The ceiling from the queue bounds is 1.5 MiB |
| Longest time from commit to the healthy client | 57 ms, limit 5 s |
| Every stalled stream ended | 0.6 s after the first change at most, by queue overflow |
| All clients saw the reset | 2.6 s at most |
| After the end | 7 goroutines and about the starting heap |

All 13 changes reached the healthy client, and a rename by an administrator was stored meanwhile.

Limits: with the race detector the test uses 50 clients, because the detector makes the setup many times slower. The stalled clients read a shared copy of the network state, so the numbers say nothing about the speed of 200 database reads. The first version needed 19 s in total and failed in every run with the race detector on the VM; the corrected one passed 16 of 16 runs.

## Scan for secrets (PG-57 (e), AB-21)

`test/lab/redaction.sh` runs two agents, a controller and a relay. It refuses an unissued key, joins both agents, sends traffic over the relay and directly, replaces the keys of one agent and restarts the relay. Then it searches 49 files (logs, `status`, `netcheck` and metrics of all four programs) for every private key, relay key, pepper and pre-auth key of the run, old and new, in seven encodings: 194 patterns, no hit. It also refuses addresses and identifiers in logs and metrics. A copy of a log with seven planted values proves that the search finds them. One run, all steps passed.

No test found a fault in the product. Both were drafted by opencode agents and reviewed, corrected and run here.

## Gate

The first gate failed in lint, on two unchecked results in the new test. After the correction (`f3db50c`) lint, race and root tests passed, and the overlay lab failed in S6: two lost probes at agent B, one allowed. The cause is older than this round (PG-66). The lab passed before the correction and three times after the failure.

## Not verified

- Stalled clients on real networks, and more than 200 of them.
- The rows that stay `partly covered` in the [evidence map](2026-12-28-phase-3-exit-evidence.md): the live offline cutoff (PG-57 (a)) and a real `systemd-resolved` host (PG-57 (b)).
