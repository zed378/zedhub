# Rounds 36 to 40: hardening, audits and lab status

**Date:** 2026-12-07. **Branch:** `wip/round-30`, merged to `main` after the round 40 gate.

## What changed
- Controller: serve limits and bounded certificate loading (ADR-121), history epoch exhaustion refusal (ADR-114), event logger wired through `admin serve`, ready line no longer prints the address.
- Agent: runtime exit observer and `runtime_exit` event, `cause_*` diagnostics, `control_attempt` sanitized event replacing the legacy stderr line, `up` exit codes for disabled/expired/removed, equal netmap re-apply keeps live WireGuard peers and filter state (U233), non-Linux key-storage stubs.
- Tests and audits: log hygiene, goroutine leaks, context propagation, read bounds, fuzz seeds, abuse-case tests, DoD tests, coverage map, Phase 1 exit checklist (a working document, not an acceptance claim). First metrics registry slice (ADR-124), no listener.
- Lab scripts: barrier-aware waits, one-shot faults, S5/S8 consistent with S4/S6, runnable P1-14 tunnel script (not executed).
- ADR-120 to ADR-138 record the owner's answers to PG-35 and the other open questions.

## Evidence (lab VM, tree of the round 40 commit)
Gate: check, race tests (2125 pass, 47 skip, 0 fail), build, abuse as root, `test-lab` 42 assertions, nft smoke/packets/matrix, wg packets, root agent tests all pass; state hash unchanged, no `zhlab-` leftovers.

## Not done or not passing
- Overlay lab: S1 to S4 pass. S6 does not pass: after U233 the reconnect phase loses one probe (was about nine); the zero-loss assertion fails. Likely the ADR-055 gate closing during apply. Owner gap: a loss budget, or whether an equal re-apply may skip closing the gate (analysis in `MEMORY/specs/P1-13-s6-gate-window-analysis.md`). S5 and S8 were not run on the VM. S7 is in process only (ADR-115).
- P1-14 real Cloudflare Tunnel run not executed. ADR-084 origin mTLS and SG-17 stay open.
- Backup (P1-01b) blocked on SG-05 / PG-22: encrypted artifact format and size/time budgets.
- ADR-019 stays Proposed.

## Addendum: full overlay lab runs after the round 40 gate (VM)
- Six full runs. S5 and S8 passed in every run that reached them (4 of 4 after the fix below). One S5 failure was a script timing issue, not a product defect: ADR-040 keeps consumed attempts counted for up to 60 s (4 per machine, `initial value`), so reconnect loops while a node is disabled make the controller refuse that node for up to a minute after re-enable (`challenge_rejected reason=resource_exhausted`). `s5.sh` now retries `up` for up to about 80 s. Owner note: the effect on real re-enable latency is a consequence of the ADR-040 initial values.
- S6 passed in 4 of 6 runs and lost one probe in 2 of 6 (zero-loss assertion fails). Still not stable; still waits on the owner decision about the apply gate window.
- S7 pending (ADR-115).

## Addendum: first P1-14 tunnel runs (ADR-119, no origin mTLS, SG-17 open)
- The runner needed two fixes (`/etc/netns` parent missing, indirect expansion under `set -u`) and slirp4netns on the lab VM (installed with the owner's approval). Run on the VM against the owner's existing connector, origin on `127.0.0.1:9999` with the lab certificates.
- 60 s window: enrollment of two synthetic nodes through the real edge, stream observed, grant create and revoke, root network unchanged: `p1-14: PASS`.
- 5 min window: `p1-14: FAIL` in three runs. The observed netmap stream ended after about 150 s (152 s and 150.6 s measured) and the probe reported failure. The controller logged no stream error and has no 150 s timer in code. Not yet attributed: edge or connector idle limit, or a controller/gRPC keepalive effect. A control run against the origin without the tunnel has not been done. PASS of the 60 s run does not establish long-lived stream continuity. ADR-084 and SG-17 stay open.
- The hostname was supplied through stdin only; no evidence or state directory contained it, and temporary state was removed.
- Control run without the tunnel (`test/lab/tunnel/run-p1-14-direct.sh`, private `zhlab-` namespace, loopback only, same origin binary and certificates, same observer): the netmap stream stayed up for the full 5 minute window (316 s elapsed, `PASS`). So the roughly 150 s end seen through the tunnel is not caused by the controller or the agent client. It comes from something in the tunnel path (Cloudflare edge, the connector, or its origin settings); the exact component is not identified. Transport evidence only; it does not close ADR-084 or SG-17.
- Idle-limit experiments through the tunnel (VM, same runner with timing added; Keep-Alive Timeout 600 and TCP Keep-Alive Interval 30 set on the route made no difference): 120 s window PASS; 180 s window ended at 151 s; 5 min window ended at about 150 s in five runs. The only traffic on the stream was the netmap updates from the grant create/revoke at 20 s and 25 s. A 5 min window with a grant create/revoke (a netmap update) about every 42 s PASSED (stream alive 5 min; the per-update receipt was not observed at that time, see the delivery run below). Conclusion: through the tunnel an idle netmap stream is cut roughly 120 to 125 s after the last data (about 150 s after start in these runs); stream traffic at least every ~40 s keeps it alive. The component (Cloudflare edge or connector) is not identified. The controller has no such timer (direct-origin control run passed 5 min). This is transport evidence only (no origin mTLS, ADR-084 and SG-17 open).
- Owner decision needed: an application-level keepalive on the netmap stream (a small periodic message from the controller) or documenting that an idle stream through a Cloudflare tunnel reconnects every ~2 minutes. This is a protocol change (docs/PROTOCOL, ADR needed) and was not made.

## Addendum: netmap keepalive (P1-16, ADR-139), round 41
- Implemented: `Keepalive` controller payload (opt-in through `SubscribeNetmapRequest.accepts_keepalive`, no protocol version bump), controller sender after 30 s send-idle time, agent receiver with a 6 per 60 s cap, validators, fuzz seeds, abuse and compatibility tests, runner `P114_IDLE=1`. Intervals are `initial value`.
- Evidence (lab VM, commit of this change): check, build, abuse as root, lab, nft, wg and root agent gates pass. The race test run had 20 failures in `internal/agent/filter` and `test/abuse` (nft calls killed by a deadline while the shared VM load peaked near 15); both packages passed on rerun with normal load (`-race -count=1`). Overlay lab: S1 to S6 and S8 passed in one run (S7 pending, ADR-115).
- Tunnel: `P114_IDLE=1 P114_DURATION=5m` PASS through the real tunnel (the same idle window failed at about 150 s in five runs before the keepalive). Transport evidence only; ADR-084 and SG-17 stay open. Not yet verified: keepalive effect on update delivery (`update_delivery=not_verified`).

## Addendum: update delivery through the tunnel (P1-14)
- `zhlab-streamprobe --signal-file` writes one fixed word per accepted netmap (`snapshot`, then `update`, bounded to 64 lines); the runner with `P114_VERIFY=1` waits for those signals with bounded waits instead of fixed delays. Run through the real tunnel (2 min window): snapshot received, a grant create produced an update, the revoke produced a second update, `update_delivery=verified`, `result=PASS`, root network unchanged. Keepalives are not counted as updates. Transport evidence only: the stream carried real netmap updates over the Cloudflare path; ADR-084 and SG-17 remain open. One earlier failed attempt was my own helper-function placement in the runner, fixed.

## Addendum: S6 stability on the keepalive build (VM, no other load)
- Six full overlay runs on the commit with ADR-139: S6 passed in 5 of 6 and lost one probe in 1 of 6 (`reconnecting ping lost 1 probes`, the zero-loss assertion). S5 and S8 passed in every run that reached them. Across all builds since round 39 the single-probe loss has appeared in about one run in three to one in six. It is intermittent, consistent with the ADR-055 gate closing during apply (not proven in these runs). S6 is not stable and the zero-loss assertion stays an owner decision (loss budget or the gate window; analysis in `MEMORY/specs/P1-13-s6-gate-window-analysis.md`).

## Addendum: S6 budget (ADR-140, option A)
- Owner chose option A and a budget of at most one lost probe, never two in a row, in the `reconnecting` phase (zero loss in the other phases). `s6.sh` asserts it (`reconnecting_max_consecutive_lost` is recorded in `s6-ping-summary.txt`); P1-13 section 05 wording updated; ADR-140 added.
- Five full overlay runs with the new assertion: all passed. Reconnect-phase loss was 0 probes in two runs and 1 probe (never consecutive) in three runs, so the budget is used regularly, consistent with the measured gate window. The budget is an `initial value` and does not guarantee zero packet loss.

## Addendum: ADR-140 option C (shorter gate window)
- `OpenGate` skips its pre-open readback right after a successful empty-gate `VerifyStaticSets` with no write in between. Measured saving about 6 ms per apply (`OpenGate` call 14.9 to 9.1 ms), estimated closed interval of an equal re-apply about 25 to 19 ms. Not zero and not a behavior change for any other path. Gate on the VM: all parts passed except two timing failures during a load spike (`TestAB10_ManagerRejectsAlteredOwnedTable` subtest `close`, `TestAB05_ControlTransport_StreamAndQueueLimits`), both passing on rerun with normal load.

## Addendum: S6 series on the option C build (after a VM hard reboot)
- A first series was lost when the shared VM ran out of memory and was rebooted (the cause was not established; the S6 numbers of that series are unrecoverable). Repeated on the rebooted VM with a load guard (a run starts only below load 3; load stayed between 1.1 and 1.8): five full overlay runs, all passed. Reconnect-phase loss was 0 in all five (6 to 14 probes per run), so the ADR-140 budget was not used. The earlier series on the previous build used the one-probe budget in 3 of 5 runs. Five runs cannot show that the roughly 6 ms saved by option C caused the difference; the VM was also much quieter. The ADR-140 budget stays.

## Addendum: idle tunnel run repeated on the final tree (P1-14)
- After the VM reboot, `P114_IDLE=1 P114_DURATION=5m` through the real tunnel on the then-current `main` (keepalive build): `p1-14: PASS`, `idle_window=true`, `stream=observed`, root network unchanged, no leftover namespace. Second PASS of this scenario (the same window failed at about 150 s in five runs before ADR-139). Transport evidence only; ADR-084 and SG-17 stay open.

## Addendum: update delivery verified again on the final tree (P1-14)
- `P114_VERIFY=1 P114_DURATION=2m` through the real tunnel on `main` after the VM reboot: snapshot received, the grant create and the revoke each produced a netmap update, `update_delivery=verified`, `result=PASS`, root network unchanged, no hostname in the evidence, no leftover namespace. Second PASS. VM load was about 5.9 at the start (other tenants). Transport evidence only; ADR-084 and SG-17 stay open.

## Addendum: fuzz run on the lab VM (57 targets)

Each target ran for 20 s (`-parallel=2`, sequential, low-load guard). 56 passed. `FuzzNetlinkDump` failed: the harness allowed 4097 reads, but the code is bounded by the 256 KiB byte cap and the message cap (`netlinkMaxMessages` = 16384), so a 20-byte input legitimately takes more reads. The code was not changed; the harness bound now follows `netlinkMaxMessages` (AB-04) and the crasher is kept as a seed. The target then passed another 20 s run. This is a short smoke run, not a coverage claim.

## Addendum: 90 s fuzz run on the lab VM (57 targets)

Same loop as the 20 s run, `-fuzztime=90s`, sequential, load guard below 4, after the `FuzzNetlinkDump` harness fix. All 57 targets passed with no new crashers (rc=0 for every line). This is a longer smoke run, not a coverage claim or a statement about untested inputs.

## Addendum: rounds 42 and 43 (audit rounds) and their Linux gate

Round 42 (defect hunt) and round 43 (abuse coverage plus carry-over from independent agy review) added tests and small fixes across the controller and agent packages (hub revocation high-water, snapshot-first stream start, keepalive idle start, expired-lease duplicates, `closedVerified` invalidation, pinned-endpoint peer config, enrollment expiry overflow, redaction order). Gate on the shared Linux VM at commit e11cdac: `go build ./...` rc=0; `go test -race -count=1 ./...` rc=0; root-run `./test/abuse ./internal/agent/...` rc=0. Overlay lab (S1–S6, S8 passed, S7 explicitly pending per ADR-115): S6 reconnecting phase lost 0 of 12 probes. Not run in this gate: `make check` on the VM (local Windows lint, vet, gitleaks were clean), tunnel runs. A single quiet-VM run is not a stability claim.
