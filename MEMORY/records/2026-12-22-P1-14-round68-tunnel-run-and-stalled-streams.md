# P1-14: Round 68, tunnel run and stalled streams

**Status:** Passed on the lab VM and on Windows. Phase 1 exit is not established; the owner decides it.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-22 |
| Task | P1-14, with P1-01, P1-06, P1-10, P1-12, P1-13 and P1-16 |
| Author / reviewer | Claude Code and external agents (agy) / not reviewed by the product owner |
| Outcome | Real tunnel test passed in both modes, a controller resource leak and several smaller defects fixed, abuse and parser limit tests widened |
| Commits | `d3684e4` to `13237b6` and the commit with this record |

## Tunnel run (ADR-119, ADR-156)

The coordinator ran `test/lab/tunnel/run-p1-14.sh` on the lab VM on `be62601`, through the owner's existing Cloudflare Tunnel. The hostname was passed on standard input and is not recorded here.

| Mode | Time (UTC+7) | Result |
|---|---|---|
| `P114_VERIFY=1 P114_DURATION=5m` | 13:01:39 to 13:06:45 | PASS: agents enrolled, snapshot received, grant created and revoked, `update_delivery=verified`, stream observed |
| `P114_IDLE=1 P114_DURATION=5m` | 13:06:45 to 13:11:50 | PASS: `idle_window=true`, stream observed. This mode does not verify update delivery. |

`root_network_unchanged=true` in both, and no lab namespace remained. Both modes had also passed on `d3684e4` and `7e9333b` earlier that day. The run shows stream behavior only. It says nothing about origin authentication or `CF-Connecting-IP` (ADR-147, Phase 5).

Earlier runs that day failed after enrollment. The stream probe compared the configured address with the stored one as text, so an address without `:443` never matched. It now uses the agent's rule (ADR-113).

## Controller resource leak (AB-05)

A new test found that a client which stopped reading, but kept its connection open, held both stream goroutines after the 5 s join had expired and the stream slot was free again. An enrolled node could repeat this. ADR-148 assumes that gRPC cancels the RPC context when `Connect` returns; gRPC first writes the remaining data and the status, and that write was blocked.

- After `Connect` returns, the rest of the response now gets the shorter of the write deadline and 2 s (initial value). Then the stream is reset. Other streams of the connection are not affected.
- When the peer does not read the socket at all, a reset cannot be sent either. The connection now closes after the write deadline. `crypto/tls` can add up to 5 s to send `close_notify`, so this case can still count a `StreamJoinTimeout`. Without the setting, the test connection was still open after 12 s.

PG-47 asks the owner to confirm the value and the amendment to ADR-148.

## Other defects fixed

- **Agent dial errors.** A TLS policy refusal, a proxy refusal or a stop request could be reported as a different cause. The first typed cause is now kept.
- **Client CA bundle.** The controller ignored a damaged block after a valid one. It now refuses the file.
- **TLS key material.** Reading a TLS file could leave copies of the key in abandoned buffers. It now uses one buffer, which is erased.
- **CLI output.** `zedhub` refuses null list elements, replaces invisible Unicode format characters (open in round 67), and accepts whitespace before a response, as JSON allows.
- **Maintenance.** A pass that waits for a locked database now ends when the netmap publisher fails (open in round 67).
- **Lab scripts.** A signal during setup no longer loses track of created objects, each tunnel run has its own interface name, and the hostname is removed from child environments.

## Tests

- Limits of 14 packages are tested at the limit and one past it (`TestAB04_Limit*`). They found no defect.
- Several abuse tests covered less than their names said and were widened. The [coverage map](P1-ab-coverage.md) lists the current scope.
- New: `TestAB05_ControlTransport_StalledSend`, `TestAB05_ControlTransport_StalledSocketIsClosed`, four wire-level `TestAB26_ControlKeepalive_*` tests, and redaction tests for the HTTP panic log and the local socket.
- `StalledSend` first failed in a full Windows run, and in 8 of 36 runs under load: grpc-go had enlarged the client's window until nothing stalled. With a fixed window it passed 72 of 72. This was a test defect; the controller did not change.
- The Linux race run on `bc29846` failed once in `TestAB05_ManagedDownDeadlineRetainsWorkerOwnership`, which this round had not touched. Its 1 ms deadline can pass before `Down` is called. `Down` then does nothing and the next `Up` joins the running session, as designed; no second session starts. Letting the deadline pass first reproduces the failure every time. The test, now `TestAB05_ManagedDownAbandonedRetainsWorkerOwnership`, no longer depends on time and passed 2000 times.

## Verification

Go 1.27.5. `13237b6` differs from `be62601` in three test files only, and the commit with this record changes documents only.

- Lab VM on `13237b6`: `make check` passed, including buf breaking against the tested tree's own `proto/`; no file in `proto/` changed in this round. `go test -race -count=1 ./...` passed (55 packages). Root `go test` of `test/abuse` and `internal/agent` passed. The same three passed on `be62601`.
- Overlay run `202612220611522806533` on `be62601`: controller serve, S1 to S6, S8, the abandonment lifecycle, the live `abandoning` status and the P1-15 scenario passed. S6 lost one probe, within ADR-140. S7 stays pending (ADR-115).
- Windows on `13237b6`: `go test -count=1 ./...` passed (53 packages with tests), golangci-lint for Windows and Linux reported no issue, gitleaks found no leak.
- The Python suites of the tunnel (46 tests) and overlay (26 tests) scripts passed on the VM.

## Open items

- Owner decision: Phase 1 exit (P1-14). PG-46 and PG-47 are settled in the addendum.
- Many stalled clients at once, and their memory use, are not measured.
- The agent's local socket server does not recover a panic in a handler, so a panic stops the daemon.
- The overlay lab delays every removal of the pending file that `strace` matches, not only the first, and waits for the tracer without a limit.
- Some waits in the controller's `runLifecycle` have no limit of their own.
- `internal/strictjson` accepts 33 levels where its limit says 32, and some parser limits have no named constant.

## Addendum: PG-46 and PG-47 settled

On 2026-12-22 the owner accepted both.

- ADR-157: a failed dial without a TLS cause now reports `dial-failed`, and a stop request `disconnected`. `TestADR157_DialFailureState` failed before the change for a refused connection, a proxy refusal and a stop request, and passes now.
- ADR-158: the 2 s limit is accepted. No code change.

Verified on `ba6897e`: `make check`, `go test -race -count=1 ./...` (55 packages) and the root tests of `test/abuse` and `internal/agent` passed on the lab VM. Overlay run `202612220716263132663` passed the same scenarios as before, with one lost probe in S6 (ADR-140). `go test -count=1 ./...` passed on Windows (53 packages with tests). The tunnel test was not repeated, because only the reported state changed.
