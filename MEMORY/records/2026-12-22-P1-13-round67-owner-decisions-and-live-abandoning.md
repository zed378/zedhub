# P1-13: Round 67, owner decisions and the live abandoning status

**Status:** Passed on the lab VM and on Windows. Phase 1 exit is not established.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-22 |
| Task | P1-13, with P1-01, P1-03, P1-04, P1-08, P1-11, P1-12 and P1-14 |
| Author / reviewer | Claude Code and external agents (agy) / not reviewed by the product owner |
| Outcome | ADR-152 to ADR-155 applied, live `abandoning` status observed, two CLI output defects and two logging defects fixed, tunnel hostname kept out of process arguments |
| Commits | `145f9c0`, `5876bbe`, `a4ec6e4`, `bad0ace`, `9e5d3b0`, `f61a392`, `4668825` and the commit with this record |

## Owner decisions

| Decision | Effect |
|---|---|
| ADR-152 (PG-41) | `BUSY` from the agent exits `8` for every command and output mode. |
| ADR-153 (PG-42) | A failed removed-node maintenance pass is retried after 1 s, doubling to at most 30 s (initial values). It is logged and never stops the controller. |
| ADR-154 (PG-43) | The agent's netmap record without the source snapshot, and combined deltas, are accepted. No code change. |
| ADR-155 (PG-45) | The P1 overlap warning covers local interface prefixes only. No code change. |

## Live `abandoning` status (ADR-143, PG-39)

The state normally ends before a status request arrives, so earlier runs never saw it. The overlay scenario now attaches `strace` to the test daemon and delays only its removal of `enrollment-pending.json` by 2 s (initial value). The binary is unmodified. On `a4ec6e4`, overlay run `202612220317322018351` recorded `overlay_abandon_pending_status=passed`; the trace shows the one delayed call. A missed state, or a removal that was not held, now fails the run instead of being reported as pending. The lab host needs `strace`.

## Defects found and fixed

- **CLI accepted damaged daemon responses.** `zedhub` took repeated keys, invalid UTF-8 and unpaired surrogates in a response, which the agent already refuses in a request. With `{"state":"invalid","state":"connected"}`, `up` reported success. The socket is restricted to root and the operator group, so this needs a faulty or replaced daemon. The agent's check moved to `internal/strictjson`, with a new limit of 32 levels, and both ends use it.
- **`--json` rounded large integers.** Timestamps passed through `float64`. They are now exact.
- **A clean stop could be logged as a failed maintenance pass**, because SQLite reports an interrupted statement as a storage error. A pass that ends after the stop is no longer logged; the next start runs it again. A locked database is now logged as `reason=busy`.
- **The agent logged a refused certificate as `dial_failed`.** gRPC hides the verification error. The agent now keeps the typed error behind the redacted text and logs `tls_error`, as `docs/OBSERVABILITY/00` specifies. The refusal itself always worked.

The new tests failed on the previous code and pass now.

## Tunnel hostname (AB-21)

Process arguments are readable by every local user. The P1-14 runner and `experiment.py` now pass the hostname by environment, standard input or a protected configuration file. Two consequences for the operator run (ADR-147):

- The agent gets its address from `controllerURL` in its configuration, not from `up --controller`. The P1-15 lab scenario covers the flag.
- The documented commands use `sudo --preserve-env=P114_HOSTNAME,...`, because `sudo NAME=value` shows the value. Python 3.13 or later is needed.

The changed certificate step was run on the lab VM against a generic public host. In a temporary `zhlab-` namespace with a local TLS 1.3 server, it accepted a matching trusted certificate and refused a wrong name and an untrusted certificate. The complete tunnel run was not repeated.

## Tests added

- Fuzz targets: `FuzzUpOperationResult`, `FuzzDownOperationResult`, `FuzzCheck` (60 s each on Windows), `FuzzParseTLSKeyPairPEM` and `FuzzParseOriginClientCAPEM` (30 s each on Windows). No failure. The TLS targets found no defect. This covers the two inputs that round 66 listed without a target.
- `TestServe_RequiresPepperAndTLS` waits for the readiness line instead of allowing 2 s for startup, with a 30 s limit for a hang. It passed 20 times in a row.
- `TestServe_RefusesInvalidTLSFiles`, `TestADR152_BusyExitCodeForEveryCommand`, `TestAB04_Check` and more cases in the two ADR-153 tests.

## The `wronghost` flake

Round 66 left open why `TestAB10_ControlTransport_NoTLS12OrPlaintextFallback/wronghost` once reported "connection failed without a TLS rejection". The cause is now shown. The agent refuses the certificate and closes its socket while part of the server's TLS 1.3 flight is still unread, so the operating system sends a reset. If the server reads late, the reset discards the TLS alert before the server sees it. Holding the server's read until the agent has closed reproduces this without sleeps.

The test now requires the exact verification error on the agent side and at most one TLS alert record sent after the server's flight. Only then does it accept a reset in place of the alert. Three added cases force the late read. It passed 20 times on Windows and 30 times on Linux with the race detector.

## Verification

All on `4668825`, Go 1.27.5. The commit with this record changes documents only.

- Lab VM: `make check` passed, including buf breaking against the tested tree's own `proto/`; no file in `proto/` changed since `a97c832`. `go test -race -count=1 ./...` passed (55 packages). Root `go test` of `test/abuse` and `internal/agent` passed.
- Overlay run `202612220348092192361`: controller serve, S1 to S6, S8, the abandonment lifecycle, the live `abandoning` status and the P1-15 scenario passed. S6 lost no probe. S7 stays pending (ADR-115).
- Host: the nftables ruleset without counters, IPv4 routes and links had the same hash before and after, and no network namespace remained.
- Windows: `go test -count=1 ./...` passed (53 packages with tests), golangci-lint for Windows and Linux reported no issue, gitleaks found no leak.
- The Python suites of the tunnel (44 tests) and overlay (26 tests) scripts passed on the VM.

## Open items

- If the netmap publisher fails while a maintenance pass waits for a locked database, the controller notices only when that pass returns, after at most the 5 s busy timeout. This was so before ADR-153.
- Repeated failure and recovery can log two lines every two seconds, because ADR-153 resets the delay after each success.
- Human-readable CLI output removes control characters but not Unicode direction marks. The text comes from the local daemon.
- Outstanding for Phase 1 exit: the operator tunnel run (ADR-147) and owner acceptance. S7 is covered in process only (ADR-115).
