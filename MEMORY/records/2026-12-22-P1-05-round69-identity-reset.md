# P1-05: Round 69, identity reset

**Status:** Passed on the lab VM and on Windows. Phase 1 exit is not established; the owner decides it.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-22 |
| Task | P1-05, with P1-10 and P1-13 |
| Author / reviewer | Claude Code and external agents (agy) / not reviewed by the product owner |
| Outcome | An enrolled agent can drop its identity and enroll again (ADR-162, PG-48) |
| Commits | `7fb6be1`, `df3d315` and the commit with this record |

## What changed

`zedhubd --reset-identity [--config path]` removes the enrollment, the protected record and all three keys of a stopped agent. The next start creates new keys and `zedhub up` enrolls a new node. The owner asked for a reset command in Phase 1. The form, a daemon mode instead of a `zedhub up` option, was chosen by the coordinator and is explained in ADR-162.

## Tests

- `internal/agent/identityreset`: removal and new keys (AB-01), an injected failure at every step followed by a repeat (AB-10), and refusal of links, directories and foreign files before any change (AB-20).
- `internal/agent/bootstrap`, `cmd/zedhubd`, `test/abuse`: startup refusal while a reset is incomplete, refusal while the agent runs, exit codes and fixed output (AB-10, AB-20, AB-21). The unprivileged process test stops at the root-only configuration file; it does not reach the later root checks.
- Overlay lab `reset-identity.sh`: refusal while the daemon runs, removal on the controller, `SIGKILL`, refused start with the marker, reset, enrollment with a new node ID and new addresses, and a ping with 2 of 2 replies.

The marker in the lab scenario is created by the script. A real crash in the middle of a reset was not tested; the interruption tests inject errors in process.

## Verification

Go 1.27.5, on `df3d315`. The commit with this record changes documents only.

- Lab VM: `make check`, `go test -race -count=1 ./...` (56 packages) and root `go test` of `test/abuse` and `internal/agent` passed.
- Overlay run `202612220755303319518`: `overlay_identity_reset`, controller serve, S1 to S6, S8, the abandonment lifecycle, the live `abandoning` status and the P1-15 scenario passed. S7 stays pending (ADR-115).
- Windows: `go test ./...` passed (53 packages with tests), golangci-lint for Windows and Linux reported no issue, gitleaks found no leak.

## Known limits, not fixed

- After a daemon was killed, an unenrolled start leaves the old filter table as it is until the next `up`. The userspace tunnel interface is gone by then (ADR-118).
- If `interfaceName` is changed between the crash and that `up`, the node enrolls first and `up` then refuses the old table. The administrator must remove the table by hand.
- With an incomplete reset, the systemd unit retries the start like any other startup failure. Stop the unit before repeating the reset, or the command can find the state directory locked.
