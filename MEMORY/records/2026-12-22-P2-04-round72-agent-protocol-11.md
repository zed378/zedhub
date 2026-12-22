# Round 72: agents use protocol 1.1

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Task | P2-04 |
| Commit | `53b783f` |
| Decisions | ADR-171 accepted by the product owner, PG-51 closed |

No Phase 2 capability exists yet: no relay forwards traffic, and nothing in the agent uses the relay map or requests a token.

## What changed

- **Agent.** It offers protocol 1.0 to 1.1 and keeps the relay map of a 1.1 netmap in memory until the lease ends. A function to request relay tokens exists; no production code calls it.
- **Authorization digest (ADR-171).** It leaves out the relay map, so a policy has one digest on both versions. The v2 domain of this digest is removed. The envelope digest is unchanged.
- **Relay map check.** Within one history epoch, the agent refuses a lower relay-map revision, or the same revision with other content. A 1.0 snapshot in between or an expired lease does not reset the check. A restart does. The controller refuses to send such a change.
- **Token request limit.** The agent counts its 10 requests in 65 s (`initial value`), the controller in 60 s. Uneven network delay therefore cannot push an honest agent over the limit.

## Found while merging

- The lab fault injector and several test controllers always sent 1.0 netmaps. A 1.1 agent refuses those, so the tests would have failed, or passed for the wrong reason. They now answer in the negotiated version.
- The first form of the agent check compared only with the installed view. A 1.0 snapshot in between would have allowed an older relay map.

## Tests added

- 1.0 to 1.1 and back under one policy revision, in the receiver and across restarts with the durable record (`TestAB10_ProtocolChangeAcrossRestartKeepsPersistedPolicy`).
- Relay map with the same revision and other content, in a snapshot and in a delta; address order alone is no change.
- The envelope digest changes with every relay-map field, the authorization digest with none.
- The first-snapshot abuse test (AB-10) covers 1.0 and 1.1.

## Verification

Go 1.27.5, on `53b783f`. The commit with this record changes documents only.

- Lab VM: `make check` passed. `go test -race -count=1 ./...` passed. Root `go test` of `test/abuse` and `internal/agent` passed.
- Overlay lab run `202612221028404181407` passed every scenario it runs, S6 included. S7 stays in process (ADR-115). The lab configures no relay, so it shows that 1.1 agents keep the Phase 1 behavior, not relay-map delivery.
- Windows: all packages passed. golangci-lint, staticcheck and `go vet` for Windows and Linux reported nothing. gitleaks found no leak.

## Open items

- Connecting STUN to the agent (P2-01), with the relay map as the source of servers.
- The feed items of the [round 71 record](2026-12-22-P2-04-round71-controller-wiring.md): 16 slots, `--force-no-signing` overlap, and a relay that stops reading.
