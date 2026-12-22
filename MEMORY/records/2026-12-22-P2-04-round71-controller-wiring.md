# P2-04: Round 71, token issuance and the relay state feed in the controller

**Status:** Gates passed on the lab VM and on Windows, after one failed overlay lab run (see Verification). P2-04 stays WIP.

## Record metadata

| Field | Value |
|---|---|
| Record date | 2026-12-22 |
| Task | P2-04 (WIP) |
| Author / reviewer | Claude Code and external agents (agy) / not reviewed by the product owner |
| Outcome | The controller speaks protocol 1.0 and 1.1, issues relay tokens on 1.1 streams, and serves the relay state feed. The relay process fetches that feed. Agents still offer 1.0 only, so no agent receives a relay map or a token, and no relay forwards traffic. |
| Commits | `d146859` to `ce05e8f` and the commit with this record |

## What was built

- **Streams.** The controller selects the highest version both sides know. A 1.0 stream keeps the Phase 1 messages and digests. A 1.1 stream carries the relay map and accepts token requests: one open request, 10 per 60 s (`initial value`).
- **Token issuance.** Each request reads the current relay, node, key-expiry and signing-key state. A refused peer gets an empty result without a reason.
- **State feed.** A registered relay proves its identity key and receives the public signing keys, compromised key IDs and revocations. Its limits are separate from those of the agents.
- **Relay process.** It fetches the state every 30 s (`initial value`) and logs each change between working and failing.
- **Signing keys.** `zedhub-controller admin relay-key status|generate|rotate|retire`. `serve --relay-key-dir` turns issuance on. With it, the controller refuses to start when the active or a pending key file is missing or unsafe. Without it, no tokens are issued.
- **Maintenance.** The controller also deletes expired relay revocations.

## Review findings fixed

- The writer of a 1.1 stream and the keepalive timer shared one wake-up signal. The timer could take it, and a netmap change would have waited for the next activity.
- `zedhub-relay --print-identity` needed a relay ID, which exists only after the printed key is registered. The identity directory can now be configured alone.
- The relay did not report failed fetches, although a relay without fresh state refuses everyone.
- Retiring a pending signing key left the time limit that its rotation had set on the active key. Issuance would have stopped when that limit passed.
- After a failed database commit, the new key file was always deleted. If the commit had in fact succeeded, the controller could not have started again. The file is now deleted only when a read confirms that no row names it.
- Some older tests expected version 1.1 to be refused. They now follow ADR-167.

## Verification

Go 1.27.5, on `ce05e8f`. The commit with this record changes documents only.

- Lab VM: `make check` passed. `go test -race -count=1 ./...` passed (69 packages). Root `go test` of `test/abuse` and `internal/agent` passed.
- Overlay lab: 5 of 6 runs passed. The first, `202612220957373977960`, failed S6: two pings that did not follow each other were lost while the agents reconnected, and ADR-140 allows one. The runs after it passed: `202612220958503990542`, `202612221001234011015`, `202612221003174028258`, `202612221005414047446` and `202612221007324064028`. Three of them lost one ping each.
- Windows: `go test ./...` passed. golangci-lint, staticcheck and `go vet` for Windows and Linux reported nothing. gitleaks found no leak.
- `internal/controller/serve` runs a real controller listener and a real relay feed client against each other: the registered key gets the state, another key is refused.

The STUN NAT scenario was not repeated, because no STUN code path changed.

### The failed S6 run

Each lost ping falls close to the moment when one of the two agents applied its netmap again (59 ms and 72 ms, similar to earlier runs). The agents reconnected about 1.6 s apart, so there were two separate chances to lose a ping. The agent code did not change in this round. This fits the known gate window of ADR-140 and is not proof of it. The number of five repeats, and the rule that one more S6 failure would count as a regression, were set before the repeats ran.

## Open items

- S6 can fail by chance when both agents reconnect at different times, because each can cost one ping. The budget of ADR-140 is unchanged. If this happens again, the owner has to decide between a budget per agent and a shorter gate window.
- **Agent part, not merged.** PG-51 and ADR-171 (proposed) come first: with the digest rule of the specification, an agent that changes between 1.0 and 1.1 can lose its tunnel.
- The agent and the controller count the 10 requests per 60 s in windows of the same length. Network delay can make an honest agent exceed the controller's count, so the agent needs a margin.
- The feed allows 16 exchanges at once (`initial value`). A few sources can hold all of them for up to 10 s each. Relays then retry, and refuse new admissions once their state is 5 minutes old.
- After `relay-key retire --force-no-signing`, an older key that is still inside its 10-minute overlap signs again until that overlap ends.
- No test covers a relay that stops reading in the middle of a feed response over a real connection.
- Connecting STUN to the agent (P2-01).
