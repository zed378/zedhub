# Round 73: STUN discovery in the agent, Phase 1 follow-ups, relay feed limits

| Field | Value |
|---|---|
| Date | 2026-12-22 |
| Tasks | P2-01, P2-04, P1-13 (PG-49 c to f) |
| Commits | `014ea23`, `9a0e2aa`, `31439a0`, `df17e17` |
| Decisions | None. The P2-02 and P2-05 specification drafts wait for the product owner. |

No Phase 2 capability exists yet: candidates stay in the agent's memory, are not published and are not used for peers. No relay forwards traffic.

## What changed

- **STUN discovery (`014ea23`).** The agent runs discovery beside the control session, on the WireGuard socket. The servers come from the relay map; without a map nothing is sent. Discovery stops with the session, before the device is removed, and cannot end or fail the session.
- **Local socket log (`014ea23`).** Denied access to the local socket (DET-09) now reaches the agent log. It was discarded before.
- **Phase 1 follow-ups (`9a0e2aa`, PG-49 c to f).** A panic in a local socket handler fails that request, not the daemon. The controller waits at most 5 s (`initial value`) for its workers after shutdown. The strict JSON check accepts 32 levels, not 33. Some parser limits have names. The abandonment lab scenario waits at most 10 s for its tracer.
- **Relay feed (`31439a0`).** Two defects from round 71 are fixed. A relay that stopped reading its state freed its feed slot at once, so more than 16 blocked responses were possible. Such a relay could also delay the controller's shutdown to about 12 s. Tests showed both defects before the fix.
- **Specification drafts.** [P2-02](../specs/P2-02-disco-keys-and-probes.md) and [P2-05](../specs/P2-05-relay-forwarding-tcp-tls.md) are written and reviewed once. Nothing of them is implemented.

## Found by the gate

The race run on `31439a0` failed once in `TestHandlerLimitsBeforeDBWork`. The test helper returned the `io.EOF` that gRPC reports when the server ends a call before the client sends; only the receive call returns the status. A delay before the send reproduced the failure every time, and the corrected helper passes with the same delay (`df17e17`). The handler was correct, and the relay's own client already handles this case.

## Verification

Go 1.27.5, on `df17e17`. Later commits of this round change documents only.

- Lab VM: `make check` passed. `go test -race -count=1 ./...` passed. Root `go test` of `test/abuse` and `internal/agent` passed. Overlay lab run `20261222110027217148` passed every scenario it runs; S7 stays in process (ADR-115).
- Windows: the affected packages and the abuse suite passed on each code commit. golangci-lint, staticcheck and `go vet` for Windows and Linux reported nothing. For `df17e17`, a test change, only the `relayfeed` package was tested and linted again.
- gitleaks found no leak.

## Not run

- The STUN NAT lab after the wiring.
- A lab scenario in which an agent gets a real relay map and sends STUN. The overlay lab configures no relay.

## Open items

- Owner decisions for P2-02 (`OD-P202-1` to `-7`) and P2-05 (`OD-P205-01` to `-12`).
- Documents that still describe protocol 1.1 as not implemented, or a UDP relay in Phase 2 (against ADR-168). Both drafts list the places.
- `--force-no-signing` overlap from the [round 71 record](2026-12-22-P2-04-round71-controller-wiring.md).
- PG-49 (a), (b), (g) and (h).
