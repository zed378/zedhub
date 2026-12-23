# Round 74: disco probes, relay forwarding, decisions for P2-03 and P2-06

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Tasks | P2-02, P2-05; wire contract of P2-03 and P2-06 |
| Commits | `f69109c` to `0457d7c` |
| Decisions | ADR-172 to ADR-183 |

No Phase 2 capability exists yet. The agent starts no relay client, publishes no candidates and never switches a path.

## What changed

- **Disco (P2-02).** Encrypted probe messages, keys, replay cache and rate limits. The controller stores a disco key once and shows it to authorized peers; call-me-maybe hints use protocol 1.1. The agent answers authenticated probes of authorized peers. It does not look for paths by itself.
- **Relay (P2-05).** Tokens carry the machine key, and the node proves it in the TLS session. The relay forwards packets over TCP/TLS with bounded queues, limits and revocation. The relay command starts this listener only with TLS files and a state feed. The agent has a relay client and stable path endpoints, not connected to the daemon.
- **Decisions.** The owner accepted every recommended option for P2-03 and P2-06 (ADR-180 to ADR-183). Both [P2-03](../specs/P2-03-candidate-exchange-and-hole-punching.md) and [P2-06](../specs/P2-06-home-relay-and-relay-first.md) are ready for implementation.
- **Shared wire contract (`3dc057b`).** Messages for the home relay and candidates, one envelope digest domain `v4`, and one package with the address rules. Nothing sends these messages yet.

## Defects found

- **Relay closed without a reason (`b866104`).** The race run failed in `TestRelayForward_CompromisedKeyEndsPair` on two commits. A connection is visible to the router before `SERVER_AUTH_OK` is written, and a revocation, replacement or shutdown in that window closed the socket at once. A new test holds the relay in that window; it failed before the fix.
- **Data race in a test stub** of the agent bootstrap (`e430aa4`).

## Known and not fixed

- Printing a `disco.PairKeys` value with `%p` shows node IDs and public keys, because `fmt` skips the formatter for that verb. No private key is shown, and no code does this.
- A disabled node can still receive a call-me-maybe hint until the controller polls the outbox, normally within 1 s. The hint names a peer that the node already knew.

## Verification

Go 1.27.5.

- Lab VM, on `0457d7c` (later commits of this round change documents only): `make check`, the race run of all packages, the root tests and the overlay lab passed.
- Lab VM, `test/lab/disco.sh` on `452f484`: passed under all five NAT profiles and with a blocked path. It was not repeated on later commits.
- Windows, unit and abuse suites: passed on `74dd3a9`. The packages changed after that were tested again on their commits.
- `buf breaking` against `ce733b6`: passed.
- Fuzzing: `FuzzDecodePathMessages` 40 s, `FuzzParseCandidate` 20 s, no failure.

## Not run

- The STUN NAT lab on the final commit.
- A lab with an agent that uses a real relay (P2-06 unit U7).
- Longer fuzz runs for the disco and relay parsers.

## Next

P2-06 units U2 and U5 and P2-03 unit U4 are written but not reviewed or merged. The controller part of both cards is in work.
