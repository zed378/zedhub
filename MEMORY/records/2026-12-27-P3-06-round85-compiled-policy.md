# Round 85: compiled policies (P3-06)

Date: 2026-12-27. Decisions: ADR-202 and ADR-203, made by delegation of the owner, who can reopen them.

## What changed

- The controller compiles the published policy into a view for each node: the peers that some rule connects with it, and the rules for each peer in both directions. Ping, TCP and UDP and both address families are covered.
- Protocol 1.2 carries these rules as a policy filter in snapshots and deltas. The filter alone decides, also when it is empty.
- An agent on 1.0 or 1.1 gets the same messages as before while the policy allows only ping in both families. Otherwise it gets an empty view, never a part of its rules.
- A policy that needs more than 256 rules in one direction or 64 port ranges in one rule for some node is refused on submission.
- When a node changes between 1.2 and an older version, the controller raises the policy revision (ADR-203). Migration 13 adds a column for this. An older controller refuses the new database.
- A relay token needs both nodes in the view of each other.

## Limits of this round

- Agents still ask for 1.1 at most, and the controller still refuses to publish TCP and UDP rules. Both change with P3-07. Until then a running network behaves as after round 84.
- An agent that receives a filter anyway refuses the view, because its packet filter cannot enforce the rules.
- A view that becomes too large later, because nodes joined, is sent empty. The policy status shows a warning.
- A filter near all limits is larger than a delta may be. The stream then closes and the agent reconnects for a snapshot.

## Found and fixed

A review by a second agent found these before the push. Each fix has a test.

- An agent upgraded to 1.2 would have refused every netmap until the next change of its network, because the same policy revision then had other content. ADR-203 is the answer.
- A node whose view was empty because of its size still got relay tokens for its peers.
- Two ping rules of one address family would have counted as ping in both families. The compiler never produces them.
- A policy that vanished from the database would have looked like an unchanged view. The stream now ends.

## Verification

Go 1.27.5.

- Lab VM, on commit `2f14cb6`: `make check`, all race tests, the root tests and the overlay lab passed.
- Two earlier gates were not green. The first failed in `make check`, because the test data of the contract check lacked the new messages. The second failed in one older race test, `TestServiceCancelJoinsProbesNoGoroutineLeak`, which compared the number of goroutines of the whole test process. That comparison is removed from two tests; `synctest` already proves that no goroutine stays.
- 64 deliberate defects in the compiler, the store, the hub, the validation, the digests and the agent were tried. Tests caught all but one. That one removes an early check of the protocol version, and the later check still refuses the message.
- The existing digest vectors did not change. Three new vectors cover the new digests; their bytes were assembled by hand in the test.
- `FuzzDecodePolicyFilter` ran 60 s on the laptop without a finding.
- `buf lint` and `buf breaking` against the last pushed version passed.
- golangci-lint, staticcheck, gosec and `go vet` are clean for Windows and Linux.
- Abuse cases: AB-04, AB-10, AB-11 and AB-12, see the [coverage map](P3-ab-coverage.md).

## Not run

- An agent on 1.2 in the overlay lab. No released agent asks for it yet.
