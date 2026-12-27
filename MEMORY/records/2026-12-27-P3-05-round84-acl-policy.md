# Round 84: ACL policies (P3-05)

Date: 2026-12-27. Decisions: ADR-197 and ADR-201, made by delegation of the owner, who can reopen them. The S6 count of ADR-200 is part of the same push.

## What changed

- An administrator can read, check and publish the policy of a network and list its history over the management API. Before, only root on the controller host could allow a ping, one pair at a time.
- A published policy decides in one place who sees whom, who may ping whom and who gets a relay token. The echo grants of that network then have no effect, and the grant commands are refused.
- A network keeps its echo grants until its first policy is published. That policy must equal the preview that `GET` shows, so the switch changes no access.
- A policy with a failed test, an unknown name or a wrong form is refused as a whole, and the last policy stays in force. The answer names the place, not the content.
- Disabling or removing a node never waits for the policy. The audit event of that change names the rules and tests that no longer fit.
- Migration 12 adds the table `policy_revisions` and the column `networks.policy_document_id`. An older controller refuses the new database.

## Limits of this round

- Only echo rules that cover both address families can be published. TCP and UDP rules are checked and then refused with `notEnforceable` until P3-06 and P3-07.
- Tags and `user:` or `group:` selectors match no node until nodes have owners and tags (P3-08), so rules with them are refused.
- A network with a policy has at most 50 active nodes.
- A policy inside 64 KiB that nests more than 10,000 levels is refused as `invalidJson`, not as `depthExceeded`.

## Found and fixed

A review by a second agent found these before the push. Each fix has a test.

- A database without the pointer to the current policy would have gone back to the old echo grants. It now serves nobody in that network.
- An audit text `null` made the removal of a node crash in a network with policy warnings. No command of today writes such a text.
- A full network and an exhausted revision counter answered `500`. They now answer `409` and `503`.
- Policies were parsed before the limit of two checks at once applied.
- Every map of a node read all users of the network, also for policies without users.

## Verification

Go 1.27.5.

- Lab VM, on commit `30f3e80`: `make check`, all race tests, the root tests and the overlay lab passed.
- 65 deliberate defects in the parser, the evaluation, the switch, the visibility, the relay check, the limits and the routes were tried. Tests caught all but one, which has the same effect as the original code.
- Fuzzing of the policy parser ran 20 s on the laptop without a finding.
- The largest policy that fits in 64 KiB in our test (241 rules, 34 tests, 50 nodes) took 9 ms to check and publish on the laptop. This is one measurement, not a target.
- golangci-lint, staticcheck, gosec and `go vet` are clean for Windows and Linux.
- Abuse cases: AB-04, AB-11, AB-15 and AB-21, see the [coverage map](P3-ab-coverage.md).

## Not run

- A policy publication with real agents in the overlay lab. The connection from publication to the messages for agents is tested in the process only.
- The routes with a real browser or through a real Cloudflare Tunnel.
