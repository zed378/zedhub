# Round 29 record: first real overlay run (S1 to S3) and the defects it found

**Date:** 2026-12-06.

## What the lab showed

The first `test/lab/overlay/run.sh` run with the real `zedhubd` and `zedhub-controller` on the shared lab VM got through controller start and S1 (three enrollments), then failed in S2. The agents logged nothing, so a control-attempt hook was added, which showed three defects after the first grant: a delta view carried lease timestamps into the admission view, a resubscribe produced a conflicting duplicate envelope, and the controller answered the reconnects with ResourceExhausted.

## What changed

- U166 delta view materialization, U167 resubscribe sequencing, U171 reconnect limit, U170 sanitized agent event log (`Options.Stderr`), U169/U172/U173/U174 and U168 new abuse tests (`ab_netmap_delta_reconnect`, `ab_revocation_flow`, `ab_zedhubd_crash_restart`, `ab_round28_review`), A48 to A50 scripts for lab S4 to S6 (not yet passing), A51 documents.
- The coordinator also changed: fixed the lab JSON ping check (keys are emitted sorted), and made the runtime tear the data plane down even when a control writer is stuck (round 28 note).
- ADR-113 and P1-15 (`zedhub up --controller <domain>`), PG-40 resolved by the owner; not implemented.

## Evidence (lab VM, local only, no CI per ADR-025)

make test 1666 pass, 44 skip, 0 fail (race); sudo test-abuse 0 skips; build-all 0; test-lab 42; nft packets 31, matrix 61; wg packets 3; root agent suite 1047 pass, 4 skip; make check 0 after a gofmt fix. Overlay lab: controller serve, S1 enrollment, S2 netmap visibility with no leak to the ungranted node, and S3 direct WireGuard ping A to B over IPv4 and IPv6 passed. This is the first end-to-end evidence, on one VM with NAT namespaces, over direct TLS 1.3 without Cloudflare. No zhlab objects were left and the root namespace was unchanged.

## Not established

S4 fails at the stale-revision echo-reply injection (drop counter not reached); S5 to S8 are not passing in this run; S7 hooks do not exist. No real Cloudflare Tunnel run (P1-14, ADR-085). P1-15 not implemented. The fixes in U166 to U167 are verified by the S2 pass, not yet by fuzzing. PG-39 open.
