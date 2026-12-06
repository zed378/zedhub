# Rounds 30 to 33 record: history epoch, controller flag, abandon, ping selector, containment

**Date:** 2026-12-07.

## What changed

- ADR-114: durable `history_epoch` counter in the controller database, bumped at each `serve` start (base counter in the high 32 bits, per-subscription counter in the low 32 bits). Controller event log.
- ADR-113 / P1-15: `zedhub up --controller <domain|https-url>` normalizer, address bound into the pending enrollment and `identity.json`.
- ADR-117: `zedhub up --abandon-pending` across cli, localapi, lifecycle, enrollflow and runtime. ADR-116: `ping` takes a node ID or overlay address only.
- ADR-112, ADR-115, ADR-118, ADR-119: config path, S7 in process only, userspace WireGuard only, first tunnel test without origin mTLS.
- Teardown containment: containment is made independent of a canceled apply context (`install` containment budget). Runtime keeps a fresh bounded teardown when the control writer is stuck.
- Tunnel test tooling under `test/lab/tunnel`, review and stress tests, many new `ab_*` tests.

## Evidence (lab VM, local only, no CI per ADR-025)

make check 0; make test 1784 pass, 47 skip, 0 fail (race); build-all 0; sudo test-abuse 0; test-lab 42; nft packets 31, matrix 61; wg packets 3; root agent suite 1109 pass, 4 skip, 0 fail. State hash unchanged, no zhlab objects left.

## Not established

- Overlay lab S4(c) after the containment change, S5, S6 and S8: see the later record. S7 is covered in process only (ADR-115).
- The intermittent admin `database is not initialized` error was not reproduced (U197 stress test).
- The real Cloudflare Tunnel test (P1-14) has not run; SG-17 and origin mTLS (ADR-084) stay open.
