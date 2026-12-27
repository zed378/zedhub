# Round 82: accounts and sessions (P3-01, P3-02)

Date: 2026-12-27. Decisions: ADR-195 and ADR-196, made by delegation of the owner, who can reopen them.

## What changed

- The controller stores local accounts with Argon2id passwords, encrypted TOTP secrets, one-time recovery codes, role bindings and login failures (migration 9), and browser sessions by the SHA-256 of their token (migration 10).
- `owner` and `network-admin` cannot get a session without TOTP. An account that needs it enrolls during the first login.
- The routes under `/api/v1/auth` and `/api/v1/me` exist. They are served only when the operator sets both `--totp-key-file` and `--public-origin`; otherwise all of `/api/v1` answers `403` as before.
- Root manages accounts on the controller host with `zedhub-controller admin user`: `create-owner`, `create`, `list`, `reset-password`, `reset-totp`, `unlock`, `disable`, `enable`, `delete` and `revoke-sessions`. Passwords come from a file or from standard input, never from an argument.
- No management route for networks, nodes or users exists yet. That is P3-04.

## Found and fixed

- A relay test failed at times. Its healthy receiver could overflow its own queue of four packets, and socket buffers could keep the slow receiver from ever stalling. The test now waits for a real stall and keeps at most four packets in flight. The relay did not change.

## Verification

Go 1.27.5.

- Lab VM, on the code of this round: `make check`, all race tests, the root tests and `make test-lab` passed. The relay test was corrected after that run. It then passed 200 times on the VM with the race detector, together with its whole package.
- Laptop: fuzzing of the password hash parser, TOTP codes and recovery codes ran 15 s each without a finding.
- 13 deliberate defects in the session, origin, CSRF, factor and owner checks were each caught by a test.
- Abuse cases: AB-14, AB-21 and AB-25, see the [coverage map](P3-ab-coverage.md).

## Known limits

- Someone who knows a user name can lock that account for 15 minutes at a time. Root can unlock it.
- Many logins at once can keep both password slots busy. Limits per source address need a trusted address, which comes with Phase 5 (ADR-147).
- A failed login on an existing account does one more database write than on an unknown one, so a small time difference remains.

## Not run

- A login through a real Cloudflare Tunnel and with a real browser. The console is Phase 4.
- Restore of accounts from a backup (P5-03).
