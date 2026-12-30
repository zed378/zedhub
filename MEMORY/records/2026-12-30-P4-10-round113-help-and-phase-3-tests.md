# Round 113: command help, audit tests and the evidence draft (P4-10)

Date: 2026-12-30. Verification status: tests passed on Windows.

## What changed

- **Help.** Most commands of `zedhub-controller admin` answered `--help` with nothing, and `zedhub up --help` was an error. The fact check of the documentation pages found it. Now every admin command prints its own options, and `zedhub` prints its usage. A test runs `--help` for every command that the list of `admin --help` names.
- **Audit rollback (PG-57 (c)).** For every relay, join request and DNS change, tests make the audit event fail, close and reopen the database, and compare all tables. They run in the store and through the API. No fault was found.
- **Audit export limits (PG-57 (d)).** Tests cover 50,000 rows and 8 seconds: the truncated end line, continuing without a gap or a repeat, and one row below the limit. No fault was found.
- **Evidence for the phase exit.** The [draft](draft-phase-4-exit-evidence.md) maps the exit gate to tests and records. It accepts nothing. Windows and macOS stay open.

The tests of both audit points were drafted by agents and reviewed and run here. The API test first used functions that only the store tests can reach; it now takes the audit table away instead.

## Not verified

- The gaps named in the draft, first of all W-01 to W-08 and M-01 to M-10.
