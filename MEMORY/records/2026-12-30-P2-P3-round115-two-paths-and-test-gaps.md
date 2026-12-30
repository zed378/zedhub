# Round 115: two direct paths and test gaps of Phase 3

Date: 2026-12-30. Closes PG-53 (c) and seven rows of PG-57 (e). Verification status: the new lab script passed on the lab VM, and the new tests passed on Windows.

## Switch between two direct paths (PG-53 (c))

`test/lab/multipath.sh` joins agents A and B by two links and changes the delay of each with `netem`. One ping process runs through all the changes. Run on the lab VM with the programs of commit `a1db577`; no program code has changed since.

| Check | Result |
|---|---|
| Round trips of 100 and 200 ms | Link 1 carries the traffic |
| Link 2 improves to 90 ms, a gain below 20% | No switch in 30 s |
| Link 2 at 50 ms, trial interrupted | No switch before a fresh trial |
| Trial completes | Both agents move to link 2, no ping lost |
| Link 1 at 10 ms | Move back 20.4 s after the first move (cooldown and new trial), no ping lost |
| Link 1 cut | First reply after 11.5 s, direct on link 2 after 17.9 s; 55 of 88 pings lost |
| Captures | No overlay packet and no plaintext outside the tunnel |

The times are single measurements in one VM. The limits that the script sets are 15 s for a reply and 45 s for the direct path.

## Tests (PG-57 (e))

- `TestSQLite_RollbackMatrixAfterReopen`: 12 kinds of change fail at the audit event and at the commit. All tables are unchanged after the database is opened again. A list names the test for every other method that writes an audit event; a new method without a test fails.
- `TestAB15_AuditAPI_ScopeMatrix`: 13 callers and 6 scopes, list and export, with sessions and API tokens. The number of events must equal the rows in the table.
- `TestAB21_AuditAPI_NoSecretInErrorsOrEvents`: a marked value in every query parameter, in stored metadata and in a request during a database fault.
- `TestAB21_NoLiveCredentialInLogOrMetrics`: a real login, a session and an API token against a running controller. The log and the metrics contain none of them, and no password, hash, name or user ID.
- `TestReadmeExampleParses`: the policy example in the README is valid.

No test found a fault in the product. The lab script and the rollback test were drafted by opencode agents and reviewed and run here.

## Documents

The README now describes the project for a reader from outside, without task or decision numbers (request of the owner). The site describes the switch between two direct paths and both lab runs of rounds 114 and 115, and no longer says that a proxy is untested.

## Not verified

- Two paths on real links, and more than two paths.
- PG-53 (d), (e) and (f), and the rows that stay `partly covered` in the [evidence map](2026-12-28-phase-3-exit-evidence.md): the live offline cutoff (PG-57 (a)), a real `systemd-resolved` host (PG-57 (b)), and secrets in the metrics and logs of agents and relays with live traffic.
