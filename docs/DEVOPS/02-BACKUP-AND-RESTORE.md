# 02 — Backup and Restore

**Status:** Specified: ADR-122 and ADR-123 direction accepted; P1-01b spec drafted (section 22 items open); implementation and P5 drill pending

This document specifies recoverable controller state, backup boundaries and restore verification for the 2026-12-02 baseline. It describes intended controls and evidence, not an implemented backup command. SQLite in WAL mode is the accepted 1.0 backend under ADR-004; ADR-024 excludes HA and PostgreSQL from 1.0. Under ADR-037, the live database must be on an operator-managed full-volume-encrypted filesystem, and every backup must be encrypted with a separate offline operator-held key. The schema uses embedded Goose migrations applied before serving under a migration lock (ADR-036); P1 schema and SQLite settings follow ADR-061.

## References

| Reference | Subject |
|---|---|
| [Data model](../DATABASE/00-DATA-MODEL.md) | Authoritative tables and migration rules |
| [Key management](../SECURITY/03-KEY-MANAGEMENT.md) | Key custody, expiry and rotation |
| [Failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md) | Behavior during control-plane loss |
| [Runbooks](03-RUNBOOKS.md) | Operational recovery entry points |
| [Backlog](../../TASKS/BACKLOG.md) | Q-04, Q-10, Q-11 and recovery gaps |

## Recovery scope

| Asset | Recoverable material | Security boundary |
|---|---|---|
| Controller database | Networks, nodes, public keys, allocations, policy, approvals | Contains sensitive membership and access metadata |
| Identity records | Accounts, password hashes, token hashes and authorization state | Hashes remain sensitive; sessions require explicit restore handling |
| Audit records | Database audit table and required retained evidence | Integrity and retention must survive recovery |
| Controller configuration | Selected domains, TLS references and deployment configuration | Secret values require separate protected handling |
| Controller TLS key | Protected key backup or documented certificate reissuance path | Never included in public artifacts |
| Relay token signing key | Protected recovery or rotation path | Compromise changes relay authorization trust |
| Relay configuration | Relay map inputs and host configuration | Does not include user-traffic plaintext |
| Release signing identity | Dedicated GitHub account for keyless signing (ADR-023, ADR-064) | Outside controller backups |
| Node machine/node/disco private keys | Excluded from controller and central backup | Private keys never leave their generating node |

Losing a node's private keys requires a defined re-enrollment and old-identity
removal process. Restoring controller public-key records cannot recreate node
keys. Controller recovery must never ask members to upload private keys.

## Consistency requirements

| Backend | Required backup property | Invalid shortcut |
|---|---|---|
| SQLite WAL | Transactionally consistent snapshot through a supported SQLite backup mechanism or controlled shutdown | Copying only the live main database file while WAL writes continue |
| PostgreSQL (excluded from 1.0 by ADR-024; P5-01 dropped) | Consistent snapshot with documented database/version recovery requirements | Assuming a file copy of a running database is sufficient |
| Configuration and keys | Snapshot manifest ties state to schema, application version and key identifiers | Keeping an unlabelled archive with unknown key dependencies |

Every backup is encrypted with a separate offline operator-held key (ADR-037).
The live database is stored on an operator-managed full-volume-encrypted
filesystem. The pre-auth pepper is a root-owned `0600` file outside the database
directory. Database backups exclude it. Losing it invalidates outstanding pre-auth
keys (ADR-076). Supported volume mechanisms, key custody procedures, pepper
backup, rotation and loss response, tested restore evidence,
and database-key loss and recovery behavior remain open under SG-05.
Under ADR-122 (PG-21), the 1.0 recovery objectives are a `24 h` RPO (daily
consistent SQLite online backup) and a `4 h` RTO; both are `target` values, not
measured guarantees, and real RPO/RTO values are measured during the required
restore drill before Phase 5 (ADR-123). Tooling, destination and retention
remain open in section 22 of the [P1-01b specification](../../MEMORY/specs/P1-01b-backup-restore.md).
Q-10 covers audit/log retention; it does not by itself choose backup retention.
Off-host recovery needs explicit operator provisioning; no SaaS dependency
is introduced by this specification.

## Backup acceptance procedure

1. Record source application version, database schema version and snapshot time.
2. Produce a consistent database snapshot and required configuration manifest.
3. Protect secrets and backup access according to the key-management design.
4. Verify archive integrity without printing credentials or database contents.
5. Restore the snapshot into an isolated recovery environment.
6. Exercise the restore checks below and retain redacted evidence.
7. Record failures as incomplete backup evidence and repair the recovery path.

A completed copy is not evidence that an installation can be restored.
Backup jobs must expose failure through [observability](../OBSERVABILITY/00-LOGS-METRICS-ALERTS.md).

## Restore procedure and acceptance

| Step | Check before continuing |
|---|---|
| Contain | Recovery controller cannot advertise stale state to production agents |
| Select | Snapshot identity, integrity, schema and application compatibility are known |
| Recover | Database, configuration and required key references are available |
| Inspect | Membership, policy, IP uniqueness and approved routes remain consistent |
| Reconcile | Revocations, removals and privilege changes since snapshot are identified |
| Validate | Isolated test identities exercise enrollment, netmap, ACL and relay authorization |
| Authorize | Operator approves production cutover only after security reconciliation |
| Observe | Control streams, audit writes and relay authentication behave as specified |

Database rollback can resurrect revoked tokens, removed nodes and older ACLs.
Do not reconnect production members until stale security state is reconciled.
Audit evidence after the snapshot must be preserved where available rather
than silently overwritten by the restored database.

Under ADR-123 (PG-22), restoring a controller database must raise `history_epoch`
(ADR-114) above any value the lost database could have issued, revoke all admin
sessions and API tokens, reject netmaps issued before the restore, and reconcile
revocations made after the snapshot from the admin audit record kept outside the
database. A tested restore drill is required before Phase 5 and measures the
real RPO and RTO against the ADR-122 `target` values (`24 h` RPO, `4 h` RTO).
Signing-key rotation procedures remain governed by [key management](../SECURITY/03-KEY-MANAGEMENT.md) and SG-05.
See AB-22 and AB-24 in the [abuse catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md).

## Recovery drills

| Scenario | Evidence |
|---|---|
| Host loss | New isolated host restores authoritative state from retained material |
| Corrupt snapshot | Integrity failure prevents use; operator identifies an earlier valid snapshot |
| Missing key | Recovery fails explicitly and follows key-recovery or rotation procedure |
| Dirty Goose migration | Recover the database from backup, then verify integrity, foreign keys, the expected schema version, and the repository contract before serving (ADR-061) |
| Old security state | Revoked membership is not silently reinstated at production cutover |
| Migration mismatch | Incompatible binary/schema combination is rejected or follows reviewed recovery |
| Controller outage | Established tunnels remain on last netmap subject to local expiry enforcement |

The backup and restore contract is specified in P1 (`P1-01b`) and full
restore-drill acceptance belongs to Phase 5 (ADR-123). Earlier persistence and
controller restart tests remain required by Phase 1. Availability during an
outage does not prove durable recovery or protection against a compromised
controller.
