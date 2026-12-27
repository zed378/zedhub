# 02 — Backup and Restore

**Status:** Specified: ADR-122, ADR-123, ADR-159, ADR-160 and ADR-161 accepted; the `P1-01b` specification becomes the `P5-03` specification (ADR-159); implementation in Phase 5 and restore drill before release 1.0 acceptance pending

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

Under ADR-160 (refining ADR-037), the planned `zedhub-controller admin backup`
command (built in `P5-03`, ADR-159) writes one file encrypted in the `age`
format (Go module `filippo.io/age`) to one or more operator-configured X25519
recipients. The controller host holds public recipients only; the identity stays
offline. The command refuses to run without a recipient and has no unencrypted
mode. Backups are daily (ADR-122), written to a local root-only directory, and
the newest 14 are kept (`initial value`). The operator copies them off the host.
The host cannot decrypt its own backups, so the command can check the snapshot
before encryption, but only a restore drill shows that a backup restores. A lost
identity makes every backup made for it useless; a second recipient guards
against that. The live database is stored on an operator-managed
full-volume-encrypted filesystem. The pre-auth pepper is a root-owned `0600`
file outside the database directory. Database backups exclude it. Losing it
invalidates outstanding pre-auth keys (ADR-076). The TOTP key file `totp.key` has the same
placement, owner and mode rules and must differ from the pepper. Database backups exclude
it; keep a separate copy. Without it every user must enroll TOTP again (ADR-195). Supported volume mechanisms,
key custody procedures, pepper backup, rotation and loss response, tested
restore evidence, and database-key loss and recovery behavior remain open under
SG-05. Under ADR-122 (PG-21), the 1.0 recovery objectives are a `24 h` RPO
(daily consistent SQLite online backup) and a `4 h` RTO; both are `target`
values, not measured guarantees, and real RPO/RTO values are measured during the
required restore drill before release 1.0 acceptance (ADR-159). Off-host copy
destination and exact backup directory path remain operator-configured in the
[P1-01b specification](../../MEMORY/specs/P1-01b-backup-restore.md), which
becomes the `P5-03` specification (ADR-159). Q-10 covers audit/log retention; it
does not set backup retention. Off-host recovery needs explicit operator
provisioning; no SaaS dependency is introduced by this specification.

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
| Reconcile | Active nodes start `disabled`; pre-auth keys, admin sessions and API tokens are revoked; operator reviews nodes and grants (ADR-161) |
| Validate | Isolated test identities exercise enrollment, netmap, ACL and relay authorization |
| Authorize | Operator approves production cutover only after security reconciliation |
| Observe | Control streams, audit writes and relay authentication behave as specified |

Database rollback can resurrect revoked tokens, removed nodes and older ACLs.
Do not reconnect production members until stale security state is reconciled.
Audit evidence after the snapshot must be preserved where available rather
than silently overwritten by the restored database.

Under ADR-123 as amended by ADR-161 (PG-22), restoring a controller database
commits the following changes with their audit events in one transaction before
the controller can serve:

1. Add `1,048,576` (`2^20`, `initial value`) to the stored `history_epoch` base
   (ADR-114) and refuse if the result would reach the 32-bit maximum.
2. Raise every network's `policy_revision` by `4,294,967,296` (`2^32`,
   `initial value`) and refuse on signed 64-bit overflow.
3. Set every active node to `disabled` and revoke every pre-auth key, admin
   session and API token.

Agents that installed a netmap from the restored controller refuse netmaps issued
before the restore. An audit record outside the database is not required. The epoch margin is a bound, not a
proof: it fails only if the controller started more than `2^20` times after the
backup, and it allows about 4,000 restores. Every agent, online or
offline, keeps its last netmap until its lease or key cutoff ends (at most
`24 h`, `initial value`, ADR-045).

Planned operator procedure after a restore (ADR-161):

1. Review nodes and grants. A node removed after the backup returns as
   `disabled` and must not be enabled. A grant revoked after the backup returns
   and takes effect once its nodes are enabled, so the review must cover grants.
2. Enable approved nodes one by one with the existing admin command. A node whose
   key has expired cannot be enabled; remove it, run
   `zedhubd --reset-identity` on the stopped agent (`ADR-162`), and enroll it
   again.
3. Re-enroll nodes that joined after the backup. They are unknown to the
   restored database, and their old address can be assigned to another node
   (an accepted exception to ADR-031's no-reuse rule). Stop `zedhubd`, run
   `zedhubd --reset-identity` (`ADR-162`), start `zedhubd`, and enroll again
   with a new pre-auth key.
4. Issue new pre-auth keys. All pre-auth keys are revoked by the restore.

A tested restore drill is required before release 1.0 acceptance (ADR-159) and
measures the real RPO and RTO against the ADR-122 `target` values (`24 h` RPO,
`4 h` RTO).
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

Backup and restore are planned for Phase 5 (`P5-03`; the `P1-01b` specification
becomes the `P5-03` specification), and full restore-drill acceptance is
required before release 1.0 acceptance (ADR-159). Phase 1 exit does not depend
on backup. Until `P5-03` ships, there is no supported recovery from the loss of
the controller database, so an installation must not hold data its operator
cannot afford to lose. Earlier persistence and controller restart tests remain
required by Phase 1. Availability during an outage does not prove durable
recovery or protection against a compromised controller.
