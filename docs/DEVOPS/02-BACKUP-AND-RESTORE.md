# 02 — Backup and Restore

**Status:** Implemented in P5-03 (ADR-122, ADR-123, ADR-159 to ADR-161, ADR-232). Tested on Linux, and drilled in containers only. No production installation has been recovered with it.

`zedhub-controller admin backup` writes one encrypted copy of the controller database. `zedhub-controller admin restore` checks a copy or puts it back. SQLite in WAL mode is the only backend of 1.0 (ADR-004, ADR-024). The live database must be on a filesystem that the operator encrypts as a whole (ADR-037).

## Set up daily backups

1. On a computer that is **not** the controller, make a key pair with [`age`](https://age-encryption.org). Keep `identity.txt` offline. Whoever has it can read every backup, and without it no backup can be read:

   ```sh
   age-keygen -o identity.txt
   age-keygen -y identity.txt        # prints the public recipient, age1...
   ```

   Make a second pair and store it at another place. It protects against the loss of the first.

2. On the controller, write the public recipients into the recipients file, one for each line (1 to 16, comments with `#`). The file belongs to root and nobody else may write to it:

   ```sh
   sudo install -m 0644 -o root -g root recipients.txt /etc/zedhub/backup-recipients.txt
   ```

3. Turn on the timer of the package and make the first backup at once:

   ```sh
   sudo systemctl enable --now zedhub-controller-backup.timer
   sudo systemctl start zedhub-controller-backup.service
   sudo ls -l /var/lib/zedhub/backups
   ```

   Files are named `zedhub-<UTC time>.db.age`. The newest 14 stay (`--keep`, `initial value`). Other options go into `ZEDHUB_BACKUP_OPTIONS` in `/etc/zedhub/controller.env`.

4. Copy the files off the host with your own tool. Keep a protected copy of `/etc/zedhub` too: `controller.pepper`, `totp.key`, the TLS keys and the relay signing keys are **not** in the backup.

5. Watch the timer. A failed run makes `zedhub-controller-backup.service` fail; `systemctl --failed` and the journal show it. Without a recipients file the unit is skipped and makes no backup.

The backup works beside the running controller. It checks integrity, foreign keys and schema before it encrypts. The controller host cannot read its own backups. Encryption also does not prove who made a file: anybody with the public recipient can make one, so take backups only from a place that you control. The X25519 recipients do not resist a future quantum computer (PG-67).

## Restore

You need the backup file, the offline identity, and the copy of `/etc/zedhub`. A restore needs free space for a second copy of the database.

1. On a new host, **install the packages first**, then put `/etc/zedhub` back. In the other order `dpkg` stops at the existing configuration file. Do not start the controller yet. On the old host, stop it: `sudo systemctl stop zedhub-controller`. The restore refuses while any process has the database open.
2. Look at the backup. This changes nothing and also works beside a running controller:

   ```sh
   sudo zedhub-controller admin restore --from zedhub-20261231T100618Z.db.age --identity-file identity.txt --check
   ```

   The identity file belongs to root with mode `0600`. With `--identity-file -` it comes from standard input and never touches the disk.
3. Restore it with `--yes` in place of `--check`. An existing database stays beside the new one as `controller.db.before-restore-<UTC time>`. Delete it when you no longer need it; it contains everything the old database contained.
4. If the command says that a restore was interrupted, run `sudo zedhub-controller admin restore --resume`. Until then the controller refuses to start.
5. Look at the relay keys with `admin relay-key status`. A key that was marked compromised after the backup is trusted again: mark it again before the start.
6. Start the controller, then the relay.
7. Review the nodes and grants, and enable each node that you want: `admin node enable <node-id> --network <network-id>`. A node that you removed after the backup is back as `disabled`; remove it again. A grant that you revoked after the backup is back too.
8. A node with an expired key cannot be enabled. Remove it, run `zedhubd --reset-identity` on the stopped agent, and enroll it again. Do the same for each node that joined after the backup: the restored database does not know it, and its address can go to another node.
9. Make new pre-auth keys. Users sign in again, and API tokens must be made again.

### What a restore changes

All of this commits in one transaction with its audit events, before the controller can serve:

| Change | Reason |
|---|---|
| `history_epoch` base rises by `2^20`, each `policy_revision` by `2^32`, the relay map and relay feed revisions by `2^32` (`initial values`); a restore that would overflow is refused | Agents and relays refuse state from before the restore and accept the restored controller |
| Every active node becomes `disabled` | A node that was removed after the backup must not come back by itself |
| Every pre-auth key, session and API token is revoked, open join requests are voided | They may have been revoked after the backup |
| Relay tokens issued before the restore are refused | Same |

Traffic between nodes goes on during the restore. Each agent keeps its last netmap until its lease or key ends, at most `24 h` (`initial value`, ADR-045). The epoch margin is a bound and no proof: it fails only if the controller started more than `2^20` times after the backup.

### Measured recovery

The drill `test/packages/install/pair.sh PACKAGES restore` removes the controller and relay container and recovers it on an empty one. On 2026-12-31, on commit `80f1de7`, with 1 network, 2 nodes and containers on one machine, both nodes were connected again **110 s** after the loss. This includes the start of an empty container, and no person had to look for files or decide anything. The objectives of ADR-122 are a `24 h` RPO and a `4 h` RTO (`target`). With daily backups, everything since the last one is lost.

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

Losing the pepper invalidates outstanding pre-auth keys (ADR-076). Losing `totp.key` means that every user must set up the second factor again (ADR-195). Both live outside the database directory, belong to root with mode `0600`, and must differ from each other.

Supported volume encryption, and rotation and loss of the pepper, remain open under SG-05. Q-10 covers audit and log retention; it does not set backup retention.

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
A full restore drill on real hosts is required before release 1.0 acceptance (ADR-159).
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

Host loss, a damaged file, a wrong identity, a newer schema and an interrupted
restore have tests (for example `TestAB22_BackupAndRestoreCommands` and
`TestInterruptedRestoreNeedsResume`). A dirty migration and the loss of the identity
have none. Availability during an outage does not prove durable recovery or
protection against a compromised controller.
