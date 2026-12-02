# 00 — Data Model

**Status:** Specified — needs owner decision; baseline 2026-12-02.

This document catalogs persistent controller facts, key relationships, integrity constraints, and migration requirements. It separates the required logical model from physical schema decisions that are still open (PG-12). No tables or migrations are implemented. Accepted ADR-004 selects SQLite with WAL by default and reserves PostgreSQL for HA. ADR-024 selects a single controller with tested backup and restore for 1.0; PostgreSQL and HA are not built for 1.0.

## Authority and storage direction

The database is authoritative for networks, membership, public keys, addresses, policy, accounts, and audit.
It never contains node machine, WireGuard, or disco private keys.
The controller and relays never persist plaintext user traffic.
Relay queues are not a controller traffic archive.
See [controller architecture](../ARCHITECTURE/02-CONTROLLER.md).

One repository interface isolates persistence from domain behavior.
Phase 1 uses the accepted SQLite WAL single-host default (ADR-004).
Version 1.0 uses one controller with tested backup and restore (ADR-024).
PostgreSQL and HA are not built for 1.0.
Neither the backend nor HA is implemented.
See [the decision register](../../MEMORY/DECISIONS.md) and [the backlog](../../TASKS/BACKLOG.md).

## Logical table catalog

Names below are descriptive logical labels, not accepted SQL identifiers.
Primary-key representation, columns, DDL, and indexes are PG-12.
Phase denotes introduction of the corresponding feature.

| Logical table | Required facts | Keys and relationships | Phase |
|---|---|---|---|
| Networks | Identity, name, prefixes, domain, configuration | Stable network key; parent of scoped facts | P1 |
| Nodes | Machine identity, network, lifecycle, metadata | Stable node key; exactly one network per baseline node | P1 |
| Node public-key history | Machine, node, disco public keys; applicable validity | Associated node; unambiguous active key ownership and rotation history | P1; disco use P2 |
| Address allocations | Assigned IPv4 and IPv6 | Network and node references; unique in-network allocation | P1 |
| Pre-auth credentials | Verification material, network, expiry, reuse policy, optional tags, consumption | Network reference; race-safe single-use or reusable semantics | P1 |
| Audit events | Actor, action, target, result context, event time | Associated mutation; applicable network scope | P1 |
| Relay configuration | Approved relays and relay-map source facts | Stable relay identity and distribution scope | P2 |
| Accounts | Local or external identity linkage, account state | Stable user identity; unambiguous provider mapping | P3 |
| Password and TOTP protection | Argon2id hash and protected TOTP material | Associated local account; no plaintext credential exposure | P3 |
| Sessions | Validation and revocation state | Account reference and current authorization | P3 |
| Role assignments | Owner, network-admin, network-auditor, member grants | Explicit global or network scope and valid principal | P3 |
| Groups and tags | Policy identities and authorized assignments | Network scope; valid user/node associations | P3 |
| Policy revisions | Versioned JSON policy, validation, test assertions | Network reference; distinguish current revision | P3 |
| DNS configuration | Base domain and split-DNS rules | Network reference; derive node records from membership | P3 |
| API token records | Token hash, scope, expiry, revocation | Issuing authority and permitted scope | P4 |
| Route advertisements and approvals | Prefix, node, approval state | Node and network references; advertisement is not approval | P4 |

A separate physical table is not required for every row.
Normalized associations and historical records need PG-12 schema review.
Persistence of candidates, liveness, compiled netmaps, and relay tokens is not decided.
Do not persist them merely because they appear on a control stream.

## Relationship and integrity constraints

| Invariant | Enforcement requirement |
|---|---|
| Network isolation | Every scoped record and lookup has an unambiguous network boundary |
| One network per node | Reject a second baseline membership; Q-06 governs future changes |
| Public-key ownership | Key mappings cannot silently switch identities |
| Address uniqueness | Concurrent allocation cannot assign an in-network address to distinct active nodes |
| Referential integrity | Reject dangling account, network, node, role, policy, and approval references |
| Credential consumption | Single-use redemption succeeds at most once, including concurrent requests |
| Policy activation | Invalid or failing policy assertions cannot become active |
| Route approval | Unapproved advertisements cannot become effective routes |
| Audit atomicity | Admin mutation and audit event commit or roll back together |

Use database constraints where expressible and transactionally tested domain checks elsewhere.
Exact uniqueness scopes, deletion behavior, and address reuse after removal are PG-12.
Client-supplied identifiers never constitute authorization evidence.
A valid foreign key does not replace an API permission check.
See [admin RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md).

## Node and credential lifecycle

Node states are pending, active, expired, disabled, and removed.
Transitions follow [node lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md).
Removed-node representation, tombstones, history, and address release are PG-12.
Removal does not silently mean deleting all audit history.

Machine keys identify devices to the controller.
Node keys identify WireGuard peers and have expiry and rotation.
The default node-key lifetime is 180 days, an initial value.
Disco public keys support authenticated discovery.
Expiry forces re-authentication; a machine signature alone does not cancel it.
Offline expiry and key overlap are SG-01 and PG-08.

## Sensitive-data handling

| Data | Persistence boundary |
|---|---|
| Node private keys | Never in controller database, fixtures, audit, or logs |
| Node public keys | Allowed controller facts; still protect membership metadata |
| Local passwords | Argon2id hashes only; parameters need security specification |
| API tokens | Token hashes; raw values never in audit or diagnostics |
| Pre-auth keys | Only required verification material; protection format is PG-12 |
| Session cookies | Never raw audit payloads; validation representation is PG-12 |
| TOTP secrets | Sensitive verification material; encryption and custody are PG-12 |
| Controller TLS and relay-signing private keys | Server secrets; custody and storage location need deliberate design |
| OIDC configuration secrets | Protect when optional OIDC is enabled later (Q-05); never put real credentials in artifacts |

Public-key-only controller storage concerns node identity and traffic keys.
It does not eliminate the controller's own TLS and relay-signing secrets.
That distinction never permits importing a node private key.
Under ADR-037, operators must run the live database on an operator-managed
full-volume-encrypted filesystem. Every backup must be encrypted with a
separate offline operator-held key. Supported volume mechanisms, key custody
operations, key loss and recovery behavior, and tested restore evidence remain
SG-05.
Database theft remains AB-22 even when passwords are hashed.

## Transactions and publication

Check authorization on each administrative request.
Commit the authorized mutation and its audit event in one transaction.
Concurrent revocation or scope changes cannot produce unauthorized commits.
Address allocation and credential redemption are race-safe.
An audit write failure prevents the admin mutation from committing.
Isolation strategy and contention behavior are PG-12.

Publish netmaps only from committed state.
Rollback cannot leave subscribers with a newly authorized peer or route.
Snapshot races, restart recovery, and commit-to-stream ordering are PG-09.
An outbox or another publication mechanism is not selected here.

## Migration policy

Versioned, reviewed SQL migrations are embedded in the controller binary and
applied with the Goose library before the controller serves requests (ADR-036).
Migration runs hold a migration lock and record the installed schema version;
startup does not serve while a required migration is pending or fails.
SQLite writes use short transactions with serialized read-modify-write
operations. Adoption of Goose is conditional on verifying its locking and
transaction behavior with the pinned SQLite driver (PG-12).
Test interruption and failure; never leave a partially usable authorization schema.
Take a recoverable backup before destructive changes.
DDL, keys, indexes, deletion and retention, protected columns, driver
transaction mode, busy timeout, migration recovery, and the upgrade/rollback
matrix remain PG-12.
Mixed-controller HA migration requirements are outside 1.0 (ADR-024).
Do not promise automatic downgrade after a destructive migration.

Backups contain sensitive membership and account state.
Follow [backup and restore](../DEVOPS/02-BACKUP-AND-RESTORE.md) for custody and restore testing.
Q-10 accepts audit retention of one year and operational logs of 30 days, both initial values.
Removed-node and tombstone retention remain PG-12; these periods do not settle those separate lifecycle questions.

## Backend compatibility

| Concern | SQLite direction | PostgreSQL direction |
|---|---|---|
| Deployment | Accepted single-host WAL default (ADR-004) | Reserved for HA; not built for 1.0 (ADR-024) |
| Shared behavior | Repository contract and domain constraints | Same contract and test suite |
| Concurrency | Test writer contention and races | Test isolation and multi-controller races |
| Types and ordering | Avoid implicit coercion and accidental row order | Preserve externally visible semantics |
| Foreign keys | Verify effective enforcement | Verify constraints and deletion behavior |
| Migration and backup | Backend-aware WAL-safe procedures | Backend-aware consistent procedures |

Do not emulate HA by sharing a SQLite file among controller hosts.
PostgreSQL coordination and subscription ownership remain unresolved.
Q-04 and Q-11 are answered: SQLite WAL is accepted, and PostgreSQL and HA are outside 1.0 (ADR-004, ADR-024).
The table describes verification requirements, not achieved backend parity.

## Required evidence

| Evidence | Phase | Abuse cases |
|---|---|---|
| Concurrent single-use redemption and credential expiry | P1 | AB-01 |
| Audit-failure rollback and secret-free output | P1 | AB-21 |
| Scoped policy, membership, and lifecycle invariants | P3 | AB-11, AB-12, AB-13 |
| Cross-network identifiers and role assignments rejected | P3 | AB-15 |
| Token hashes, revocation, scope checks | P4 | AB-16 |
| Advertisement and approval separation | P4 | AB-18, AB-19 |
| Restore testing and database-theft exposure assessment | P5 | AB-22 |
| Optional network lock and compromised-controller limits | P5 | AB-24 |

Use [test strategy](../TESTING/00-TEST-STRATEGY.md) and [the abuse catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md).
Network lock remains Proposed under ADR-019.
Database constraints alone do not prevent a compromised controller from admitting rogue members.

## Open gaps

These gaps from the [backlog](../../TASKS/BACKLOG.md) affect the data model and the protocols it stores state for.

| ID | Unresolved work | Affected contract |
|---|---|---|
| PG-08 | RPC schema, machine-proof transcript, sessions, versions, enrollment and rotation | [Control](../PROTOCOL/00-CONTROL-PROTOCOL.md) |
| PG-09 | Netmap schema, sequences, restart/resume, coherent apply, committed publication | [Netmap](../PROTOCOL/01-NETMAP.md) |
| PG-10 | Disco cryptography, encoding, hint transport, candidate safety, scheduling, mappings | [Disco](../PROTOCOL/02-DISCO-MESSAGES.md) |
| PG-11 | Relay framing, UDP security, tokens, proxies, cross-relay paths | [Relay](../PROTOCOL/03-RELAY-PROTOCOL.md) |
| PG-12 | Physical schema, keys, uniqueness, deletion, protected credentials, migrations, isolation | This document |
| SG-01 | Offline expiry, revocation, cached authority, clocks, rotation overlap | Control, netmap, relay, lifecycle |
| SG-14 | Directed ACL visibility versus reciprocal WireGuard peer configuration | Netmap and policy compilation |
| SG-03 | Message, queue, connection, probe, timing, rate-limit budgets | All [protocol documents](../PROTOCOL/00-CONTROL-PROTOCOL.md) |

Resolve each affected gap through the feature-specification and decision process before implementing that contract.
