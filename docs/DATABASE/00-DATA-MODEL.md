# 00 — Data Model

**Status:** Specified. ADR-061 defines P1 storage. Extensions cover `echo_grants` (ADR-062), `installation` (ADR-071), deleted-network audit retention (ADR-087), node UDP endpoints (ADR-091), unique node names (ADR-096), the durable `history_epoch` counter (ADR-114) and address reservations (ADR-142). Migrations 1 to 19 are implemented; 9 and 10 add accounts and sessions (ADR-195, ADR-196), 11 replay records (ADR-199), 12 policies (ADR-201), 13 the netmap kind of a node (ADR-203), 14 node owners and tags (ADR-205), 15 join requests (ADR-205, ADR-206; verified on the lab VM), 16 internal DNS (`dns_settings` and `network_dns`, ADR-209; verified on the lab VM), 17 API tokens (ADR-213), 18 subnet routes (`subnet_routes` and `nodes.netmap_routes`, ADR-214; verified on the lab VM), and 19 exit nodes (`exit_routes` and `nodes.netmap_exits`, ADR-216; verified on the lab VM). PG-12 and SG-05 verification remains outstanding.

This document catalogs persistent controller facts, key relationships, integrity constraints, and migration requirements. ADR-061 accepts the initial P1 physical schema, credential representation, SQLite settings, retention, and backup recovery. ADR-062 adds the P1 echo-grant table and settles network-scoped lookup-tag uniqueness. ADR-071 adds `installation`. Migration 6 adds the durable `history_epoch` counter incremented at every `serve` start (ADR-114). Remaining PG-12 implementation checks stay explicit. This target contract does not establish implementation or test completion. ADR-066 selects the pure-Go driver, ADR-069 fixes pool/retry policy, and ADR-070 fixes direct-database administration and polling. Accepted ADR-004 selects SQLite with WAL by default and reserves PostgreSQL for HA. ADR-024 selects a single controller with tested backup and restore for 1.0. PostgreSQL and HA are not built for 1.0.

## Authority and storage direction

The database is authoritative for networks, membership, public keys, addresses, policy, accounts, and audit.
It never contains node machine, WireGuard, or disco private keys.
The controller and relays never persist plaintext user traffic.
Relay queues are not a controller traffic archive.
See [controller architecture](../ARCHITECTURE/02-CONTROLLER.md).

One repository interface isolates persistence from domain behavior.
Phase 1 uses the accepted SQLite WAL single-host default (ADR-004).
Version 1.0 requires one controller with tested backup and restore (ADR-024).
PostgreSQL and HA are not built for 1.0.
See [the decision register](../../MEMORY/DECISIONS.md) and [the backlog](../../TASKS/BACKLOG.md).

## Logical table catalog

Names below are descriptive logical labels. Accepted P1 SQL identifiers,
columns, constraints and indexes are recorded in the physical-schema section
and the current DDL in the [embedded migrations](../../internal/controller/store/sqlite/migrations/).
Phase denotes introduction of the corresponding feature.

| Logical table | Required facts | Keys and relationships | Phase |
|---|---|---|---|
| Networks | Identity, name, prefixes, domain, configuration | Stable network key; parent of scoped facts | P1 |
| Nodes | Machine identity, network, lifecycle, metadata | Stable node key; exactly one network per baseline node | P1 |
| Node public-key history | Machine, node, disco public keys; applicable validity | Associated node; unambiguous active key ownership and rotation history | P1; disco use P2 |
| Address allocations | Assigned IPv4 and IPv6 | Network and node references; unique in-network allocation | P1 |
| Pre-auth credentials | Verification material, network, expiry, reuse policy, optional tags, consumption | Network reference; network-scoped unique lookup tag; race-safe single-use or reusable semantics (ADR-061, ADR-062) | P1 |
| Echo grants | Directed source/destination node pair, network, creator and creation time | Composite network/node foreign keys; unique directed pair; no self-grant (ADR-062) | P1 |
| Audit events | Actor, action, target, result context, event time | Associated mutation; applicable network scope | P1 |
| Enrollment retry bindings | Operation and public-key identity, credential/network, resulting node, commit time | Composite identity-bound retry key and scoped foreign keys (ADR-032, ADR-061) | P1 |
| Netmap outbox | Commit position, network policy revision, scope, change kind, commit time | Transactional committed publication and sequencer cutover (ADR-051, ADR-061) | P1 |
| Controller history epoch | Durable base incremented once per `serve` start | A single row supplies the high 32 bits of each wire epoch (ADR-114) | P1 |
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
Later-phase associations and historical records need separate schema review.
ADR-091 adds the host-admin-configured P1 numeric UDP endpoint per node (`nodes.endpoint`, migration 4); its change commits with audit, policy revision and outbox.
Migration 6 initializes `history_epoch` to zero. `NextHistoryEpoch` increments it in one transaction at `zedhub-controller serve` startup and refuses to wrap at `2^32-1` (ADR-114).
Migration 8 adds the relay map, public signing-key metadata and the revocation list (ADR-166, [specification](../../MEMORY/specs/P2-04-relay-tokens-and-map.md)). Issued relay tokens and private signing keys are never stored.
Dynamic candidate persistence (P2), liveness and compiled netmaps remain undecided.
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
P1 uniqueness and deletion rules follow ADR-061 and ADR-062 below; addresses are never reused
after removal in P1 (ADR-031). Echo grants use the accepted `echo_grants` table (ADR-062).
Client-supplied identifiers never constitute authorization evidence.
A valid foreign key does not replace an API permission check.
See [admin RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md).

## Node and credential lifecycle

At P1 enrollment the controller assigns `node-` followed by the first 6 machine-public-key bytes in hex; an administrator may rename the node. No agent-supplied name or protocol field is accepted (ADR-095). Node names are unique within a network, including retained tombstones, enforced by the migration-5 unique index on `(network_id,name)` (ADR-096). Pruned tombstone detail no longer reserves names or machine keys (ADR-142). A colliding generated base receives `-2`, `-3`, and subsequent decimal suffixes in the enrollment transaction; candidate checks are bounded by the existing node-row count plus one. A rename to an in-use name is rejected. Migration 5 does not rewrite legacy rows; duplicate names make startup migration fail closed.

Logical node states are pending, active, expired, disabled, and removed.
The accepted `nodes.state` CHECK admits only active, disabled, expired and
removed; devices waiting for a login or approval live in `join_requests`
(migration 15, ADR-205, ADR-206) and have no `nodes` row or addresses until
activated. Older agents (`1.0` to `1.2`) are still refused when
`require_approval = true`.
Transitions follow [node lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md).
P1 removal retains terminal node detail for 90 days (`initial value`, ADR-142).
Maintenance prunes older machine-key references, names, and other non-address
detail using its injected clock. The reservation (node ID, network, IPv4, IPv6)
survives indefinitely; removed addresses are never reused (ADR-031, ADR-050).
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
| Local passwords | Argon2id hashes only; ADR-137 initial parameters in P3: `64 MiB`, `3` passes, `1` lane (`initial value`) |
| API tokens | Token hashes; raw values never in audit or diagnostics |
| Pre-auth keys | Indexed keyed lookup tag plus salted verifier, version 1; raw token and pepper never stored (ADR-061) |
| Session cookies | Never raw audit payloads; validation representation is PG-12 |
| TOTP secrets | Sensitive verification material; encryption and custody are PG-12 |
| Controller TLS and relay-signing private keys | Server secrets; custody and storage location need deliberate design |
| OIDC configuration secrets | Protect when optional OIDC is enabled later (Q-05); never put real credentials in artifacts |

Public-key-only controller storage concerns node identity and traffic keys.
It does not eliminate the controller's own TLS and relay-signing secrets.
That distinction never permits importing a node private key.
Under ADR-037 and ADR-160, operators must run the live database on an
operator-managed full-volume-encrypted filesystem. Every backup
(P5-03, ADR-232) is encrypted in the `age` format (`filippo.io/age`) to one or
more operator-configured X25519 recipients; the host holds public recipients
only and the identity stays offline, with no unencrypted mode. Daily backups go
to a local root-only directory, keeping the newest 14 (`initial value`).
Supported volume mechanisms and rotation or loss of the pepper remain SG-05.
Database theft remains AB-22 even when passwords are hashed.

### Pre-auth credential representation (ADR-061)

Store `lookup_tag = HMAC-SHA-256(pepper, token)` and
`verifier = SHA-256(salt || token)` as separate 32-byte BLOBs, a random
32-byte per-credential salt, and `verifier_version = 1`. The 32-byte pepper
lives in a root-owned file with mode `0600`, outside the database directory, at
a configured path. Startup fails closed if it is missing, has the wrong size,
or has unsafe ownership or permissions (ADR-076). Locate one row
using `(network_id,lookup_tag)`, then compare the salted verifier in constant
time and enforce network scope, expiry, revocation and consumption policy.
Single-use consumption is an atomic conditional update in the serialized write
transaction. An identical committed identity-bound retry returns the existing
non-secret result without consuming again; a distinct second enrollment fails
for a consumed key (ADR-032, ADR-061). Never persist or log the token or pepper.
Losing the pepper invalidates outstanding pre-auth keys. Volume encryption
remains an operator duty and the full restore drill is required before release 1.0 acceptance (ADR-037,
ADR-076, ADR-159, SG-05).

## P1 physical schema (ADR-061, ADR-062, ADR-071)

The accepted R10/U54 option A contract has eight original application tables,
extended by `echo_grants` under ADR-062 and `installation` under ADR-071,
excluding Goose metadata. [P1-01 section 16.2.1](../../MEMORY/specs/P1-01-repository-and-audit.md#1621-exact-physical-ddl-adr-061-adr-062-adr-071) describes the initial schema.
Migrations 6 and 7 bring the total to twelve application tables, migration 8 to
sixteen, migrations 9 and 10 to twenty-two, migration 11 to twenty-three,
migration 12 to twenty-four, migration 14 to twenty-seven, migration 15 to
twenty-eight, migration 16 to thirty, migration 17 to thirty-two, and migration 18 to thirty-three.
All except `history_epoch` use SQLite `STRICT`. Random UUID identifiers are 16-byte BLOBs checked
for length. The retry table instead has its specified composite key, and the
outbox has its integer position key. Timestamps are signed 64-bit Unix seconds
in UTC; booleans are constrained integers. Never infer ordering from rowids.

| SQL table | Physical identity and integrity contract | Additional indexes |
|---|---|---|
| `installation` (ADR-071, migration 2) | Single-row installation id and bootstrap time; a uniqueness constraint permits at most one row | None |
| `networks` | `network_id` primary key; unique `name` and `ipv6_ula_prefix`; positive key lifetime, boolean approval flag, nonnegative durable `policy_revision`; prefixes and creation/update times | Unique constraints provide indexes |
| `nodes` | `node_id` primary key, network FK with delete restriction, globally unique 32-byte `machine_pubkey`, P1 state CHECK, unique `(network_id,node_id)` and `(network_id,name)`, name, nullable endpoint and lifecycle timestamps; `netmap_filter`, true when the last netmap was on protocol 1.2 or later (migration 13, ADR-203); `netmap_routes`, true when the last snapshot carried peer routes on protocol 1.5 or later (migration 18, ADR-214); nullable `owner_user_id` FK to `users(user_id)` with `ON DELETE RESTRICT` (migration 14, ADR-205) | `(network_id,state,node_id)`, `(network_id,created_at,node_id)`, partial `(removed_at,node_id) WHERE state = 'removed'`, partial `nodes_owner(owner_user_id,network_id) WHERE owner_user_id IS NOT NULL` |
| `node_public_keys` | `key_id` primary key; composite `(network_id,node_id)` FK with delete restriction; globally unique 32-byte node public key; nullable 32-byte disco key; key creation/expiry/supersession times; unique `(network_id,node_id,key_id)` | Partial unique `(node_id) WHERE superseded_at IS NULL`; `(network_id,node_id,created_at)` |
| `address_allocations` | `allocation_id` primary key; composite node/network FK with delete restriction; 4-byte IPv4 and 16-byte IPv6; unique `(network_id,ipv4)`, `(network_id,ipv6)` and `(network_id,node_id)`; allocation time | Unique constraints provide indexes |
| `preauth_credentials` | `credential_id` primary key; network FK with delete restriction; version 1; 32-byte salt, lookup tag and verifier; boolean reusable, nonnegative use count; creation/expiry/consumption/revocation times and creator; unique `(network_id,credential_id)` | Unique `(network_id,lookup_tag)`; `(network_id,expires_at,revoked_at)` |
| `enrollment_retry_bindings` | Primary key `(client_op_id,machine_pubkey)`; operation ID 1–128 bytes; 32-byte machine/node public keys; credential, network and node IDs; commit time; credential FK with delete restriction plus composite network/node and network/credential FKs | `(network_id,committed_at)` |
| `audit_events` | `event_id` primary key; nullable network id without a foreign key since migration 3, so it survives network deletion (ADR-087); actor/action/target/outcome, valid JSON metadata and event time | `audit_events_network_time (network_id,occurred_at,event_id)`, `audit_events_time (occurred_at,event_id)` |
| `netmap_outbox` | Positive `commit_pos INTEGER PRIMARY KEY AUTOINCREMENT`; network FK with delete restriction; nonnegative resulting policy revision, nullable 16-byte scoped node ID, change kind and commit time | `(network_id,commit_pos)` |
| `echo_grants` (ADR-062) | 16-byte `grant_id` primary key; 16-byte network, source-node and destination-node IDs; creation time and creator; composite source and destination FKs to `(network_id,node_id)`; unique `(network_id,source_node_id,dest_node_id)`; `source_node_id <> dest_node_id` | Unique directed-pair constraint provides lookup index |
| `history_epoch` (migration 6) | `singleton_key` primary key fixed at `1`, nonnegative integer `value` | None |
| `node_address_reservations` (migration 7) | `node_id` primary key, network FK with delete restriction, unique `(network_id,ipv4)` and `(network_id,ipv6)` | Unique constraints provide indexes |
| `relays` (migration 8) | `relay_id` primary key; unique `name` and 32-byte `identity_pubkey`; hostname, TLS server name, ports (`udp_relay_port` fixed at `0`, ADR-168), optional IPv4 and IPv6; a removed relay cannot be enabled | Partial `(enabled,name) WHERE removed_at IS NULL` |
| `relay_map_state` (migration 8) | `singleton_key` primary key fixed at `1`; nonnegative map `revision` and `feed_revision`; nullable installation-wide revocation cutoff | None |
| `relay_signing_keys` (migration 8) | 8-byte `key_id` primary key, unique 32-byte `public_key`, creation, activation, verify-until, retirement and compromise times; a compromised key must be retired. Never private bytes | Unique constraints provide indexes |
| `relay_revocations` (migration 8) | `revocation_id` primary key; network and node ID without foreign keys, so a block survives node pruning (ADR-142); cutoff, expiry, reason CHECK | `(expires_at,revocation_id)`, `(node_id,revoked_before_unix_s)` |
| `users` (migration 9) | `user_id` primary key; unique lowercase `username` of 3 to 64 bytes; display name; Argon2id hash; state `active`, `disabled` or `deleted`. A deleted account keeps its row without a hash, so its name is not reused | Partial `(created_at,user_id) WHERE state <> 'deleted'` |
| `totp_credentials` (migration 9) | `user_id` primary key and FK; state `pending` or `enabled`; encrypted secret with a 24-byte nonce and key version; last used time step | None |
| `totp_recovery_codes` (migration 9) | `code_id` primary key; user FK; 32-byte salt and verifier; use time. Never the code | Partial `(user_id,code_id) WHERE used_at IS NULL` |
| `role_bindings` (migration 9) | `binding_id` primary key; user FK; role; network FK with delete restriction, NULL exactly for `owner`; creation time and creator | Unique `(user_id,role)` for global and `(network_id,user_id,role)` for network roles; `(user_id)`; `(created_at,binding_id)` |
| `login_throttle` (migration 9) | `user_id` primary key and FK; failure count, next allowed time, lock end | None |
| `sessions` (migration 10) | `session_id` primary key; user FK; unique SHA-256 of the token, never the token; assurance level; idle and absolute expiry; revocation time and reason | Partial `(user_id,created_at,session_id) WHERE revoked_at IS NULL`; `(idle_expires_at)` |
| `api_tokens` (migration 17) | `token_id` primary key; user FK with cascade; unique SHA-256 of the token, never the token; scopes as a JSON array; optional network ID without a FK; expiry, last use, revocation time and reason | `(user_id,created_at,token_id)`; `(expires_at)` |
| `api_token_bindings` (migration 17) | `(token_id,binding_id)` primary key, both FKs with cascade: the role bindings that a token can use (ADR-213) | `(binding_id)` |
| `management_replays` (migration 11, ADR-199) | Primary key `(user_id,route_digest,key_digest)`; user FK with cascade; digest of the body; ID of the created or changed object; expiry after 24 hours. Never a response, a key or a body | `(expires_at)` |
| `policy_revisions` (migration 12, ADR-201) | `document_id` primary key; network FK with delete restriction; `revision` of the network at publication; schema version; JSON document of at most 64 KiB; author without a foreign key; creation time; origin `publish` or `echoImport`. Rows never change. `networks.policy_document_id` names the policy in force; NULL means that the echo grants decide | Unique `(network_id,revision)` |
| `tags` (migration 14, ADR-205) | 16-byte `tag_id` primary key; 16-byte `network_id` FK to `networks` with `ON DELETE RESTRICT`; `name` TEXT (1 to 32 bytes in SQL; code validates `[a-z][a-z0-9-]*`, max 128 tags per network, `initial value`); `created_at`, `updated_at`; unique `(network_id,name)` and `(network_id,tag_id)` | Unique constraints provide indexes |
| `node_tags` (migration 14, ADR-205) | Primary key `(network_id,node_id,tag_id)`; composite FKs to `nodes(network_id,node_id)` and `tags(network_id,tag_id)` with `ON DELETE RESTRICT`. Code caps tags per node at 16 (`initial value`). Rows are deleted when a node transitions to `removed` | `node_tags_tag(network_id,tag_id,node_id)` |
| `preauth_credential_tags` (migration 14, ADR-205) | Primary key `(network_id,credential_id,tag_id)`; composite FKs to `preauth_credentials(network_id,credential_id)` and `tags(network_id,tag_id)` with `ON DELETE RESTRICT`. Code caps tags per key at 16 (`initial value`). Deleting an unused tag also deletes its rows from unusable keys | `preauth_credential_tags_tag(network_id,tag_id)` |
| `join_requests` (migration 15, ADR-205, ADR-206) | 16-byte `request_id` primary key (future `node_id` for `enroll`); network FK with `ON DELETE RESTRICT`; `purpose` (`enroll`, `reauth`), nullable `node_id`, 32-byte `machine_pubkey` and `node_pubkey`, nullable `disco_pubkey`, `client_op_id` (1–128 bytes), `suggested_name` (<= 64 bytes), `state` (`awaiting_user`, `awaiting_approval`, `closed`), nullable `outcome` (`approved`, `rejected`, `expired`, `voided`), nullable 32-byte `code_hmac` (never plaintext code), nullable `credential_id` and `confirmed_by_user_id` (mutually exclusive), timestamps. CHECKs enforce `(purpose='reauth')=(node_id IS NOT NULL)`, `(state='closed')=(outcome IS NOT NULL)`, `(state='closed')=(closed_at IS NOT NULL)`, `(state='awaiting_user')=(code_hmac IS NOT NULL)`, and `expires_at > created_at`. Open rows capped at `16/net` and `256` global `awaiting_user`, `50/net` `awaiting_approval` (`initial values`). Closed rows pruned after `24 h` (`initial value`) | Partial unique `join_requests_open_machine`, `join_requests_open_node_pubkey`, `join_requests_code_hmac`; `join_requests_network_state`, `join_requests_state_expires`, `join_requests_client_op`, partial `join_requests_confirmed_by`, partial `join_requests_closed_at` |
| `dns_settings` (migration 16, ADR-209) | `singleton_key` primary key fixed at `1`; `base_domain` TEXT (`4` to `120` bytes, initialized to `zedhub.internal`); `updated_at` | None |
| `network_dns` (migration 16, ADR-209) | 16-byte `network_id` primary key and FK to `networks(network_id)` with `ON DELETE CASCADE`; `enabled` integer (`0` or `1`; missing row means disabled); `split_routes` JSON array TEXT (`<= 16,384` bytes, `json_valid`, `json_type = 'array'`, max `32` routes enforced in code); `updated_at` | None |
| `subnet_routes` (migration 18, ADR-214) | 16-byte `route_id` primary key; 16-byte `network_id` FK to `networks(network_id)` with `ON DELETE RESTRICT`; composite `(network_id,node_id)` FK to `nodes(network_id,node_id)` with `ON DELETE RESTRICT`; `prefix` TEXT (`4` to `43` bytes); `family` (`4` or `6`); `state` CHECK (`advertised`, `approved`, `withdrawn`, `revoked`); `advertised_at`, `updated_at`; nullable `approved_at`, `approved_by` (no FK to `users`), `revoked_at`, `revoked_by` (no FK to `users`); CHECKs tie `approved_*` to `approved` and `revoked_*` to `revoked`; `UNIQUE(network_id,node_id,prefix)`. Ended (`withdrawn` and `revoked`) rows are trimmed to `64` per node (`initial value`). | `subnet_routes_network_state(network_id,state,node_id,route_id)`, `subnet_routes_node(network_id,node_id,prefix)` |
| `exit_routes` (migration 19, ADR-216) | 16-byte `exit_id` primary key; the same foreign keys, `state` and time columns with their CHECKs as `subnet_routes`; `prefix` is `0.0.0.0/0` or `::/0`; `UNIQUE(network_id,node_id,prefix)`, so a node has at most two rows. Code allows 16 approved exit nodes per network (`initial value`) | `exit_routes_network_state(network_id,state,node_id)` |

Migration 15 also adds two cross-table triggers guarding `machine_pubkey` for `enroll` requests:
- `join_requests_no_existing_machine` (`BEFORE INSERT ON join_requests`): aborts if an open `enroll` row uses a `machine_pubkey` already in `nodes`.
- `nodes_no_open_enroll_machine` (`BEFORE INSERT ON nodes`): aborts if a new node uses a `machine_pubkey` held by an open `enroll` row.

Migration 14 also adds two SQLite triggers that enforce owner-or-tags mutual exclusion even if repository code fails (ADR-205):
- `node_tags_no_owner` (`BEFORE INSERT ON node_tags`): aborts if the target node has `owner_user_id IS NOT NULL`.
- `nodes_owner_no_tags` (`BEFORE UPDATE OF owner_user_id ON nodes`): aborts if the new `owner_user_id IS NOT NULL` and the node has any row in `node_tags`.

`DeleteTag` refuses deletion while a tag appears in `node_tags` or on a usable pre-auth key (unrevoked, unexpired, and reusable or unconsumed). `DeleteNetwork` deletes `preauth_credential_tags`, `tags`, `preauth_credentials` and `netmap_outbox` rows of a network without node history (ADR-217). Role bindings still block it. Soft-deleting a user (`deleteUserTx`) disables that user's `active` nodes (with `node_disabled` relay revocations) and sets `owner_user_id = NULL` on all nodes owned by that user in the same transaction. Ended `subnet_routes` rows (`withdrawn` and `revoked`) are trimmed to `64` per node (`initial value`) on route updates, revocations (keeping the just-revoked row), and node removal.

`policy_revision` has unsigned application semantics but SQLite INTEGER is
signed: reject an increment at `2^63-1` before any mutation. Outbox positions
are strictly increasing across committed events, not necessarily consecutive;
`AUTOINCREMENT` prevents reuse after pruning. Fail closed before exhaustion;
never wrap (ADR-061). Composite network-scoped relationships reject
cross-network links. Maintenance prunes old node and allocation rows but keeps address reservations indefinitely (ADR-142). It also runs `ExpireNodes` (ADR-205, ADR-206), moving `active` nodes (never `disabled`) whose active key has at most `300 s` left (`initial value`) to `expired`, and `MaintainJoinRequests` (round 88), closing overdue open requests (`outcome = 'expired'`, clearing `code_hmac`) and deleting closed rows older than `24 h` (`initial value`).

**PG-12 remains open:** Verify immediate-write support, Goose locking/transaction
and dirty-state behavior with the ADR-066 pinned `modernc.org/sqlite` driver,
and define the detailed upgrade compatibility matrix. ADR-069 settles pool
sizing and no automatic business-transaction retry; ADR-074 allows only bounded
busy retry for the initial WAL switch. Conformance evidence remains required.
`installation` is added by migration 2 without changing migration 1; its row
and the `system.bootstrap` audit event are written in one immediate transaction
(ADR-071). `echo_grants` is the ninth and `installation` the tenth P1 table;
`UNIQUE(network_id,lookup_tag)` is the accepted network-scoped uniqueness rule,
not a global uniqueness requirement (ADR-062). P2+ tables and REST idempotency
storage are outside the P1 schema. A P1 REST store requires a separately
approved contract (ADR-061, ADR-062). Migrations 4 and 5 add `nodes.endpoint`
(ADR-091) and unique `(network_id, name)` (ADR-096) on `nodes`. Migrations 6 and 7 add `history_epoch` (ADR-114) and `node_address_reservations` (ADR-142).

## Transactions and publication

Check authorization on each administrative request.
Commit the authorized mutation and its audit event in one transaction.
Concurrent revocation or scope changes cannot produce unauthorized commits.
Address allocation and credential redemption are race-safe.
An audit write failure prevents the admin mutation from committing.
Under ADR-061, every connection sets and verifies `PRAGMA foreign_keys=ON`
(effective value `1`), `PRAGMA busy_timeout=5000` (`initial value`),
`PRAGMA journal_mode=WAL` and `PRAGMA synchronous=FULL`. Fail connection
initialization if any effective setting cannot be confirmed. This per-connection
requirement follows ADR-061 even where R10/U54 mentions database-open scope.
Every write begins with `BEGIN IMMEDIATE` or the pinned driver's verified
equivalent before read-modify-write decisions. Keep transactions short; no
network, signature or user-wait I/O occurs inside them. ADR-069 sets maximum
`4` open and `4` idle connections (`initial values`); P1-13 measures contention
before these values change. Still busy after the ADR-061 timeout returns a
distinct safe busy error (`store.ErrBusy`), rolling back any active transaction.
No business transaction is automatically retried; the caller decides whether
to attempt it again. At connection setup only, switching a new database to WAL
may retry on `SQLITE_BUSY` in 15 ms steps, bounded by `busy_timeout` (ADR-074).
No other initialization operation retries. This bounded WAL setup retry is
distinct from SQLite's configured busy wait and from ADR-032 enrollment retry.
Pinned-driver conformance remains PG-12.

Publish netmaps only from committed state.
Rollback cannot leave subscribers with a newly authorized peer or route.
ADR-030/ADR-051 select a transactional outbox. Every netmap-visible mutation,
its network `policy_revision` increment, audit row and outbox row commit in the
same transaction; rollback changes none of them. A consistent committed read
returns view inputs, network revision and the matching outbox high-water commit
position for the per-view sequencer cutover. Notify subscribers only after
successful commit; dispatchers re-read committed state. Fresh snapshots are
required on reconnect/restart; P1 makes no resumable-replay promise (ADR-061).
Under ADR-114, `zedhub-controller serve` increments the durable counter in one immediate transaction at startup.
The hub uses that base in the high 32 bits of `history_epoch` and a subscription counter in the low 32 bits. This keeps epochs increasing across restarts and resubscriptions independently of the clock.

### Direct-database admin CLI and outbox polling (ADR-070)

`zedhub-controller admin ...` opens the database directly through the repository,
with the daemon running or stopped. Only root may invoke it. The database and
its directory are root-owned and root-only (`0600` files, `0700` directory);
protect WAL and SHM sidecars under the same boundary (ADR-070). While SQLite has the
database open, check these files by metadata only: closing any descriptor of one
drops that process's SQLite locks on it. Refuse non-root
callers before state access and refuse dirty, older, or newer schemas without mutation.
The CLI requires effective UID 0 before state access (ADR-075, ADR-080); its audit
actor is the host command plus subcommand. Caller-controlled values such as
`SUDO_USER` are neither recorded nor trusted (ADR-075). No admin socket or new
network surface is added (ADR-035, ADR-070). The CLI defines exit codes `0` through `7` in `internal/controller/admin/admin.go`.
The P1-to-P3 bootstrap handoff remains PG-01. Pinned-driver behavior and the supported
upgrade matrix remain PG-12. Infer no downgrade or repair path.

Each CLI mutation and its audit event share one immediate transaction under
ADR-069/070. Netmap-visible changes also commit policy revision and outbox row
atomically (ADR-051). The daemon polls committed outbox rows with new
`commit_pos` values every `1 second` (`initial value`, ADR-070), preserving
ADR-051 snapshot/high-water cutover and ordering. A separate CLI process cannot
rely on in-memory notifications; rolled-back changes are invisible. Propagation
may lag by the poll interval plus delivery; this is not a measured latency
guarantee. Retention preserves rows needed by live sequencers.

## Audit reads and writes (P3-10, ADR-210)

P3-10 adds no migration or index. Migration 3 already provides the two time indexes above. `QueryAuditEvents` applies the caller's role bindings and filters in SQL before `ORDER BY` and `LIMIT`. It requests one extra matching row to decide whether to issue a cursor. Pages sort by `(occurred_at, event_id)` descending by default. `order=asc` and the internal `ListAuditEvents` wrapper use ascending order. Each export batch opens a new read transaction.

`BenchmarkQueryAuditEvents` uses `100000` events across ten networks. The slowest query took `116 ms` on one developer laptop (ADR-210). This measurement is not a target or a bound on rows scanned.

`AuditInput.Validate` rejects unknown actions. The API projects `metadata_json` through the [action catalog](../../MEMORY/specs/P3-10-audit-api-and-export.md#164-audit-action-catalog) on read. Existing events keep their original data. New `grant.revoke` events target the deleted grant ID. Initial `role.grant` events target the binding ID. Account deletion records one `role.revoke` per binding in its original scope with `reason: userDeleted`, in the same transaction as the global `user.delete`. `session.revoke` records `revokedCount`.

## Retention (ADR-061)

Retain outbox rows for 30 days (`initial value`), but never prune by wall-clock
age alone while a live in-process sequencer may still refer to the position.
Bounded maintenance transactions may prune only after confirming no active
subscriber requires those rows. Otherwise defer pruning and alert on disk
growth. `PruneOutbox` implements this, but nothing calls it yet (PG-61). Pruning never changes policy revisions or reuses commit positions.

Prune removed-node detail strictly older than 90 days (`initial value`, ADR-142),
keeping detail at the cutoff or younger. Migration 7 backfills
`node_address_reservations` from existing allocations; allocation inserts reserve
addresses atomically. Reservations retain only node ID, network, IPv4 and IPv6
indefinitely and continue to block both automatic and static address reuse
(ADR-031, ADR-050). Maintenance deletes dependent detail before the node row,
with at most 1000 total detail rows per transaction (`initial value`, ADR-141);
remaining work continues on subsequent controller poll ticks. A failed pass is
logged and retried after 1 s to 30 s (initial values) without stopping the
controller (ADR-153). Removed-node pruning uses the injected clock and does
not delete or rewrite audit events or policy revisions.
Retain identity-bound retry bindings for 30 days (`initial
value`); after expiry the tuple is a new request and a consumed credential still
cannot enroll another node. Keep revoked/expired credentials for audit; never
purge credentials while retry bindings reference them.

Audit rows are append-only in ordinary operations. `PruneAuditEvents` deletes
rows with `occurred_at < now - 365 days`, oldest first by `(occurred_at, event_id)`.
It keeps rows at the cutoff. Maintenance requests one batch of at most `1000`
rows per due pass. A full batch continues on the next pass. A short or empty
batch defers the next check for `1 h` (Q-10, ADR-141, ADR-210, `initial values`).

Only a nonempty batch inserts a global `audit.prune` event in the same
transaction. The actor is `system:retention`, the target type `audit_events`,
the target ID `NULL` and the outcome `success`. Metadata records `deletedCount`
and `cutoffAt` (RFC 3339 UTC). A failed insert or commit rolls back the deletes.
Operational logs have a separate `30 days` retention (`initial value`).
Referential integrity still applies to every prune.

## Migration policy

Versioned, reviewed SQL migrations are embedded in the controller binary and
applied with the Goose library before the controller serves requests (ADR-036).
The daemon upgrades older schemas forward in order at startup; the admin CLI
does not migrate and refuses older, dirty, or newer schemas (ADR-080).
Migration runs hold a migration lock and record the installed schema version;
startup does not serve while a required migration is pending or fails.
SQLite writes use short transactions with serialized read-modify-write
operations. Adoption of Goose is conditional on verifying its locking and
transaction behavior with the pinned SQLite driver (PG-12).
Test interruption and failure; never leave a partially usable authorization schema.
Take a recoverable backup before destructive changes.
ADR-061 fixes the DDL, keys, indexes, P1 retention, credential columns, write
transaction direction and SQLite settings. Concrete pinned-driver/Goose locking,
transactional DDL rollback and dirty-state detection remain PG-12 verification
requirements, together with the detailed supported upgrade compatibility matrix.
Mixed-controller HA migration requirements are outside 1.0 (ADR-024).
Do not promise automatic downgrade after a destructive migration.

Backups contain sensitive membership and account state.
Follow [backup and restore](../DEVOPS/02-BACKUP-AND-RESTORE.md) for custody and restore testing.
**Restoring `history_epoch` (ADR-114, ADR-123, ADR-159, ADR-161)**
Restoring an older database backup can lower the durable base. Agents refuse snapshots with a lower `history_epoch` than they already installed (ADR-030, AB-10) and a `policy_revision` below their stored floor. Under ADR-161 (amending ADR-123), restore adds `1,048,576` (`2^20`, `initial value`) to the `history_epoch` base (refusing on 32-bit overflow), raises every network's `policy_revision` by `4,294,967,296` (`2^32`, `initial value`), sets every active node to `disabled`, and revokes every pre-auth key, admin session and API token. All of this commits with its audit events in one transaction before serving. Pre-restore netmaps are rejected. An audit record outside the database is not required. A node enrolled after the backup is unknown and must re-enroll; its old address can be assigned to another node (an accepted exception to ADR-031's no-reuse rule). The relay map and relay feed revisions rise by `2^32` too, so relays accept the restored controller (ADR-232). A drill in containers passed on 2026-12-31; one on real hosts is required before release 1.0 acceptance (ADR-159).
Q-10 accepts audit retention of one year and operational logs of 30 days, both initial values.
Node/address and retry/outbox retention follow the separate ADR-061 rules above.

### Dirty migration and incompatible schema recovery (ADR-061)

Run ordered embedded up-migrations under the verified lock before binding any
listener. A newer schema rejects an older binary; current-version startup does
not rerun migrations. Require a consistent SQLite online backup before a
destructive or data-rewriting migration (ADR-037). Migration SQL failure,
schema validation failure, or a dirty/incomplete version stops startup before
serving. Never automatically clear migration state, rerun an uncertain
non-idempotent migration, or downgrade.

For a dirty migration, stop every controller process; preserve DB/WAL/SHM and
safe diagnostics; take/verify an encrypted consistent incident backup if still
readable; inspect the exact migration version and transaction outcome. Restore
the last verified compatible backup. ADR-061 requires recovery from backup and
overrides R10/U54's reviewed-forward-repair alternative. Tooling for inspection
and pinned-driver dirty-state handling remain implementation checks under PG-12.
Ambiguous migration outcomes require restore rather than guessing. Restart only
after integrity checks, `PRAGMA foreign_key_check`, schema-version validation
and repository smoke checks pass. The restore drill does not cover a dirty
migration, so this part is a target procedure.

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
| Distinct second use of a consumed key rejected; identical committed retry returns only the existing result (ADR-061) | P1 | AB-01 |
| Network-scoped tag lookup; duplicate tag within a network rejected; equal synthetic tag bytes may exist in different networks; cross-network retry credential FK rejected (ADR-061, ADR-062) | P1 | AB-01, AB-15 |
| Echo-grant duplicate, self-grant and cross-network composite-FK rejection; create/delete `policy_revision`, audit and outbox atomicity including rollback (ADR-062) | P1 | AB-15, AB-21 |
| Strictly monotonic committed outbox positions under concurrent writers and after pruning/restart; policy-revision overflow fails before mutation (ADR-061) | P1 | AB-21; repository ordering evidence |
| Durable base incremented in one transaction on `serve` start, nonzero wire epochs increasing across restarts independent of clock, post-restart snapshots accepted and lower-epoch replays refused (ADR-114) | P1 | AB-10, AB-21 |
| All four effective pragmas verified per pooled connection; dangling and cross-network FKs fail (ADR-061) | P1 | AB-15 |
| Dirty/failed migration refuses startup with no listener; backup recovery checks precede serving (ADR-061) | P1 | AB-21; migration recovery evidence |
| Maximum 4 open/4 idle connections (`initial values`); immediate-write busy exhaustion returns distinct `store.ErrBusy` with no automatic transaction retry/background replay or partial audit/outbox effects; only the initial WAL switch may retry busy in bounded 15 ms steps (ADR-069/074) | P1 | AB-21; contention/conformance evidence |
| Non-root CLI refused before state access; dirty/newer schemas refused without mutation; root-only database/directory/WAL/SHM boundary (ADR-070) | P1 | AB-20 host-privilege parallel, AB-21 |
| Separate root CLI process commits mutation/audit/revision/outbox atomically; daemon observes new `commit_pos` on the controlled 1-second poll (`initial value`), delivers in order without in-memory notification; rollback is never observed (ADR-070/051) | P1 | AB-01, AB-21; cross-process publication evidence |
| Audit-failure rollback and secret-free output | P1 | AB-21 |
| Scoped policy, membership, and lifecycle invariants | P3 | AB-11, AB-12, AB-13 |
| Cross-network identifiers and role assignments rejected | P3 | AB-15 |
| Token hashes, revocation, scope checks | P4 | AB-16 |
| Advertisement and approval separation | P4 | AB-18, AB-19 |
| Restore testing and database-theft exposure assessment | P5 | AB-22 |
| Optional network lock and compromised-controller limits | P5 | AB-24 |

Use [test strategy](../TESTING/00-TEST-STRATEGY.md) and [the abuse catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md).
Network lock direction is approved by ADR-138 for Phase 5 design; ADR-019 remains Proposed until that design is accepted.
Database constraints alone do not prevent a compromised controller from admitting rogue members.

## Open gaps

These gaps from the [backlog](../../TASKS/BACKLOG.md) affect the data model and the protocols it stores state for.

| ID | Unresolved work | Affected contract |
|---|---|---|
| PG-08 | Version support beyond P1 protocol 1.0 (ADR-067, ADR-083); protocol `1.3` login/approval and `RotateNodeKeyRequest` are implemented (ADR-205, ADR-206, ADR-208; round 89 verified on the lab VM) | [Control](../PROTOCOL/00-CONTROL-PROTOCOL.md) |
| PG-10 | Disco cryptography, encoding, hint transport, candidate safety, scheduling, mappings | [Disco](../PROTOCOL/02-DISCO-MESSAGES.md) |
| PG-11 | Relay framing, UDP security, tokens, proxies, cross-relay paths | [Relay](../PROTOCOL/03-RELAY-PROTOCOL.md) |
| PG-12 | ADR-061/062 settle P1 schema/settings/verifier/retention/recovery; ADR-066 selects the driver; ADR-069 fixes pool/immediate-write/no-retry/distinct-busy policy; ADR-080 fixes daemon forward migrations and CLI schema refusal. Still verify pinned-driver/Goose behavior and define the supported multi-version upgrade matrix | This document and P1-01 section 16 |
| PG-01 | ADR-070/075/080 settle root-only direct-DB CLI, effective-UID-0 check, host-command attribution, schema refusal, no admin socket and daemon polling. P1-to-P3 bootstrap handoff remains open | P1-03 sections 11, 16, 17, 22 |
| SG-05 | Supported encrypted volumes, pepper rotation and loss, and a restore drill on real hosts remain open. ADR-076 fixes the root-only external pepper file; ADR-160 sets `age` backup encryption and 14-day retention (`initial value`); backup and restore exist since P5-03 (ADR-232, `AB-22`) and passed a drill in containers | At-rest storage and operations |
| SG-01 | Offline expiry, revocation, cached authority, clocks, rotation overlap | Control, netmap, relay, lifecycle |
| SG-03 | Message, queue, connection, probe, timing, rate-limit budgets | All [protocol documents](../PROTOCOL/00-CONTROL-PROTOCOL.md) |

Resolve each affected gap through the feature-specification and decision process before implementing that contract.
