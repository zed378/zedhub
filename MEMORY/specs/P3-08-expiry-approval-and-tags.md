# P3-08 — Expiry, Re-authentication, Approval, and Tags

**Status:** In progress. Round 87 (owners, tags and expiry in the controller) and round 88 (join requests, approval, interactive login and protocol `1.3`) are implemented; round 88 verification is `RESULTS PENDING`. Round 89 (online key rotation without a new login, `zedhub up --reauth`, removal of a single expired peer, and lab scenarios) is planned and does not work yet. The console login page is planned for `P4-02`, so today a user confirms a code only through the REST routes. `ADR-205` and `ADR-206` were accepted by delegation; the owner can reopen them.

This specification aligns Phase 3 card [P3-08](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-08--expiry-re-authentication-approval-and-tags) with `ADR-205`. It covers node owners, tags, join requests and approval, uniform 5-minute expiry checks, online key rotation, in-place re-authentication, protocol `1.3` additions, and three delivery rounds (`87`, `88`, `89`).

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | `P3-08`, Phase 3 (Policy, Identity, and DNS). Surfaces: `controller`, `agent`, `cli`, `db`, `protocol`. Depends on `P3-04`, `P3-06`, and `P3-07` (all `DONE` in `TASKS/PROGRESS.md`). |
| Baseline and authoring date | Baseline 2026-12-02; authored on 2026-12-27, aligned to `ADR-205` and `ADR-206`. Phase 2 exit is accepted by delegation (`ADR-194`, rest work in `PG-53`). Not production acceptance. |
| Decisions | Accepted: `ADR-006`, `ADR-010`, `ADR-011`, `ADR-021`, `ADR-024`, `ADR-025`, `ADR-026`, `ADR-030`, `ADR-031`, `ADR-032`, `ADR-034`, `ADR-036`, `ADR-038`, `ADR-040`, `ADR-044`, `ADR-045`, `ADR-046`, `ADR-048`, `ADR-051`, `ADR-054`, `ADR-055`, `ADR-057`, `ADR-060`, `ADR-061`, `ADR-062`, `ADR-067`, `ADR-068`, `ADR-069`, `ADR-070`, `ADR-072`, `ADR-075`, `ADR-076`, `ADR-080`, `ADR-082`, `ADR-083`, `ADR-161`, `ADR-162`, `ADR-166`, `ADR-167`, `ADR-170`, `ADR-171`, `ADR-173`, `ADR-174`, `ADR-189`, `ADR-190`, `ADR-194`, `ADR-195`, `ADR-196`, `ADR-197`, `ADR-198`, `ADR-199`, `ADR-201`, `ADR-202`, `ADR-203`, `ADR-204`, `ADR-205`, `ADR-206`. Proposed: `ADR-019` (network lock, Phase 5). Open backlog: `SG-01`, `SG-15`, `PG-18` (primary); `PG-08`, `PG-12`, `SG-02`, `SG-03`, `SG-10`, `SG-16`, `SG-17`, `Q-06`. |
| Traceability | `FR-01`..`FR-10`, `FR-12`..`FR-14`, `FR-22`, `FR-33`, `FR-36`, `FR-37`; `NFR-08`..`NFR-14`, `NFR-16`..`NFR-21`, `NFR-29`, `NFR-30`; `AC-04`, `AC-05`, `AC-07`, `AC-16`, `AC-18`, `AC-28`; `AB-01`, `AB-02`, `AB-13`, `AB-15`, `AB-21` (primary) and `AB-04`, `AB-05`, `AB-10`, `AB-12`, `AB-20` (regressions). |
| Review roles | Controller/storage, agent/key-storage, protocol, security, and operator reviewers. No named assignees. |

No new `ADR`, `FR`, `NFR`, `AC`, `AB`, `PG`, or `SG` identifiers are allocated here.

## 02 — Problem and intended outcome

Today, nodes join only with pre-auth keys (`internal/controller/challenge/handler.go`, `internal/controller/store/sqlite/repo_enrollment.go`). `nodes.state` allows only `active`, `disabled`, `expired`, and `removed` (`00001_p1_schema.sql`). Networks refuse `require_approval = true` with `store.ErrApprovalUnsupported` (`repo_networks.go`, `repo_enrollment.go`). `runPreAuthKeyCreate` rejects tags (`internal/controller/admin/admin_p105.go`). No Go code reads `owner_user_id` or tags yet. Several expiry checks omit the 5-minute `ADR-045` margin (section 22.3). Agents cannot rotate keys online or re-authenticate in place.

After all three rounds of `P3-08` ship:

1. Nodes support human owners (`owner_user_id`) and network-scoped tags, with mutual exclusion enforced by code and triggers (round 87).
2. All expiry checks apply `not_after - 5 min` (`initial value`, `ADR-045`), and the controller moves expired nodes to `expired` with relay revocation (round 87).
3. Waiting devices live in `join_requests` (not `nodes`), carry their future node ID, have no addresses or netmap, and appear as `state: "pending"` over REST (round 88).
4. Interactive enrollment uses a short code, fingerprint check, and `POST` confirmation; networks with `require_approval = true` hold every new device until approved (round 88).
5. Active nodes rotate WireGuard and disco keys without extending expiry, expired nodes re-authenticate in place without losing IDs or addresses, and protocol `1.3` agents drop an expired peer alone (round 89).

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| Included | Migration 14 wiring (owners, tags, pre-auth key tags, owner-or-tags triggers); uniform 5-minute expiry margin, expiry sweep, forced expiry; migration 15 (`join_requests`); interactive login without a pre-auth key; `require_approval` activation; protocol `1.3` messages; online key rotation and in-place re-authentication; per-peer expiry on protocol `1.3`; `test/lab` scenarios; `AB-01`, `AB-02`, `AB-13`, `AB-15`, `AB-21` tests. |
| Excluded | Local accounts, TOTP, recovery codes (`P3-01`); browser sessions and CSRF (`P3-02`); OIDC (`P3-03`); RBAC middleware (`P3-04`); ACL grammar and compiler (`P3-05`, `P3-06`); packet filter (`P3-07`); internal DNS (`P3-09`); audit REST API (`P3-10`); API tokens and console UI (`P4-01`..`P4-03`); subnet/exit routes (`P4-04`, `P4-05`); backup/restore implementation (`P5-03`); machine-key rotation (`SG-10`); network lock (`ADR-019`, Proposed). |
| Out of baseline scope | L2 bridging, mobile clients, multi-network nodes (`Q-06`), SaaS identity, Kubernetes operators, copied VPN code. |
| Dependencies | `P3-01`, `P3-02`, `P3-04`, `P3-05`, `P3-06`, and `P3-07` are `DONE`. `P3-09` waits on `P3-08`. `P5-03` implements the restore behavior of `ADR-205` point 11. |

## 04 — Actors, ownership and permissions

Permission names follow [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) (`ADR-026`) and `ADR-198`.

| Actor | Scope | Permitted `P3-08` actions | Denied actions and boundaries |
|---|---|---|---|
| `owner` | Global | `network:update` (`requireApproval`, `nodeKeyLifetimeSeconds`); `node:read`, `node:update` (rename, disable, enable, expire), `node:approve`, `node:tag`, `node:delete`; tag catalog CRUD; `preauthkey:*` (tags need `node:tag`); confirm interactive login (activates directly). | Cannot upload/export private keys; cannot enable an expired node; cannot combine owner and tags on one node. |
| `network-admin` | One bound network | Same actions strictly inside the bound network. | Cross-network IDs return `404` (`ADR-198`). |
| `network-auditor` | One bound network | `node:read`, `preauthkey:read` (includes tag metadata), tag catalog read, list open `join_requests`. | All mutations, approvals, tag changes, forced expiry, and confirmations (`403`). |
| `member` | Own nodes in one bound network | Confirm own interactive login (waits for approval if `require_approval = true`); `node:read`, `node:update` (rename, disable), `node:delete` on nodes where `owner_user_id == caller.UserID`. | Denied `node:enable`, `node:expire`, `node:approve`, `node:tag`, `preauthkey:*`, and tag catalog CRUD. Loses `Own` access when a node is tagged. |
| Host OS admin (`root`) | Controller host | `zedhub-controller admin` commands (section 17), including `node set-owner`. Actor: `host command: admin <subcommand>` (`ADR-075`). | Cannot bypass expiry checks on `enable` or set both owner and tags. |
| Active `zedhubd` | Self node | Online node-key and disco-key rotation (`protocol 1.3`, `AUTHENTICATE`). | Cannot approve itself, alter tags or owner, or extend `expires_at` by rotation alone. |
| Joining or expired `zedhubd` | Self device | Start interactive login or re-authentication (`protocol 1.3`), redeem a pre-auth key, wait on the bound stream. | No netmap, peer list, relay map, or relay tokens until active. Cannot claim tags or owner IDs. |
| Cloudflare Tunnel edge (`ADR-021`, `ADR-034`) | Control transit | Trusted TLS terminator in the reference topology. | Can read and alter codes, confirmation pages, and netmaps. Holds no node private keys or user plaintext. |

## 05 — User flows and state transitions

Every state change runs in one `BEGIN IMMEDIATE` transaction (`withWriteTx` in `internal/controller/store/sqlite/open.go`) with its `audit_events` row (`Hard rule 8`). Netmap-visible changes also increment `networks.policy_revision`, append `netmap_outbox`, and (where applicable) insert `relay_revocations` in the same transaction. Unlisted transitions return `store.ErrInvalidTransition` (`409`).

### 5.1 Join-request transitions (`join_requests`, round 88)

Open rows are those with `state IN ('awaiting_user', 'awaiting_approval')`. Closed rows have `state = 'closed'` and a final `outcome`.

| Prior state | Next state / `outcome` | Actor and guard | Audit action |
|---|---|---|---|
| `Absent` | `awaiting_user` | Joining/expired `zedhubd` (`protocol 1.3`, empty `preauth_key`, `new_code = true`). Valid `ENROLL` proof. Accounts and `--public-origin` configured. Capacity checks pass (section 07). `request_id` is generated (future `node_id` for `enroll`). | `join_request.create` |
| `Absent` | `awaiting_approval` | Pre-auth key holder (`protocol 1.3`) on a network with `require_approval = true` (`ADR-205` point 2). Valid key redeemed atomically (single-use key is consumed). | `join_request.create` |
| `awaiting_user` | `awaiting_user` | Same device, same `client_op_id`, `new_code = true`, at least `30 s` (`initial value`, `JoinReplaceIntervalSeconds`) after `updated_at`. Replaces `code_hmac` and resets `expires_at` to `now + 10 min` (`initial value`). | `join_request.create` |
| `awaiting_user` | `awaiting_approval` | Signed-in `member` (with a role in the network, `ADR-206` point 8) confirms valid code and matching `machineFingerprint` via `POST /api/v1/enrollments/confirm` on a network with `require_approval = true`. For `reauth`, only the node owner, an `owner`, or a `network-admin` may confirm (`ADR-206` point 3; handled directly without entering `awaiting_approval`). Sets `confirmed_by_user_id`, clears `code_hmac`, resets `expires_at` to `now + 24 h` (`initial value`). | `join_request.confirm` |
| `awaiting_user` | `closed` / `approved` | Signed-in user (with a role in the network, `ADR-206` point 8; global `owner` owns the node, `ADR-206` point 9) confirms on a network with `require_approval = false`, OR `owner`/`network-admin` confirms on any network (`ADR-205` point 2). For `reauth`, only the node owner, an `owner`, or a `network-admin` may confirm (`ADR-206` point 3), and no second approval is needed (`ADR-206` point 5). For `enroll`, closes the request before inserting `nodes` (`node_id = request_id`, `state = 'active'`) with allocated IPs and `owner_user_id = caller`. For `reauth`, updates existing node key and expiry (section 5.2). | `join_request.confirm` (REST) |
| `awaiting_user`, `awaiting_approval` | `closed` / `voided` | Same device starts a new `client_op_id` at least `30 s` after `updated_at` (`reason: "superseded"`), confirming account is deleted or owner of a `reauth` target node is deleted (`reason: "userDeleted"`, `ADR-206` point 8), or empty network is deleted (`reason: "networkDeleted"`). Clears `code_hmac`. There is no per-code wrong-attempt counter (`ADR-206` point 7). Restore invalidation (`ADR-205` point 11) is planned for `P5-03`. | `join_request.void` |
| `awaiting_user` | `closed` / `expired` | Maintenance sweep (`MaintainJoinRequests`) when `expires_at <= nowUnix` (`10 min` TTL, `initial value`). Clears `code_hmac`. | `join_request.expire` |
| `awaiting_approval` | `closed` / `approved` | `owner`, `network-admin` (`node:approve`), or host `root`. Fails if the confirming account is no longer active or has no role in the network (`ADR-206` point 8). Optional tags require `node:tag` and force `owner_user_id = NULL`. For `enroll`, closes the request before inserting `nodes` (`node_id = request_id`, `state = 'active'`) with allocated IPs. For `reauth`, updates existing node (section 5.2) and refuses `tagIds`. | `node.approve` |
| `awaiting_user`, `awaiting_approval` | `closed` / `rejected` | `owner`, `network-admin` (`POST .../reject`, permission `node:approve`), or host `root` (`admin node reject`) rejects an open request. Single-use pre-auth keys stay consumed (`ADR-206` point 6). No `nodes` row or IP reservation is created. | `node.reject` |
| `awaiting_approval` | `closed` / `expired` | Maintenance sweep (`MaintainJoinRequests`) when `expires_at <= nowUnix` (`24 h` TTL, `initial value`). Single-use pre-auth keys stay consumed (`ADR-206` point 6). | `join_request.expire` |

### 5.2 Node lifecycle transitions (`nodes`)

The `nodes.state` SQL CHECK constraint remains `('active', 'disabled', 'expired', 'removed')` (`00001_p1_schema.sql`). `store.NodeState` (`internal/controller/store/types.go`) does not gain `pending`.

| Prior state | Next state | Actor and guard | Audit action | Outbox / relay cutoff |
|---|---|---|---|---|
| `Absent` | `active` | Pre-auth key (`require_approval = false`), direct interactive confirm, or approval of an `enroll` `join_request`. Copies key tags (`owner_user_id = NULL`) or sets confirming user (`owner_user_id`). Allocates IPv4/IPv6; `expires_at = now + node_key_lifetime_s`. | `node.enroll`, `join_request.confirm`, or `node.approve` | `node.enrolled` / no cutoff |
| `active` | `active` (key rotation) | Self `zedhubd` (`protocol 1.3`, `AUTHENTICATE` proof). New unused `node_pubkey` (and optional `disco_pubkey`). Keeps `node_id`, addresses, owner/tags, and old `expires_at`. | `node.key.rotate` | `node.key.rotated` / `key_rotated` |
| `active` | `active` (pre-expiry re-auth) | Approved `reauth` request or valid pre-auth key (`require_approval = false`). New unused `node_pubkey` (optional `disco_pubkey`). Sets `expires_at = now + node_key_lifetime_s`. | `node.reauth` | `node.reauth` / `key_rotated` |
| `active` | `disabled` | `owner`, `network-admin`, `member` (`Own`), host `root`, or user soft-delete (`ADR-205` point 6). | `node.disable` | `node.state.disabled` / `node_disabled` |
| `disabled` | `active` | `owner`, `network-admin` (`node:update`), or host `root`. Guard: `active_key.expires_at - 300 > nowUnix` (`ADR-045`). | `node.enable` | `node.state.active` / no new cutoff |
| `active` | `expired` | `owner`, `network-admin` (`node:update/expire`), or host `root` (forced `expire`, clamps `expires_at = min(expires_at, nowUnix)`), OR maintenance sweep (`ExpireNodes`) when `active_key.expires_at - 300 <= nowUnix`. | `node.expire` | `node.state.expired` / `node_expired` |
| `disabled` | `expired` | `owner`, `network-admin` (`node:update/expire`), or host `root` (forced `expire`, clamps `expires_at = min(expires_at, nowUnix)`). Time never expires a `disabled` node (`ADR-206` point 1). | `node.expire` | `node.state.expired` / `node_expired` |
| `expired` | `active` | Approved `reauth` request (interactive login or valid pre-auth key with matching tags, `ADR-205` point 8, `ADR-206` points 2–4). New unused `node_pubkey` (optional `disco_pubkey`). Preserves `node_id`, addresses, name, endpoint, owner, and tags. Sets `expires_at = now + node_key_lifetime_s`. | `node.reauth` | `node.reauth` / `key_rotated` |
| `active`, `disabled`, `expired` | `removed` | `owner`, `network-admin`, `member` (`Own`), or host `root` (`node:delete`). Deletes `node_tags` in `transitionNodeTx`. Terminal tombstone; reservations stay indefinitely (`ADR-031`, `ADR-142`). | `node.remove` | `node.state.removed` / `node_removed` |
| `removed` | Any | Denied forever while tombstone exists (`ADR-032`, `ADR-162`, `ADR-206` point 2). | None | None |

In-place attribute changes (no state transition):
- **Rename (`node:update`):** non-`removed` nodes; unique `(network_id, name)`; audit `node.rename`.
- **Set/clear tags (`node:tag`):** non-`removed` nodes (`owner`, `network-admin`, host `root`). Setting any tag atomically sets `owner_user_id = NULL`. Removing the last tag leaves `owner_user_id = NULL`. Audit `node.tags.set`; increments `policy_revision`; outbox `node.tags.updated` (implemented, round 87); policy warnings are appended to audit metadata without blocking (`ADR-197`).
- **Set owner (host `root` only, `ADR-205` point 6):** untagged, unowned, non-`removed` node only. Audit `node.owner.set`; increments `policy_revision`; outbox `node.owner.updated` (implemented, round 87).

There is no `expired -> pending` transition.

### 5.3 Summary of key flows

1. **Interactive login (round 88):** `zedhub up --network <uuid> --login` sends `ENROLL` on `protocol 1.3` with empty `preauth_key` and `new_code = true`, receives `EnrollPending` once with `user_code`, `login_origin`, and `expires_at_unix_s`, and the controller closes the stream. The CLI prints the origin, `XXXX-XXXX` code, expiry, and `machine_fingerprint`, then polls every `20 s` (`initial value`, `EnrollPollInterval`) with `new_code = false` on a fresh `Connect` stream. The signed-in user calls `POST /api/v1/enrollments/lookup`, compares the fingerprint, and calls `POST /api/v1/enrollments/confirm` with `userCode` and `machineFingerprint` (no console page yet; `P4-02`). The result is either an active node (`EnrollResponse` on the next poll) or `awaiting_approval` until `node:approve`.
2. **Pre-auth with approval (round 88):** `ENROLL` (`protocol 1.3`) with a pre-auth key on a `require_approval = true` network consumes a single-use key and creates an `awaiting_approval` row in `join_requests`, returning `EnrollPending` (`ENROLL_PENDING_STATE_AWAITING_APPROVAL`) and closing the stream. No `nodes` row or IP exists until `node:approve`. A pre-auth key with the exact same tags as an existing `active` or `expired` node renews it at once without a second approval (`1.3` only, `ADR-206` points 4–5).
3. **Stream drop and poll recovery (round 88):** A waiting device holds no stream. Every poll opens a fresh `Connect` stream with a fresh `ENROLL` proof and the same `client_op_id` to retrieve the `EnrollPending` state or `EnrollResponse`. On `expired`, `enrollment-pending.json` stays and a new `--login` call sends `new_code = true`; on `rejected`, the agent removes `enrollment-pending.json` so the next `up` starts a new `client_op_id`.
4. **Online key rotation and in-place re-auth (round 89, planned):** See sections 11.1 and 14.4.

## 06 — Functional requirements

| Requirement | `P3-08` obligation | Observable result | Planned test |
|---|---|---|---|
| `FR-01` | Nodes, join requests, tags, and pre-auth keys belong to one network. | Cross-network operations return `404` / fail closed. | `TestAB15_Lifecycle_CrossNetworkTagApproveConfirm` |
| `FR-02` | Pre-auth keys carry optional immutable tags; redemption copies them with `owner_user_id = NULL`. | Enrolled node has key tags and no owner; referenced tags resist delete. | `TestPreAuthKey_TagsCopiedAndOwnerless` |
| `FR-03` | Interactive login without a pre-auth key binds the confirming user as owner. | Confirmed device creates a node with `owner_user_id = caller`. | `TestInteractiveEnroll_HappyPathAndOwner` |
| `FR-04` | `require_approval = true` holds every new device in `join_requests` until approved. | Waiting device gets no `nodes` row, no IPs, no netmap, no relay token. | `TestApproval_PendingGetsNoAccessUntilApproved` |
| `FR-05` | Enforce separate `join_requests` and `nodes` transition tables. | Unlisted transitions return `store.ErrInvalidTransition` / `409`. | `TestLifecycle_FullTransitionMatrix` |
| `FR-06` | Rotation and re-auth keep `node_id`, IPv4, and IPv6. | Same ID and addresses before and after. | `TestKeyRotation_PreservesIDAndAddresses` |
| `FR-07`, `FR-22` | TLS 1.3 and Ed25519 machine-key proof required for enroll, rotate, and re-auth. | Bad proof or replay creates no row and grants no access. | `TestAB02_InteractiveAndRotateProofRequired` |
| `FR-10`, `FR-12` | Controller stores public keys only. | DB and wire messages carry zero private bytes. | `TestAB21_Lifecycle_NoPrivateKeysOrCodesLogged` |
| `FR-33` | 5-minute expiry margin everywhere; rotation keeps old `expires_at`. | Node moves to `expired` at `not_after - 5 min`; rotation never extends it. | `TestAB13_ExpiryCutoffAndRotationNoExtend` |
| `FR-36` | Every mutation commits with its `audit_events` row. | Injected audit fault leaves zero partial change. | `TestSQLite_P308_AuditFailureRollsBack` |
| `FR-37` | Expose REST routes under `/api/v1` with RFC 9457 errors. | Section 17 routes enforce `ADR-026` / `ADR-198`. | `TestREST_P308_RoutesAndErrors` |

## 07 — Quality targets and measurement

Scale context (`Q-02`, `ADR-126`): `5` networks, `50` nodes per network (`250` total). All figures below are **`initial value`** unless marked `target`.

| Parameter | Value | Label | Basis |
|---|---|---|---|
| Default node-key lifetime | `180 days` | `initial value` | `ADR-006`, `DefaultNodeKeyLifetime` (`admin.go`) |
| Expiry cutoff margin | `5 min` (`300 s`) before `not_after` | `initial value` | `ADR-045`, `ADR-205` point 7 |
| Offline netmap lease | `24 h` max from issue | `initial value` | `ADR-045` |
| Expiry warning in `zedhub status` | `7 days` before `not_after` | `initial value` | Planned (round 89) |
| Agent lease/expiry check interval | `1 s` | `initial value` | `receiver.go` (`RunLeaseMonitor`) |
| Relay token stop before key expiry | `10 min` (`5 min` token + `5 min` margin) | `initial value` | `repo_relays.go` (`RelayKeyExpiryMarginSeconds`) |
| Interactive short code | `8` chars (`XXXX-XXXX`), 32-char unambiguous uppercase alphabet (`40` bits CSPRNG) | `initial value` | New in `P3-08` |
| Short-code TTL (`awaiting_user`) | `10 min` (`600 s`) | `initial value` | New in `P3-08` |
| Approval-wait TTL (`awaiting_approval`) | `24 h` (`86400 s`) | `initial value` | New in `P3-08` |
| Code lookup rate limit | `5/min` per account (and trusted source IP when verified). No per-code wrong-attempt counter (`ADR-206` point 7) | `initial value` | Matches `ADR-195`, `ADR-206` |
| Open `awaiting_user` requests | `16` per network, `256` global | `initial value` | New in `P3-08` (`AB-05`) |
| Open `awaiting_approval` requests | `50` per network | `initial value` | New in `P3-08` (`AB-05`) |
| Tags per network / per node or key | `128` / `16` | `initial value` | New in `P3-08` (`AB-04`) |
| Tag name length | `1..32` bytes (`[a-z][a-z0-9-]*`) | `initial value` | `00014_owners_and_tags.sql`, `P3-05` local name rule |
| Fan-out after state/tag change | `<= 5 s` | `target` | `ADR-126` |
| Controller resident memory at `Q-02` | `<= 256 MiB` | `target` | `ADR-126` |

## 08 — Architecture and trust boundaries

```text
Browser (signed-in user) --HTTPS/TLS 1.3--> zedhub-controller (REST + gRPC)
                                              |-- SQLite (BEGIN IMMEDIATE):
zedhubd (1.3 stream)     --gRPC/TLS 1.3--->   |     nodes, node_public_keys,
  - private keys local                        |     tags, node_tags, preauth_credential_tags (m14),
  - 1.3 per-peer expiry                       |     join_requests (m15, planned),
  - .next key swap (planned)                  |     relay_revocations, audit_events, netmap_outbox
                                              |
zedhub-relay (Linux)     <--FetchState 30s----+
```

- **Private keys:** never leave `zedhubd` (`Hard rule 1`).
- **Controller trust:** fully trusted for membership, tags, approval, and expiry until optional Phase 5 network lock (`ADR-019`, Proposed).
- **Cloudflare Tunnel (`ADR-021`, `ADR-034`):** trusted control-plane edge; can observe/alter codes, pages, and netmaps.
- **Server-only metadata:** tags, `owner_user_id`, and `join_requests` never enter netmaps (`AB-12`).
- **Secret handling:** short codes, pre-auth keys, and confirmation material are never logged or audited (`AB-21`).

## 09 — Control protocol contract

### 9.1 Supported minor versions (`internal/controlproto/limits.go`)

`MinSupportedProtocolMinor` stays `0`. Round 88 raises `MaxSupportedProtocolMinor` to `3` (`ADR-205` point 10). Unknown fields remain rejected on every version (`internal/controlproto/prescan.go`, `internal/controlproto/validate.go`). Version negotiation (`ADR-048`, `ADR-083`) picks the highest common minor. `buf lint` and `buf breaking` status for round 88 is `RESULTS PENDING`.

| Minor | Status | What it carries |
|---|---|---|
| `1.0` | Implemented | Phase 1 base: `hello`, `challenge`, `proof`, `enroll` (pre-auth), `netmap` with `echo_grants` and `inbound_grants`, optional `keepalive` (`accepts_keepalive`). |
| `1.1` | Implemented (`ADR-167`) | Adds `relay_map`, `relay_token_request`/`response`, `disco_public_key`, `set_disco_key`, `call_me_maybe`, `home_relay_id`/`set_home_relay`, `candidates`/`publish_candidates` (`proto/zedhub/control/v1/control.proto`). |
| `1.2` | Implemented (`ADR-202`, `ADR-203`, `ADR-204`) | Adds `PolicyFilter` (`policy_filter` on `NetmapSnapshot`, `policy_filter_update` on `NetmapDelta`). `nodes.netmap_filter` tracks whether a node's last netmap was `>= 1.2` (`filterMinor = 2` in `internal/controller/netmap/hub.go`). |
| `1.3` | Implemented for login/approval (round 88; `RESULTS PENDING`) | Keeps all `1.2` fields (including `PolicyFilter`) and adds `EnrollRequest.new_code`, `EnrollPendingState`, `EnrollPending`, and `ControllerMessage.enroll_pending` (section 9.3). Key rotation, in-place `reauth`, and per-peer monotonic expiry on the agent remain planned for round 89. |

### 9.2 Challenge operation reuse (`ADR-054`)

`MachineChallengeOperation` stays unchanged (`AUTHENTICATE = 1`, `ENROLL = 2`):
- Interactive login, pending approval, and renewal via pre-auth key (round 88) all use `ENROLL = 2` (empty `node_id`, bound to `network_id`).
- Online key rotation and in-place re-authentication (round 89, planned) use `AUTHENTICATE = 1` (bound to existing `network_id` and `node_id`).

### 9.3 Protocol `1.3` messages (`zedhub.control.v1`, `minMinor: 3`)

Implemented in round 88 (`proto/zedhub/control/v1/control.proto`):

```protobuf
message EnrollRequest {
  ProveMachineChallengeRequest proof = 1;
  bytes preauth_key = 2;   // empty asks for a login on protocol 1.3
  bytes node_public_key = 3;
  bytes disco_public_key = 4;
  bytes client_op_id = 5;  // 1..128 bytes
  // Protocol 1.3 only. new_code asks for a code; without it the request
  // only asks what became of an earlier one (ADR-206).
  bool new_code = 6;
}

enum EnrollPendingState {
  ENROLL_PENDING_STATE_UNSPECIFIED = 0;
  ENROLL_PENDING_STATE_AWAITING_LOGIN = 1;
  ENROLL_PENDING_STATE_AWAITING_APPROVAL = 2;
  ENROLL_PENDING_STATE_REJECTED = 3;
  ENROLL_PENDING_STATE_EXPIRED = 4;
}

// Returned instead of EnrollResponse on protocol 1.3; the controller then
// closes the stream and the device sends the same EnrollRequest later.
message EnrollPending {
  EnrollPendingState state = 1;
  string user_code = 2;     // only with a new code; controller keeps no copy
  string login_origin = 3;  // https://host[:port], set while awaiting login
  int64 expires_at_unix_s = 4;
}

// On ControllerMessage:
//   EnrollPending enroll_pending = 13;
```

Validation (`internal/controlproto/enroll.go`, `validate.go`, `prescan.go`):
- `new_code` is rejected unless `minor >= 3` and `preauth_key` is empty.
- `enroll_pending` (max `512` wire bytes) is rejected unless `minor >= 3`.
- `user_code` (max `9` bytes, `XXXX-XXXX`) is allowed only with `AWAITING_LOGIN` and must be canonical (`joincode.IsCanonical`).
- `login_origin` (max `MaxLoginOriginBytes = 267` bytes, `https://host[:port]` in printable ASCII, no `@` or `%`) is required with `AWAITING_LOGIN` and must be empty otherwise.
- `expires_at_unix_s` must be positive for `AWAITING_LOGIN` and `AWAITING_APPROVAL`, and `0` for `REJECTED` and `EXPIRED`.
- The controller does not send `machine_fingerprint` on the wire; the agent computes `joincode.Fingerprint(identity.PublicKeys().Machine)` locally.

Planned for round 89 (not in `control.proto` yet):

```protobuf
// Planned (round 89): sent on a 1.3 stream after AUTHENTICATE proof (active node).
// Rotates node_pubkey (and optional disco_pubkey) without extending expires_at.
message RotateNodeKeyRequest {
  bytes new_node_public_key = 1;          // 32-byte X25519, globally unused
  bytes new_disco_public_key = 2;         // optional 32-byte X25519
  bytes client_op_id = 3;                 // 1..128 bytes
}

message RotateNodeKeyResponse {
  SelfNode self = 1;                      // same node_id, addresses, and expires_at
}

// Planned (round 89): sent on a 1.3 stream after AUTHENTICATE proof for an expired
// or active node.
message ReauthRequest {
  bytes new_node_public_key = 1;          // 32-byte X25519, globally unused
  bytes new_disco_public_key = 2;         // optional 32-byte X25519
  bytes preauth_key = 3;                  // empty for interactive re-auth
  bytes client_op_id = 4;                 // 1..128 bytes
}
```

### 9.4 Behavior of older `1.0`, `1.1`, and `1.2` agents

| Scenario | `1.0` / `1.1` / `1.2` agent | `1.3` agent |
|---|---|---|
| Pre-auth enroll, `require_approval = false` (tagged or untagged) | Works unchanged (tags stay server-side). | Works unchanged. |
| Enroll when `require_approval = true` | Refused (`store.ErrApprovalUnsupported`, gRPC `FailedPrecondition`); cannot wait in `join_requests`. | Waits via `EnrollPending` and receives `EnrollResponse` on a later poll after approval. |
| Pre-auth key renewal of an existing `active` or `expired` node | Refused (`AllowPending` is false on `< 1.3`). | Renews at once without a second approval when key tags match the node (`ADR-206` points 4–5). |
| Interactive login (empty `preauth_key`) | Refused (`InvalidArgument`). | Supported when accounts and `--public-origin` are configured (round 88). |
| Expiry cutoff (`not_after - 5 min`) | Enforced via `CheckLease` (`receiver.go`); closes whole gate on earliest expiring peer (`ADR-205` point 9). | Per-peer expiry removal is planned for round 89. |
| Online key rotation / `zedhub up --reauth` | Unavailable; expired nodes use `zedhubd --reset-identity` (`ADR-162`). | Planned for round 89. |

### 9.5 Digest parity (`internal/netmapdigest/digest.go`)

Tags, `owner_user_id`, `require_approval`, and `join_requests` are excluded from every digest domain (`AuthorizationDigestDomain`, `AuthorizationDigestDomainV2`, `EnvelopeDigestDomain`..`EnvelopeDigestDomainV5`). Protocol `1.3` reuses the `1.2` `PolicyFilter` digest rules (`ADR-202`).

## 10 — Data plane and WireGuard

- **WireGuard `AllowedIPs`:** unchanged (`Hard rule 6`). Rotation and re-auth push the new `node_public_key` with identical `allowed_ips` behind the deny barrier (`ADR-029`, `ADR-055`).
- **Waiting and expired devices:** receive no peer entries and no open packet gate. On expiry, `CheckLease` closes the gate and drops overlay traffic (`receiver.go`).
- **No plaintext fallback (`Hard rule 3`).**

## 11 — Agent and local host integration

### 11.1 Crash-safe key rotation (`zedhubd`, round 89)

Files under `stateDir` (`0700`, mode `0600`, `ADR-038`):
1. Write new private keys to `node.key.next` and `disco.key.next` (`planned`, `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW`, `0600`, `fsync`). Write `client_op_id` to `key-rotation-pending.json` (`planned`, no private bytes).
2. Send `RotateNodeKeyRequest` or `ReauthRequest` with public halves only.
3. On commit, rename `.next` over `node.key` / `disco.key`, `fsync` `stateDir`, delete `key-rotation-pending.json`, and `fsync`.
4. Update `Receiver`'s `selfNodePubKey` (currently immutable in `internal/agent/netmap/receiver.go`, which returns `ErrIdentityMismatch` on key change) or reconstruct `Receiver` before the new snapshot arrives. Reconfigure WireGuard and reconnect.
5. On startup with pending `.next` files, retry with the same `client_op_id`; finish step 3 if committed, else delete `.next`. Never delete both keys.

### 11.2 CLI and local socket (`zedhub`)

- **Round 88 (implemented):** `zedhub up --network <uuid> --login` (cannot be combined with `--preauth-key-file`, `--preauth-key-stdin`, or `--abandon-pending`) prints `login_origin`, `user_code`, local `machine_fingerprint`, and expiry to stdout only (never logged, `AB-21`), and polls every `20 s` (`initial value`, `controlproto.EnrollPollInterval`) with `new_code = false` until connected, rejected (exit `5`), expired (exit `5`), or interrupted (exit `7`). With `--json`, each state change emits a JSON line. On first-call `BUSY` with `--login`, the CLI retries for up to `40 s` (`initial value`). For `up --preauth-key-file` / `--preauth-key-stdin` in a `require_approval = true` network, the CLI clones the key buffer per poll (since `localclient.Call` wipes it) and clears its copy on exit; the daemon rejects `up` without `--login` or a key (`NOT_ENROLLED`).
- **Round 89 (planned):** `zedhub up --reauth [--preauth-key-file <path> | --preauth-key-stdin]` re-authenticates in place without deleting `identity.json`.
- **Round 89 (planned):** `zedhub status` adds lifecycle state, `expires_at` (`RFC 3339` UTC), `expiring_soon` (`<= 7 days`, `initial value`), and `rotation_pending` — never codes, keys, or tokens.
- Socket permissions stay restricted to root and the operator group (`ADR-044`, `AB-20`). `zedhubd --reset-identity` (`ADR-162`) remains the recovery command for removed nodes and older agents.

## 12 — NAT traversal, roaming and path selection

- Rotation and re-auth replace the disco key together with the WireGuard node key (`ADR-173`, `ADR-174`). Peers reset probing for that peer and re-confirm paths before switching (`ADR-170`).
- Waiting (`join_requests`) and `expired` devices publish no candidates or home relay and receive no `call-me-maybe` hints (`AB-12`).
- Roaming (`ADR-189`, `ADR-190`) cannot extend expiry or lease.

## 13 — Relay behavior and resource limits

- `LookupRelayTokenEligibility` (`internal/controller/store/sqlite/repo_relays.go`) already requires both nodes `active` and `expires_at > nowUnix + 300`.
- `insertRelayRevocationTx` (`repo_relays.go`) already supports `node_expired`, `node_disabled`, `node_removed`, and `key_rotated` (`00008_relays.sql`, `internal/controller/store/relays.go`). Relays fetch state every `30 s` (`initial value`, `ADR-166`).
- Open `join_requests` rows never appear in relay eligibility or token requests.
- Interactive enroll admission is bounded independently from `ADR-060` authentication workers (`AB-05`).

## 14 — Keys, enrollment and lifecycle

### 14.1 Interactive enrollment and anti-phishing (`ADR-205` point 3, `ADR-206`, round 88)

- Device proves machine key (`ENROLL` on `protocol 1.3`, empty `preauth_key`, `new_code = true`) and creates a `join_requests` row (`state = 'awaiting_user'`). Requires configured accounts and `--public-origin` on the controller; otherwise `challenge.Handler.login` returns `store.ErrApprovalUnsupported` (`FailedPrecondition`).
- Short code (`internal/joincode`): `8` chars (`XXXX-XXXX`), alphabet `23456789ABCDEFGHJKLMNPQRSTUVWXYZ` (`40` bits CSPRNG, `initial value`). Store only `code_hmac = HMAC-SHA-256(pepper, "zedhub/join-code/v1\x00" + canonical_code)` using the `ADR-076` pepper file. The controller sends the code once in the response to `new_code = true` and keeps no copy; `new_code = true` replaces an open code at most once every `30 s` (`initial value`, `JoinReplaceIntervalSeconds`). Never log or audit the code.
- Machine fingerprint (`internal/joincode`): `SHA-256("zedhub/machine-fingerprint/v1\x00" || machine_pubkey)[:16]` formatted as eight 4-hex groups separated by dashes (128 bits). Computed independently by controller and agent.
- Two-step authenticated REST flow (`internal/controller/httpapi/joinroutes.go`): `POST /api/v1/enrollments/lookup` then `POST /api/v1/enrollments/confirm` (both require session cookie, `Origin`, and `X-CSRF-Token`, `ADR-196`; no `Idempotency-Key`, no link, no `GET`). The console page is planned for `P4-02`, so today confirmation uses the REST routes directly.
- `confirm` takes `userCode` and `machineFingerprint` (not `requestId`). Malformed, unknown, expired, and not-permitted codes (no role in the network, or wrong user for a `reauth` node) all return the same `404` (`urn:zedhub:problem:not-found`). A wrong fingerprint returns `409` (`urn:zedhub:problem:fingerprint-mismatch`) without closing the request.
- Rate limit: `5/min` per account shared by `lookup` and `confirm` (`initial value`, `joinLimit` in `httpapi/api.go`; no per-code wrong-attempt counter, `ADR-206` point 7; source IP is not checked in `joinLimit` yet).
- Approval: `owner` or `network-admin` confirmation activates directly (global `owner` owns the node, `ADR-206` point 9); `member` confirmation on a `require_approval = true` network moves the row to `awaiting_approval` (`ADR-205` point 2). Confirmation of a `reauth` request by the node owner or an admin activates immediately without a second approval (`ADR-206` point 5).
- Retry: the device holds no stream while waiting and sends the same `EnrollRequest` (with `new_code = false`) every `20 s` (`initial value`). On `expired`, `enrollment-pending.json` is kept; on `rejected`, `enrollment-pending.json` is removed so the next `up` gets a new `client_op_id`.

### 14.2 Approval (`ADR-205` points 1–2, `ADR-206`, round 88)

- `repo_networks.go` (`UpdateNetwork`) and `repo_enrollment.go` (`EnrollNode`) allow `require_approval = true`. Older agents (`1.0`–`1.2`) are still refused with `store.ErrApprovalUnsupported` (`FailedPrecondition`) on a `require_approval = true` network because `AllowPending` is set only for `minor >= 3`.
- Turning `require_approval` on affects new enrollments only; already-`active` nodes stay `active`. Turning it off does not auto-approve open `awaiting_approval` requests.
- Every new device waits when `require_approval = true`, including pre-auth key holders; single-use pre-auth keys are consumed when creating the request and stay consumed on rejection or expiry (`ADR-206` point 6).
- A pre-auth key with the exact same tags as an existing `active` or `expired` node renews it immediately without a second approval (`1.3` only, `ADR-206` points 4–5).
- Approving a pre-auth `enroll` request copies any tags from `preauth_credential_tags` onto the new node (`owner_user_id = NULL`), plus any optional `tagIds` supplied at approval (requiring `node:tag`). Approving a `reauth` request rejects non-empty `tagIds`.
- `POST /networks/{net}/nodes/{node}/reject` has its own route (permission `node:approve`) and rejects open requests. `DELETE /networks/{net}/nodes/{node}` is unchanged (removes nodes only).

### 14.3 Owners and tags (`ADR-205` points 4–6, round 87)

- Tags are network-scoped with immutable 16-byte `tag_id` and unique per-network `name` (`[a-z][a-z0-9-]*`, `1..32` bytes `initial value`). Policy references `tag:<tag_id>` (`ADR-197`).
- **Owner-or-tags invariant:** enforced in `withWriteTx` and by SQLite triggers `node_tags_no_owner` and `nodes_owner_no_tags` (`00014_owners_and_tags.sql`). Setting a tag clears `owner_user_id` to `NULL`; removing the last tag leaves it `NULL`.
- **Pre-auth key tags:** creating a key with tags requires `preauthkey:create` and `node:tag`; tags are immutable on the key (`ADR-205` point 5).
- **Tag deletion:** `ON DELETE RESTRICT` and a check in `DeleteTag` refuse deleting a tag held by any node or usable pre-auth key (`409`, `ADR-205` point 5). Links from unusable keys are deleted with the tag.
- **Existing nodes:** stay `owner_user_id = NULL`; only `zedhub-controller admin node set-owner` assigns an owner (`ADR-205` point 6).
- **Account lifecycle (`repo_accounts.go`):** deleting an account (`deleteUserTx`) disables its owned nodes (with `relay_revocations` `node_disabled`, revision bump, outbox) and sets `owner_user_id = NULL`. Disabling an account or revoking its role changes no node row; `user:` and `group:` stop matching in `P3-05`.

### 14.4 Key rotation and re-authentication (`ADR-205` point 8, round 89)

- **Key rotation (`active -> active`):** authenticated `1.3` request; replaces active row in `node_public_keys`, preserves `node_id`, addresses, owner/tags, and **keeps the old `expires_at`**.
- **Re-authentication (`expired -> active`, or renewal of an `active` node at any time):** requires interactive login or a valid pre-auth key for the same network. Machine key alone is never enough. Creates a `join_requests` row with `purpose = 'reauth'` and `target_node_id = existing node_id`. On approval, supersedes the old `node_public_keys` row, preserves `node_id` and addresses, and sets `expires_at = now + node_key_lifetime_s`.
- Machine keys do not rotate in `P3-08` (`SG-10`).

### 14.5 Uniform 5-minute expiry margin (`ADR-205` point 7, round 87)

All controller checks must apply `expires_at - 300 > nowUnix` (with overflow guard matching `hub.go`'s `applyEventToSubscriberLocked`), removing the mismatch listed in section 22.3:
- `challenge/handler.go`: `VerifyAndConsumeProof`, `VerifyAndEnroll`.
- `repo_enrollment.go`: `tryEnrollmentRetry`, `SetNodeDiscoKey`, `isAllowedP1Transition`.
- `repo_grants_netmap.go`: `ReadNetworkSnapshotForNodeAt`.
- `netmap/hub.go`: `initializeSubscriberLocked`, `compileSnapshotViewForVersion`.

## 15 — Identity, admin authorization and network ACL

- A tagged node has `owner_user_id = NULL`, so it matches `tag:`, `node:`, `ip:`, and `cidr:`, and never matches `user:` or `group:` (`ADR-205` point 4; updated in [P3-05](P3-05-acl-policy-language.md#151-selector-dictionary)).
- All REST mutations require a completed `P3-02` session (TOTP for `owner` and `network-admin`, `ADR-195`), `Origin`, and `X-CSRF-Token` (`ADR-196`), and re-check permissions inside `withWriteTx` (`ADR-198`).
- `POST .../expire` requires `node:update` for `owner` or `network-admin` only (`member` gets `403`, matching `01-ADMIN-RBAC.md`).
- Policy warnings on tag/owner/expiry changes follow `ADR-197`.

## 16 — Data model, transactions and migration

Current migrations run `1`–`15` (`28` application tables). `laterApplicationTables` in `internal/controller/store/sqlite/migrations.go` registers through migration `15` (round 88).

### 16.1 Migration 14 (wired in round 87)

`internal/controller/store/sqlite/migrations/00014_owners_and_tags.sql` defines:
- `ALTER TABLE nodes ADD COLUMN owner_user_id BLOB REFERENCES users(user_id) ON DELETE RESTRICT` and index `nodes_owner(owner_user_id, network_id) WHERE owner_user_id IS NOT NULL`.
- `tags` (`tag_id`, `network_id`, `name`, `created_at`, `updated_at`; `UNIQUE(network_id, name)`, `UNIQUE(network_id, tag_id)`).
- `node_tags` (`network_id`, `node_id`, `tag_id`; index `node_tags_tag`).
- `preauth_credential_tags` (`network_id`, `credential_id`, `tag_id`; index `preauth_credential_tags_tag`).
- Triggers `node_tags_no_owner` and `nodes_owner_no_tags`.

`nodes` is **not** rebuilt. Round 87 registers `tags`, `node_tags`, and `preauth_credential_tags` in `laterApplicationTables` (version `14`), deletes `node_tags` in `transitionNodeTx` when transitioning a node to `removed` (so `PruneRemovedNodes` does not need to touch `node_tags`), deletes `preauth_credential_tags` and `tags` in `DeleteNetwork` for empty networks, and updates `deleteUserTx` (`repo_accounts.go`) to call `releaseNodesTx`.

### 16.2 Migration 15: `join_requests` (implemented, round 88)

File: `internal/controller/store/sqlite/migrations/00015_join_requests.sql`. Registered in `laterApplicationTables` at version `15`.

```sql
CREATE TABLE join_requests (
    request_id BLOB NOT NULL PRIMARY KEY CHECK (length(request_id) = 16),
    network_id BLOB NOT NULL CHECK (length(network_id) = 16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    purpose TEXT NOT NULL CHECK (purpose IN ('enroll', 'reauth')),
    node_id BLOB NULL CHECK (node_id IS NULL OR length(node_id) = 16),
    machine_pubkey BLOB NOT NULL CHECK (length(machine_pubkey) = 32),
    node_pubkey BLOB NOT NULL CHECK (length(node_pubkey) = 32),
    disco_pubkey BLOB NULL CHECK (disco_pubkey IS NULL OR length(disco_pubkey) = 32),
    client_op_id BLOB NOT NULL CHECK (length(client_op_id) BETWEEN 1 AND 128),
    suggested_name TEXT NOT NULL CHECK (length(suggested_name) <= 64),
    state TEXT NOT NULL CHECK (state IN ('awaiting_user', 'awaiting_approval', 'closed')),
    outcome TEXT NULL CHECK (outcome IS NULL OR outcome IN ('approved', 'rejected', 'expired', 'voided')),
    code_hmac BLOB NULL CHECK (code_hmac IS NULL OR length(code_hmac) = 32),
    credential_id BLOB NULL CHECK (credential_id IS NULL OR length(credential_id) = 16),
    confirmed_by_user_id BLOB NULL CHECK (confirmed_by_user_id IS NULL OR length(confirmed_by_user_id) = 16)
        REFERENCES users(user_id) ON DELETE RESTRICT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    closed_at INTEGER NULL,
    FOREIGN KEY (network_id, node_id) REFERENCES nodes(network_id, node_id) ON DELETE RESTRICT,
    FOREIGN KEY (network_id, credential_id) REFERENCES preauth_credentials(network_id, credential_id) ON DELETE RESTRICT,
    CHECK ((purpose = 'reauth') = (node_id IS NOT NULL)),
    CHECK ((state = 'closed') = (outcome IS NOT NULL)),
    CHECK ((state = 'closed') = (closed_at IS NOT NULL)),
    CHECK ((state = 'awaiting_user') = (code_hmac IS NOT NULL)),
    CHECK (confirmed_by_user_id IS NULL OR credential_id IS NULL),
    CHECK (state <> 'awaiting_user' OR credential_id IS NULL),
    CHECK (state <> 'awaiting_user' OR confirmed_by_user_id IS NULL),
    CHECK (state <> 'awaiting_approval' OR confirmed_by_user_id IS NOT NULL OR credential_id IS NOT NULL),
    CHECK (expires_at > created_at)
) STRICT;

CREATE UNIQUE INDEX join_requests_open_machine ON join_requests(machine_pubkey) WHERE state <> 'closed';
CREATE UNIQUE INDEX join_requests_open_node_pubkey ON join_requests(node_pubkey) WHERE state <> 'closed';
CREATE UNIQUE INDEX join_requests_code_hmac ON join_requests(code_hmac) WHERE state = 'awaiting_user' AND code_hmac IS NOT NULL;
CREATE INDEX join_requests_network_state ON join_requests(network_id, state, created_at, request_id);
CREATE INDEX join_requests_state_expires ON join_requests(state, expires_at, request_id);
CREATE INDEX join_requests_client_op ON join_requests(client_op_id, machine_pubkey);
CREATE INDEX join_requests_confirmed_by ON join_requests(confirmed_by_user_id) WHERE state <> 'closed' AND confirmed_by_user_id IS NOT NULL;
CREATE INDEX join_requests_closed_at ON join_requests(closed_at, request_id) WHERE state = 'closed';
```

**ID rule:** for `purpose = 'enroll'`, `request_id` is the exact `node_id` copied into `nodes` on activation (`ADR-205` point 1). For `purpose = 'reauth'`, `node_id` is the existing node ID.

**Nullable columns by case:**

| Case | `node_id` | `code_hmac` | `disco_pubkey` | `confirmed_by_user_id` | `credential_id` | `outcome` / `closed_at` |
|---|---|---|---|---|---|---|
| `enroll`, interactive, `awaiting_user` | `NULL` | non-`NULL` | optional | `NULL` | `NULL` | `NULL` |
| `enroll`, interactive, `awaiting_approval` | `NULL` | `NULL` | optional | non-`NULL` | `NULL` | `NULL` |
| `enroll`, pre-auth, `awaiting_approval` | `NULL` | `NULL` | optional | `NULL` | non-`NULL` | `NULL` |
| `reauth`, interactive, `awaiting_user` | non-`NULL` | non-`NULL` | optional | `NULL` | `NULL` | `NULL` |
| `reauth`, pre-auth | (no row; renewed at once) | — | — | — | — | — |
| Any `closed` row | unchanged | `NULL` | optional | unchanged | unchanged | non-`NULL` |

**Cross-table uniqueness for `machine_pubkey`:** enforced in `withWriteTx` and by triggers `join_requests_no_existing_machine` (`BEFORE INSERT ON join_requests` for open `enroll` rows) and `nodes_no_open_enroll_machine` (`BEFORE INSERT ON nodes`).

`getNodeRecordTx` and `ListNodes` (`repo_enrollment.go`) keep their inner `JOIN address_allocations` because waiting devices are not in `nodes`.

### 16.3 Maintenance sweeps (`internal/controller/serve/maintenance.go`)

Bounded passes within `store.MaxMaintenanceBatchRows` (`1000`, `initial value`):
- **Round 87 (implemented):** `ExpireNodes` moves `active` nodes only (never `disabled`, `ADR-206` point 1) with `active_key.expires_at - 300 <= nowUnix` to `expired` (with `relay_revocations`, `policy_revision`, outbox, audit).
- **Round 88 (implemented):** `MaintainJoinRequests` closes open `join_requests` past `expires_at` (`outcome = 'expired'`, clearing `code_hmac`, actor `system:join-expiry`, action `join_request.expire`), and deletes closed `join_requests` older than `ClosedJoinRetentionSeconds` (`24 h`, `initial value`).

### 16.4 Repository methods and audit actions

Implemented on `store.Repository`:
- Round 87: `CreateTag`, `RenameTag`, `DeleteTag`, `GetTag`, `ListTags`, `SetNodeTags`, `SetNodeOwner`, `FilterNodes`, `ExpireNodes` (forced expiry uses `TransitionNodeState`).
- Round 88: `CreateJoinRequest`, `FindJoinRequestByCode`, `ConfirmJoinRequest`, `ApproveJoinRequest`, `RejectJoinRequest`, `GetJoinRequest`, `ListJoinRequests`, `MaintainJoinRequests`.
- Planned (round 89): `RotateNodeKey`, `ReauthenticateNode`.

Audit actions:
- Round 87 (implemented): `tag.create`, `tag.rename`, `tag.delete`, `node.tags.set`, `node.owner.set`, `node.expire`.
- Round 88 (implemented): `join_request.create`, `join_request.confirm`, `node.approve`, `node.reject`, `join_request.expire`, `join_request.void` (reasons `superseded`, `userDeleted`, `networkDeleted`); `node.reauth` on a renewal with a pre-auth key. A confirmation is `join_request.confirm`, whether or not it activates the node.
- Planned (round 89 / `P5-03`): `node.key.rotate`, `join_request.invalidate`. Never put codes, pre-auth keys, private keys, or cookies in `metadata_json` (`AB-21`).

## 17 — REST API, CLI and console

All routes live under `/api/v1`, use `camelCase`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and RFC 9457 errors.

| Method and path | Permission | Round | Notes |
|---|---|---|---|
| `PATCH /networks/{net}/nodes/{node}` | `node:update` (name), `node:tag` (tags) | 87 (implemented) | Existing route; body takes `name` or `tagIds`, exactly one, neither `null` (clears `ownerUserId` when non-empty). |
| `POST /networks/{net}/nodes/{node}/expire` | `node:update` (`owner`/`network-admin` only; `node:update/expire`) | 87 (implemented) | Forces `expired` and clamps `expires_at`; accepts `Idempotency-Key`. `403` for `member`. |
| `GET /networks/{net}/nodes` | `node:read` | 87 / 88 | `state`, `tag`, `user` filters implemented (87); `state=pending` reads open `join_requests` with its own cursor order (88, `ADR-205` point 1). |
| `POST /networks/{net}/preauth-keys` | `preauthkey:create` (+ `node:tag` if tagged) | 87 (implemented) | Existing route; adds optional immutable `tagIds`. |
| `GET /networks/{net}/preauth-keys` | `preauthkey:read` | 87 (implemented) | Existing route; adds non-secret `tagIds` array. |
| `GET /networks/{net}/tags` | `policy:read` | 87 (implemented) | Unpaged tag catalog ordered by name (at most `128`, `initial value`). |
| `POST /networks/{net}/tags` | `node:tag` | 87 (implemented) | Create tag (`Idempotency-Key`, returns `ETag`). |
| `GET /networks/{net}/tags/{tag}` | `policy:read` | 87 (implemented) | Read one tag (returns `ETag`). |
| `PATCH /networks/{net}/tags/{tag}` | `node:tag` | 87 (implemented) | Rename tag (`If-Match`, returns `ETag`; `tag_id` immutable). |
| `DELETE /networks/{net}/tags/{tag}` | `node:tag` | 87 (implemented) | `If-Match`; `409` (`tag-in-use`) while referenced (`ADR-205` point 5). |
| `PATCH /networks/{net}` | `network:update` | 88 (implemented) | Existing route; enables `requireApproval` toggle (`If-Match`; also in `POST /networks`). |
| `POST /networks/{net}/nodes/{node}/approve` | `node:approve` (+ `node:tag` if tags added) | 88 (implemented) | Approves `awaiting_approval` `join_requests` row (`request_id = {node}`); optional JSON `{"tagIds":[...]}`; accepts `Idempotency-Key`. `409` if not open. |
| `POST /networks/{net}/nodes/{node}/reject` | `node:approve` | 88 (implemented) | Rejects an open `join_requests` row (`request_id = {node}`); empty body; accepts `Idempotency-Key`. Returns closed outcome view (`409` if already closed). |
| `DELETE /networks/{net}/nodes/{node}` | `node:delete` | P1 (unchanged) | Removes an existing node only (does not touch `join_requests`). |
| `POST /enrollments/lookup` | Session + CSRF + `Origin` | 88 (implemented) | Body `{"userCode":"XXXX-XXXX"}`; no `Idempotency-Key`. Returns `requestId`, `networkId`, `networkName`, `purpose`, `suggestedName`, `machineFingerprint`, `createdAt`, `expiresAt`. Equal `404` for malformed/unknown/expired/unpermitted codes. |
| `POST /enrollments/confirm` | Session + CSRF + `Origin` | 88 (implemented) | Body `{"userCode":"XXXX-XXXX","machineFingerprint":"..."}`; no `Idempotency-Key`. Returns `{"state":"active","nodeId":...,"networkId":...}` or `{"state":"awaitingApproval","requestId":...,"networkId":...,"expiresAt":...}`. `409` (`fingerprint-mismatch`) on wrong fingerprint. |

**Host CLI (`zedhub-controller admin`, root-only, `ADR-075`):**
- Round 87: `admin tag create|list|rename|delete`, `admin preauth-key create --tags`, `admin node tag`, `admin node expire`, `admin node set-owner`.
- Round 88: `admin network update --require-approval`, `admin node pending`, `admin node approve [--tags]`, `admin node reject`.

**Console (`P4-02`/`P4-03`):** built strictly on these routes (`Hard rule 7`). The login confirmation page does not exist yet; today a user confirms a code only through the REST routes.

## 18 — Addressing, routing and DNS

- Open `join_requests` receive no IP allocation (`ADR-205` point 1).
- Key rotation and in-place re-auth preserve the existing `address_allocations` row and create no new `node_address_reservations` row (`ADR-031`, `ADR-142`).
- `P3-09` DNS excludes `join_requests` and `expired`, `disabled`, and `removed` nodes.

## 19 — Failures, recovery and compatibility

| Scenario | Behavior |
|---|---|
| Before expiry | Normal traffic; `zedhub status` warns at `<= 7 days` (`initial value`); new 5-min relay tokens stop at `not_after - 10 min`. |
| At `not_after - 5 min` | `receiver.go` stops the expiring peer (on `1.3`, only that peer; on `1.0`–`1.2`, the whole gate per `ADR-205` point 9). Relay enforces `session_max_unix_s`. Controller sweep sets `active` nodes to `expired` (never `disabled`, `ADR-206`) and writes `relay_revocations` (`node_expired`). |
| After expiry | Direct and relayed traffic stopped; `AUTHENTICATE` refused; restart stays closed (`ADR-057`); `identity.json` and `machine.key` stay intact for `reauth`. |
| Controller outage | Unexpired nodes keep working up to `24 h` (`initial value`, `ADR-045`); nodes reaching `not_after - 5 min` still stop monotonically; relays still enforce `session_max_unix_s`. |
| Clock skew | Agent uses monotonic time inside one process; fast clock expires early; backward jump never extends. Controller UTC is authoritative and `nodes.state = 'expired'` persists. |
| Crash during key rotation | Section 11.1 `.next` + `key-rotation-pending.json` recover cleanly without losing both keys. |
| Audit failure / `ErrBusy` | Whole `withWriteTx` rolls back (`ADR-069`, `Hard rule 8`). |
| Database restore (`ADR-161`, `P5-03`) | Active nodes become `disabled`; keys/sessions/tokens revoked; planned to void all open `awaiting_user` login codes while keeping `awaiting_approval` requests (`ADR-205` point 11). Not implemented yet. |
| Mixed versions | Section 9.4. |

## 20 — Threats, abuse cases, controls and detection

| AB ID | Scenario in `P3-08` | Control | Detection | Planned test |
|---|---|---|---|---|
| `AB-01` | Pre-auth reuse; device-code phishing; code brute force; agent claims tags; waiting device gets access. | Atomic redemption; 40-bit CSPRNG code, `10 min` TTL, `5/min` per-account rate limit (no per-code wrong-attempt counter, `ADR-206` point 7), two-step `POST` with CSRF + `Origin` + `machineFingerprint` (equal `404` on refused codes); no agent-supplied tags; `join_requests` invisible to netmaps/relays. | `DET-01` | `TestAB01_LoginNeedsAConfirmedCode`, `TestAB01_JoinRoutes_RateLimitAndCSRF`, `TestJoinRoutes_RefusedCodesGiveEqual404` |
| `AB-02` | Replayed `ENROLL`/`AUTHENTICATE` challenge on interactive login, rotate, or re-auth. | Single-use `ADR-040` ledger bound to stream and `machine_pubkey` (`ADR-054`). | `DET-01` | `TestAB02_LoginNeedsTheMachineProof` (rotate/re-auth planned in round 89) |
| `AB-13` | Bypassing expiry via outage, restart, clock jump, rotation extending `expires_at`, or enabling an expired node. | Uniform `not_after - 5 min` margin; `node_expired` cutoff; `enable` checks margin; pre-auth renewal requires matching tags (`1.3` only); rotation keeps `expires_at` (round 89). | `DET-06` | `TestAB13_ExpiryMarginAndSweep`, `TestAB13_ForcedExpiryAndEnable`, `TestAB13_JoinRequests_PreAuthRenewsNode` |
| `AB-15` | Cross-network tag/approve/expire/confirm; `member` calling admin actions; former owner accessing a tagged node. | `ADR-198` `404`/`403`; write-time checks in `withWriteTx`; owner-or-tags invariant; `ListJoinRequests`/`GetJoinRequest` guard; equal `404` on foreign/unpermitted codes. | `DET-07` | `TestAB15_RBACRouteMatrix`, `TestAB15_RBACHiddenAndMissingLookEqual`, `TestSQLite_JoinRequests_ListGuardAndMaintenance` |
| `AB-21` | Short code, pre-auth key, or private key leaked in logs, errors, metrics, CLI, or audit. | HMAC-only storage; single delivery of code; `PendingError` redaction; fixed errors; canary checks. | `DET-08` | `TestAB21_JoinRoutes_CodeNeverLeaked`, `TestPrepareLogin_PendingRestartAndEnrolled` |
| `AB-04` | Oversized/malformed `1.3` messages, tag names, or JSON bodies. | `prescan.go` `minMinor: 3` bounds, strict validators, `joincode.Parse` fuzzing (`ADR-082`). | `DET-02` | `FuzzParse`, `TestUpLogin_RejectsInvalidPendingNetworkText` (`FuzzParseInteractiveAndRotate` planned) |
| `AB-05` | Flood of join requests exhausting DB, memory, streams, or IP pool. | Caps `16/net` and `256` global `awaiting_user`, `50/net` `awaiting_approval` (`initial values`); `30 s` code replace interval; waiting devices hold no stream; no IP allocation until approved; no eviction. **Known limit:** a device that knows the network ID can fill the `16` `awaiting_user` places of that network for `10 min` (initial values). | `DET-02` | `TestAB05_WaitingDeviceHoldsNoStream`, `TestSQLite_JoinRequests_Limits` |
| `AB-10` | Downgrade to `1.0`–`1.2` to bypass approval or expiry. | `require_approval = true` and pre-auth renewal refuse `< 1.3`; interactive login refuses `< 1.3`; expiry enforced server-side on all versions. | `DET-05` | `TestAB10_LoginRefusedForOldAgentsAndWithoutAccounts` |
| `AB-12` | Disclosing `join_requests`, `expired` nodes, tags, or owner to peers. | Omitted from netmaps and relay eligibility. | `DET-06` | `TestSQLite_JoinRequests_InteractiveEnrollAndApproval` (dedicated `AB-12` abuse test planned) |
| `AB-20` | Unprivileged local caller reading `.next` keys or calling `--reauth`. | Root/operator socket (`ADR-044`); `0600` `.next` files (`ADR-038`). | `DET-09` | `TestAB20_KeyRotationStagingPermissions` (planned in round 89) |

## 21 — Test plan, acceptance and evidence

The `R87` tests exist; their results are in the [round 87 record](../records/2026-12-28-P3-08-round87-owners-tags-expiry.md). The `R88` tests listed below exist; their verification status is `RESULTS PENDING` ([round 88 record](../records/2026-12-28-P3-08-round88-login-and-approval.md)). The `R89` tests are **planned**: none exists or has run. Use synthetic keys, users, and codes only (`Hard rule 12`). No CI exists (`ADR-025`): record local `make check`, `make test`, `make test-abuse`, `make test-lab`, and `go test -fuzz` runs with host, Go version, and commit.

| Round | Layer | Test / fuzz name | What it verifies |
|---|---|---|---|
| `R87` | Repository / tags | `TestSQLite_P308_TagCatalog`, `TestSQLite_P308_KeyTagsAndTagDelete`, `TestSQLite_P308_PruneAndDeleteNetworkWithTags` | Tag names, limits, keys with tags, refused deletion of a tag in use, cleanup with nodes and networks. |
| `R87` | Repository / access | `TestAB15_OwnerOrTags`, `TestAB15_MemberOwnNode` | Owner or tags, never both (code and triggers); a member manages only own nodes. |
| `R87` | Repository / expiry | `TestAB13_ExpiryMarginAndSweep`, `TestAB13_ForcedExpiryAndEnable` | Five-minute margin, sweep of active nodes only, forced expiry, refused enable of an expired key. |
| `R87` | Repository / policy and accounts | `TestAB11_PolicyFollowsOwnersAndTags`, `TestAB14_DeletedAccountReleasesNodes` | Selectors follow owners, roles and tags; a deleted account disables and releases its nodes. |
| `R87` | Repository / rollback | `audit_fault_matrix_test.go` | A failed audit write rolls back every tag, owner and expiry change. |
| `R87` | REST and host commands | `TestTagRoutes`, `TestAB15_RBACRouteMatrix`, `TestAB15AdminTagNetworkScope` | Routes, roles, filters, problem types and network scope. |
| `R87` | Fuzz (`ADR-082`) | `FuzzValidateTagName` | No panic and no accepted name outside the pattern. |
| `R88` | Unit / code (`joincode`) | `TestNewAndParse`, `TestMACAndFingerprint`, `FuzzParse` | Canonical `XXXX-XXXX` alphabet/generation, parser fuzzing, peppered HMAC, 128-bit fingerprint. |
| `R88` | Repository / schema | `TestSQLite_JoinRequests_SchemaConstraintsAndTriggers` | Migration 15 CHECKs, partial unique indexes, `nodes_no_open_enroll_machine` trigger, no `code_hmac` in audit. |
| `R88` | Repository / login and approval | `TestSQLite_JoinRequests_InteractiveEnrollAndApproval`, `TestSQLite_JoinRequests_PreAuthApprovalTagsAndRejection` | Direct activation, member wait (`awaiting_approval`), admin/owner direct approval, tags at approval, single-use key consumed on rejection. |
| `R88` | Repository / retry and outcomes | `TestSQLite_JoinRequests_RetryAndKeyUniqueness`, `TestSQLite_JoinRequests_ClosedOutcomes`, `TestAB13_JoinRequests_PreAuthRenewsNode` | `30 s` code replace interval, read-only poll, `client_op_id` supersede, key uniqueness, closed outcomes, `1.3` pre-auth renewal with matching tags. |
| `R88` | Repository / limits and re-auth | `TestSQLite_JoinRequests_Limits`, `TestSQLite_JoinRequests_ReauthAndRefusals` | `16/net`, `256` global, `50/net` caps; `reauth` owner/admin confirmation, preserved ID/IPs/owner, `key_rotated` cutoff, lost role before approval. |
| `R88` | Repository / guard and maintenance | `TestSQLite_JoinRequests_ListGuardAndMaintenance`, `TestSQLite_JoinRequests_AccountAndNetworkDeletion` | `ListJoinRequests`/`GetJoinRequest` role scoping, expiry sweep and `24 h` closed-row pruning, voiding on account/network deletion. |
| `R88` | Repository / rollback | `TestSQLite_JoinRequests_FaultMatrixAfterReopen` | Fault injection and reopen across `CreateJoinRequest`, `ConfirmToApproval`, `ApproveEnroll`, `RejectJoinRequest`, and `MaintainJoinRequests`. |
| `R88` | Controller / challenge and stream | `TestAB01_LoginNeedsAConfirmedCode`, `TestLogin_ExpiredAndUnknownRequests`, `TestAB10_LoginRefusedForOldAgentsAndWithoutAccounts`, `TestAB02_LoginNeedsTheMachineProof`, `TestAB05_WaitingDeviceHoldsNoStream` | Single code delivery, `30 s` limit, expiry without waiting for sweep, `< 1.3` and no-accounts refusal, proof check, no held stream while waiting. |
| `R88` | REST (`httpapi`) | `TestJoinRoutes_HappyPathDirectActiveWithOwner`, `TestJoinRoutes_ApprovalPendingApproveAndReject`, `TestJoinRoutes_WrongFingerprintChangesNothing`, `TestJoinRoutes_RefusedCodesGiveEqual404`, `TestAB01_JoinRoutes_RateLimitAndCSRF`, `TestAB21_JoinRoutes_CodeNeverLeaked`, `TestAB15_RBACRouteMatrix`, `TestAB15_RBACHiddenAndMissingLookEqual` | Two-step lookup/confirm, pending list and cursor separation, approve/reject idempotency, fingerprint mismatch, equal `404`, `5/min` rate limit, CSRF/Origin, no leaked code, route matrix. |
| `R88` | Host commands (`admin`) | `TestAdminJoin_NetworkSwitchPendingApproveReject` | `admin network update --require-approval`, `admin node pending|approve|reject`, cross-network and non-root refusal, no leaked code. |
| `R88` | Agent and CLI | `TestPrepareLogin_PendingRestartAndEnrolled`, `TestPrepareLogin_RejectedRemovesPendingExpiredKeepsPending`, `TestPrepareUp_PreAuthApprovalWaitsAndWipesKey`, `TestPrepareLogin_MapsOldControllerAndBusy`, `TestSupervisorUpLogin_PreservesPendingError`, `TestSupervisorUpLogin_UnsupportedOverlay`, `TestUpLogin_FlagExclusionsAndUsage`, `TestUpLogin_WaitLoopTextAndJSON`, `TestUpLogin_RejectedAndExpiredFailWithExit5`, `TestUpPreAuth_ApprovalKeepsKeyAcrossPollsAndClears`, `TestUpLogin_BusyAndTransientRetriesAndInterrupt`, `TestUpLogin_RejectsInvalidPendingNetworkText` | Restart recovery, `new_code` sent once, pending file kept on `expired` / removed on `rejected`, pre-auth key cloning and clearing, CLI wait loop/exit codes/redaction. |
| `R89` | Unit / controller | `TestKeyRotation_PreservesIDAndAddresses` | Rotation keeps `node_id`, IPs, and old `expires_at`; emits `key_rotated` cutoff; rejects reused/low-order keys. |
| `R89` | Unit / controller | `TestReauth_PreservesIDAndAddresses` | Expired node re-authenticates via `join_requests` (`purpose = 'reauth'`), keeps `node_id` and IPs, refreshes `expires_at`. |
| `R89` | Unit / agent | `TestAgent_KeyRotationCrashRecovery` | Crash before commit keeps old key; crash after commit completes `.next` swap without losing both keys. |
| `R89` | Abuse (`test/abuse`) | `TestAB02_RotateAndReauthProofRequired` | Replayed or bad `AUTHENTICATE` proof fails closed on rotate and re-auth. |
| `R89` | Abuse (`test/abuse`) | `TestAB13_ExpiryCutoffAndRotationNoExtend` | Direct and relayed traffic stop at `not_after - 5 min`; outage, restart, clock jump, and rotation cannot extend; `enable` refuses expired key. |
| `R89` | Abuse (`test/abuse`) | `TestAB13_PeerExpiryBlastRadius` | On `1.3`, only the expiring peer is removed; on `1.0`–`1.2`, whole gate closes at earliest expiry (`ADR-205` point 9). |
| `R89` | Abuse (`test/abuse`) | `TestAB20_KeyRotationStagingPermissions` | Unprivileged user cannot read `.next` / `key-rotation-pending.json` or call `--reauth`. |
| `R89` | Fuzz (`ADR-082`) | `FuzzParseInteractiveAndRotate` | Corpus + `60 s` (`initial value`) covering `RotateNodeKeyRequest` and `ReauthRequest`. |
| `R89` | Lab | `test/lab` expiry, approval, and re-auth scenario (`planned`) | Running Linux tunnel stops at `not_after - 5 min`, healthy peers stay up on `1.3`, and node resumes with same IPv4/IPv6 after in-place re-auth. |

## 22 — Delivery, operations, documentation and open decisions

### 22.1 Delivery rounds, operations, and documentation

- **Round 87 — Owners, tags, expiry in controller (implemented):** wired migration 14 (`00014_owners_and_tags.sql`) into `laterApplicationTables`, `transitionNodeTx` (deletes `node_tags` on `removed`), `DeleteNetwork`, and `deleteUserTx`; added tag CRUD (`policy:read` for reads, unpaged list), pre-auth/node tags, `admin node set-owner`, `state`/`tag`/`user` node filters, uniform 5-minute expiry margin, `ExpireNodes` sweep (`active` nodes only, `ADR-206`), and `POST .../expire`. Results: [round 87 record](../records/2026-12-28-P3-08-round87-owners-tags-expiry.md).
- **Round 88 — Join requests, approval, interactive login (implemented; `RESULTS PENDING`):** added migration 15 (`join_requests`), `internal/joincode`, protocol `1.3` (`EnrollRequest.new_code`, `EnrollPending`, `ControllerMessage.enroll_pending`), controller lookup/confirm/approve/reject, `require_approval`, `GET .../nodes?state=pending`, `admin network update --require-approval`, `admin node pending|approve|reject`, `MaintainJoinRequests`, `zedhub up --login`, and `20 s` polling with no held stream. Restore invalidation hook (`ADR-205` point 11) remains for `P5-03`. Record: [round 88 record](../records/2026-12-28-P3-08-round88-login-and-approval.md).
- **Round 89 — Key change, re-auth, per-peer expiry, labs (planned):** add `RotateNodeKeyRequest` and `ReauthRequest`, crash-safe `.next` rotation, `Receiver` rotation transition and `1.3` per-peer expiry cutoff, `zedhub up --reauth`, `zedhub status` expiry fields, and `test/lab` scenarios.
- **Operations:** add runbooks (`PG-23`) for approval/rejection, key rotation, forced expiry, stuck `.next` recovery, and `admin node set-owner`. Keep `node_key_expiring_soon` and `pending_node_count` metrics bounded (`PG-27`).
- **Doc updates (separate from this draft):** update [01-MANAGEMENT-API.md](../../docs/API/01-MANAGEMENT-API.md), [00-DATA-MODEL.md](../../docs/DATABASE/00-DATA-MODEL.md), [09-ENROLLMENT-AND-NODE-LIFECYCLE.md](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), and [00-CONTROL-PROTOCOL.md](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) as each round lands. Add a `MEMORY/records/` entry and update `TASKS/PROGRESS.md` and `TASKS/PHASE-3-POLICY-IDENTITY-DNS.md` in each round's commit.

### 22.2 Decisions (closed by `ADR-205` and `ADR-206`)

- `OD-P3-08-1` (`ADR-205` point 2): On a network requiring approval, every new device waits in `join_requests`, including one with a pre-auth key, and the request uses up a single-use key.
- `OD-P3-08-2` (`ADR-205` point 1): Waiting devices live in `join_requests` with no addresses; IPv4/IPv6 are allocated only when the node is created on approval or activation.
- `OD-P3-08-3` (`ADR-205` point 3): Interactive login uses a code shown by the device; the signed-in user enters it, compares the machine-key fingerprint, and confirms via `POST` (no link or `GET`).
- `OD-P3-08-4` (`ADR-205` point 2): An `owner` or `network-admin` confirming a login approves the device with it; a `member` confirmation leaves the request waiting.
- `OD-P3-08-5` (`ADR-205` point 6): Existing nodes stay ownerless until a host command sets an owner; deleting an account disables its nodes and removes the owner; disabling an account or removing its role changes no node, though `user:` and `group:` stop matching.
- `OD-P3-08-6` (`ADR-205` point 9): From protocol `1.3` on, an expired peer is removed alone; older agents close the whole gate at the earliest expiry of a peer.
- `OD-P3-08-7` (`ADR-205` point 8): An expired node logs in again in place and keeps its ID and addresses using a login or pre-auth key (never machine key alone); key rotation before expiry does not extend expiry.
- `OD-P3-08-8` (`ADR-205` point 11): After a database restore, all open login codes are void; requests waiting for approval stay.
- `OD-P3-08-9` (`ADR-205` point 5): A tag carried by a node or a usable pre-auth key cannot be deleted; pre-auth keys with tags require `node:tag`, and their tags never change.
- `ADR-206` completes `ADR-205`: disabled nodes never expire by time; re-authentication belongs to the existing node with that machine key, requires the owner or an admin to confirm, needs no second approval, keeps owner and tags, and requires matching tags for a pre-auth key; single-use keys stay consumed on rejection/expiry; no per-code wrong-attempt counter is kept; codes work only for accounts with a role in the network; a global `owner` who confirms owns the node.

### 22.3 Remaining contradictions and gaps in current code and docs

1. **Peer expiry closes entire gate:** `internal/agent/netmap/receiver.go` (`earliestKeyExpiry`, `computeMonotonicLease`, `updatePeerDeadlineLocked`) caps the node's entire `monoDeadline` by the earliest expiring peer, whereas `hub.go` (`computeSnapshotLease`) uses only the recipient's key expiry. Addressed by protocol `1.3` in round 89.
2. **Restore invalidation hook not implemented yet:** `00015_join_requests.sql` defines outcomes `('approved', 'rejected', 'expired', 'voided')` (no `'invalidated'`), and voiding open login codes on database restore (`ADR-205` point 11) waits for `P5-03`.
3. **No console login page yet:** confirmation uses `POST /api/v1/enrollments/lookup` and `POST /api/v1/enrollments/confirm` directly until `P4-02`.
4. **Known capacity limit (`AB-05`):** a device that knows the network ID can fill the `16` `awaiting_user` places of that network for `10 min` (`initial values`).
5. **Audit action name on direct confirmation:** `httpapi/joinroutes.go` writes `join_request.confirm` for both pending and direct confirmation; `store.AuditActionNodeEnrollInteractive` is defined in `store/joinrequests.go` but not yet used there.
6. **Per-account limiter only:** `joinLimit` in `httpapi/joinroutes.go` checks account ID only (not trusted source IP until Phase 5).
7. **Fuzzing gap:** `joincode.FuzzParse` exists; no dedicated `FuzzDecodeEnrollPending` target was added in `internal/controlproto/parser_inventory_fuzz_test.go`.

### 22.4 Pre-readiness check

- All 22 sections are present.
- The status line separates implemented rounds 87 and 88 (`RESULTS PENDING`) from planned round 89 and `P4-02`.
- All unmeasured numbers carry `initial value` or `target`.
- No new `ADR`, `FR`, `NFR`, `AC`, `AB`, `PG`, or `SG` numbers appear.
