# P3-08 — Expiry, Re-authentication, Approval, and Tags

**Status:** Draft, nothing in this specification is implemented yet.

This specification defines the target contract for Phase 3 card [P3-08](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-08--expiry-re-authentication-approval-and-tags): the full node lifecycle state machine (`pending`, `active`, `expired`, `disabled`, `removed`), interactive enrollment without a pre-auth key, administrator approval, tags on pre-auth keys and nodes (with tagged nodes having no user owner), node-key rotation and re-authentication at expiry without address loss, expiry behavior across running agents, peers, relays, controller outages, and wrong clocks, protocol version `1.2` compatibility with older agents, and migration of existing unowned nodes. It connects [Enrollment and Node Lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [Reliability and Failure Modes](../../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md), [Key Management](../../docs/SECURITY/03-KEY-MANAGEMENT.md), [Identity and Sessions](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md), [Network ACL Policy](../../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md), [Management API](../../docs/API/01-MANAGEMENT-API.md), [Data Model](../../docs/DATABASE/00-DATA-MODEL.md), and the `P3-01`, `P3-02`, `P3-04`, and `P3-05` specifications.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | `P3-08`, Phase 3 (Policy, Identity, and DNS). Surfaces: `controller`, `agent`, `cli`, `db`, `protocol`. Depends on `P3-04`, `P3-06`, and `P3-07`. |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-27. Phase 2 exit is accepted by delegation (`ADR-194`, rest work in `PG-53`). This is not production acceptance. |
| Decision status | Accepted inputs read in full: `ADR-006`, `ADR-009`, `ADR-010`, `ADR-011`, `ADR-013`, `ADR-021`, `ADR-024`, `ADR-025`, `ADR-026`, `ADR-029`, `ADR-030`, `ADR-031`, `ADR-032`, `ADR-034`, `ADR-036`, `ADR-040`, `ADR-045`, `ADR-046`, `ADR-048`, `ADR-050`, `ADR-051`, `ADR-054`, `ADR-055`, `ADR-057`, `ADR-058`, `ADR-060`, `ADR-061`, `ADR-062`, `ADR-161`, `ADR-162`, `ADR-164`, `ADR-165`, `ADR-166`, `ADR-167`, `ADR-170`, `ADR-171`, `ADR-173`, `ADR-174`, `ADR-189`, `ADR-190`, `ADR-194`, `ADR-195`, `ADR-196`, `ADR-197`, `ADR-198`. `ADR-019` (network lock, Phase 5) remains Proposed. Open backlog items: `SG-01`, `SG-15`, `PG-18` (primary); `PG-08`, `PG-12`, `SG-02`, `SG-03`, `SG-10`, `SG-16`, `SG-17`, `Q-06`. Open decisions in this specification: `OD-P3-08-1` through `OD-P3-08-9` (section 22). |
| Traceability | Functional: `FR-01`, `FR-02`, `FR-03`, `FR-04`, `FR-05`, `FR-06`, `FR-07`, `FR-08`, `FR-09`, `FR-10`, `FR-12`, `FR-13`, `FR-14`, `FR-22`, `FR-33`, `FR-36`, `FR-37`. Non-functional: `NFR-08`, `NFR-09`, `NFR-10`, `NFR-11`, `NFR-12`, `NFR-13`, `NFR-14`, `NFR-16`, `NFR-17`, `NFR-18`, `NFR-19`, `NFR-20`, `NFR-21`, `NFR-29`, `NFR-30`. Acceptance: `AC-04`, `AC-05`, `AC-07`, `AC-16`, `AC-18`, `AC-28`. Abuse cases: `AB-01`, `AB-02`, `AB-13`, `AB-15`, `AB-21` (primary); `AB-04`, `AB-05`, `AB-10`, `AB-12`, `AB-20` (regressions). |
| Review roles | Controller/storage reviewer, agent/key-storage reviewer, protocol reviewer, security reviewer (interactive enrollment phishing, expiry enforcement, tag authority), operator reviewer. No named assignees. |

No new `FR`, `NFR`, `AC`, `AB`, `PG`, `SG`, or `ADR` IDs are allocated here.

## 02 — Problem and intended outcome

In the current repository, node enrollment supports pre-auth keys only (`internal/controller/challenge/handler.go`, `internal/controller/store/sqlite/repo_enrollment.go`). The `nodes.state` SQL check constraint admits only `active`, `disabled`, `expired`, and `removed` (`00001_p1_schema.sql`), and `store.NodeState` omits `pending` (`internal/controller/store/types.go`). Networks reject `require_approval = true` with `store.ErrApprovalUnsupported` (`repo_networks.go`, `repo_enrollment.go`). Pre-auth key creation rejects tags (`admin_p105.go`). No node has a human owner column. No online RPC rotates a WireGuard node key or re-authenticates an expired node; expired or removed nodes must run `zedhubd --reset-identity` (`ADR-162`) and re-enroll as new nodes with new addresses.

Once `P3-08` is implemented:

1. All five lifecycle states (`pending`, `active`, `expired`, `disabled`, `removed`) are enforced in SQLite, repository transactions, REST routes, control streams, netmaps, and relay eligibility.
2. Users can enroll a device interactively without a pre-auth key by confirming a waiting device with a short code after signing in; confirmation records the confirming user as the node owner (`owner_user_id`).
3. Networks with `require_approval = true` hold joining nodes in `pending` until an authorized administrator approves or rejects them.
4. Administrators can manage network-scoped tags, attach tags to pre-auth keys, and assign or clear tags on nodes. Every tagged node has no user owner (`owner_user_id IS NULL`).
5. Active nodes can rotate their WireGuard node key and disco key without losing their `node_id` or overlay addresses and without extending key expiry. Expired nodes can re-authenticate in place without losing their `node_id` or overlay addresses.
6. Expiry is enforced at `not_after - 5 min` (`initial value`, `ADR-045`) across the expiring agent, its peers, the controller, and relays, including during controller outages and clock skew.
7. Older protocol `1.0` and `1.1` agents keep working without wire breakage; new lifecycle RPCs run on protocol `1.2` only.
8. Existing nodes migrated from earlier schemas start with `owner_user_id = NULL` (no automatic backfill).

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| Included | Full node lifecycle transition table and enforcement; `pending` state in SQLite and `store.NodeState`; interactive enrollment without a pre-auth key (short code, lifetime, limits, phishing defenses, owner binding); administrator approval and rejection; `networks.require_approval` activation; network-scoped `tags`, `node_tags`, `preauth_credential_tags`; ownerless invariant for tagged nodes; online node-key and disco-key rotation without expiry extension; in-place re-authentication at expiry preserving `node_id` and addresses; forced expiry (`POST .../expire`) and periodic expiry sweep; agent, peer, relay, outage, and clock-skew behavior; protocol `1.2` additions and `1.0`/`1.1` compatibility; migration of existing ownerless nodes; `AB-01`, `AB-02`, `AB-13`, `AB-15`, `AB-21` test plan. |
| Excluded | Local account creation, Argon2id, TOTP, and recovery codes (`P3-01`); browser cookie sessions and CSRF implementation (`P3-02`); optional OIDC (`P3-03`, `Q-05`); general RBAC middleware and permission registry (`P3-04`); ACL JSON grammar and parser (`P3-05`); ACL compiler and receiving-agent packet filter (`P3-06`, `P3-07`); internal DNS (`P3-09`); audit query REST API (`P3-10`); scoped API tokens and embedded console UI (`P4-01`..`P4-03`); subnet/exit route approval (`P4-04`, `P4-05`); automated backup/restore implementation (`P5-03`, `ADR-159`); machine-key rotation (`SG-10`); network lock (`ADR-019`, Proposed, `P5-04`). |
| Out of baseline scope | L2 bridging, mobile clients, multi-network nodes (`Q-06`, post-1.0), SaaS identity dependencies, Kubernetes operators, copied VPN code (`docs/PLAN/01-PRODUCT-SCOPE.md`). |
| Prerequisites | `P3-04`, `P3-06`, `P3-07`. `P3-01` (`00009_accounts.sql`) and `P3-02` (`00010_sessions.sql`) are already present in this worktree's schema (see section 22.3 contradiction 5). `P3-09` waits on `P3-08`. |

`ADR-170` (direct path replaces relay without a speed test) is unaffected by `P3-08`; expiry stops both direct and relayed paths at `not_after - 5 min`.

## 04 — Actors, ownership and permissions

Permission names follow [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) (`ADR-026`) and [P3-04](P3-04-admin-rbac.md) (`ADR-198`). UI hiding never supplies authorization.

| Actor | Scope | Permitted `P3-08` actions | Denied actions and boundaries |
|---|---|---|---|
| `owner` | Global | `network:update` (toggle `require_approval`, set `node_key_lifetime_s`); `node:read`, `node:update` (rename, disable, enable, expire), `node:approve`, `node:tag`, `node:delete` on any network; tag catalog CRUD on any network; `preauthkey:create`/`read`/`revoke` with tags; confirm interactive enrollment on any network; approve interactive re-authentication. | Cannot upload or export node private keys; cannot silently re-enable an expired node without re-authentication; cannot assign tags while keeping a node owned by a user. |
| `network-admin` | One bound network | Same node, approval, tag, pre-auth key, and interactive confirmation/re-auth actions strictly inside their bound network. | Denied cross-network IDs (`404` per `ADR-198`); cannot access another network's tags or pending devices (`AB-15`). |
| `network-auditor` | One bound network | `node:read`, `preauthkey:read` (metadata including tag IDs/names), tag catalog read. | Denied all mutations, approvals, tag changes, forced expiry, and interactive confirmations. |
| `member` | Own nodes in one bound network | Confirm their own interactive enrollment (if network requires approval, node stays `pending` until admin approves); `node:read`, `node:update` (rename, disable), and `node:delete` on nodes where `owner_user_id == caller.UserID`. | Denied `node:enable`, `node:expire`, `node:approve`, `node:tag`, all `preauthkey:*`, and tag catalog CRUD (`ADR-026`). Loses all `Own` access if an admin tags the node (since tagging clears `owner_user_id`). |
| Host OS admin (`root`, `zedhub-controller admin`) | Controller host | Existing P1/P2 host CLI break-glass commands plus P3-08 host CLI commands (`approve`, `expire`, `tag`, `preauth-key --tags`, optional `set-owner` per `OD-P3-08-5`). Audit actor: `host command: admin <subcommand>`. | Remote REST never accepts host privileges. Host CLI cannot mint node private keys or bypass expiry checks on `enable`. |
| Authenticated active `zedhubd` (machine key) | Self node | Online node-key and disco-key rotation before expiry (`protocol 1.2`). | Cannot approve itself, alter tags, change `owner_user_id`, extend `expires_at` by rotation alone, or access peers after expiry. |
| Joining or expired `zedhubd` (machine key) | Self device | Start interactive enrollment or re-authentication (`protocol 1.2`), redeem a pre-auth key, poll/wait for confirmation on the bound stream. | Receives no netmap, peer list, relay map, or relay tokens while `pending` or `expired`. Cannot claim tags or owner user IDs. |
| Cloudflare Tunnel edge (`ADR-021`, `ADR-034`) | Control-plane transit | Trusted TLS-terminating edge in the reference topology. | Can observe and alter enrollment requests, confirmation pages, short codes, and netmaps in transit. Does not hold node private keys or user traffic plaintext. Operators who reject this trust boundary run the controller on a public address (`ADR-021`). |

## 05 — User flows and state transitions

### 5.1 Complete node lifecycle state table

Canonical states match `NodeLifecycleState` in `proto/zedhub/control/v1/control.proto` (`ADR-068`): `pending` (1), `active` (2), `expired` (3), `disabled` (4), `removed` (5).

Every persistent transition runs in one `BEGIN IMMEDIATE` transaction (`withWriteTx`) and commits its state change, `audit_events` row, and (where netmap-visible) `networks.policy_revision` increment, `netmap_outbox` row, and `relay_revocations` cutoff together. Unlisted transitions return `store.ErrInvalidTransition` (`409 Conflict`).

| Prior state | Next state | Initiating actor / permission | Trigger and guard | Audit action & actor | Outbox `change_kind` / relay cutoff |
|---|---|---|---|---|---|
| `Absent` | `active` | Pre-auth key holder (`ENROLL`) | Valid unrevoked unexpired key; `require_approval = false` (or per `OD-P3-08-1`); unused `machine_pubkey`, `node_pubkey`, `disco_pubkey`; tags copied from key (`owner_user_id = NULL` if tagged). | `node.enroll` (`agent:machine-key`) | `node.enrolled`; no cutoff |
| `Absent` | `pending` | Pre-auth key holder (`ENROLL`) | Same credential checks, when `require_approval = true` (`OD-P3-08-1 (a)`). IP allocation deferred until approval (`OD-P3-08-2 (a)`). | `node.enroll.pending` (`agent:machine-key`) | None (invisible to peers); no cutoff |
| `Absent` | `active` | Interactive user (`member`, `network-admin`, `owner`) | Valid short-code confirmation on a network where `require_approval = false`, OR confirmed by `owner`/`network-admin` holding `node:approve` (`OD-P3-08-4 (a)`). `owner_user_id = caller`. | `node.enroll.interactive` (`user:<uuid>`) | `node.enrolled`; no cutoff |
| `Absent` | `pending` | Interactive user (`member`) | Valid short-code confirmation on a network where `require_approval = true` (`OD-P3-08-4 (a)`). `owner_user_id = caller`. IP allocation deferred (`OD-P3-08-2 (a)`). | `node.enroll.pending` (`user:<uuid>`) | None; no cutoff |
| `pending` | `active` | `owner`, `network-admin` (`node:approve`), or host root | Explicit approval. Optional tags require `node:tag` and clear `owner_user_id` to `NULL`. Allocates IPv4/IPv6; sets `expires_at = now + node_key_lifetime_s`. | `node.approve` (`user:<uuid>` or host command) | `node.state.active`; no cutoff |
| `pending` | `removed` | `owner`, `network-admin` (`node:delete`), `member` (`Own`), or host root | Explicit rejection or cancellation of pending node. Terminal tombstone; no IP reservation created if deferred (`OD-P3-08-2 (a)`). | `node.reject` (or `node.remove`) | None (was never in peer views); no cutoff |
| `pending` | `removed` | System (`maintainedPublisher`) | Abandoned pending node older than `pending_ttl` (`24 h`, `initial value`). | `node.pending_expired` (`system:lifecycle`) | None; no cutoff |
| `active` | `active` (key rotation) | Authenticated self `zedhubd` (`protocol 1.2`) | Fresh machine-key proof (`AUTHENTICATE`); new unused `node_pubkey` (and optional unused `disco_pubkey`); `expires_at` **unchanged** (never extends expiry). Supersedes prior `node_public_keys` row. Preserves `node_id` and addresses. | `node.key.rotate` (`node:<uuid>`) | `node.key.rotated`; `relay_revocations` (`key_rotated`) |
| `active` | `active` (pre-expiry re-auth) | Node owner or `owner`/`network-admin` (interactive) OR pre-auth key holder | Within renewal window (last `30 days` before `expires_at`, `initial value`) or at any time by explicit re-auth. Fresh machine-key proof + new `node_pubkey` (optional `disco_pubkey`). Sets `expires_at = now + node_key_lifetime_s`. Preserves `node_id` and addresses. | `node.reauth` (`user:<uuid>` or `agent:preauth`) | `node.reauth`; `relay_revocations` (`key_rotated`) |
| `active` | `disabled` | `owner`, `network-admin`, `member` (`Own`), or host root (`node:update`) | Administrative disable. Active control stream closed immediately. | `node.disable` | `node.state.disabled`; `relay_revocations` (`node_disabled`) |
| `disabled` | `active` | `owner`, `network-admin` (`node:update`), or host root | Administrative enable. Guard: `active_key.expires_at - 300 > now` (`ADR-045`). Leaves prior relay cutoff intact so only newer tokens work. | `node.enable` | `node.state.active`; no new cutoff |
| `active` | `expired` | `owner`, `network-admin` (`node:update`), or host root | Forced expiry (`POST .../expire`). Sets `state = 'expired'` and clamps `active_key.expires_at = min(expires_at, now)`. Active stream closed. | `node.expire` | `node.state.expired`; `relay_revocations` (`node_expired`) |
| `active` | `expired` | System (`maintainedPublisher` or lazy check) | `active_key.expires_at - 300 <= now` (`ADR-045`). Active stream closed. | `node.expire` (`system:key-expiry`) | `node.state.expired`; `relay_revocations` (`node_expired`) |
| `disabled` | `expired` | `owner`, `network-admin`, host root, or system | Key expired while disabled (`expires_at - 300 <= now` or forced `expire`). Prevents re-enable without re-authentication. | `node.expire` | `node.state.expired`; `relay_revocations` (`node_expired`) |
| `expired` | `active` | Interactive owner / admin (`OD-P3-08-7 (a)`) OR valid pre-auth key (untagged/tagged rules, section 14.4) | Re-authentication: fresh machine-key proof, new unused `node_pubkey` (optional `disco_pubkey`). Preserves `node_id`, addresses, name, endpoint, tags. Sets `expires_at = now + node_key_lifetime_s`. | `node.reauth` | `node.reauth`; `relay_revocations` (`key_rotated`) |
| `expired` | `pending` | Interactive `member` (`OD-P3-08-7 (a)`) | When `require_approval = true` and policy requires re-approval on re-auth (if enabled; default: prior approval holds unless node was never approved). | `node.reauth.pending` | None; `relay_revocations` (`node_expired`) |
| `active`, `disabled`, `expired` | `removed` | `owner`, `network-admin`, `member` (`Own`), or host root (`node:delete`) | Terminal tombstone. Keeps `node_address_reservations` indefinitely (`ADR-031`, `ADR-142`). Detail pruned after `90 days` (`initial value`, `ADR-142`). | `node.remove` | `node.state.removed`; `relay_revocations` (`node_removed`) |
| `removed` | Any | Any | Denied forever while tombstone exists (`ADR-032`, `ADR-162`). | None | None |

In-place attribute mutations that do not change lifecycle state:

- **Rename (`node:update`):** non-`removed` nodes; unique `(network_id, name)`; audit `node.rename`.
- **Set/clear tags (`node:tag`):** non-`removed` nodes (`owner`, `network-admin`, host root). Applying one or more tags atomically sets `owner_user_id = NULL`. Removing the last tag leaves `owner_user_id = NULL`. Audit `node.tags.set`; bumps `policy_revision`; outbox `node.tags.updated`. Re-runs active `P3-05` policy tests and records warnings in audit/status without blocking (`ADR-197`).

### 5.2 Key flows

1. **Interactive enrollment (normal):** User runs `zedhub up --network <uuid>` (or with `--controller`) without `--preauth-key-*`. Agent (`protocol 1.2`) opens TLS 1.3 `Connect`, proves machine key (`ENROLL`), sends `StartInteractiveEnrollRequest`, and displays the confirmation URL (`<public-origin>/enroll/confirm`) and an 8-character short code (`XXXX-XXXX`). User signs in with password + required TOTP (`P3-01`, `P3-02`), submits the code (`POST /api/v1/enrollments/lookup`), inspects the device's machine-key fingerprint, network, suggested name, and timestamp, and confirms (`POST /api/v1/enrollments/confirm`). Agent receives `EnrollResponse` (`active` or `pending`). If `active`, agent writes `install.state`, `identity.json`, and removes `enrollment-pending.json`, then opens its `AUTHENTICATE` stream. If `pending`, agent persists pending state and waits (or reconnects on backoff) for admin approval.
2. **Denied interactive confirmation:** Wrong code, expired code, mismatched network, user lacking a role binding in the target network, missing CSRF/Origin, or exhausted attempt limit returns `400`/`401`/`403`/`404`/`429` without creating a node or disclosing waiting devices from other networks (`AB-01`, `AB-15`).
3. **Approval flow:** Admin lists pending nodes (`GET /api/v1/networks/{net}/nodes?state=pending`), inspects fingerprint and owner, and calls `POST /api/v1/networks/{net}/nodes/{node}/approve` (optionally with tags if holding `node:tag`). Node transitions `pending -> active`, allocates IPv4/IPv6, sets `expires_at`, and sends `EnrollResponse` / allows `AUTHENTICATE` on reconnect.
4. **Online key rotation flow:** Running `active` agent generates a staged key pair, sends `RotateNodeKeyRequest` on its authenticated `1.2` stream, waits for controller commit, atomically swaps local key files, updates WireGuard device key, and resubscribes for a fresh snapshot.
5. **Re-authentication at expiry flow:** Expired node keeps `identity.json` and `machine.key`. Operator runs `zedhub up --reauth` (interactive or with `--preauth-key-file` / `--preauth-key-stdin`). Controller verifies machine-key proof, replaces the superseded key on the existing `node_id`, preserves `address_allocations`, sets `expires_at = now + node_key_lifetime_s`, transitions `expired -> active`, and streams a fresh snapshot.
6. **Interrupted / retry flows:** Pre-auth enrollment retains `ADR-032` identity-bound retry (`enrollment_retry_bindings`). Interactive enrollment binds `client_op_id` to `(machine_pubkey, node_pubkey, network_id)`: if the agent loses the stream after confirmation commits, reconnecting with fresh `ENROLL` proof and the same `client_op_id` returns the committed `SelfNode` (without requiring a second confirmation) within `30 days` (`initial value`, `ADR-061`).

## 06 — Functional requirements

| Requirement | `P3-08` obligation | Observable result | Planned test |
|---|---|---|---|
| `FR-01` | Every node, pending request, tag, and pre-auth key belongs to exactly one network. | Cross-network tag assignment, approval, or confirmation fails closed. | `TestAB15_Lifecycle_CrossNetworkTagApproveConfirm` |
| `FR-02` | Pre-auth keys carry optional network-scoped tags; redemption copies them atomically and sets `owner_user_id = NULL`. | Enrolled node has key's tags and no user owner; invalid tag refuses creation. | `TestPreAuthKey_TagsCopiedAndOwnerless` |
| `FR-03` | Interactive enrollment without a pre-auth key binds a waiting device to a signed-in user via a short code. | Confirmed device joins as `owner_user_id = caller` without any pre-auth key. | `TestInteractiveEnroll_HappyPathAndOwner` |
| `FR-04` | Networks with `require_approval = true` keep joining nodes `pending` until admin approval. | Pending node gets no netmap, no peers, no IPs (`OD-P3-08-2 (a)`), no relay tokens. | `TestApproval_PendingGetsNoAccessUntilApproved` |
| `FR-05` | Enforce all five states (`pending`, `active`, `expired`, `disabled`, `removed`) and deny unlisted transitions. | Every forbidden transition returns `ErrInvalidTransition` / `409`. | `TestLifecycle_FullTransitionMatrix` |
| `FR-06` | Rotation and re-authentication preserve `node_id`, IPv4, and IPv6 addresses. | Same IPv4/IPv6 before and after rotation and re-authentication. | `TestKeyRotation_PreservesIDAndAddresses` |
| `FR-07`, `FR-22` | Interactive enrollment, rotation, and re-authentication require TLS 1.3 and Ed25519 machine-key proof; fail closed on any error. | Invalid signature, replay, or missing confirmation never activates a node. | `TestAB02_InteractiveAndRotateProofRequired` |
| `FR-10`, `FR-12` | Controller stores public keys only; private keys stay on the generating node. | DB and protocol messages contain zero private key material. | `TestAB21_Lifecycle_NoPrivateKeysOrCodesLogged` |
| `FR-33` | Default node-key lifetime is `180 days` (`initial value`, `ADR-006`); expiry forces re-authentication; rotation alone does not extend expiry. | Expired key loses access at `not_after - 5 min`; rotation keeps old `expires_at`. | `TestAB13_ExpiryCutoffAndRotationNoExtend` |
| `FR-36` | Every state change, approval, rejection, tag edit, forced expiry, rotation, and re-auth commits its audit event in the same transaction. | Forced audit fault leaves zero partial state. | `TestSQLite_P308_AuditFailureRollsBack` |
| `FR-37` | Expose approval, rejection, expiry, tag, pre-auth tag, and interactive confirmation routes under `/api/v1` with RFC 9457 errors. | All routes match section 17 and enforce `P3-04` RBAC. | `TestREST_P308_RoutesAndErrors` |

No existing functional requirement is weakened.

## 07 — Quality targets and measurement

Scale context (`Q-02`, `ADR-126`): `5` networks, `50` nodes per network (`250` nodes total). All numbers below are **`initial value`** unless labelled `target`.

| Parameter | Value | Label | Basis |
|---|---|---|---|
| Default node-key lifetime | `180 days` | `initial value` | `ADR-006`, `admin.go` `DefaultNodeKeyLifetime` |
| Node-key expiry cutoff margin | `5 min` (`300 s`) before `not_after` | `initial value` | `ADR-045` |
| Offline netmap snapshot lease | `24 h` max from snapshot issue | `initial value` | `ADR-045` |
| Pre-expiry renewal window | `30 days` before `not_after` | `initial value` | New in `P3-08` |
| Pre-expiry warning threshold (`zedhub status`) | `7 days` before `not_after` | `initial value` | New in `P3-08` |
| Agent lease/expiry check interval | `1 s` | `initial value` | `ADR-098` |
| Relay token issuance stop before key expiry | `10 min` (`5 min` token + `5 min` margin) | `initial value` | `P2-04` section 13.1 |
| Interactive enrollment short code | `8` chars (`XXXX-XXXX`), 32-char unambiguous uppercase alphabet (`40` bits CSPRNG) | `initial value` | New in `P3-08` |
| Interactive enrollment code lifetime | `10 min` (`600 s`) | `initial value` | New in `P3-08` |
| Interactive code confirmation rate limit | `5` attempts/min per account (and trusted source when verified) | `initial value` | Matches `ADR-128` / `ADR-195` |
| Max wrong confirmations per code | `3` before that code is invalidated | `initial value` | New in `P3-08` |
| Max active interactive enrollment requests | `16` per network, `256` global | `initial value` | New in `P3-08` (`AB-05`) |
| Max `pending` nodes per network | `50` (matches `Q-02` network size) | `initial value` | New in `P3-08` (`AB-05`) |
| Abandoned `pending` node TTL | `24 h` (`86400 s`) | `initial value` | New in `P3-08` |
| Max tags per network | `128` | `initial value` | New in `P3-08` (`AB-04`) |
| Max tags per node or pre-auth key | `16` | `initial value` | New in `P3-08` (`AB-04`) |
| Tag name length | `1..32` bytes (`[a-z][a-z0-9-]*`) | `initial value` | Matches `P3-05` local name rule |
| Netmap fan-out after approval/expiry/tag change | `<= 5 s` | `target` | `ADR-126` |
| Controller resident memory at `Q-02` scale | `<= 256 MiB` | `target` | `ADR-126` |

No latency or capacity result is claimed. Measurement runs record host, Go version, commit, `Q-02` load, and failure counts.

## 08 — Architecture and trust boundaries

```text
+----------------------------------+     HTTPS / TLS 1.3 (TCP 443)      +----------------------------+
| Browser (signed-in user)         | ---------------------------------> | zedhub-controller          |
|  1. Enter short code XXXX-XXXX   |   __Host-zedhub_session +          |  httpapi (P3-02/P3-04)     |
|  2. Verify fingerprint & confirm |   Origin + X-CSRF-Token (ADR-196)  |   - Interactive confirm    |
+----------------------------------+                                    |   - Approve / reject       |
                                                                        |   - Tag CRUD & assignment  |
+----------------------------------+     gRPC / TLS 1.3 (protocol 1.2)  |   - Force expire           |
| zedhubd (device)                 | ---------------------------------> |  challenge / lifecycle svc |
|  - Holds machine/node/disco priv |   ENROLL / AUTHENTICATE / Rotate   |  SQLite (BEGIN IMMEDIATE)  |
|  - Monotonic expiry gate (1 s)   | <--------------------------------- |   - nodes, node_public_keys|
|  - Crash-safe .next key swap     |   SelfNode / Netmap / Revocation   |   - tags, node_tags, ...   |
+----------------------------------+                                    |   - relay_revocations      |
                                                                        |   - audit_events, outbox   |
+----------------------------------+     FetchState (every 30 s)        +----------------------------+
| zedhub-relay (Linux)             | <---------------------------------
|  - Enforces session_max_unix_s   |   Verification keys + node cutoffs
|  - Enforces relay_revocations    |   (no user plaintext, no tags)
+----------------------------------+
```

Trust boundaries:
- **Private keys:** stay on `zedhubd`. Interactive confirmation, approval, tagging, rotation, and re-authentication never handle node private keys (`Hard rule 1`).
- **Controller membership trust:** the controller remains fully trusted for membership, approval, tags, and expiry until optional Phase 5 network lock (`ADR-019`, Proposed; `AB-24`).
- **Cloudflare Tunnel (`ADR-021`, `ADR-034`):** in tunnel deployments, Cloudflare can read and alter short codes, confirmation pages, API calls, and control messages.
- **No tags or ownership on the wire to agents:** peers learn only authorized peer views and inbound filters compiled by `P3-06`. Tags and `owner_user_id` remain strictly server-side (`AB-12`).
- **No secret logging:** short codes, pre-auth keys, and confirmation tokens are treated as credentials and never written to logs, errors, metrics, or `audit_events` (`AB-21`).

## 09 — Control protocol contract

### 9.1 Version `1.2` and backward compatibility (`ADR-167`, Hard rule 16)

All three validation layers currently reject unknown protobuf fields (`internal/controlproto/prescan.go`, `internal/controlproto/validate.go`, `internal/netmapdigest/digest.go`). `controlproto/limits.go` sets `MinSupportedProtocolMinor = 0` and `MaxSupportedProtocolMinor = 1`.

`P3-08` widens `MaxSupportedProtocolMinor` to `2`:
- `1.0` streams (Phase 1 agents): unchanged. Every `1.1` and `1.2` field is rejected as unknown.
- `1.1` streams (Phase 2 agents): unchanged. Every `1.2` field is rejected as unknown.
- `1.2` streams (`P3-08` agents): allows `1.1` fields plus the additive messages below. Unknown fields remain rejected on all versions.
- Version negotiation (`ADR-048`, `ADR-083`) selects the highest common minor version. Transcript golden vectors for `1.0` and `1.1` do not change.
- `buf lint` and `buf breaking` must pass. No existing field number or name is reused.

### 9.2 Challenge operation reuse (`ADR-054`)

`ADR-054` defines `MachineChallengeOperation` with `AUTHENTICATE = 1` and `ENROLL = 2` and allocates no other values. `P3-08` reuses them instead of changing `ADR-054`:
- Interactive enrollment uses `ENROLL = 2` (empty `node_id`, bound to `network_id`).
- Online key rotation and in-place re-authentication use `AUTHENTICATE = 1` (bound to existing `network_id` and `node_id`).

### 9.3 Proposed additive messages (`zedhub.control.v1`, protocol `1.2` only)

All messages below are accepted only when negotiated minor `>= 2` (`minMinor: 2` in `prescan.go`). Exact field numbers are assigned during implementation after `buf breaking` checks.

```protobuf
// Sent on a 1.2 stream after ENROLL proof succeeds (no pre-auth key).
message StartInteractiveEnrollRequest {
  ProveMachineChallengeRequest proof = 1; // operation = ENROLL
  bytes node_public_key = 2;              // 32-byte X25519
  bytes disco_public_key = 3;             // 32-byte X25519 (optional)
  bytes client_op_id = 4;                 // 1..128 bytes (ADR-032 retry)
  string suggested_hostname = 5;          // 0..64 ASCII bytes, display hint only
}

// Returned immediately while the device waits for human confirmation.
message InteractiveEnrollPendingResponse {
  string confirm_url = 1;                 // controller public-origin path
  string user_code = 2;                   // "XXXX-XXXX" (9 ASCII bytes)
  int64 expires_at_unix_s = 3;            // <= now + 600 s (initial value)
  string machine_fingerprint = 4;         // SHA-256 hex prefix of machine pubkey
}

// Sent on a 1.2 stream after AUTHENTICATE proof succeeds (active node only).
// Rotates WireGuard node_pubkey (and optional disco_pubkey) without extending expires_at.
message RotateNodeKeyRequest {
  bytes new_node_public_key = 1;          // 32-byte X25519, globally unused
  bytes new_disco_public_key = 2;         // optional 32-byte X25519
  bytes client_op_id = 3;                 // 1..128 bytes idempotency key
}

message RotateNodeKeyResponse {
  SelfNode self = 1;                      // same node_id, addresses, and expires_at
}

// Sent on a 1.2 stream after ENROLL-or-AUTHENTICATE proof for an expired node
// (or active node inside the 30-day renewal window).
message ReauthRequest {
  bytes new_node_public_key = 1;          // 32-byte X25519, globally unused
  bytes new_disco_public_key = 2;         // optional 32-byte X25519
  bytes preauth_key = 3;                  // empty for interactive re-auth
  bytes client_op_id = 4;                 // 1..128 bytes
}
```

### 9.4 Behavior of older `1.0` and `1.1` agents

| Scenario | Protocol `1.0` / `1.1` agent | Protocol `1.2` agent |
|---|---|---|
| Pre-auth enrollment, `require_approval = false`, untagged | Works unchanged. | Works unchanged. |
| Pre-auth enrollment, `require_approval = false`, tagged | Works unchanged; tags are stored server-side and never sent to the agent. | Works unchanged. |
| Enrollment when `require_approval = true` (`OD-P3-08-1 (a)`) | Fails closed with `FailedPrecondition` (old agent cannot wait in `pending` state). | Waits in `pending` and receives `EnrollResponse` once approved. |
| Interactive enrollment (no pre-auth key) | Not available (upgrade agent). | Supported. |
| Key expiry cutoff (`not_after - 5 min`) | Enforced by existing `receiver.go` `CheckLease`, controller `hub.go`, and relay `session_max_unix_s`. | Enforced, plus per-peer expiry if `OD-P3-08-6 (a)` is accepted. |
| Re-authentication after expiry | No in-place RPC; must run `zedhubd --reset-identity` (`ADR-162`) and re-enroll with a new pre-auth key (loses address). | Supported in place via `ReauthRequest` without losing `node_id` or address. |
| Online key rotation before expiry | Not available. | Supported via `RotateNodeKeyRequest`. |

### 9.5 Digest parity (`ADR-171`, `ADR-174`)

Tags, `owner_user_id`, and `require_approval` are **excluded** from both `AuthorizationDigest` and `EnvelopeDigest` (`internal/netmapdigest/digest.go`). The exact same compiled policy therefore produces the exact same digest on `1.0`, `1.1`, and `1.2` streams. No digest domain bump is needed for tags or ownership.

## 10 — Data plane and WireGuard

- **WireGuard keys and `AllowedIPs`:** unchanged (`Hard rule 6`). After rotation or re-authentication, peers receive the node's new `node_public_key` with identical `allowed_ips` via a netmap delta (`policy_revision` incremented) and replace the peer key under the deny barrier (`ADR-029`, `ADR-055`).
- **Pending and expired nodes:** have no peer entries and no open packet gate. On expiry (`not_after - 5 min`), the agent closes `gate_open`, flushes `live4`/`live6`, detaches peers and routes, and drops all overlay packets.
- **No plaintext fallback (`Hard rule 3`):** expiry, pending status, failed rotation, or controller outage never falls back to plaintext or skips packet filtering.

## 11 — Agent and local host integration

### 11.1 Local crash-safe key rotation (`zedhubd`)

`zedhubd` stores private keys in `stateDir` (`0700`, files `0600`, `ADR-038`). For online rotation and in-place re-authentication:

1. Generate new `node.key` (and `disco.key`) into `node.key.next` (and `disco.key.next`) with `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW`, mode `0600`, `fsync`, and directory `fsync`. Record `client_op_id` in `key-rotation-pending.json` (`0600`, no private bytes).
2. Send `RotateNodeKeyRequest` (or `ReauthRequest`) with only the **public** halves and `client_op_id` on the authenticated `1.2` stream.
3. On committed response, atomically rename `node.key.next` -> `node.key` (and `disco.key.next` -> `disco.key`), `fsync` `stateDir`, then delete `key-rotation-pending.json` and `fsync` `stateDir`.
4. Update `Receiver`'s `selfNodePubKey` (note: current `internal/agent/netmap/receiver.go` stores `selfNodePubKey` immutably and rejects any `SelfNode.node_public_key` mismatch with `ErrIdentityMismatch`; add an explicit rotation transition or reconstruct `Receiver` before the new snapshot arrives), reconfigure the WireGuard device private key, and reconnect for a fresh authenticated snapshot.
5. **Crash recovery on startup:** if `key-rotation-pending.json` and `.next` exist, retry the idempotent RPC with the same `client_op_id` and public keys. If the controller already committed the new key, complete step 3; if the controller still holds the old key, remove `.next` and keep the old key. Never delete both keys.

### 11.2 CLI and local socket (`zedhub`)

- `zedhub up --network <uuid>` (without `--preauth-key-*`): starts interactive enrollment on `1.2` and prints the confirmation URL, `XXXX-XXXX` code, expiry time, and machine-key fingerprint. Does not log the code to system logs (`AB-21`).
- `zedhub up --reauth [--preauth-key-file <path> | --preauth-key-stdin]`: re-authenticates an expired (or expiring) node in place while preserving `identity.json`.
- `zedhub status`: reports lifecycle state (`pending`, `active`, `expired`), key expiry timestamp (`RFC 3339` UTC), `expiring_soon` boolean (`<= 7 days`, `initial value`), and `rotation_pending` boolean. Never prints keys, codes, or tokens (`AB-21`).
- Local socket access remains restricted to root/Administrators and the configured operator group (`ADR-044`, `ADR-059`, `AB-20`).
- `zedhubd --reset-identity` (`ADR-162`) remains the recovery command for removed nodes, lost keys, or old `1.0`/`1.1` expired nodes.

## 12 — NAT traversal, roaming and path selection

- On online key rotation and in-place re-authentication, the disco key rotates together with the WireGuard node key (`ADR-173`). Peers learn the new disco key in the netmap delta at the higher `policy_revision` (`ADR-174`).
- Probing resets for the affected peer and re-confirms paths under existing `P2-02`/`P2-07` rules; an unconfirmed candidate is never trusted (`AB-06`).
- `ADR-170` (direct path replaces relay after 5 s confirmed) continues unchanged for active, unexpired pairs.
- A `pending` or `expired` node publishes no candidates and no home relay, and receives no `call-me-maybe` hints (`AB-12`).
- Existing roaming behavior (`ADR-189`, `ADR-190`) applies unchanged: a node moving networks cannot extend its expiry or lease.

## 13 — Relay behavior and resource limits

- Relay tokens already embed `session_max_unix_s = min(lease_expires_unix_s, src_key_not_after - 300, dst_key_not_after - 300)` (`P2-04` section 13.1), enforced monotonically by `zedhub-relay`.
- `LookupRelayTokenEligibility` (`internal/controller/store/sqlite/repo_relays.go`) already requires both nodes `active` and `expires_at > nowUnix + 300`.
- When a node moves to `expired`, `disabled`, or `removed`, or rotates its node key, the controller inserts a `relay_revocations` row in the same transaction (`node_expired`, `node_disabled`, `node_removed`, `key_rotated`; all four reasons already exist in `00008_relays.sql` and `store/relays.go`). Relays fetch the list every `30 s` (`initial value`, `ADR-166`) and terminate matching open pairs at once.
- Between `not_after - 10 min` and `not_after - 5 min`, the controller refuses **new** 5-minute relay tokens for the expiring node (`P2-04` section 13.1). Already-open relay sessions end at `not_after - 5 min`.
- `pending` nodes never receive relay maps or relay tokens.
- Interactive enrollment endpoints and `pending` streams are bounded independently from `ADR-060` authentication workers so an interactive flood cannot exhaust active nodes' control slots (`AB-05`).

## 14 — Keys, enrollment and lifecycle

### 14.1 Interactive enrollment without a pre-auth key (`SG-15`, `PG-18`)

- **Trigger:** Agent opens `ControlService.Connect` (protocol `1.2`), negotiates version, and passes Ed25519 `ENROLL` proof bound to `network_id` (`ADR-048`, `ADR-054`). It sends `StartInteractiveEnrollRequest`.
- **Short code:** `8` characters formatted `XXXX-XXXX`, drawn from `crypto/rand` using the 32-character unambiguous uppercase alphabet `ABCDEFGHJKLMNPQRSTUVWXYZ23456789` (excludes `0`, `O`, `1`, `I`, `40` bits of entropy, `initial value`). Controller stores only `HMAC-SHA-256(pepper, normalized_code)` (using the `ADR-076` external pepper) — never the plaintext code — alongside `lookup_id`, `machine_pubkey`, `node_pubkey`, `disco_pubkey`, `network_id`, `client_op_id`, `machine_fingerprint`, `suggested_hostname`, `wrong_attempts`, `created_at`, `expires_at`, and `consumed_at`.
- **Lifetime and bounds:** `10 min` (`600 s`, `initial value`). At most `16` open codes per network and `256` global (`initial value`). Reject new requests at capacity without evicting live codes (`AB-05`, matching `ADR-040`).
- **Rate limits and invalidation:** Confirmation lookup allows `5` attempts/min per signed-in account (and per trusted source IP when `transport.TrustedSourceIP` returns `true`, matching `ADR-128`/`ADR-195`). After `3` wrong submissions against a code (`initial value`) or expiry, mark it invalidated.
- **Anti-phishing controls (against confirming an attacker's device):**
  1. Never confirm from a `GET` request or a link containing the code. Confirmation is a two-step authenticated flow (`lookup` then `confirm`), both `POST` with `Origin` and `X-CSRF-Token` (`ADR-196`).
  2. The `lookup` response returns the target network name, `machine_fingerprint` (first 16 hex bytes of `SHA-256(machine_pubkey)`), `suggested_hostname`, and `created_at`. The UI/client displays those values before asking for confirmation, warning the user to confirm only a device they physically initiated.
  3. The `confirm` call requires the `requestId` returned by `lookup` **plus** the exact `machine_fingerprint` displayed to the user, preventing a TOCTOU swap between lookup and confirmation.
  4. See `OD-P3-08-3` for whether a CLI confirmation PIN is also required.
- **Who becomes the owner:** The authenticated `user_id` executing `confirm` becomes `nodes.owner_user_id`, provided that user holds an active binding in `network_id` (or global `owner`). See section 15.1 on `P3-05` `user:` selector interaction.
- **Approval interaction:** If `networks.require_approval = false`, or the confirming user holds `node:approve` in `network_id` (`OD-P3-08-4 (a)`), the node is created `active` with allocated IPs. Otherwise it is created `pending` with `owner_user_id` set and no IPs allocated (`OD-P3-08-2 (a)`).
- **Stream binding:** Confirmation does not expose any session cookie to the device. The waiting `zedhubd` stream receives `EnrollResponse` only after commit, bound to the original `machine_pubkey` and `client_op_id`. If the stream dropped, the device reconnects with fresh `ENROLL` proof and the same `client_op_id`.

### 14.2 Administrator approval

- `networks.require_approval` already exists (`00001_p1_schema.sql`). `P3-08` removes the `store.ErrApprovalUnsupported` guard in `repo_networks.go` and `repo_enrollment.go`.
- Turning `require_approval` from `false` to `true` affects **new** enrollments (and pending re-auth if configured). Already-`active` nodes stay `active`.
- Turning `require_approval` from `true` to `false` does **not** auto-approve existing `pending` nodes; each still requires explicit `node:approve`.
- Approval checks `node:approve` inside `withWriteTx`, allocates IPv4/IPv6 (`OD-P3-08-2 (a)`), sets `expires_at = now + networks.node_key_lifetime_s`, optionally attaches tags (requiring `node:tag`, which clears `owner_user_id` to `NULL`), increments `policy_revision`, writes `node.approve` audit, and inserts `node.state.active` outbox row.
- Rejection moves `pending -> removed` with `removed_at = now` and writes `node.reject` audit. Abandoned `pending` nodes older than `24 h` (`initial value`) move to `removed` on the `maintainedPublisher` tick.

### 14.3 Tags on pre-auth keys and nodes

- **Network-scoped tag catalog:** Each tag has an immutable 16-byte random UUID `tag_id` (`BLOB`, canonical 36-char lowercase RFC 9562 text per `ADR-062` and `P3-05`) and a unique per-network `name` (`[a-z][a-z0-9-]*`, `1..32` bytes `initial value`). Policy documents reference `tag:<tag_id>` (`ADR-197`); renaming a tag never breaks policy or matches a reused name.
- **Invariant — a tagged node has no user:**
  - Whenever `node_tags` contains one or more rows for `node_id`, `nodes.owner_user_id` **must** be `NULL`.
  - Assigning the first tag to a user-owned node atomically sets `nodes.owner_user_id = NULL` inside the same `withWriteTx` transaction and records `previousOwnerCleared: true` in audit metadata (without leaking user data if scoped).
  - Removing the last tag from a node leaves `nodes.owner_user_id = NULL`; it never restores a former owner.
  - Enrolling with a tagged pre-auth key creates the node with `owner_user_id = NULL` and copies all rows from `preauth_credential_tags` into `node_tags` in the enrollment transaction.
  - Interactive enrollment never carries tags. Approving a pending node with tags requires both `node:approve` and `node:tag` and clears `owner_user_id` to `NULL` atomically.
- **Pre-auth key tags:** Creating a pre-auth key with `tagIds` requires both `preauthkey:create` and `node:tag` on the target network. Every `tag_id` must exist in the same network (composite FK `(network_id, tag_id)`). Key tags are immutable after creation; changing them requires revoking and issuing a new key. `GET /api/v1/networks/{net}/preauth-keys` returns non-secret tag IDs and names.
- **No agent-supplied tags:** No protobuf message lets an agent request or claim tags (`AB-01`, `AB-11`).
- **Tag deletion:** Follows `OD-P3-08-9 (a)`: `ON DELETE RESTRICT` prevents deleting a tag while any non-removed node or unrevoked/unexpired pre-auth key references it.

### 14.4 Key rotation and re-authentication at expiry

- **Online rotation (`active -> active`):** Proves existing `machine_pubkey`, supplies a new globally unused `node_pubkey` (and optional unused `disco_pubkey`), supersedes the old row in `node_public_keys` (`superseded_at = now`), preserves `node_id`, `address_allocations`, `name`, `endpoint`, `tags`, and `owner_user_id`, and **keeps the old `expires_at`**. Inserts `relay_revocations` (`key_rotated`), increments `policy_revision`, inserts `node.key.rotated` outbox event, and commits `node.key.rotate` audit.
- **Re-authentication (`expired -> active`, or `active` within `30 days` of expiry `initial value`):**
  - Requires either interactive confirmation (by the node's owner or an admin with `node:approve`) OR a valid unexpired pre-auth key for the same network.
  - For a **user-owned** node, a pre-auth key may re-authenticate it only if the key is untagged (a tagged pre-auth key cannot silently strip ownership; admins must tag explicitly).
  - For a **tagged** node, a pre-auth key must carry the **same** tag set or be authorized explicitly by an admin; otherwise re-authentication uses admin interactive confirmation.
  - Preserves `node_id`, `address_allocations`, `name`, `endpoint`, `tags`, and (unless intentionally cleared) `owner_user_id`.
  - Sets `expires_at = now + networks.node_key_lifetime_s` (`180 days`, `initial value`).
  - Supersedes the old `node_public_keys` row; old `node_pubkey` cannot be reused (`UNIQUE` constraint).
- **Machine-key continuity:** The Ed25519 machine key does not rotate in `P3-08` (`SG-10`). If a machine key is compromised, remove the node and enroll a replacement with `zedhubd --reset-identity` (`ADR-162`).

### 14.5 Migration of existing ownerless nodes

Existing `nodes` rows from migrations `1`–`10` have no owner column. The P3-08 migration adds `owner_user_id BLOB NULL REFERENCES users(user_id) ON DELETE RESTRICT` and leaves every existing row `NULL`. There is no automatic backfill (matching `P3-04` section 04).

Consequences for unowned nodes (`owner_user_id IS NULL`):
- `owner` and `network-admin` manage them normally.
- `member` callers cannot list, read, rename, disable, or delete them.
- `user:` and `group:` ACL selectors do not match them (`P3-05`); `node:`, `ip:`, `cidr:`, and (once tagged) `tag:` selectors still match them.
- Operators either leave headless nodes unowned (and optionally tag them), assign an owner once via `OD-P3-08-5`, or reset and re-enroll them.

## 15 — Identity, admin authorization and network ACL

### 15.1 Reconciling `P3-05` tagged-node ownership contradiction

[P3-05 section 15.1](P3-05-acl-policy-language.md#151-selector-dictionary) proposes that *"User/group ownership and explicit tag assignment are independent predicates"* and *"A tagged node still matches its verified owner."* That contradicts this specification's required invariant that **a tagged node has no user** (`owner_user_id IS NULL`).

Under `P3-08`:
- Any node with one or more tags has `owner_user_id = NULL`, so it matches `tag:`, `node:`, `ip:`, and `cidr:` selectors, and **never** matches `user:` or `group:` selectors.
- A node with zero tags and a non-null `owner_user_id` matches `user:`, `group:`, `node:`, `ip:`, and `cidr:` selectors.
- `P3-05` section 15.1 and `P3-06` compilation must be updated to match before `P3-08` ships.

### 15.2 Authorization rules

- All REST mutations require a completed `P3-02` session (TOTP required for `owner` and `network-admin`, `ADR-195`), `Origin`, and `X-CSRF-Token` (`ADR-196`).
- Every permission and target resource is re-checked inside `withWriteTx` (`ADR-198`).
- Visible object + forbidden action returns `403`. Missing, hidden, or wrong-network object returns `404` (`ADR-198`).
- Tag catalog and node-tag mutations require `node:tag`. `preauthkey:create` with tags requires both `preauthkey:create` and `node:tag`.
- `POST .../approve` requires `node:approve`; combining it with `tags` also requires `node:tag`.
- `POST .../expire` requires `node:update` for `owner` or `network-admin` only (`member` is denied, matching `01-ADMIN-RBAC.md` `Own (rename, disable)`).
- Policy re-evaluation on tag change, owner change, or node expiry follows `ADR-197`: allow-only rules cannot gain unauthorized access; if a selector loses its last match, the change still commits with a higher `policy_revision` and reports warnings in audit/status without blocking removal or expiry.
- Global `owner` note: `P3-05` requires an explicit network binding for `user:<uuid>` ACL matching. A global `owner` who confirms an interactive device without a network-scoped binding still owns the node for management, but will not match `user:<owner-uuid>` in `P3-05` until bound.

## 16 — Data model, transactions and migration

Current migrations in this worktree end at `10` (`00009_accounts.sql`, `00010_sessions.sql`). `P3-04` and `P3-05` also propose migrations (`management_replays`, `policy_revisions`, `policy_heads`). `P3-08` therefore takes the **next free Goose migration number** after preceding P3 migrations land. Register every new table in `laterApplicationTables` in `internal/controller/store/sqlite/migrations.go`.

### 16.1 Schema changes (logical DDL)

1. **Rebuild `nodes` table** (same table-rebuild pattern as `00003_audit_events_retain_deleted_network.sql`, keeping all existing rows, composite FKs, and indexes `nodes_network_state`, `nodes_network_created`, `nodes_removed_age`, and the unique `(network_id, name)` index from migration 5):
   - Widen `state CHECK (state IN ('pending', 'active', 'expired', 'disabled', 'removed'))`.
   - Add `owner_user_id BLOB NULL CHECK (owner_user_id IS NULL OR length(owner_user_id) = 16) REFERENCES users(user_id) ON DELETE RESTRICT`.
   - Existing rows keep `owner_user_id = NULL`.
   - Add index `nodes_network_owner ON nodes(network_id, owner_user_id, node_id) WHERE owner_user_id IS NOT NULL`.
   - Note: `00001_p1_schema.sql` enforces `ON DELETE RESTRICT` on foreign keys referencing `nodes`. Rebuilding `nodes` requires `PRAGMA foreign_keys = OFF` during the rebuild inside one migration transaction followed by `PRAGMA foreign_key_check` before commit (verified under `PG-12`).
2. **New `STRICT` tables:**

```sql
CREATE TABLE tags (
    tag_id BLOB PRIMARY KEY CHECK (length(tag_id) = 16),
    network_id BLOB NOT NULL CHECK (length(network_id) = 16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 32),
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    UNIQUE (network_id, name),
    UNIQUE (network_id, tag_id)
) STRICT;

CREATE TABLE node_tags (
    network_id BLOB NOT NULL CHECK (length(network_id) = 16),
    node_id BLOB NOT NULL CHECK (length(node_id) = 16),
    tag_id BLOB NOT NULL CHECK (length(tag_id) = 16),
    assigned_at INTEGER NOT NULL,
    assigned_by TEXT NOT NULL,
    PRIMARY KEY (network_id, node_id, tag_id),
    FOREIGN KEY (network_id, node_id) REFERENCES nodes(network_id, node_id) ON DELETE RESTRICT,
    FOREIGN KEY (network_id, tag_id) REFERENCES tags(network_id, tag_id) ON DELETE RESTRICT
) STRICT;
CREATE INDEX node_tags_by_tag ON node_tags(network_id, tag_id, node_id);

CREATE TABLE preauth_credential_tags (
    network_id BLOB NOT NULL CHECK (length(network_id) = 16),
    credential_id BLOB NOT NULL CHECK (length(credential_id) = 16),
    tag_id BLOB NOT NULL CHECK (length(tag_id) = 16),
    PRIMARY KEY (network_id, credential_id, tag_id),
    FOREIGN KEY (network_id, credential_id) REFERENCES preauth_credentials(network_id, credential_id) ON DELETE RESTRICT,
    FOREIGN KEY (network_id, tag_id) REFERENCES tags(network_id, tag_id) ON DELETE RESTRICT
) STRICT;

CREATE TABLE interactive_enrollments (
    request_id BLOB PRIMARY KEY CHECK (length(request_id) = 16),
    network_id BLOB NOT NULL CHECK (length(network_id) = 16)
        REFERENCES networks(network_id) ON DELETE RESTRICT,
    lookup_tag BLOB NOT NULL UNIQUE CHECK (length(lookup_tag) = 32), -- HMAC-SHA-256(pepper, code)
    machine_pubkey BLOB NOT NULL CHECK (length(machine_pubkey) = 32),
    node_pubkey BLOB NOT NULL CHECK (length(node_pubkey) = 32),
    disco_pubkey BLOB NULL CHECK (disco_pubkey IS NULL OR length(disco_pubkey) = 32),
    client_op_id BLOB NOT NULL CHECK (length(client_op_id) BETWEEN 1 AND 128),
    suggested_hostname TEXT NOT NULL CHECK (length(suggested_hostname) <= 64),
    purpose TEXT NOT NULL CHECK (purpose IN ('enroll', 'reauth')),
    target_node_id BLOB NULL CHECK (target_node_id IS NULL OR length(target_node_id) = 16),
    wrong_attempts INTEGER NOT NULL DEFAULT 0 CHECK (wrong_attempts >= 0),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER NULL,
    invalidated_at INTEGER NULL,
    CHECK ((purpose = 'reauth') = (target_node_id IS NOT NULL)),
    CHECK (expires_at > created_at)
) STRICT;
CREATE INDEX interactive_enrollments_expiry ON interactive_enrollments(expires_at, request_id);
```

3. **Enforcing "a tagged node has no user" atomically:** SQLite cannot express a cross-table `CHECK`. Enforce in `store/sqlite` inside every `withWriteTx` that writes `node_tags` or `nodes.owner_user_id`, AND add a defensive SQLite trigger that aborts any insert into `node_tags` if `nodes.owner_user_id IS NOT NULL` (and aborts setting `nodes.owner_user_id` non-null if a `node_tags` row exists). This guarantees the invariant even under direct SQL defects.
4. **Update `getNodeRecordTx` and `ListNodes`:** change `JOIN address_allocations` to `LEFT JOIN address_allocations` when `OD-P3-08-2 (a)` defers IP allocation for `pending` nodes.
5. **Update `PruneRemovedNodes` (`repo_retention.go`):** delete `node_tags` rows for expired removed nodes before deleting the parent `nodes` row, staying within `store.MaxMaintenanceBatchRows` (`1000`, `initial value`, `ADR-141`).
6. **Maintenance tick (`serve/maintenance.go`):** add bounded passes (within `MaxMaintenanceBatchRows`, retried on failure with `1 s`–`30 s` backoff per `ADR-153`):
   - Sweep active/disabled nodes with `active_key.expires_at - 300 <= nowUnix` -> `expired` (with `relay_revocations` + `audit_events` + `netmap_outbox`).
   - Sweep `pending` nodes older than `24 h` (`initial value`) -> `removed` (with `audit_events`).
   - Prune expired/consumed/invalidated `interactive_enrollments`.

### 16.2 Transaction and audit boundaries

Every mutating method (`CreateTag`, `RenameTag`, `DeleteTag`, `SetNodeTags`, `CreatePreAuthCredential` with tags, `StartInteractiveEnrollment`, `ConfirmInteractiveEnrollment`, `ApproveNode`, `RejectPendingNode`, `ExpireNode`, `RotateNodeKey`, `ReauthenticateNode`) runs inside one `withWriteTx` (`BEGIN IMMEDIATE`). No automatic retry on `store.ErrBusy` (`ADR-069`). Audit write failure rolls back every change.

Audit action constants: `node.enroll.pending`, `node.enroll.interactive`, `node.approve`, `node.reject`, `node.pending_expired`, `node.expire`, `node.key.rotate`, `node.reauth`, `node.tags.set`, `node.owner.set` (if `OD-P3-08-5`), `tag.create`, `tag.rename`, `tag.delete`.

Audit `metadata_json` **must never** contain short codes, pre-auth keys, private keys, or session cookies (`AB-21`). Permitted metadata: `fromState`, `toState`, `tagIds`, `previousOwnerCleared`, `policyWarningCount`, `keyExpiresAt`.

## 17 — REST API, CLI and console

All routes live under `/api/v1`, use `camelCase`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and RFC 9457 `application/problem+json` errors.

| Method and path | Permission | Notes |
|---|---|---|
| `PATCH /networks/{net}` | `network:update` | Existing route; enables toggling `requireApproval` and `nodeKeyLifetimeSeconds`. |
| `GET /networks/{net}/nodes` | `node:read` | Existing route; supports filters `state` (now including `pending`), `tag`, `user` (scoped per `P3-04`). |
| `PATCH /networks/{net}/nodes/{node}` | `node:update` (name), `node:tag` (tags) | Existing route; enables `tagIds` replacement. Applying tags clears `ownerUserId`. |
| `POST /networks/{net}/nodes/{node}/approve` | `node:approve` (+ `node:tag` if tags included) | Approves a `pending` node. `409` if not `pending`. |
| `POST /networks/{net}/nodes/{node}/expire` | `node:update` (`owner`/`network-admin` only) | Forces `expired` and clamps `expires_at = now`. `403` for `member`. |
| `DELETE /networks/{net}/nodes/{node}` | `node:delete` | Also rejects/cancels a `pending` node (`pending -> removed`). |
| `POST /networks/{net}/preauth-keys` | `preauthkey:create` (+ `node:tag` if tags included) | Existing route; accepts optional `tagIds`. |
| `GET /networks/{net}/preauth-keys` | `preauthkey:read` | Existing route; includes non-secret `tags` array. |
| `GET /networks/{net}/tags` *(proposed addition)* | `node:read` (`owner`, `network-admin`, `network-auditor`) | Cursor-paginated tag catalog. |
| `POST /networks/{net}/tags` *(proposed addition)* | `node:tag` | Create network tag. |
| `PATCH /networks/{net}/tags/{tag}` *(proposed addition)* | `node:tag` | Rename tag (`tag_id` immutable). |
| `DELETE /networks/{net}/tags/{tag}` *(proposed addition)* | `node:tag` | Delete unused tag (`409` if referenced, `OD-P3-08-9 (a)`). |
| `POST /enrollments/lookup` *(proposed addition)* | Authenticated session + CSRF + `Origin` | Body `{"userCode": "XXXX-XXXX"}`. Returns `requestId`, `networkId`, `networkName`, `machineFingerprint`, `suggestedHostname`, `purpose`, `expiresAt`. Rate-limited. |
| `POST /enrollments/confirm` *(proposed addition)* | Authenticated session + CSRF + `Origin` + network binding | Body `{"requestId": "<uuid>", "machineFingerprint": "<hex>"}`. Binds owner, activates or sets `pending`. |

*Document alignment note:* [01-MANAGEMENT-API.md](../../docs/API/01-MANAGEMENT-API.md) omits tag catalog CRUD and interactive enrollment lookup/confirm routes; add them in a deliberate target-doc update when approved.

**Host CLI (`zedhub-controller admin`, root-only, `ADR-075`):**
- `admin network update --require-approval=true|false` (remove `ErrApprovalUnsupported`).
- `admin preauth-key create --tags <name|id,...>` (replaces P1 rejection).
- `admin node approve <id> --network <net> [--tags ...]`
- `admin node expire <id> --network <net>`
- `admin node tag <id> --network <net> --set <name|id,...> | --clear`
- `admin tag <create|list|rename|delete> --network <net> ...`
- `admin node set-owner <id> --network <net> --user <id>` (conditional on `OD-P3-08-5 (c)`).

**Console (Phase 4):** `P4-02`/`P4-03` implement screens solely against these routes (`Hard rule 7`), including clear `pending`, `expired`, `expiringSoon`, and anti-phishing device confirmation displays.

## 18 — Addressing, routing and DNS

- **Address preservation:** Online key rotation and in-place re-authentication keep the node's exact `address_allocations` row (`IPv4`, `IPv6`). Neither creates a new `node_address_reservations` row (`ADR-031`, `ADR-142`).
- **Pending nodes (`OD-P3-08-2 (a)`):** receive no IP allocation until approved, preventing unapproved spam from consuming the IPv4 prefix.
- **Expired/disabled/removed nodes:** keep their reservations indefinitely (`ADR-031`, `ADR-142`).
- **DNS (`P3-09`):** `pending`, `expired`, `disabled`, and `removed` nodes are excluded from authorized peer views, so DNS must not resolve or disclose them.

## 19 — Failures, recovery and compatibility

| Scenario | Behavior |
|---|---|
| **Before expiry** (`t < not_after - 5 min`) | Normal traffic and netmap updates. Warning in `zedhub status` at `<= 7 days` (`initial value`). Renewal window opens at `<= 30 days` (`initial value`). Controller stops issuing *new* 5-min relay tokens at `not_after - 10 min` (`P2-04` section 13.1). |
| **At expiry** (`t = not_after - 5 min`) | Expiring agent's `CheckLease` closes `gate_open`, clears `live4`/`live6`, removes peers/routes within `1 s` (`ADR-098`). Relays cut off at `session_max_unix_s` (`P2-04`). Controller closes stream on sweep or next event and emits `relay_revocations` (`node_expired`). On current code, `receiver.go`'s `earliestKeyExpiry` also closes the entire gate of any peer holding the expiring node until the peer is removed from its view (`OD-P3-08-6`). |
| **After expiry** (`t >= not_after - 5 min`) | Existing direct and relayed tunnels are stopped. Reconnect with `AUTHENTICATE` fails. Cached netmaps and `install.state` never reopen the gate (`ADR-057`). Restarting `zedhubd` stays closed until re-authenticated. `identity.json` and `machine.key` stay intact for in-place re-auth. |
| **Controller away (outage)** | Unexpired nodes continue on last netmap up to `24 h` from snapshot issue (`initial value`, `ADR-045`); direct paths continue; open relay sessions continue until `session_max_unix_s`; new relay sessions fail closed (`ADR-165`). Any node hitting `not_after - 5 min` during the outage still stops itself monotonically, and relays still cut it off. Agent restart during outage fails closed (`ADR-057`). Remote disable/remove takes effect on offline peers only at lease/key expiry (`SG-01` limit) and on relays within `~30 s` while relay-to-controller works (`ADR-166`). |
| **Wrong clock (agent)** | Fast clock expires lease/key early (never extends). Slow or backward clock jump inside one process has no effect on expiry because `receiver.go` uses monotonic time (`ADR-045`). Backward jump across restart beyond margin keeps the agent fail-closed until authenticated controller state/time arrives. |
| **Wrong clock (controller)** | Controller UTC is authoritative (`ADR-125`). Operators run NTP/chrony. A backward jump cannot reactivate an `expired` node row because `nodes.state = 'expired'` persists. |
| **Crash during local key rotation** | Staged `.next` + `key-rotation-pending.json` allow idempotent completion or clean rollback to old key on startup (section 11.1). Never loses both keys. |
| **Audit failure or `store.ErrBusy`** | Entire `withWriteTx` rolls back (`Hard rule 8`, `ADR-069`). No partial state, no orphan tag, no un-audited approval or rotation. |
| **Database restore (`ADR-161`, `P5-03`)** | Active nodes become `disabled`; pre-auth keys, sessions, and API tokens are revoked; `history_epoch` rises by `2^20` and `policy_revision` by `2^32`. Interactive enrollment codes are invalidated (`OD-P3-08-8 (a)`). Restored `pending` nodes stay `pending` for explicit admin review. |
| **Mixed versions** | Older controller rejects protocol `1.2` offer and negotiates `1.1`/`1.0`. Older `1.0`/`1.1` agents work with new controller for pre-auth enrollment (`require_approval = false`), tags (server-side), and expiry cutoff; cannot use interactive enrollment, pending wait, online rotation, or in-place re-auth. |

## 20 — Threats, abuse cases, controls and detection

| AB ID | Scenario in `P3-08` | Preventive control | Detection reference | Planned test |
|---|---|---|---|---|
| `AB-01` | Reused/expired/wrong-network pre-auth key; attacker tricks user into confirming attacker's interactive code (device-code phishing); brute-forcing short code; agent claims tags; unapproved `pending` node gets traffic. | Atomic redemption; 40-bit CSPRNG code (`initial value`), `10 min` TTL, 3-wrong-attempt invalidation, `5/min` rate limit, two-step `POST` with CSRF + `Origin` + fingerprint confirmation; zero agent-supplied tags; `pending` gets no netmap/IP/relay token (`SC-03`, `SC-10`). | `DET-01`: enrollment rejection/confirmation counts without code values | `TestAB01_*` (section 21) |
| `AB-02` | Replay of `ENROLL` or `AUTHENTICATE` challenge during interactive enrollment, rotation, or re-authentication. | Volatile single-use `ADR-040` ledger bound to stream, transcript, and `machine_pubkey` (`ADR-054`, `SC-02`). | `DET-01`: challenge replay rejections | `TestAB02_InteractiveAndRotateProofRequired` |
| `AB-13` | Bypassing node-key expiry via cached netmap, existing direct/relayed tunnel, controller outage, agent restart, backward clock jump, key rotation extending `expires_at`, or re-enabling an expired disabled node. | `not_after - 5 min` monotonic cutoff (`ADR-045`); `relay_revocations` + `session_max_unix_s`; `enable` checks `expires_at - 300 > now`; rotation preserves `expires_at`; restart requires fresh snapshot (`ADR-057`, `SC-04`). | `DET-06`: expiry and revocation events | `TestAB13_*` (section 21) |
| `AB-15` | Cross-network tag assignment, cross-network approval/expiry, cross-network interactive confirmation, `member` calling `approve`/`expire`/`tag`, or former `member` owner accessing a newly tagged node. | `ADR-198` `404`/`403` scoping, write-time checks inside `withWriteTx`, ownerless invariant when tagged (`SC-10`, `SC-12`). | `DET-07`: denied scope/role events | `TestAB15_Lifecycle_CrossNetworkTagApproveConfirm` |
| `AB-21` | Short confirmation code, pre-auth key, private key, or raw error leaking in logs, errors, metrics, CLI output, or `audit_events`. | HMAC-only storage of short code; secret redaction wrappers; fixed sentinel errors; canary tests (`SC-11`). | `DET-08`: secret-pattern scan | `TestAB21_Lifecycle_NoPrivateKeysOrCodesLogged` |
| `AB-04` | Oversized/malformed `StartInteractiveEnrollRequest`, `RotateNodeKeyRequest`, `ReauthRequest`, tag names, or JSON bodies. | `prescan.go` `minMinor: 2` bounds, strict validators, fuzzing (`ADR-082`, `SC-08`). | `DET-02`: bounded parse failures | `FuzzParseInteractiveAndRotate`, `TestAB04_P308_Bounds` |
| `AB-05` | Flood of interactive enrollment requests or `pending` nodes exhausting controller memory/DB/IP pool. | Caps `16/net`, `256/global` interactive codes; `50/net` pending nodes (`initial values`); deferred IP allocation (`OD-P3-08-2 (a)`); `AB-05` no-eviction rule (`SC-08`). | `DET-02`: capacity rejections | `TestAB05_InteractiveAndPendingCaps` |
| `AB-10` | Downgrade to `1.0`/`1.1` or plaintext to bypass approval or expiry. | Expiry and tags enforced server-side on all versions; `require_approval = true` refuses `1.0`/`1.1` without `pending` support (`SC-01`, `SC-02`). | `DET-05` / `version_refused` | `TestAB10_OldAgentCannotBypassApprovalOrExpiry` |
| `AB-12` | Disclosing `pending`/`expired` nodes, tags, or `owner_user_id` to peers or other networks. | Tags and owner omitted from netmaps; `pending`/`expired` omitted from peer views and relay eligibility (`SC-05`). | `DET-06`: view compilation checks | `TestAB12_PendingAndTagsHiddenFromPeers` |
| `AB-20` | Unprivileged local user triggering `--reauth` or reading staged `.next` key files. | Root/operator-group socket (`ADR-044`); `0600` root-only `.next` files (`ADR-038`, `SC-14`). | `DET-09`: local denial | `TestAB20_KeyRotationStagingPermissions` |

## 21 — Test plan, acceptance and evidence

Every test below is **planned** (none exists or has run). Synthetic keys, users, and codes only (`Hard rule 12`). No CI exists (`ADR-025`): record local `make check`, `make test`, `make test-abuse`, `make test-lab`, and `go test -fuzz` results with host, Go version, and commit.

| Layer | Planned test / fuzz name | What it verifies |
|---|---|---|
| Repository / migration | `TestSQLite_P308_MigrationFromV10PreservesOwnerlessNodes` | Rebuilding `nodes` from v10 keeps existing rows, indexes, FKs, and sets `owner_user_id = NULL`. |
| Repository / atomic rollback | `TestSQLite_P308_AuditFailureRollsBack` | Fault injection on `audit_insert` and `commit` leaves **zero partial change** for `node.approve`, `node.reject`, `node.expire`, `node.key.rotate`, `node.reauth`, `node.tags.set`, `tag.create`, `tag.rename`, `tag.delete`, and `interactive_enrollments` confirm. |
| Repository / invariant | `TestSQLite_P308_TaggedNodeOwnerlessTrigger` | Setting a tag clears `owner_user_id`; removing the last tag leaves it `NULL`; direct SQL inserting a tag on an owned node or setting owner on a tagged node fails. |
| Repository / state machine | `TestLifecycle_FullTransitionMatrix` | Every allowed cell in section 5.1 succeeds; every unlisted cell (including `removed -> *`, `pending -> disabled`, `disabled -> active` when expired) returns `store.ErrInvalidTransition`. |
| Repository / retention | `TestSQLite_P308_MaintenanceSweepsAndPrune` | Expiry sweep emits `node_expired` cutoff and outbox; abandoned pending TTL removes `pending` nodes after `24 h`; `PruneRemovedNodes` deletes `node_tags` safely within batch cap `1000`. |
| Unit / controller | `TestPreAuthKey_TagsCopiedAndOwnerless` | Tagged key copies tags atomically with `owner_user_id = NULL`; tag deletion blocked while referenced (`OD-P3-08-9 (a)`). |
| Unit / controller | `TestInteractiveEnroll_HappyPathAndOwner` | Short-code generation, HMAC-only storage, lookup/confirm two-step, owner set to confirming user, `client_op_id` retry after stream drop. |
| Unit / controller | `TestApproval_PendingGetsNoAccessUntilApproved` | `pending` node gets no netmap, no IPs, no relay token, and is invisible to peers until approved. |
| Unit / controller | `TestKeyRotation_PreservesIDAndAddresses` | Online rotation replaces `node_public_keys` row, preserves `node_id`/IPs/`expires_at`, rejects reused/low-order key, emits `key_rotated` cutoff. |
| Unit / agent | `TestAgent_KeyRotationCrashRecovery` | Crash before commit keeps old key; crash after commit completes `.next` swap without losing `node_id` or both keys. |
| Unit / compat | `TestCompat_Protocol12NegotiationAndOldAgents` | `1.0` and `1.1` agents reject `1.2` fields; `AuthorizationDigest` and `EnvelopeDigest` identical across `1.0`/`1.1`/`1.2` with tags/owner present. |
| Abuse (`test/abuse`) | `TestAB01_InteractiveCodePhishingAndBruteForce` | `GET` cannot confirm; missing CSRF/Origin rejected; wrong fingerprint rejected; 3 wrong codes invalidate code; `5/min` rate limit; expired code rejected; agent cannot claim tags. |
| Abuse (`test/abuse`) | `TestAB02_InteractiveAndRotateProofRequired` | Replayed `ENROLL`/`AUTHENTICATE` challenge or wrong machine signature fails closed on interactive enroll, rotate, and reauth. |
| Abuse (`test/abuse`) | `TestAB13_ExpiryCutoffAndRotationNoExtend` | Active tunnel (direct + relay) stops at `not_after - 5 min`; controller outage cannot extend; agent restart stays closed; backward clock jump cannot extend; rotation does not extend `expires_at`; `enable` refuses expired key; `POST .../expire` clamps `expires_at`. |
| Abuse (`test/abuse`) | `TestAB13_PeerExpiryBlastRadius` | Verifies `OD-P3-08-6` choice: expiring peer loses access without killing healthy peers (under `(a)`) or documents current `earliestKeyExpiry` cutoff (under `(b)`). |
| Abuse (`test/abuse`) | `TestAB15_Lifecycle_CrossNetworkTagApproveConfirm` | Cross-network tag/approve/expire/confirm return `404`; `member` calling `approve`/`expire`/`tag` gets `403`; former `member` owner gets `404` after node is tagged. |
| Abuse (`test/abuse`) | `TestAB21_Lifecycle_NoPrivateKeysOrCodesLogged` | Canary private keys, short codes, pre-auth keys absent from logs, errors, audit, CLI stdout/stderr, and HTTP error bodies. |
| Abuse (`test/abuse`) | `TestAB04_P308_Bounds` | Over-limit tag counts, tag lengths, code lengths, and `1.2` messages rejected before allocation. |
| Abuse (`test/abuse`) | `TestAB05_InteractiveAndPendingCaps` | Exceeding `16/net` or `256` codes or `50/net` pending nodes rejects without evicting live entries or consuming IPAM addresses. |
| Abuse (`test/abuse`) | `TestAB10_OldAgentCannotBypassApprovalOrExpiry` | `1.0`/`1.1` agent fails closed on `require_approval = true` and stops at `not_after - 5 min`. |
| Abuse (`test/abuse`) | `TestAB12_PendingAndTagsHiddenFromPeers` | Netmaps omit `pending`/`expired` peers, tags, and `owner_user_id`. |
| Abuse (`test/abuse`) | `TestAB20_KeyRotationStagingPermissions` | Unprivileged user cannot read `.next` or `key-rotation-pending.json` or call `--reauth` on socket. |
| REST | `TestREST_P308_RoutesAndErrors` | Full matrix of section 17 routes, RFC 9457 payloads, `If-Match`/`409`/`403`/`404` cases. |
| Lab | `test/lab` expiry and re-auth scenario (new) | Running Linux tunnel stops at `not_after - 5 min`, survives controller restart while unexpired, and resumes with same IPv4/IPv6 after in-place re-authentication. |
| Fuzz (`ADR-082`) | `FuzzParseInteractiveAndRotate`, `FuzzParseTagName` | Corpus + `60 s` (`initial value`): no panic, unbounded allocation, or normalization bypass. |

Existing baseline tests referenced in repository specs/backlog (source test files not opened in this read-only session): `TestSQLite_BootstrapAuditFailureRollsBack`, `TestSQLite_FaultInjectionAtomicRollback`, `TestSQLite_ImmediateWriteContentionSerializes`, `TestSQLite_Migration8_RelaysAndRevocations`, `TestSQLite_RelayCRUD_AuditAndOutboxAtomic`, `TestCompat_VersionNegotiationAndBounds`.

## 22 — Delivery, operations, documentation and open decisions

### 22.1 Delivery, operations, and documentation notes

- **Gate:** Do not start `P3-08` implementation until `P3-04`, `P3-06`, and `P3-07` are ready. `P3-09` waits on `P3-08`.
- **Operations:** Add runbooks (`PG-23`) for approving/rejecting pending nodes, rotating compromised node keys, forcing expiry, recovering stuck `.next` rotation files, and adopting unowned legacy nodes. Keep `node_key_expiring_soon` and `pending_node_count` metrics bounded under `PG-27` (`P4-08`).
- **Deliberate doc updates (separate from this draft):** Update [01-MANAGEMENT-API.md](../../docs/API/01-MANAGEMENT-API.md) (tag CRUD and interactive confirm routes), [00-DATA-MODEL.md](../../docs/DATABASE/00-DATA-MODEL.md) (reconcile migration count 1–10+ and add P3-08 tables), [09-ENROLLMENT-AND-NODE-LIFECYCLE.md](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) (full P3 transition matrix), and [P3-05](P3-05-acl-policy-language.md) section 15.1 (ownerless tagged nodes). Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect (`Hard rule 15`).
- **Completion record:** After implementation, add a `MEMORY/records/` entry and update `TASKS/PROGRESS.md` and `TASKS/PHASE-3-POLICY-IDENTITY-DNS.md` in the same commit.

### 22.2 Open decisions

Only decisions not answered by `docs/` or accepted ADRs appear below.

| ID | Question and options | Cost of each option | Recommendation |
|---|---|---|---|
| `OD-P3-08-1` | **On a network with `require_approval = true`, do pre-auth keys still wait in `pending`?**<br>(a) Yes, every joining node (pre-auth or interactive) waits in `pending` until `node:approve`.<br>(b) No, pre-auth keys activate directly because an admin issued them; only interactive logins wait in `pending`.<br>(c) Add a per-key `autoApprove` boolean (default `false`), requiring `node:approve` at issuance. | (a) One extra approval click per headless server; strictest match to `09-ENROLLMENT-AND-NODE-LIFECYCLE.md` and `ADR-032`.<br>(b) Convenient for automation, but a leaked pre-auth key bypasses the network's approval setting (`AB-01`).<br>(c) Extra key flag and API/CLI surface; still safe by default. | **(a)** Every join waits in `pending` when `require_approval = true`. |
| `OD-P3-08-2` | **When does a `pending` node receive its overlay IPv4/IPv6 addresses?**<br>(a) Allocate only on `pending -> active` approval.<br>(b) Allocate at enrollment; rejecting leaves a permanent reservation (`ADR-031`). | (a) Requires `LEFT JOIN address_allocations` in `getNodeRecordTx`/`ListNodes`; protects IP pool from unapproved spam.<br>(b) Simpler query, but unapproved devices permanently consume IPv4 addresses. | **(a)** Defer allocation until approval. |
| `OD-P3-08-3` | **Device-code phishing protection for interactive enrollment:**<br>(a) Two-step authenticated `POST` (`lookup` then `confirm` with `machine_fingerprint`), 8-char code, `10 min` TTL, explicit warning.<br>(b) Same as (a), plus controller returns a 6-digit PIN the operator must type back into the waiting `zedhub up` CLI.<br>(c) No short code; user picks from a list of waiting machines in the UI by fingerprint. | (a) Familiar UX, blocks CSRF and code-swap; a careless user could still confirm an attacker's code.<br>(b) Strongest against phishing; breaks non-interactive/copy-paste CLI ergonomics.<br>(c) Exposes pending device fingerprints to any network member browsing the UI (`AB-12`). | **(a)** Two-step `lookup` + `confirm` with explicit fingerprint binding. |
| `OD-P3-08-4` | **When `require_approval = true`, what happens if an `owner` or `network-admin` confirms an interactive enrollment?**<br>(a) Activates directly (they already hold `node:approve`); a `member` confirmation leaves the node `pending`.<br>(b) Always leaves the node `pending`, requiring a separate `POST .../approve` call. | (a) Removes a redundant step for admins while keeping approval mandatory for members.<br>(b) Strict separation of confirmation and approval; extra click for admins. | **(a)** Activate directly for callers holding `node:approve`. |
| `OD-P3-08-5` | **How may an operator adopt existing unowned nodes (`owner_user_id IS NULL`) without losing addresses, and what happens when a user who owns nodes is soft-deleted?**<br>(a) Add remote `ownerUserId` assignment for `owner`/`network-admin` on unowned untagged nodes; soft-delete clears `owner_user_id` to `NULL` and keeps nodes in current state.<br>(b) Keep `owner_user_id` immutable (must `--reset-identity` and re-enroll to assign an owner); soft-delete disables owned nodes and clears `owner_user_id`.<br>(c) Keep remote `ADR-026` table unchanged; add a host-only `admin node set-owner` command for untagged unowned nodes; soft-delete disables owned nodes and clears `owner_user_id`. | (a) Convenient, but adds a remote ownership-assignment right absent from `ADR-026`.<br>(b) Strictest, but adopting P1/P2 nodes loses their addresses (`ADR-031`).<br>(c) Preserves `ADR-026` remote table and preserves addresses on migration; requires host access for one-time adoption. | **(c)** Host-only `admin node set-owner` for legacy adoption; soft-delete disables owned nodes and clears `owner_user_id`. |
| `OD-P3-08-6` | **Peer expiry blast radius (`receiver.go` `earliestKeyExpiry`):**<br>(a) On protocol `1.2`, enforce **per-peer** monotonic cutoff (remove only the expiring peer); keep `earliestKeyExpiry` on `1.0`/`1.1`.<br>(b) Keep `earliestKeyExpiry` on all versions and rely on a controller sweep before `not_after - 5 min`. | (a) Adds per-peer timer handling in `receiver.go` and applier; healthy peers survive an outage when one peer expires.<br>(b) Zero receiver change, but during a controller outage one expiring peer shuts down the **entire** overlay gate on every peer that sees it. | **(a)** Per-peer monotonic cutoff on `1.2`. |
| `OD-P3-08-7` | **How does an expired node re-authenticate without losing its address?**<br>(a) In-place `ReauthRequest` on protocol `1.2` requiring interactive confirmation or a valid pre-auth key, preserving `node_id` and addresses.<br>(b) Machine-key-only automatic renewal without user/key approval.<br>(c) Require `zedhubd --reset-identity` (`ADR-162`) and re-enrollment. | (a) Keeps addresses and enforces real re-authentication.<br>(b) Defeats node-key expiry (`ADR-006`, `AB-13`).<br>(c) Loses `node_id` and addresses, violating the card goal. | **(a)** In-place `ReauthRequest` with interactive or pre-auth proof. |
| `OD-P3-08-8` | **Database restore (`ADR-161`) effect on `interactive_enrollments` and `pending` nodes:**<br>(a) Invalidate all `interactive_enrollments` codes in the restore transaction; keep restored `pending` nodes as `pending` for explicit admin review.<br>(b) Keep unexpired codes usable after restore. | (a) Zero risk of replaying pre-backup enrollment codes; interrupted enrollments simply restart.<br>(b) Pre-backup codes could activate devices after a rollback. | **(a)** Invalidate all codes on restore; review `pending` nodes explicitly. |
| `OD-P3-08-9` | **Deleting a tag still referenced by `node_tags` or `preauth_credential_tags`:**<br>(a) Refuse with `409 Conflict` (`ON DELETE RESTRICT`).<br>(b) Cascade-delete the tag from nodes and pre-auth keys. | (a) Fail closed; prevents silently changing what a pre-auth key grants or which ACL rules match.<br>(b) Convenient, but can silently turn a restricted tagged pre-auth key into an untagged one. | **(a)** Refuse deletion while referenced. |

### 22.3 Contradictions found between documents, ADRs, and code

1. **Tagged-node ownership (`P3-05` vs. `P3-08`):** [P3-05 section 15.1](P3-05-acl-policy-language.md#151-selector-dictionary) says a tagged node still matches its verified owner (`user:`/`group:`). `P3-08` requires that a tagged node has no user (`owner_user_id IS NULL`). Reconcile `P3-05` and `P3-06` before implementation.
2. **5-minute expiry margin inconsistency in controller code:** `ADR-045`, `hub.go` (`computeSnapshotLease`, `applyEventToSubscriberLocked`), and `repo_relays.go` (`LookupRelayTokenEligibility`) enforce `expires_at - 300 > nowUnix`. However, `challenge/handler.go` (`VerifyAndConsumeProof`, `VerifyAndEnroll`), `repo_enrollment.go` (`isAllowedP1Transition`, `tryEnrollmentRetry`), and `repo_grants_netmap.go` (`ReadNetworkSnapshotForNodeAt`) check `expires_at <= nowUnix` / `> nowUnix` without the 5-minute margin.
3. **Peer expiry closes the entire overlay gate:** `internal/agent/netmap/receiver.go` (`earliestKeyExpiry`) caps the node's entire `monoDeadline` by the earliest expiring peer, whereas `hub.go` (`computeSnapshotLease`) caps the snapshot lease by `Recipient.ActiveKey.ExpiresAt` only. Tracked by `OD-P3-08-6`.
4. **`node:expire` permission description:** [01-MANAGEMENT-API.md](../../docs/API/01-MANAGEMENT-API.md) lists `node:update` on `POST .../expire`, while [01-ADMIN-RBAC.md](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) restricts `member` `node:update` to `Own (rename, disable)`. `P3-08` follows `01-ADMIN-RBAC.md` (owner and network-admin only).
5. **`P3-01` and `P3-02` implementation status:** [TASKS/PROGRESS.md](../../TASKS/PROGRESS.md) marks `P3-01` and `P3-02` `TODO`, and both specs state nothing is implemented yet, but this worktree already contains `internal/controller/store/accounts.go`, `00009_accounts.sql`, `00010_sessions.sql`, and entries for migrations 9 and 10 in `internal/controller/store/sqlite/migrations.go`. Also `00009_accounts.sql` names the throttle table `login_throttle` (not `login_throttle_state` as in `P3-01` draft SQL), and `00010_sessions.sql` omits `privilege_version` (matching `P3-04` section 16.1).
6. **`00-DATA-MODEL.md` migration count:** Header states "Migrations 1–7 are implemented" and "twelve application tables", while its own table lists migration 8 and the worktree already has migrations `1`–`10`.
7. **Missing routes in `01-MANAGEMENT-API.md`:** Tag CRUD and interactive enrollment `lookup`/`confirm` routes are not yet in `01-MANAGEMENT-API.md`.
8. **`ADR-161` restore gap:** `ADR-161` disables active nodes and revokes pre-auth keys, sessions, and API tokens, but does not specify behavior for `pending` nodes, interactive enrollment codes, or tags (`OD-P3-08-8`).

### 22.4 Pre-readiness check

- All 22 template sections are filled.
- Status line states: `Draft, nothing in this specification is implemented yet.`
- Every unmeasured numeric value is labelled `initial value` or `target`.
- No product code, secrets, real keys, real users, or invented ADR numbers appear.
- `ADR-019` remains Proposed.
- Only `MEMORY/specs/P3-08-expiry-approval-and-tags.md` was created; no other file was changed.
