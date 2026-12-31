# P3-10 — Audit API, Export, Retention, and Phase 3 Exit Evidence

**Status:** Implemented in the controller (ADR-210). The lab VM gate passed on `caedf4e`. The Phase 3 exit is not decided.

This specification defines the audit API, streaming export, one-year bounded retention pruning, complete action catalog, atomic-audit proof obligations, and Phase 3 exit evidence checklist for card [P3-10](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-10--audit-api-and-phase-acceptance). It connects the card to [API Standards](../../docs/API/00-API-STANDARDS.md), [Management API](../../docs/API/01-MANAGEMENT-API.md), [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md), [Observability](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md), [Data Model](../../docs/DATABASE/00-DATA-MODEL.md), [Acceptance Criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), [Decision Log](../DECISIONS.md), and [P3-04](P3-04-administrative-rbac.md).

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | `P3-10`, Phase 3 (policy, identity, and DNS). Surfaces: `controller`, `db`, `lab`, `docs`. Depends on `P3-01`..`P3-09` and explicit disposition of optional `P3-03` (`Q-05`). |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-27. |
| Decision status | ADR-210 decides `OD-P3-10-1` through `OD-P3-10-7` (section 22.3). ADR-026, ADR-198 and ADR-199 govern permissions and shared API controls. Q-10 sets `1 year` for audit and `30 days` for logs (`initial values`). ADR-211 covers the PG-55 policy notice. ADR-019 remains Proposed. |
| Traceability | [FR-10, FR-22, FR-28, FR-36, FR-37, FR-38](../../docs/PLAN/02-REQUIREMENTS.md); [NFR-11, NFR-12, NFR-13, NFR-18, NFR-27, NFR-29, NFR-30](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md); [AC-13 to AC-18](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md); controls [SC-10, SC-11, SC-12, SC-15, SC-18, SC-20](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md); detection [DET-06, DET-07, DET-08, DET-10](../../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md); abuse cases [AB-01, AB-02, AB-04, AB-05, AB-11..AB-15, AB-17, AB-21, AB-22, AB-25](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md). |
| Review roles | Controller and SQLite maintainer, security reviewer (scope isolation, redaction, cursor binding), operator reviewer (export format and retention). No named assignees. |

Phase 2 exit was accepted by delegation on 2026-12-27 (`ADR-194`); remaining Phase 2 items live in `PG-53`. Section 21 lists tests and the evidence required for Phase 3 exit.

## 02 — Problem and intended outcome

Administrators need to find and export changes within their authority. `GET /api/v1/audit-events` serves JSON pages and NDJSON downloads. Both use the same SQL visibility rules and metadata projection. Each export ends with a record that tells the client whether to resume. A missing record means the download is incomplete.

Administrative changes commit with their audit events. Maintenance removes old events in short transactions and records each nonempty batch. The controller keeps the original rows for a deleted network until they age out.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| Included | Session-authorized audit queries, filtering, cursor paging, NDJSON export, metadata projection, the action catalog, retention, rollback tests and the Phase 3 evidence checklist. |
| Excluded | Console screens, API tokens, external log forwarding, backup and restore, an external tamper-evident log, and optional OIDC provider fields. |
| Prerequisites | `P3-01` and `P3-02` (implemented in controller, migrations 9 and 10), `P3-04` closed route registry and authorized repository helpers, `P3-05`..`P3-09` for Phase 3 exit acceptance. `P3-03` optional under `Q-05`. |

## 04 — Actors, ownership and permissions

The [permission table](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md#permission-table-accepted-adr-026) applies to both formats. An event belongs to its stored `network_id`, even if its actor or target belongs to several networks.

| Caller | No scope filter | `scope=global` | Explicit `networkId` |
|---|---|---|---|
| `owner` | All events, including deleted networks | Global rows only | Matching history, including deleted networks. An unknown ID gives an empty result. |
| `network-admin`, `network-auditor` | Union of networks where the caller holds either role | `403` | Matching rows in an authorized network. Foreign, missing and deleted networks all give `404`. |
| `member` only or no roles | `403` | `403` | `403` |
| No valid session | `401` | `401` | `401` |

These responses assume a valid query and available capacity. Membership in B adds no audit access to a reader of A. Global account, TOTP and session events stay owner-only. A network reader sees the role grants and revocations recorded for that network. Owner bindings are global.

[`role_bindings`](../../internal/controller/store/sqlite/migrations/00009_accounts.sql) references live networks. [Migration 3](../../internal/controller/store/sqlite/migrations/00003_audit_events_retain_deleted_network.sql) removed the foreign key from `audit_events.network_id` (ADR-087). Deletion leaves history with its original ID but no network bindings.

## 05 — User flows and state transitions

| Initiating actor | Event | Result |
|---|---|---|
| Authorized reader | Request a page | `200` with `items` and, if more rows match, `nextCursor`. |
| Authorized reader | Resume after changing a bound filter | `400` `invalid-query`. Changing only the JSON page size is valid. |
| Authorized reader | Request `format=ndjson` | The controller reads the first batch before sending `200`. A clean stream ends with a completion record. |
| Reader whose access changes | Request another page or reach the next export batch | The controller checks current access. An error after streaming starts ends the body without a completion record. |
| Maintenance | Find expired rows | Delete up to `1000` rows and insert one `audit.prune` event in the same transaction. No deletion means no event. |
| Maintenance | Insert or commit fails | Roll back that batch and retry with backoff. |

Audit reads and refusals write no audit event. [Session authentication](../../internal/controller/auth/service.go) may refresh `last_seen_at` and idle expiry once a minute, even if the request later fails.

## 06 — Functional requirements

| Requirement | Controller behavior | Evidence in source |
|---|---|---|
| FR-10 | Keep secrets out of events and expose only allowed metadata. | `TestAB21_AuditMetadataProjection`, `TestAB21_AuditAPI_HidesUnlistedMetadata` |
| FR-22 | Reject bad filters and cursors without falling back to an unfiltered query. | `TestAB04_AuditAPI_QueryBounds`, `TestAB15_AuditAPI_CursorIsBound` |
| FR-28 | Apply current roles before sorting and paging. | `TestAB15_AuditQueryScope`, `TestAB15_AuditAPI_ExportEndsWithTheRole` |
| FR-36 | Commit administrative changes with their audit rows. | `TestAuditCatalog_AllMutationsCovered`, `TestSQLite_AuditFaultMatrixAfterReopen`, `TestSQLite_AccountAuditFaults` |
| FR-37 | Serve JSON and NDJSON from one management route. | `TestAuditAPI_Contract`, `TestAuditAPI_Export` |
| FR-38 | The console uses the same authorized REST API. | `TestAB15_RBACRouteMatrix` covers the route. Console work belongs to Phase 4. |

## 07 — Quality targets and measurement

These are `initial values` (ADR-141, ADR-153, ADR-199, ADR-210).

| Surface | Limit | Behavior |
|---|---|---|
| Request | `10 s` context and read deadline, `20 s` write deadline | Shared API deadlines apply to both formats. |
| JSON page | Default `50`, maximum `200` events | The store caps larger valid limits. |
| `actor`, `targetType` | `1` to `128` printable ASCII bytes each | Reject values outside this range. |
| Projected metadata | `256` bytes per string, `256` strings per array | Omit an invalid value, including a whole array if any entry fails. |
| Shared API allowance | `120` reads per minute per user across sessions, `32` concurrent signed-in requests per controller | One page costs one read. An export costs `20`, or six exports from a full allowance. |
| Export slots | `2` per controller, `1` per user | Reject excess exports with `429` and `Retry-After`. |
| Export | `200` events per batch, `50000` events or `8 s` per request | Check both limits at batch boundaries. Send a resume cursor if more rows remain. |
| Retention | `365 days`, `1000` deletions per due pass | Continue after a full batch on the next pass. Wait `1 h` after a short or empty batch. Retry failed passes after `1 s` to `30 s`. |

The audit handler has no separate URL, parameter-count, cursor-length, page-byte, stored-metadata-byte or export-byte cap. Neither format imposes a default or maximum time window. Section 16.2 gives the measured query cost.

## 08 — Architecture and trust boundaries

The [route registry](../../internal/controller/httpapi/authroutes.go) maps the GET to `store.PermAuditRead`. The [handler](../../internal/controller/httpapi/auditroutes.go) parses filters into `store.AuditQuery`. The authorized [SQLite repository](../../internal/controller/store/sqlite/repo_audit.go) checks the session, roles and requested scope in the same read transaction as the query. It closes that transaction before the handler encodes the page or batch. `viewAuditEvent` calls `store.AuditMetadata` for both formats.

The controller is trusted to record and serve audit data. A compromised host can change its database. In the reference deployment Cloudflare terminates TLS and can read management responses and exports (ADR-021, ADR-034). ADR-147 defers origin mTLS (SG-17) to Phase 5. Audit records must contain neither user traffic nor secrets (AB-21).

## 09 — Control protocol contract

Agents and relays do not query the audit API. The controller records events for enrollment and key changes. P3-10 adds no control messages or protocol version.

## 10 — Data plane and WireGuard

Not applicable. Querying, exporting, and pruning audit events do not configure WireGuard interfaces, `AllowedIPs`, or `inet zedhub_filter` rules.

## 11 — Agent and local host integration

Not applicable to `zedhubd` or the member CLI `zedhub`. On the controller host, `zedhub-controller admin` continues to run as Linux effective UID `0` (`ADR-075`), writing its audit events directly to SQLite in the same immediate transaction as each mutation (`ADR-070`). No remote route invokes a host CLI command.

## 12 — NAT traversal, roaming and path selection

Not applicable. Audit queries and exports interact with neither STUN, disco, port mappings, candidates, nor path selection.

## 13 — Relay behavior and resource limits

Relays hold no audit store. Relay configuration and signing-key events are global. An explicit `relay_token.revoke` belongs to the node's network (section 16.4).

## 14 — Keys, enrollment and lifecycle

The [shared list helper](../../internal/controller/httpapi/manage.go) signs cursors with the API's random 32-byte in-memory key. A restart invalidates existing cursors. The store cursor is unpadded base64url of `<Unix seconds>:<event UUID>`. The HTTP cursor appends `.` and the first 16 bytes of HMAC-SHA-256 encoded as unpadded base64url.

The MAC covers the user ID, URL path, `networkId`, the supplied filter values in route order and the store cursor. These include `order` and `format`: omitting a default differs from naming it. `limit` is independent. The cursor has no version byte or role digest. It grants no permission. The store checks the length and canonical form of the inner time/ID cursor before using it.

Audit events use public identifiers. Pre-auth key creation can expose `reusable`, `expiresAt` and `tagIds`. Never include a pre-auth key, verifier, private key, session credential, password, recovery code or TOTP secret.

## 15 — Identity, admin authorization and network ACL

### 15.1 Evaluation order on `GET /api/v1/audit-events`

1. Without configured accounts the management boundary returns `403`. Otherwise the [API](../../internal/controller/httpapi/api.go) authenticates `__Host-zedhub_session`. The account must be active and the session must satisfy its TOTP requirement.
2. Charge one shared read and take a request slot. Reject `Idempotency-Key` on this route.
3. Parse the query and check the cursor MAC. Validate the route filters. A malformed query can return `400` before the repository checks `audit:read`.
4. For NDJSON, take an export slot and charge the remaining `19` reads. Set the export stop time before the first query.
5. For each page or batch, `QueryAuditEvents` uses an authorized repository with `AnyNetwork: true`. The transaction checks the session and `audit:read`, then `auditScope` checks any explicit scope. Section 04 gives the results.
6. SQL combines the requested filters with an `EXISTS` check on sessions and role bindings. The caller must be an owner or hold a network admin or auditor role matching `e.network_id`. SQL applies these conditions before `ORDER BY` and `LIMIT`.
7. Return only the projected fields. Release request and export slots when the handler returns.

### 15.2 Non-disclosure rules

An explicit out-of-scope network looks missing to a scoped reader. An actor or target with no visible matches returns an empty result. Neither the page nor its cursor includes a total. Audit access confers no network ACL permission.

## 16 — Data model, transactions and migration

### 16.1 Existing `audit_events` schema (migration 3)

[Migration 3](../../internal/controller/store/sqlite/migrations/00003_audit_events_retain_deleted_network.sql) defines `event_id` (16-byte primary key), nullable `network_id`, `actor`, `action`, `target_type`, nullable `target_id`, `outcome`, valid JSON `metadata_json` and integer `occurred_at` (Unix seconds). The [schema](../../internal/controller/store/sqlite/migrations.go) reaches migration 16. P3-10 adds no migration and rewrites no history.

### 16.2 Indexes and query cost

| Existing index | Columns |
|---|---|
| `audit_events_network_time` | `(network_id, occurred_at, event_id)` |
| `audit_events_time` | `(occurred_at, event_id)` |

`QueryAuditEvents` sorts by `(occurred_at, event_id)` descending. A cursor selects pairs strictly below the last returned pair. `order=asc` reverses the comparison and both sort directions. The internal `ListAuditEvents` wrapper keeps oldest-first order. SQL requests `limit + 1` matches. The extra match signals another page. There is no count query or fixed bound on rows scanned.

[`BenchmarkQueryAuditEvents`](../../internal/controller/store/sqlite/audit_query_test.go) reads one page from `100000` synthetic events across ten networks. It includes actor and target filters with no matches. The slowest query took `116 ms` on one developer laptop (ADR-210). This measurement is not a target or a guarantee of a query plan. P3-10 adds no indexes.

### 16.3 Bounded retention pruning

[`maintainedPublisher.pass`](../../internal/controller/serve/maintenance.go) calls `pruneAudit` after the other maintenance steps. The first pass is due immediately. It uses the injected clock and passes `now - store.AuditRetentionSeconds` and `store.MaxMaintenanceBatchRows` to `PruneAuditEvents`.

- One due pass requests up to `1000` deletions. SQL selects rows with `occurred_at < cutoff`, oldest first by `(occurred_at, event_id)`. The cutoff is `365 * 24 * 60 * 60` seconds before `now`. Rows at the cutoff stay.
- A nonempty batch writes one global `audit.prune` with actor `system:retention`, target type `audit_events`, null target ID, outcome `success` and time `now`. Metadata contains `deletedCount` and `cutoffAt` (RFC 3339 UTC). The deletes and event commit together. An empty batch writes nothing.
- A full batch leaves the next pass due. A short or empty batch sets the next check to `now + 1 h`. If the clock moves back and the check is more than an hour away, the controller checks again immediately. Failure leaves the work due and triggers the shared maintenance retry (section 19).

### 16.4 Audit action catalog

[`store.auditActions`](../../internal/controller/store/audit.go) defines the action strings accepted by `AuditInput.Validate` and the `action` filter. The last column lists keys that `AuditMetadata` may return, not required fields. `None` means no action-specific keys. Section 17.2 covers `policyWarnings`.

`Host` means `host command: admin <subcommand>`, `user` means `user:<uuid>` and `agent` means `agent:machine-key`. `Global` means `network_id IS NULL`. A binding uses its network or global scope for an owner. Targets below describe current callers. A target ID is the named object's UUID unless noted.

| Action | Store constant | Repository method | Actor | Target type / ID | Scope | Allowed metadata keys |
|---|---|---|---|---|---|---|
| `system.bootstrap` | `AuditActionSystemBootstrap` | `BootstrapInstallation` | Host | `installation` | Global | None |
| `system.restore` | `AuditActionSystemRestore` | `PrepareRestore` | `system:restore` | `installation` | Global | History epoch, relay map and relay feed revisions before and after; counts of what the restore disabled, revoked, voided or deleted (ADR-232) |
| `network.restore` | `AuditActionNetworkRestore` | `PrepareRestore` | `system:restore` | `network` | Network | `policyRevisionBefore`, `policyRevisionAfter`, `disabledNodes`, `revokedPreAuthKeys`, `voidedJoinRequests`, `deletedOutboxRows` |
| `network.create` | `AuditActionNetworkCreate` | `CreateNetwork` | Host, user | `network` | Network | `ipv4Prefix`, `ipv6UlaPrefix`, `requireApproval`, `nodeKeyLifetimeS` |
| `network.update` | `AuditActionNetworkUpdate` | `UpdateNetwork` | Host, user | `network` | Network | `ipv4Prefix`, `nodeKeyLifetimeS`, `changed`, `requireApprovalBefore`, `requireApprovalAfter` |
| `network.delete` | `AuditActionNetworkDelete` | `DeleteNetwork` | Host, user | `network` | Network | None |
| `dns.settings.update` | `AuditActionDNSSettingsUpdate` | `UpdateDNSSettings` | Host, user | `dns_settings` / null | Global | `baseDomainBefore`, `baseDomainAfter` |
| `network.dns.update` | `AuditActionNetworkDNSUpdate` | `PutNetworkDNS` | Host, user | `network` | Network | `enabledBefore`, `enabledAfter`, `routeCountBefore`, `routeCountAfter` |
| `preauth_key.create` | `AuditActionPreAuthCreate` | `CreatePreAuthCredential` | Host, user | `preauth_credential` | Network | `reusable`, `expiresAt`, `tagIds` |
| `preauth_key.revoke` | `AuditActionPreAuthRevoke` | `RevokePreAuthCredential` | Host, user | `preauth_credential` | Network | None |
| `join_request.create` | `AuditActionJoinCreate` | `CreateJoinRequest`, `EnrollNode` | Agent | `join_request` | Network | `preAuthKeyId` (ADR-237) |
| `join_request.confirm` | `AuditActionJoinConfirm` | `ConfirmJoinRequest` | User | `join_request` | Network | None |
| `node.approve` | `AuditActionJoinApprove` | `ApproveJoinRequest` | Host, user | `join_request` | Network | `tagIds` |
| `node.reject` | `AuditActionJoinReject` | `RejectJoinRequest` | Host, user | `join_request` | Network | None |
| `join_request.expire` | `AuditActionJoinExpire` | `MaintainJoinRequests` | `system:join-expiry` | `join_request` | Network | None |
| `join_request.void` | `AuditActionJoinVoid` | `CreateJoinRequest`, `SetUserState`, `DeleteNetwork` | Initiating actor | `join_request` | Network | `reason` |
| `node.enroll` | `AuditActionNodeEnroll` | `EnrollNode` | Agent | `node` | Network | `preAuthKeyId` (ADR-237) |
| `node.reauth` | `AuditActionNodeReauth` | `EnrollNode` | Agent | `node` | Network | `preAuthKeyId` (ADR-237) |
| `node.key.rotate` | `AuditActionNodeKeyRotate` | `RotateNodeKey` | Agent | `node` | Network | None |
| `node.rename` | `AuditActionNodeRename` | `RenameNode` | Host, user | `node` | Network | `name` |
| `node.endpoint.set` | `AuditActionNodeEndpointSet` | `SetNodeEndpoint` | Host | `node` | Network | `endpointSet` |
| `node.endpoint.clear` | `AuditActionNodeEndpointClear` | `SetNodeEndpoint` | Host | `node` | Network | `endpointSet` |
| `node.disco_key.set` | `AuditActionNodeDiscoKeySet` | `SetNodeDiscoKey` | Agent | `node` | Network | None |
| `node.disable` | `AuditActionNodeDisable` | `TransitionNodeState`, `SetUserState` | Host, user | `node` | Network | `toState`, `reason` |
| `node.enable` | `AuditActionNodeEnable` | `TransitionNodeState` | Host, user | `node` | Network | `toState` |
| `node.remove` | `AuditActionNodeRemove` | `TransitionNodeState` | Host, user | `node` | Network | `toState` |
| `node.expire` | `AuditActionNodeExpire` | `TransitionNodeState`, `ExpireNodes` | Host, user, `system:key-expiry` | `node` | Network | `toState` |
| `node.tags.set` | `AuditActionNodeTagsSet` | `SetNodeTags` | Host, user | `node` | Network | `tagIds`, `previousOwnerCleared` |
| `node.owner.set` | `AuditActionNodeOwnerSet` | `SetNodeOwner` | Host | `node` | Network | `ownerUserId` |
| `tag.create` | `AuditActionTagCreate` | `CreateTag` | Host, user | `tag` | Network | None |
| `tag.rename` | `AuditActionTagRename` | `RenameTag` | Host, user | `tag` | Network | None |
| `tag.delete` | `AuditActionTagDelete` | `DeleteTag` | Host, user | `tag` | Network | None |
| `grant.create` | `AuditActionGrantCreate` | `CreateEchoGrant` | Host | `echo_grant` | Network | `sourceNodeId`, `destNodeId` |
| `grant.revoke` | `AuditActionGrantRevoke` | `DeleteEchoGrant` | Host | `echo_grant` | Network | `sourceNodeId`, `destNodeId` |
| `policy.publish` | `AuditActionPolicyPublish` | `PublishPolicy` | User | `policy` / document ID | Network | `previousRevision`, `revision`, `schemaVersion`, `ruleCount`, `testCount` |
| `policy.importEcho` | `AuditActionPolicyImport` | `PublishPolicy` | User | `policy` / document ID | Network | `previousRevision`, `revision`, `schemaVersion`, `ruleCount`, `testCount` |
| `relay.add` | `AuditActionRelayAdd` | `AddRelay` | Host, user | `relay` | Global | `name`, `hostname`, `tlsServerName`, `tcpPort`, `udpStunPort` |
| `relay.update` | `AuditActionRelayUpdate` | `UpdateRelay` | Host, user | `relay` | Global | `name`, `hostname`, `tlsServerName`, `tcpPort`, `udpStunPort`, `changed` |
| `relay.enable` | `AuditActionRelayEnable` | `EnableRelay` | Host, user | `relay` | Global | `name` |
| `relay.disable` | `AuditActionRelayDisable` | `DisableRelay` | Host, user | `relay` | Global | `name` |
| `relay.remove` | `AuditActionRelayRemove` | `RemoveRelay` | Host, user | `relay` | Global | `name` |
| `relay_key.generate` | `AuditActionRelayKeyGenerate` | `GenerateRelaySigningKey` | Host | `relay_signing_key` / null | Global | `keyId` |
| `relay_key.rotate` | `AuditActionRelayKeyRotate` | `RotateRelaySigningKey` | Host | `relay_signing_key` / null | Global | `keyId`, `previousKeyId`, `activateAt`, `verifyUntil` |
| `relay_key.retire` | `AuditActionRelayKeyRetire` | `RetireAndReplaceRelaySigningKey` | Host | `relay_signing_key` / null | Global | `keyId`, `reason`, `forceNoSigning`, `replacementKeyId` |
| `relay_token.revoke` | `AuditActionRelayTokenRevoke` | `RevokeRelayTokensForNode` | Host | `relay_revocation` | Network | `nodeId`, `reason` |
| `user.create` | `AuditActionUserCreate` | `CreateUser` | Host, user | `user` | Global | `userId` |
| `user.update` | `AuditActionUserUpdate` | `UpdateUser` | User | `user` | Global | `changed` |
| `user.disable` | `AuditActionUserDisable` | `SetUserState` | Host, user | `user` | Global | `userId`, `toState` |
| `user.enable` | `AuditActionUserEnable` | `SetUserState` | Host, user | `user` | Global | `userId`, `toState` |
| `user.delete` | `AuditActionUserDelete` | `SetUserState` | Host, user | `user` | Global | `userId`, `toState` |
| `user.password_change` | `AuditActionUserPasswordChange` | `SetPassword` | User | `user` | Global | None |
| `user.password_reset` | `AuditActionUserPasswordReset` | `SetPassword` | Host, user | `user` | Global | `userId` |
| `user.unlock` | `AuditActionUserUnlock` | `ClearLoginThrottle` | Host | `user` | Global | `userId` |
| `role.grant` | `AuditActionRoleGrant` | `CreateUser`, `GrantRole` | Host, user | `role_binding` / binding ID | Binding | `userId`, `role`, `networkId` |
| `role.revoke` | `AuditActionRoleRevoke` | `RevokeRole`, `SetUserState` | Host, user | `role_binding` / binding ID | Binding | `userId`, `role`, `networkId`, `reason` |
| `totp.enroll_start` | `AuditActionTOTPEnrollStart` | `StartTOTP` | User | `user` | Global | None |
| `totp.enroll` | `AuditActionTOTPEnroll` | `ConfirmTOTP` | User | `user` | Global | None |
| `totp.reset` | `AuditActionTOTPReset` | `ResetTOTP` | Host | `user` | Global | `userId` |
| `totp.recovery_codes_rotate` | `AuditActionRecoveryCodesRotate` | `RotateRecoveryCodes` | User | `user` | Global | None |
| `session.create` | `AuditActionSessionCreate` | `CreateSession`, `ConfirmTOTP` | User | `user` | Global | `method` |
| `session.logout` | `AuditActionSessionLogout` | `RevokeSession` | User | `session` | Global | None |
| `session.revoke` | `AuditActionSessionRevoke` | `RevokeUserSessions` | Host | `user` | Global | `userId`, `revokedCount` |
| `audit.prune` | `AuditActionAuditPrune` | `PruneAuditEvents` | `system:retention` | `audit_events` / null | Global | `deletedCount`, `cutoffAt` |

### 16.5 Transaction boundaries and coverage

`insertAuditEvent` validates the action and inserts the event in the transaction that changes state. `DeleteEchoGrant` records the deleted grant ID. `CreateUser` records each initial grant against its binding ID. `deleteUserTx` records a `role.revoke` with `reason: userDeleted` for each binding before removing it. The same transaction records `user.delete` globally. `RevokeUserSessions` adds the number of sessions it revoked as `revokedCount`. Earlier rows keep their original fields.

`TestAuditCatalog_AllMutationsCovered` classifies methods on `store.Repository`. It recognizes reads, parameters containing `AuditInput`, listed internal writes without events, and methods that build their own events (`PublishPolicy`, `ExpireNodes`, `MaintainJoinRequests`). The silent writes cover startup counters, login failures, session touches, `SetNodeNetmapFilter` and cleanup of outbox rows, retry bindings, removed nodes, relay revocations, sessions and replays. The test checks method classification, not HTTP routes or successful inserts. Section 21.2 lists rollback tests.

## 17 — REST API, CLI and console

### 17.1 `GET /api/v1/audit-events`

The [management API](../../docs/API/01-MANAGEMENT-API.md#audit-events) requires `audit:read`. The handler reads the query, not a request body. It does not call `noBody`. The configured API sets `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`.

All parameters are optional. The parser rejects empty values, repeated or unknown keys and malformed encoding. Filters combine with AND.

| Parameter | Type / validation | Effect |
|---|---|---|
| `networkId` | Nonzero canonical lower-case UUID | Exact network. Cannot be combined with `scope`. |
| `scope` | `global` only | Owner only. Select rows with `network_id IS NULL`. Omit both scope filters for all visible rows. |
| `actor` | `1` to `128` printable ASCII bytes | Exact match, including spaces. |
| `action` | `store.IsAuditAction` must accept the value | Exact, case-sensitive name from section 16.4. |
| `targetType` | `1` to `128` printable ASCII bytes | Exact match. No enum check. |
| `targetId` | Nonzero canonical lower-case UUID | Match the stored target ID. Either target filter works alone. |
| `from` | RFC 3339 UTC, whole seconds ending in `Z` | Inclusive lower bound. |
| `to` | Same form as `from` | Exclusive upper bound. If both are present, `from < to`. |
| `order` | `desc` (default) or `asc` | Sort time and event ID in the same direction. |
| `format` | `json` (default) or `ndjson` | Page or streaming export. |
| `limit` | Positive decimal, at most `2147483647` | JSON only. Default `50`, capped at `200`. Invalid with `format=ndjson`. |
| `cursor` | Opaque `nextCursor` | Repeat the user, path and supplied filter values, including `order` and `format` (section 14). |

### 17.2 Response fields and metadata redaction

`200 application/json` returns an `items` array, empty when nothing matches. The controller omits `nextCursor` on the last page and never returns a total. Example of a final page:

```json
{
  "items": [
    {
      "eventId": "11111111-1111-4111-8111-111111111111",
      "networkId": "22222222-2222-4222-8222-222222222222",
      "actor": "user:33333333-3333-4333-8333-333333333333",
      "action": "node.disable",
      "targetType": "node",
      "targetId": "44444444-4444-4444-8444-444444444444",
      "outcome": "success",
      "metadata": { "toState": "disabled" },
      "occurredAt": "2026-12-27T06:00:00Z"
    }
  ]
}
```

`eventId` is a UUID. `networkId` is a UUID or `null` for a global event. `targetId` is a UUID only when the stored ID is 16 bytes, otherwise `null`. `actor`, `action`, `targetType` and `outcome` are the stored strings. `occurredAt` is RFC 3339 UTC in whole seconds ending in `Z`.

`metadata` is an object. `store.AuditMetadata` drops unlisted keys and invalid values individually. Malformed or non-object input yields `{}`. It accepts booleans, numbers, strings up to `256` bytes and arrays of up to `256` such strings. The only nested object it projects is `policyWarnings`, with `count`, `pointers` and `unavailable` subject to the same value checks. This object is independent of the action-specific keys. Both formats and all roles use the same projection. The API never returns raw `metadata_json`.

### 17.3 Export format and limits

`GET /api/v1/audit-events?format=ndjson` returns `200`, `Content-Type: application/x-ndjson` and `Content-Disposition: attachment; filename="zedhub-audit-events.ndjson"`. Each line contains one UTF-8 JSON object. Event lines have the same fields as `items[]`. A final body line records completion, including for zero events. Browsers can read this line without HTTP trailers.

| Final line | Meaning |
|---|---|
| `{"end":true,"truncated":false}` | Complete. No cursor. |
| `{"end":true,"truncated":true,"nextCursor":"<opaque>"}` | More events remain. Repeat the same request with `cursor` set to `nextCursor`. |
| Missing or invalid | Incomplete, even after `200`. Discard this part and retry from its starting cursor. |

The handler buffers one batch of up to `200` events and flushes between batches. If more rows remain after `50000` events or `8 s`, it ends that part with a cursor. Each batch reads a new snapshot, so a multi-part export is not a point-in-time backup.

### 17.4 RFC 9457 error responses

Before `200`, the controller returns `application/problem+json`. The [problem table](../../docs/API/01-MANAGEMENT-API.md#audit-problem-types) gives the titles. After `200`, a stream failure ends the body without a completion record.

| Status | `type` | Trigger |
|---|---|---|
| `400` | `urn:zedhub:problem:invalid-query` | Invalid parameter, combination, encoding or cursor |
| `400` | `urn:zedhub:problem:idempotency-key-unsupported` | `Idempotency-Key` present |
| `401` | `urn:zedhub:problem:session-required` | Missing or invalid session, including insufficient authentication level |
| `403` | `urn:zedhub:problem:forbidden` | No `audit:read` or a non-owner asks for global events |
| `403` | `urn:zedhub:problem:remote-management-disabled` | Accounts not configured |
| `404` | `urn:zedhub:problem:not-found` | Scoped reader asks for a foreign, missing or deleted network |
| `405` | `urn:zedhub:problem:method-not-allowed` | Unsupported method |
| `429` | `urn:zedhub:problem:rate-limited` | Read allowance exhausted or export slot unavailable (`Retry-After`) |
| `500` | `urn:zedhub:problem:internal` | Unexpected error, including storage failure |
| `503` | `urn:zedhub:problem:overloaded` | Shared API capacity exhausted (`Retry-After`) |
| `503` | `urn:zedhub:problem:unavailable` | Store busy or request deadline exceeded (`Retry-After`) |

### 17.5 CLI and future console

The audit API adds no CLI command. The Phase 4 console uses the same REST route as other clients.

### 17.6 Policy notice (PG-55, ADR-211)

Successful `GET /networks/{net}/policy`, `PUT /networks/{net}/policy` and `POST /networks/{net}/policy/validate` responses include `nodesWithoutPortFilter` for the current, published or submitted policy respectively. The controller skips oversized views. `count` covers the active nodes with `netmap_filter = 0` whose own compiled view needs a port filter, so a node with rules for ping only is not on the list. `nodeIds` holds their UUIDs in ascending node ID order. Otherwise the value is `{"count":0,"nodeIds":[]}`. This notice is independent of `warnings` and does not block publication.

## 18 — Addressing, routing and DNS

Not applicable to `GET /api/v1/audit-events` or retention pruning. Audit records do not allocate addresses, approve routes, or populate DNS records. (`P3-09` DNS exit evidence is tracked in section 21.3.)

## 19 — Failures, recovery and compatibility

| Failure class | Behavior |
|---|---|
| Busy store or deadline before the response | Return `503` with `Retry-After`. No cached results. |
| Client disconnect, encoding or write failure, or later batch query fails | A detected error ends the stream. The handler releases the slots. Check the final line before accepting a part. |
| Role or session change | The next transaction uses current permissions. A revoked session gives `401`. Lost access can give `403` or `404`, or narrow the visible rows. An error during a stream leaves no final line. |
| Controller restart | Existing HTTP cursors fail with `400`. Start again without a cursor. Persisted events retain their IDs. |
| Prune failure | Roll back that batch. Log a `maintenance` failure and retry after `1 s`, doubling to `30 s`. The first success logs recovery and resets the delay (ADR-153). |
| Historical events | Read stored action and target values as recorded. Apply the current metadata projection. No backfill. |

## 20 — Threats, abuse cases, controls and detection

| AB case | Scenario | Control | Detection | Evidence |
|---|---|---|---|---|
| `AB-15` | Foreign, global or deleted-network rows | `SC-10`, `SC-12`. Check roles inside each read transaction and filter before paging. | `DET-07` | `TestAB15_AuditQueryScope`, `TestAB15_AuditAPI_ExportEndsWithTheRole` |
| `AB-14` | Missing or revoked session | `SC-10`. Authenticate before parsing, then recheck the session in the repository. | `DET-07` | `TestAB14_ChangesEndAllSessions`, `TestAB15_RBACRouteMatrix` |
| `AB-21` | Unlisted metadata reaches a reader | `SC-11`, `SC-12`. Project the same keys and values in both formats. | `DET-08` | `TestAB21_AuditMetadataProjection`, `TestAB21_AuditAPI_HidesUnlistedMetadata` |
| `AB-04` | Invalid filters, cursor misuse or excess exports | `SC-08`. Validate the query, authenticate cursors, limit export slots and charge reads. | `DET-02` | `TestAB04_AuditAPI_QueryBounds`, `TestAB15_AuditAPI_CursorIsBound`, `TestAB04_AuditAPI_ExportLimits`, `FuzzAuditQuery` |
| `AB-05` | Shared capacity exhausted | `SC-08`. Bound active requests and enforce deadlines. | `DET-02` | `TestAB04_RBACLoadCapacity`, `TestAB04_RBACLoadAllowance` cover shared limits. |
| `AB-22` | Database, WAL or backup disclosure | `SC-15`. Protect storage and restrict downloaded files. | `DET-10` | Backup and restore drills belong to `P5-03`. |
| `AB-01`, `AB-02`, `AB-11`..`AB-13`, `AB-17`, `AB-25` | Phase 3 exit suite regressions owned by `P3-01`..`P3-09` | Mapped in section 21.3 | `DET-01`, `DET-03`, `DET-06`, `DET-07`, `DET-09` | Section 21.3 |

## 21 — Test plan, acceptance and evidence

The [round 92 record](../records/2026-12-28-P3-10-round92-audit-api.md) holds the runs. The test names below identify checks in source.

### 21.1 Unit, repository, HTTP and fuzz tests

| Layer / source | Test | Assertions |
|---|---|---|
| [HTTP](../../internal/controller/httpapi/audit_test.go) | `TestAuditAPI_Contract` | Event fields, combined filters, global rows, empty results, consistent pages, no total and no audit write on read. |
| HTTP | `TestAB04_AuditAPI_QueryBounds`, `FuzzAuditQuery` | Invalid filters, timestamps, cursors and combinations. The fuzz harness skips inputs over `4096` bytes. |
| HTTP | `TestAB15_AuditAPI_CursorIsBound` | Changing `limit` works. Another user, changed filters or restart invalidates the cursor. |
| HTTP | `TestAB21_AuditAPI_HidesUnlistedMetadata` | JSON and NDJSON expose the same allowed field and omit a synthetic unlisted value. |
| HTTP | `TestAuditAPI_Export` | Headers, scope, multi-batch output, clean end and resume. The test lowers the row cap to `400` and retrieves the remaining `52` events. |
| HTTP | `TestAB15_AuditAPI_ExportEndsWithTheRole` | Cancellation or account disablement after the first batch leaves `200` event lines without an end record. The handler reports failure and frees the slot. |
| HTTP | `TestAB04_AuditAPI_ExportLimits` | Per-user and controller slots, `429`, `Retry-After`, slot reuse and the six-export allowance. |
| [Route matrix](../../internal/controller/httpapi/manage_test.go) | `TestAB15_RBACRouteMatrix` | `GET /audit-events` across role combinations. |
| [Store](../../internal/controller/store/audit_test.go) | `TestAB21_AuditMetadataProjection`, `TestAuditCatalog_UnknownActionRefused`, `TestAuditCatalog_AllMutationsCovered` | Key and value projection, unknown action rejection and repository method classification. |
| [SQLite](../../internal/controller/store/sqlite/audit_query_test.go) | `TestAB15_AuditQueryScope` | Owner, scoped, mixed, member and roleless callers. Hidden targets, deleted networks and loss of a role between pages. |
| SQLite | `TestSQLite_AuditQueryFiltersAndOrder` | Exact filters, inclusive and exclusive time bounds, ties, both orders and page boundaries. |
| SQLite | `TestSQLite_DeletedUserRolesAreAudited` | Each of two networks gets the corresponding revocation with the same binding target as its grant and `reason: userDeleted`. |
| SQLite | `TestSQLite_AuditPrune` | Cutoff row retained, deleted counts `3`, `2`, `0`, two events with the UTC cutoff. |
| [Maintenance](../../internal/controller/serve/maintenance_test.go) | `TestAuditRetentionSchedule`, `TestADR153_MaintenanceFailureRetriesWithBackoff` | Full, busy, short and empty passes, time reversal, shared retries and recovery logs. |
| [Policy HTTP](../../internal/controller/httpapi/policy_test.go), [SQLite](../../internal/controller/store/sqlite/policy_test.go) | `TestPolicyRoutes_NodesWithoutPortFilter`, `TestSQLite_PolicyNamesNodesWithoutPortFilter` | GET, PUT and validation, empty arrays, candidate versus published policy, active network scope, full count and ordered ID cap. |

`BenchmarkQueryAuditEvents` measures the cases in section 16.2. It does not assert a query plan or latency threshold.

### 21.2 Rollback and reopen tests

| Failure or operation | Test / subtest | Assertion |
|---|---|---|
| Prune audit insert fails | `TestSQLite_AuditFaultMatrixAfterReopen/PruneAuditEvents/audit_insert` | Reopening shows neither the deletions nor a new event. |
| Prune commit fails | `TestSQLite_AuditFaultMatrixAfterReopen/PruneAuditEvents/commit` | The batch leaves the pre-operation state intact. |
| Bootstrap, networks, credentials, nodes, tags and echo grants | [`TestSQLite_AuditFaultMatrixAfterReopen`](../../internal/controller/store/sqlite/audit_fault_matrix_test.go) | Compare application rows after each injected fault and reopen. Retry without a fault. |
| Accounts, roles, TOTP and sessions | [`TestSQLite_AccountAuditFaults`](../../internal/controller/store/sqlite/audit_query_test.go) | Compare every application table after audit insert and commit faults, including `DeleteUser`. Check that a successful retry writes an event. |
| Join requests and policy | [`TestSQLite_JoinRequests_FaultMatrixAfterReopen`](../../internal/controller/store/sqlite/join_test.go), [`TestPolicyPublishAtomicAfterReopen`](../../internal/controller/store/sqlite/policy_test.go), `TestPolicyImportRollback` | Separate fault tests cover these transactions. |
| Relays | [`TestSQLite_RelayCRUD_AuditAndOutboxAtomic`](../../internal/controller/store/sqlite/relays_test.go) | Check relay changes with audit and outbox writes. |

### 21.3 Phase 3 exit evidence checklist (per criterion)

Under [Acceptance Criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), [Phase 3 exit gate](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#exit-gate), and `ADR-025` (no CI; recorded local runs only), a TODO, skipped test, or unavailable environment is **not** a pass.

| AC ID | Cards | Required abuse cases | Required passing evidence |
|---|---|---|---|
| `AC-13` | `P3-01`, optional `P3-03` | `AB-25`, `AB-21` | Argon2id (`64 MiB`, `3`, `1` `initial value`) verifier tests; `owner`/`network-admin` required TOTP with no bypass; brute-force delay/lockout & TOTP replay rejection; recovery-code single-use & host reset-totp; secret redaction scan; `P3-03` either passing provider tests or explicit owner deferral under `Q-05` |
| `AC-14` | `P3-02`, `P3-04` | `AB-14`, `AB-15` | Cookie flags (`__Host-zedhub_session`, `Secure`, `HttpOnly`, `SameSite=Strict`), exact `Origin` + `X-CSRF-Token`, idle/abs expiry & immediate revocation; full `ADR-026` permission × role cell matrix (positive & negative); nested/cross-network IDOR, filtered paging, grant ceiling, last-owner race, no early bearer tokens |
| `AC-15` | `P3-05`, `P3-06`, `P3-07` | `AB-11`, `AB-12`, `AB-03` | Versioned JSON ACL parse/validate/assertion tests (failed assertion preserves prior policy); parser bounds + 60 s fuzz (`ADR-082`); compiler fixtures (default deny, directional, tags/groups, isolation); snapshot/delta hide unauthorized peers; Linux lab receiving-agent packet filter on IPv4/IPv6, direct & relay, forged source IP drop, exact `AllowedIPs` |
| `AC-16` | `P3-08` | `AB-01`, `AB-02`, `AB-13`, `AB-21` | `pending`/`active`/`expired`/`disabled`/`removed` transitions, approval gate, tag authority, key rotation & `180 days` (`initial value`) expiry; offline/clock-skew/existing-tunnel expiry (`SG-01`); inspection proving private machine/node/disco keys stay node-local |
| `AC-17` | `P3-09` | `AB-17`, `AB-12` | Internal name resolution, split DNS, forwarding to previous resolver, shutdown restoration, cross-network isolation, hidden peers absent from DNS answers, bounded parser + 60 s fuzz (`ADR-082`) |
| `AC-18` | `P1-01`, `P3-04`, `P3-10` | `AB-15`, `AB-21` | Recorded runs for the scope, projection, paging, export, catalog, retention and transaction checks in sections 21.1 and 21.2: [round 92 record](../records/2026-12-28-P3-10-round92-audit-api.md). |
| Regressions | `P1`, `P2` | `AB-01`, `AB-02`, `AB-11`..`AB-15`, `AB-17`, `AB-21`, `AB-25` | `make check` (including `buf breaking`), `make test` (race), `make test-abuse` (root, zero skips), `make build-all`, and `make test-lab` (Linux overlay + NAT matrix) recorded on the same revision with host, OS, Go version, and sanitized results |

Phase 4 (`P4-01`..`P4-10`) may start only after this evidence is reviewed and accepted.

## 22 — Delivery, operations, documentation and open decisions

### 22.1 Delivery and operations

P3-10 uses the existing management listener and schema. Follow the [export runbook](../../docs/DEVOPS/03-RUNBOOKS.md#export-and-check-audit-events). Restrict access to downloads, the database, WAL and backups.

The HTTP handler emits `audit_events_export`. `serve.EventLogger.Auth` adds `api_`, giving `api_audit_events_export`. Both `reason` and `outcome` are `success` on a clean end, including truncation, or `failure` on a detected stream error. The shared refusal logger uses `api_audit-events` and the problem suffix before streaming, except for `session-required`. API logs share a rate limit. Check the last body line for completeness. The `maintenance` event reports failures and recovery. See [controller events](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md#controller-events-zedhub-controller).

### 22.2 Contract notes

1. Q-10 sets separate retention periods for audit and operational logs. Section 16.3 gives the controller schedule.
2. Both formats accept the same scope, target, actor, action, time and order filters. Only JSON accepts `limit`.
3. The action catalog uses `preauth_key.create`, `preauth_key.revoke` and `grant.revoke`. The controller rejects unknown action names on new writes.
4. The binding ID is the role event target, not a metadata key. `node.rename` can expose `name`, and relay events can expose the names and ports listed in section 16.4.
5. **Default DNS base domain (`AC-17` exit checklist):** [`FR-34`](../../docs/PLAN/02-REQUIREMENTS.md), [`AC-17`](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), and [`P3-09`](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md) specify `zh.internal`, while `ADR-134` specifies `<name>.<network>.zedhub.internal`.

### 22.3 Decisions

| Decision | Status | Contract |
|---|---|---|
| `OD-P3-10-1` | Decided by ADR-210 | `format=ndjson` on the GET route. The final body line reports completion or supplies a resume cursor. |
| `OD-P3-10-2` | Decided by ADR-210 | Newest first by time and event ID. `order=asc` reverses both. |
| `OD-P3-10-3` | Decided by ADR-210 | One metadata projection for every reader and both formats, with per-action keys and bounded values. |
| `OD-P3-10-4` | Decided by ADR-210 | Use the event's stored network. Only owners see global and deleted-network events. |
| `OD-P3-10-5` | Decided by ADR-210 | Prune one batch per due pass. Record nonempty batches atomically. Continue next pass after a full batch, otherwise wait an hour. |
| `OD-P3-10-6` | Decided by ADR-210 | Keep canonical actions and historical rows. Record grant and binding targets, revocations on account deletion and the revoked-session count. |
| `OD-P3-10-7` | Decided by ADR-210 | Independent `targetType` (printable ASCII) and `targetId` (UUID) filters. |
