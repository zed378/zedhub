# 01 — Management API

**Status:** Specified — baseline dated 2026-12-02.

This document defines the resource scope of the controller's management REST API. It gives the console and external clients one authorized interface for administering Zedhub; [API standards](./00-API-STANDARDS.md) govern shared request and response behavior.

## Contract boundary

The management API uses **/api/v1**, JSON, NDJSON for audit exports, and RFC 9457 Problem Details errors. The controller returns `403` for all requests under **/api/v1** (ADR-035) until the operator configures accounts with `--totp-key-file` and `--public-origin` (ADR-195, ADR-196). Then the routes marked "implemented" below are served; every other route answers `404`. This API is not the gRPC agent control protocol, which authenticates nodes and distributes netmaps.

Every console capability has an equivalent REST operation. Controller-side authorization is checked on every request. Network-scoped operations verify that the caller is authorized for the target network; object identifiers alone do not grant access.

The route catalog below fixes paths, methods, and the permission each route checks. Field-level schemas are written in the OpenAPI document that P1 and P3 produce from this catalog; the OpenAPI document becomes the contract once it exists, and this table must then match it.

## Resource groups

| Resource group | API responsibilities | Authorization and state notes |
|---|---|---|
| Networks | Create, inspect, update, and administer networks, the tenancy unit | Global and network-scoped roles apply; nodes belong to exactly one network in the baseline |
| Nodes | Inspect nodes, review pending enrollment, approve or reject, disable, and remove nodes | Lifecycle state and the actor's network scope are checked for each operation |
| Pre-auth keys | Create and revoke enrollment keys; expose configured expiry, use limit, and tags | Secret material is returned only as required for issuance; it is never logged or stored in a way that reveals it |
| Policy | Read and submit a versioned JSON policy, validate it, run its assertions, and publish accepted policy | Default deny; compiled peer visibility and receiving-agent enforcement follow the ACL specification |
| Routes | Inspect route advertisements and perform administrative approval or revocation | Subnet and exit-node routes require administrator approval and remain subject to ACL |
| Users | Manage local users and inspect applicable account state | Passwords and TOTP secrets are never returned by management reads |
| Roles | Assign and inspect global or network-scoped roles | Permission checks follow the role and route-group matrix in the authorization specification |
| API tokens | Issue and revoke API tokens and manage their documented scope and metadata | Token secrets are shown only at issuance; tokens are scoped and revocable |
| Audit | Query or export authorized audit records for state-changing administration | Each state change and its audit record commit atomically |
| Relays | Inspect relay inventory and administer the relay configuration exposed by the controller | Relay data does not include user traffic plaintext |
| Health | Report controller and dependency health for operations and deployment checks | Health output excludes secrets and user traffic |

Local accounts and browser sessions exist in the controller (ADR-195, ADR-196). Optional OIDC stays planned for Phase 3 (Q-05, ADR-138). Scoped [API tokens](#api-tokens) exist since P4-01 (ADR-213). See [identity and sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) and [admin RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md) for the authentication and permission rules.

## Enrollment and node lifecycle

Agents enroll through the control protocol using pre-auth keys in Phase 1 (ADR-032). Since round 87 (P3-08, ADR-205, ADR-206), nodes support owners, tags, 5-minute key expiry, and forced expiry. Round 88 (verified on the lab VM) adds join requests, manual approval (`requireApproval`), and interactive login with a short code on protocol `1.3`. Waiting devices live in `join_requests` (not `nodes`), have no addresses, and appear under `GET /networks/{net}/nodes?state=pending`. A user confirms a code on the `/device` page of the console (P4-02) or through the REST routes below. Online key rotation without a new login (`zedhub up --rotate-key`), `zedhub up --reauth`, and removal of a single expired peer on protocol `1.3` are implemented in round 89 (ADR-208, verified on the lab VM; keys change only by command, never automatically, Linux only on the agent). Node lifecycle states are **pending**, **active**, **expired**, **disabled**, and **removed**; transition rules belong to [enrollment and node lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md).

The API must not accept or return node private keys. The agent creates and retains machine, node, and disco private keys. The controller stores public keys only. See [key management](../SECURITY/03-KEY-MANAGEMENT.md).

## Policy and routes

Policy operations expose the per-network policy document and its validation and test-assertion results. Publishing policy causes the controller to compile a per-node view: each node receives only peers it may reach, and the receiving agent enforces its inbound packet filter. The API does not weaken default-deny behavior or move packet enforcement into the console.

Successful `GET /networks/{net}/policy`, `PUT /networks/{net}/policy` and `POST /networks/{net}/policy/validate` responses include `nodesWithoutPortFilter` (PG-55, ADR-211). GET reports the current policy, PUT the published policy and validation the submitted candidate. The notice is separate from `warnings` and does not block publication.

A compiled view needs protocol `1.2` for TCP, UDP or echo limited to one address family for a peer and direction. An older agent whose view needs the filter loses all peers, including ping, until upgraded (ADR-202). The controller skips oversized views in this check. It reports them in `warnings`.

`nodeIds` lists the active nodes that get no peers for this reason, in ascending node ID order, and `count` is their number. A node counts as older until its first connection on protocol `1.2` or later (ADR-203). An older node whose own view does not need the filter is not listed. Without such nodes, and before the first publication, the value is `{"count":0,"nodeIds":[]}`. `nodeIds` is always an array.

The same three policy responses also include `nodesWithoutSubnetRoutes` (ADR-214), using the same `{"count": N, "nodeIds": [...]}` shape. It lists the active nodes with `netmap_routes = 0` (protocol older than `1.5`) whose own compiled view contains at least one inbound or outbound route rule (skipping oversized views). Those nodes keep their overlay peers and rules; only subnet routes and route rules are omitted until they connect on protocol `1.5`.

They also include `nodesWithoutExitNodes` (ADR-216) in the same shape. It lists the active nodes on a protocol older than `1.6` whose own compiled view contains an exit rule. Those nodes keep everything else and see no exit node.

A policy document of `version: 2` can use `exit:<node-id>` as a destination. Version 1 stays valid and refuses that selector. See [exit node selectors](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md#exit-node-selector-p4-05-adr-216).

Subnet-router and exit-node advertisements are subject to administrator approval and ACL. The API must make approval state and the advertised prefixes clear to authorized administrators. It must not cause an unapproved route to be distributed or installed. See [Subnet routes](#subnet-routes) and [Exit nodes](#exit-nodes) below.

## Data visibility

Management responses are limited to the caller's authorized scope. A network administrator must not use a network-scoped request to inspect another network's nodes, users, policy, routes, relay configuration, or audit history. The controller checks scope on every lookup and mutation, including nested resources and bulk operations if introduced.

Node private key material is never part of a management resource. Peer visibility is computed from compiled policy and delivered through the node control protocol; administrative API access does not grant a member node broader peer visibility. Health and relay metadata likewise contain no packet payloads or plaintext user traffic.

## State-changing operations

Each mutation has a documented authorization requirement, precondition, validation behavior, resulting state, and audit event. Operations with an approval step expose the pending state and the final decision to authorized callers. A client cannot turn a pending enrollment or route advertisement into an active state by supplying a desired status field.

Operations that can revoke access, remove membership, change policy, or revoke credentials must make the target and resulting effect clear before confirmation in the console. The API remains authoritative if a caller bypasses that interface.

## Audit and errors

Every state-changing administrative operation writes its audit event in the same transaction as its state change. Failed or denied requests must not partially mutate state. Audit queries return only records the caller is authorized to view.

Validation, authentication, authorization, conflict, and unavailable-service failures use the shared RFC 9457 error format. Error bodies must not expose credentials, private keys, session cookies, stack traces, or sensitive internal configuration. See [errors, logging, and context](../ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md).

## Route catalog

All paths are under `/api/v1`. `{net}` is a network ID. The permission column names the check in the [permission table](../AUTHORIZATION/01-ADMIN-RBAC.md); it is evaluated against the resource's real network, never against a caller-supplied one. A resource that is missing, in another network or not visible to the caller gives `404`; a forbidden action on a visible one gives `403` (ADR-198). "Phase" gives the planned phase for the capability. It does not guarantee remote route availability.

Remote management exists since P3-04 and only with configured accounts. Without them it is denied as before ([ADR-035](../../MEMORY/DECISIONS.md#adr-035--p1-bootstrap-and-interim-administration-restricted-to-the-host-os-administrator)). In Phase 1 the host CLI `zedhub-controller admin` provides `bootstrap`, `network`, `preauth-key`, `node` and `grant` (ADR-070, ADR-075).

| Method and path | Purpose | Permission | Phase |
|---|---|---|---|
| `POST /auth/login` | Local password login; returns a session cookie, or starts a TOTP or enrollment step | none (rate limited) | P3 (implemented) |
| `POST /auth/totp` | Complete a login with a TOTP code or a recovery code | login step in progress | P3 (implemented) |
| `POST /auth/enroll` | Start the TOTP enrollment that a login requires; returns the secret once | enrollment step in progress | P3 (implemented) |
| `POST /auth/enroll/confirm` | Confirm that enrollment with a code; returns the session cookie and the recovery codes once | enrollment step in progress | P3 (implemented) |
| `POST /auth/logout` | End the current session | authenticated | P3 (implemented) |
| `GET /auth/oidc/start`, `GET /auth/oidc/callback` | OIDC login, if enabled (Q-05) | none | P3 |
| `GET /me` | Current user, roles, TOTP state and CSRF token | authenticated | P3 (implemented) |
| `POST /me/password` | Change the own password; ends every session of the user | authenticated, current password and TOTP when enrolled | P3 (implemented) |
| `POST /me/totp`, `POST /me/totp/confirm` | Start and confirm a new TOTP enrollment | authenticated, current password and TOTP when enrolled | P3 (implemented) |
| `POST /me/recovery-codes` | Replace the own recovery codes; the new codes are returned once | authenticated, current password and TOTP | P3 (implemented) |
| `POST /enrollments/lookup` | Look up a login code (`{"userCode"}`); returns `requestId`, `networkId`, `networkName`, `purpose`, `suggestedName`, `machineFingerprint`, `createdAt`, `expiresAt`. Equal `404` for malformed, unknown, expired, or unpermitted codes. No `Idempotency-Key`; rate-limited `5/min` per account | authenticated | P3 (implemented, R88; verified on the lab VM) |
| `POST /enrollments/confirm` | Confirm a login code (`{"userCode","machineFingerprint"}`, not `requestId`). Returns `active` node or `awaitingApproval` request. Equal `404` on refused codes; `409` (`fingerprint-mismatch`) on wrong fingerprint. No `Idempotency-Key`; shares `5/min` per-account limit with lookup | authenticated | P3 (implemented, R88; verified on the lab VM) |
| `GET /networks` | List networks visible to the caller | `network:read` | P1 (implemented) |
| `POST /networks` | Create a network (supports `requireApproval`) | `network:create` | P1 (implemented); P3 (`requireApproval`, R88) |
| `GET /networks/{net}` | Read a network | `network:read` | P1 (implemented) |
| `PATCH /networks/{net}` | Update name, IPv4 prefix, `requireApproval`, and node-key lifetime (`If-Match`) | `network:update` | P1 (implemented); P3 (`requireApproval`, R88) |
| `DELETE /networks/{net}` | Delete a network that no node ever joined and where nobody has a role, with its keys, tags and policy history (`If-Match`; `409` otherwise; ADR-078, ADR-217) | `network:delete` | P1 (implemented) |
| `GET /dns/settings` | Read installation `baseDomain` and `updatedAt` (`ETag`) | `owner` only (`403` for other roles) | P3 (implemented, R90; verified on the lab VM) |
| `PUT /dns/settings` | Update installation `baseDomain` (`If-Match`; refuses overlap with any stored split route, including disabled networks) | `owner` only (`403` for other roles) | P3 (implemented, R90; verified on the lab VM) |
| `GET /networks/{net}/dns` | Read network DNS `enabled`, `baseDomain`, `networkDomain`, `splitRoutes`, and `updatedAt` (`ETag`); off by default | `network:read` (includes `member`) | P3 (implemented, R90; verified on the lab VM) |
| `PUT /networks/{net}/dns` | Replace `enabled` and `splitRoutes` (single document, `If-Match`; no per-route endpoint) | `network:update` | P3 (implemented, R90; verified on the lab VM) |
| `GET /networks/{net}/nodes` | List nodes; filters `state` (`active`, `disabled`, `expired`, `removed`, or `pending`), `tag` (UUID), and `user` (UUID), bound to the cursor. `state=pending` lists `awaiting_approval` join requests (`requestId`, no `nodeId`, separate cursor; `tag`/`user` return `400`). Node items include `ownerUserId`, `tagIds`, `dnsLabel` (`string` or `null`), and the [connection state](#connection-state) | `node:read` | P1 (implemented); P3 (filters, `ownerUserId`, `tagIds`, R87; `state=pending`, R88; `dnsLabel`, R90) |
| `GET /networks/{net}/nodes/{node}` | Read a node: addresses, public keys, state, `ownerUserId` (`string` or `null`), `tagIds`, `dnsLabel` (`string` or `null`), and the [connection state](#connection-state). Its routes have their own list | `node:read` | P1 (implemented); P3 (`ownerUserId`, `tagIds` implemented; `dnsLabel`, R90) |
| `PATCH /networks/{net}/nodes/{node}` | Rename, or replace `tagIds` (exactly one field per request, neither `null`; no `If-Match` or `Idempotency-Key`; setting any tag clears `ownerUserId`) | `node:update` (rename), `node:tag` (tags) | P1 (rename implemented); P3 (tags implemented) |
| `POST /networks/{net}/nodes/{node}/approve` | Approve an `awaiting_approval` join request (`{node}` is `requestId`; optional `{"tagIds":[...]}`; `Idempotency-Key`) | `node:approve` (+ `node:tag` if `tagIds` non-empty) | P3 (implemented, R88; verified on the lab VM) |
| `POST /networks/{net}/nodes/{node}/reject` | Reject an open join request (`{node}` is `requestId`; empty body; `Idempotency-Key`) | `node:approve` | P3 (implemented, R88; verified on the lab VM) |
| `POST /networks/{net}/nodes/{node}/disable`, `.../enable` | Disable or re-enable a node (`Idempotency-Key`) | `node:update` | P1 (implemented) |
| `POST /networks/{net}/nodes/{node}/expire` | Force expiry of an `active` or `disabled` node now and clamp `keyExpiresAt` (`Idempotency-Key`; empty body) | `node:update` (`owner`, `network-admin` only; `node:update/expire` in code) | P3 (implemented) |
| `DELETE /networks/{net}/nodes/{node}` | Remove an existing node (unchanged; does not reject join requests) | `node:delete` | P1 (implemented) |
| `GET /networks/{net}/tags` | List all tags of the network by name (not paged; at most 128) | `policy:read` | P3 (implemented) |
| `POST /networks/{net}/tags` | Create a tag (`Idempotency-Key`; returns `ETag`) | `node:tag` | P3 (implemented) |
| `GET /networks/{net}/tags/{tag}` | Read a tag (returns `ETag`) | `policy:read` | P3 (implemented) |
| `PATCH /networks/{net}/tags/{tag}` | Rename a tag (`If-Match`; returns `ETag`; tag ID stays the same) | `node:tag` | P3 (implemented) |
| `DELETE /networks/{net}/tags/{tag}` | Delete an unused tag (`If-Match`; `409` while carried by a node or usable pre-auth key) | `node:tag` | P3 (implemented) |
| `GET /networks/{net}/preauth-keys` | List pre-auth key metadata, including `tagIds` (never the secret) | `preauthkey:read` | P1 (implemented); P3 (`tagIds` implemented) |
| `POST /networks/{net}/preauth-keys` | Create a key with optional immutable `tagIds`; the secret is returned once (`Idempotency-Key`) | `preauthkey:create` (+ `node:tag` when `tagIds` is non-empty) | P1 (implemented); P3 (`tagIds` implemented) |
| `DELETE /networks/{net}/preauth-keys/{key}` | Revoke a key | `preauthkey:revoke` | P1 (implemented) |
| `GET /networks/{net}/policy` | Current policy, revision (`ETag`), warnings and `nodesWithoutPortFilter`; before the first publication the echo grants written as a policy | `policy:read` | P3 (implemented) |
| `POST /networks/{net}/policy/validate` | Validate a candidate, run its assertions and return `nodesWithoutPortFilter` without publishing | `policy:read` | P3 (implemented) |
| `PUT /networks/{net}/policy` | Publish a policy (`If-Match` the current revision) and return it with `nodesWithoutPortFilter`. The first policy must repeat the echo grants of the network (ADR-201) | `policy:write` | P3 (implemented) |
| `GET /networks/{net}/policy/revisions` | Policy history with author and time, sorted by revision | `policy:read` | P3 (implemented) |
| `GET /networks/{net}/routes` | [List subnet routes](#subnet-routes); filters `state`, `nodeId` | `route:read` | P4 (implemented, ADR-214) |
| `GET /networks/{net}/routes/{route}` | [Read one subnet route](#subnet-routes) | `route:read` | P4 (implemented, ADR-214) |
| `POST /networks/{net}/routes/{route}/approve`, `.../revoke` | [Approve an advertised route or revoke an advertised/approved route](#subnet-routes) (`Idempotency-Key`; empty body) | `route:approve` | P4 (implemented, ADR-214) |
| `GET /networks/{net}/exits` | [List exit nodes](#exit-nodes); filters `state`, `nodeId` | `route:read` | P4 (implemented, ADR-216) |
| `GET /networks/{net}/exits/{exit}` | [Read one exit](#exit-nodes) | `route:read` | P4 (implemented, ADR-216) |
| `POST /networks/{net}/exits/{exit}/approve`, `.../revoke` | [Approve or revoke one address family of an exit node](#exit-nodes) (`Idempotency-Key`; empty body) | `route:approve` | P4 (implemented, ADR-216) |
| `GET /users`, `POST /users` | List or create local users | `user:read`, `user:manage` | P3 (implemented) |
| `GET /users/{user}`, `PATCH /users/{user}`, `DELETE /users/{user}` | Read, update (name, disable, reset password), delete a user (`If-Match`). The own password changes only under `/me/password`. A lost TOTP factor is reset only on the controller host (ADR-195) | `user:read`, `user:manage` | P3 (implemented) |
| `GET /role-bindings`, `POST /role-bindings`, `DELETE /role-bindings/{binding}` | List, grant, revoke role bindings | `role:read`, `role:grant` | P3 (implemented) |
| `GET /api-tokens`, `POST /api-tokens`, `GET /api-tokens/{token}`, `DELETE /api-tokens/{token}` | [List metadata, create (secret returned once), read, revoke](#api-tokens). Browser session only | `token:manage` (own tokens; an `owner` lists and revokes all) | P4 (implemented, ADR-213) |
| `GET /audit-events` | [Query or export audit events](#audit-events) by scope, actor, action, target and time | `audit:read` | P3 (implemented, ADR-210) |
| `GET /relays`, `POST /relays`, `PATCH /relays/{relay}`, `DELETE /relays/{relay}` | Relay map entries, with `lastFetchedAt` in the [connection state](#connection-state) | `relay:read`, `relay:manage` | P2 (implemented) |
| `GET /health` | Component health detail | `system:read` | P1 (implemented) |

Outside `/api/v1`, `GET /healthz` returns `200` with `{"status":"ok"}`, or `503` when the controller is not ready, and needs no authentication, so load balancers and container health checks can use it. It discloses nothing beyond liveness.

Nodes do not use this API. Enrollment, key rotation, and netmap delivery go through the [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md).

### Connection state

These fields come from the memory of the controller process (ADR-221). Nothing is stored, so after a restart they are unknown until the device or relay connects again. They help with diagnosis and are no audit evidence.

| Object | Field | Meaning |
|---|---|---|
| Node | `connected` | `true` while the node has a control stream. It says nothing about tunnels between nodes. A node that lost its network can stay `true` until the stream times out |
| Node | `lastSeenAt` | RFC 3339 UTC time or `null`. The current time while connected, otherwise the end of the last stream |
| Relay | `lastFetchedAt` | RFC 3339 UTC time or `null`. The last time the relay fetched its state |

Join requests have none of these fields.

### Tag, expiry and join-request problem types

| Type | Status | Title | When returned |
|---|---|---|---|
| `urn:zedhub:problem:unknown-tag` | `422` | Unknown tag | A tag ID does not belong to the network |
| `urn:zedhub:problem:tag-in-use` | `409` | Tag in use | Deleting a tag carried by a node or a usable pre-auth key |
| `urn:zedhub:problem:tag-limit` | `409` | Too many tags | Creating a tag past the per-network limit (128, `initial value`) |
| `urn:zedhub:problem:fingerprint-mismatch` | `409` | Fingerprint mismatch | `POST /enrollments/confirm` receives a `machineFingerprint` that does not match the code's request |
| `urn:zedhub:problem:dns-route-conflict` | `409` | DNS route conflict | A split DNS route overlaps the base domain, or a new base domain overlaps a stored split route |
| `urn:zedhub:problem:network-name-not-dns-label` | `409` | Network name is not a DNS label | Enabling internal DNS on a network whose name is not a valid lower-case DNS label |

Setting an owner on a tagged node (`store.ErrNodeTagged`), hitting a join-request capacity or replacement limit (`store.ErrJoinRequestLimit`), or reusing a blocked machine key (`store.ErrMachineKeyUsed`) maps to `urn:zedhub:problem:conflict` (`409`); no REST route sets `ownerUserId` (host command only, ADR-205).

## Subnet routes

Subnet routes work on Linux agents only (`ADR-214`). Verified in the NAT lab only. Operator setup, forbidden prefixes, and limits are in [addressing and routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md#subnet-routers--phase-4).

All four endpoints sit under `/api/v1`. `{net}` and `{route}` are canonical UUIDs.

| Method and path | Permission | Notes |
|---|---|---|
| `GET /networks/{net}/routes` | `route:read` | Optional filters `state` (`advertised`, `approved`, `withdrawn`, `revoked`), `nodeId` (UUID), `limit` (default `50`, max `200`, `initial value`), and `cursor`. Returns `{"items": [...], "nextCursor": "..."}`. |
| `GET /networks/{net}/routes/{route}` | `route:read` | Returns one route object. Missing or foreign-network IDs return `404`. |
| `POST /networks/{net}/routes/{route}/approve` | `route:approve` | Empty body. Supports `Idempotency-Key`. Approves an `advertised` route on an `active` node. |
| `POST /networks/{net}/routes/{route}/revoke` | `route:approve` | Empty body. Supports `Idempotency-Key`. Revokes an `approved` route or rejects an `advertised` route. |

Each route object contains:

| Field | Value |
|---|---|
| `routeId`, `networkId`, `nodeId` | Canonical UUIDs |
| `prefix` | Canonical masked CIDR string |
| `family` | `"ipv4"` or `"ipv6"` |
| `state` | `"advertised"`, `"approved"`, `"withdrawn"`, or `"revoked"` |
| `advertisedAt`, `updatedAt` | RFC 3339 UTC timestamps |
| `approvedAt`, `approvedBy` | RFC 3339 UTC timestamp and user UUID, or `null` |
| `revokedAt`, `revokedBy` | RFC 3339 UTC timestamp and user UUID, or `null` |

States and transitions:

- Approving an already `approved` route returns `200` with the current object. Approving a `withdrawn` or `revoked` route, or a route on a node that is not `active`, returns `409` (`conflict`).
- Revoking an already `revoked` route returns `200` with the current object. Revoking a `withdrawn` route returns `409` (`conflict`).
- A node withdrawing an approved prefix moves it to `withdrawn`. Re-advertising a `withdrawn` or `revoked` prefix moves it back to `advertised` and needs a fresh approval.

Problem types for subnet routes:

| Type | Status | Title | When returned |
|---|---|---|---|
| `urn:zedhub:problem:route-conflict` | `409` | Subnet route conflict | The prefix overlaps an `approved` route of another node, including `disabled` and `expired` nodes |
| `urn:zedhub:problem:route-limit` | `409` | Too many approved subnet routes | The network already has `64` approved routes (`initial value`) |

Audit actions (target type `subnet_route`, target ID `routeId`; allowed metadata keys are `nodeId` and `prefix`):

- `route.approve`: written when approving a route.
- `route.revoke`: written when revoking an `approved` or `advertised` route.
- `route.withdraw`: written when a node drops an `approved` route from its offered list (actor `node:<nodeId>`). Unapproved advertisements, withdrawals of unapproved routes, and withdrawals on node removal write no `route.withdraw` event.

## Exit nodes

Exit nodes work on Linux agents only (`ADR-216`). Verified in the NAT lab only. Setup and limits are in [addressing and routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md#exit-nodes--phase-4).

The four endpoints under `/networks/{net}/exits` work like those of [subnet routes](#subnet-routes): the same permissions, filters, paging, states, transitions and `Idempotency-Key`. The differences are:

- An object has `exitId` instead of `routeId`. Its `prefix` is always `0.0.0.0/0` or `::/0`, so a node that offers both families has two objects, and each needs its own approval.
- At most `16` nodes of a network can be approved exits at the same time (`initial value`). One more returns `409` (`route-limit`).
- The audit actions are `exit.approve`, `exit.revoke` and `exit.withdraw` (the node took back an approved offer), with the target type `exit_route`.
- No response says which node uses which exit. That choice never reaches the controller.

## API tokens

A script sends `Authorization: Bearer zhat_...` instead of a cookie. The token works on every route of this API except `/auth`, `/me`, `/enrollments` and `/api-tokens`, within its scopes, its network and the current roles of its user (ADR-213).

`POST /api/v1/api-tokens` creates a token for the signed-in user:

| Field | Value |
|---|---|
| `name` | 1 to 64 characters |
| `scopes` | One or more names from the [permission table](../AUTHORIZATION/01-ADMIN-RBAC.md), for example `["node:read"]`. The user must hold each of them. `token:manage`, `user:manage` and `role:grant` are refused. |
| `networkId` | Optional. Limits the token to one network. `network:create`, `relay:read`, `relay:manage` and `system:read` are then refused. |
| `expiresInSeconds` | Optional, `3600` to `31536000`, default `7776000` (90 days) (`initial values`) |
| `password` | The password of the user |
| `code` or `recoveryCode` | Needed when a second factor is enabled |

`201` returns the metadata and the token in `secret`. No later request shows it again. If the answer is lost, revoke the token and create a new one. The metadata is `tokenId`, `userId`, `name`, `scopes`, `networkId`, `createdAt`, `expiresAt`, `lastUsedAt` (exact to one hour), `revokedAt` and, after a revocation, `revokedReason`.

`DELETE` answers `204` and works at once. Tokens also end when the password or second factor of the user changes, the account is disabled or deleted, an administrator ends its sessions, or the network of the token is deleted. Ended tokens stay in the list for 30 days. A role that the user gets later does not reach an existing token.

| Type | Status | Title | When returned |
|---|---|---|---|
| `urn:zedhub:problem:token-invalid` | `401` | API token not valid | Malformed, unknown, expired or revoked token (`WWW-Authenticate: Bearer`) |
| `urn:zedhub:problem:session-required` | `401` | Session required | A token on a route that needs a browser session |
| `urn:zedhub:problem:ambiguous-credentials` | `400` | Two credentials | Session cookie and `Authorization` in one request |
| `urn:zedhub:problem:token-limit` | `409` | Too many API tokens | The user has 20 usable tokens (`initial value`) |

## Audit events

`GET /api/v1/audit-events` requires a session or an API token, and `audit:read` (P3-10, ADR-210). The controller checks both in each page or export batch. An `owner` sees global events and all networks, including deleted ones. A `network-admin` or `network-auditor` sees only rows recorded in networks where they hold either role. A `member` binding grants no audit access. See [audit requirements](../AUTHORIZATION/01-ADMIN-RBAC.md#audit-requirements).

All parameters are optional. Send each at most once, with a nonempty value. Unknown parameters and invalid values return `400`. Filters combine with AND. UUIDs must be nonzero, lower-case and hyphenated.

| Parameter | Values and effect |
|---|---|
| `networkId` | Exact network UUID. An owner can query a deleted network. Cannot be combined with `scope`. |
| `scope` | `global` only. Selects events with `networkId: null` (owner only). Omit both scope parameters for all visible events. |
| `actor` | Exact string, 1 to 128 printable ASCII bytes, for example `system:retention` or `user:<uuid>`. |
| `action` | Exact name in the [audit action catalog](../../MEMORY/specs/P3-10-audit-api-and-export.md#164-audit-action-catalog), for example `node.disable`. No wildcards. |
| `targetType` | Exact string, 1 to 128 printable ASCII bytes, for example `role_binding`. No fixed list of types. |
| `targetId` | Exact target UUID. Either target filter can be used alone. |
| `from`, `to` | RFC 3339 UTC, whole seconds ending in `Z`. `from` is inclusive, `to` exclusive. If both are present, `from` must precede `to`. No default or maximum time window. |
| `order` | `desc` (default), newest first by `occurredAt` then `eventId`. `asc` reverses both fields. |
| `format` | `json` (default) or `ndjson` for export. |
| `limit` | JSON only. Positive decimal integer up to `2147483647`; default `50`, capped at `200` (`initial values`). |
| `cursor` | Opaque `nextCursor` from the preceding page or truncated export. Keep the same user, path and filters, including `order` and `format` exactly as supplied. Only `limit` may change. After a controller restart, start again without a cursor. |

`200 application/json` returns `items` (an array, empty if nothing matches) and `nextCursor` only if another page exists. There is no total. Both formats return the same event fields:

| Field | Value |
|---|---|
| `eventId` | Event UUID |
| `networkId` | Network UUID or `null` for a global event |
| `actor`, `action` | Recorded actor and action strings |
| `targetType`, `targetId` | Target type string and UUID, or `null` for the ID if the target has no 16-byte ID |
| `outcome` | Recorded outcome string |
| `metadata` | Object containing only allowed keys and values for the action. Malformed or non-object metadata gives `{}`. The API never returns raw `metadata_json`. `node.enroll`, `node.reauth` and `join_request.create` name the pre-auth key that was used in `preAuthKeyId` (its ID, never the key; ADR-237). |
| `occurredAt` | RFC 3339 UTC timestamp in whole seconds ending in `Z` |

### Audit export

`GET /api/v1/audit-events?format=ndjson` returns `200`, `Content-Type: application/x-ndjson` and `Content-Disposition: attachment; filename="zedhub-audit-events.ndjson"`. Send the same filters as for JSON and omit `limit`. Each event occupies one line. The last line is a completion record, even for an empty export:

| Last line | Client action |
|---|---|
| `{"end":true,"truncated":false}` | The export is complete. |
| `{"end":true,"truncated":true,"nextCursor":"<opaque>"}` | Repeat the request with `cursor` set to `nextCursor`. Keep the other parameters. |
| Missing or invalid end record | Treat this part as incomplete, even after `200`. Retry the same part. |

The controller checks the `50000`-event and `8 s` limits after each batch of up to `200` events (`initial values`). If more rows remain at either limit it sends the truncated end record. Each batch uses a fresh read transaction. A stream error after `200` ends the body without a completion record. See the [export runbook](../DEVOPS/03-RUNBOOKS.md#export-and-check-audit-events).

An export costs `20` of the user's `120` reads per minute across all sessions (six exports per minute if otherwise unused), or `20` of the `600` requests of an API token. At most `2` exports run at once per controller and `1` per user (`initial values`).

### Audit problem types

Before streaming starts, errors use `application/problem+json`. The same types apply to JSON pages.

| Type | Status | Title | When returned |
|---|---|---|---|
| `urn:zedhub:problem:invalid-query` | `400` | Invalid query | Bad, unknown, empty or repeated parameter, incompatible filters, `limit` on export, or invalid or mismatched cursor |
| `urn:zedhub:problem:idempotency-key-unsupported` | `400` | Idempotency-Key not supported | The request includes `Idempotency-Key` |
| `urn:zedhub:problem:session-required` | `401` | Session required | Missing or invalid session, including expired or revoked sessions |
| `urn:zedhub:problem:token-invalid` | `401` | API token not valid | Malformed, unknown, expired or revoked API token |
| `urn:zedhub:problem:forbidden` | `403` | Not allowed | No `audit:read` anywhere, or a non-owner requests `scope=global` |
| `urn:zedhub:problem:remote-management-disabled` | `403` | Remote management is disabled | Accounts are not configured |
| `urn:zedhub:problem:not-found` | `404` | Not found | A scoped reader specifies a foreign, missing or deleted `networkId` |
| `urn:zedhub:problem:method-not-allowed` | `405` | Method not allowed | Unsupported method on this path |
| `urn:zedhub:problem:rate-limited` | `429` | Too many requests | Read allowance exhausted or export slots full (`Retry-After`) |
| `urn:zedhub:problem:internal` | `500` | Internal error | Unexpected error, including storage failure |
| `urn:zedhub:problem:overloaded` | `503` | Too much work | Shared API capacity exhausted (`Retry-After`) |
| `urn:zedhub:problem:unavailable` | `503` | Temporarily unavailable | Store busy or request deadline exceeded (`Retry-After`) |

## Open contract details

Under ADR-128 (PG-25, `initial value`), login is rate-limited at `5` requests per minute per account, and per source address where that address is trusted (ADR-195), API tokens at `600` requests per minute each (ADR-213), and a deprecated API version stays supported for at least `6 months` (`initial value`) after announcement; remaining per-route-group limits are refined in Phases 3 and 4 (`AB-14`, `AB-16`, `AB-25`). These do not change the routes or security rules above.

## References

- [API standards](./00-API-STANDARDS.md)
- [Identity and sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md)
- [Admin RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md)
- [Network ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md)
- [Enrollment and node lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md)
- [Key management](../SECURITY/03-KEY-MANAGEMENT.md)
- [Management API requirements](../PLAN/02-REQUIREMENTS.md)
