# 01 — Management API

**Status:** Specified — baseline dated 2026-12-02.

This document defines the resource scope of the controller's management REST API. It gives the console and external clients one authorized interface for administering Zedhub; [API standards](./00-API-STANDARDS.md) govern shared request and response behavior.

## Contract boundary

The controller exposes the management API under **/api/v1**, using JSON and RFC 9457 Problem Details errors. It serves administrator and user actions for the resources below. This API is not the gRPC agent control protocol, which authenticates nodes and distributes netmaps.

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
| Audit | Query authorized audit records for state-changing administration | Each state change and its audit record commit atomically |
| Relays | Inspect relay inventory and administer the relay configuration exposed by the controller | Relay data does not include user traffic plaintext |
| Health | Report controller and dependency health for operations and deployment checks | Health output excludes secrets and user traffic |

The available authentication mechanisms are local accounts, optional OIDC, browser sessions, and scoped API tokens. OIDC remains optional pending Q-05. API-token scope details and the account/role permission matrix are specified in [identity and sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) and [admin RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md).

## Enrollment and node lifecycle

The API supports enrollment using pre-auth keys or interactive login. A network may require manual approval, in which case a joining node remains **pending** until an authorized administrator approves it. Node lifecycle states are **pending**, **active**, **expired**, **disabled**, and **removed**; transition rules belong to [enrollment and node lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md).

The API must not accept or return node private keys. The agent creates and retains machine, node, and disco private keys. The controller stores public keys only. See [key management](../SECURITY/03-KEY-MANAGEMENT.md).

## Policy and routes

Policy operations expose the per-network policy document and its validation and test-assertion results. Publishing policy causes the controller to compile a per-node view: each node receives only peers it may reach, and the receiving agent enforces its inbound packet filter. The API does not weaken default-deny behavior or move packet enforcement into the console.

Subnet-router and exit-node advertisements are subject to administrator approval and ACL. The API must make approval state and the advertised prefixes clear to authorized administrators. It must not cause an unapproved route to be distributed or installed.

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

All paths are under `/api/v1`. `{net}` is a network ID. The permission column names the check in the [permission table](../AUTHORIZATION/01-ADMIN-RBAC.md); it is evaluated against the resource's real network, never against a caller-supplied one. "Phase" is the phase that first ships the route.

In Phase 1 the controller denies every remote `/api/v1` request until P3 authorization exists ([ADR-035](../../MEMORY/DECISIONS.md#adr-035--p1-bootstrap-and-interim-administration-restricted-to-the-host-os-administrator)). A `P1` entry in the phase column names the capability's phase; in P1 the implemented administration path is the host CLI `zedhub-controller admin` (ADR-070, ADR-075), which at present covers bootstrap and networks only.

| Method and path | Purpose | Permission | Phase |
|---|---|---|---|
| `POST /auth/login` | Local password login; returns a session cookie, or a TOTP challenge when TOTP is enrolled | none (rate limited) | P3 |
| `POST /auth/totp` | Complete a TOTP challenge | challenge in progress | P3 |
| `POST /auth/logout` | End the current session | authenticated | P3 |
| `GET /auth/oidc/start`, `GET /auth/oidc/callback` | OIDC login, if enabled (Q-05) | none | P3 |
| `GET /me` | Current user, roles, and TOTP state | authenticated | P3 |
| `GET /networks` | List networks visible to the caller | `network:read` | P1 |
| `POST /networks` | Create a network | `network:create` | P1 |
| `GET /networks/{net}` | Read a network | `network:read` | P1 |
| `PATCH /networks/{net}` | Update name, prefixes, approval requirement, key-expiry setting (`If-Match`) | `network:update` | P1 |
| `DELETE /networks/{net}` | Delete an empty network | `network:delete` | P1 |
| `GET /networks/{net}/nodes` | List nodes; filter by state, tag, user | `node:read` | P1 |
| `GET /networks/{net}/nodes/{node}` | Read a node: addresses, public keys, state, last seen, advertised routes | `node:read` | P1 |
| `PATCH /networks/{net}/nodes/{node}` | Rename; change tags | `node:update` (tags: `node:tag`) | P1 (tags P3) |
| `POST /networks/{net}/nodes/{node}/approve` | Approve a `pending` node | `node:approve` | P3 |
| `POST /networks/{net}/nodes/{node}/disable`, `.../enable` | Disable or re-enable a node | `node:update` | P1 |
| `POST /networks/{net}/nodes/{node}/expire` | Force re-authentication by expiring the node key now | `node:update` | P3 |
| `DELETE /networks/{net}/nodes/{node}` | Remove a node | `node:delete` | P1 |
| `GET /networks/{net}/preauth-keys` | List pre-auth key metadata (never the secret) | `preauthkey:read` | P1 |
| `POST /networks/{net}/preauth-keys` | Create a key; the secret is returned once | `preauthkey:create` | P1 |
| `DELETE /networks/{net}/preauth-keys/{key}` | Revoke a key | `preauthkey:revoke` | P1 |
| `GET /networks/{net}/policy` | Current policy document and revision (`ETag`) | `policy:read` | P3 |
| `POST /networks/{net}/policy/validate` | Validate a candidate policy and run its assertions without publishing | `policy:read` | P3 |
| `PUT /networks/{net}/policy` | Publish a new policy (`If-Match` the current revision) | `policy:write` | P3 |
| `GET /networks/{net}/policy/revisions` | Policy history with author and time | `policy:read` | P3 |
| `GET /networks/{net}/routes` | Advertised subnet and exit routes with approval state | `route:read` | P4 |
| `POST /networks/{net}/routes/{route}/approve`, `.../revoke` | Approve or withdraw approval of an advertised route | `route:approve` | P4 |
| `GET /users`, `POST /users` | List or create local users | `user:read`, `user:manage` | P3 |
| `GET /users/{user}`, `PATCH /users/{user}`, `DELETE /users/{user}` | Read, update (disable, reset TOTP), delete a user | `user:read`, `user:manage` | P3 |
| `GET /role-bindings`, `POST /role-bindings`, `DELETE /role-bindings/{binding}` | List, grant, revoke role bindings | `role:read`, `role:grant` | P3 |
| `GET /api-tokens`, `POST /api-tokens`, `DELETE /api-tokens/{token}` | List metadata, create (secret returned once), revoke | `token:manage` (own tokens: authenticated) | P4 |
| `GET /audit-events` | Query audit events; filter by network, actor, action, time range | `audit:read` | P3 |
| `GET /relays`, `POST /relays`, `PATCH /relays/{relay}`, `DELETE /relays/{relay}` | Relay map entries | `relay:read`, `relay:manage` | P2 |
| `GET /health` | Component health detail | `system:read` | P1 |

Outside `/api/v1`, `GET /healthz` returns `200 ok` with no other content and needs no authentication, so load balancers and container health checks can use it. It discloses nothing beyond liveness.

Nodes do not use this API. Enrollment, key rotation, and netmap delivery go through the [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md).

## Open contract details

Under ADR-128 (PG-25, `initial value`), login is rate-limited at `5` requests per minute per source address and account (Phase 3), API tokens at `600` requests per minute (Phase 4), and a deprecated API version stays supported for at least `6 months` (`initial value`) after announcement; remaining per-route-group limits are refined in Phases 3 and 4 (`AB-14`, `AB-16`, `AB-25`). API-token scope syntax is SG-15. These do not change the routes or security rules above.

## References

- [API standards](./00-API-STANDARDS.md)
- [Identity and sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md)
- [Admin RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md)
- [Network ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md)
- [Enrollment and node lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md)
- [Key management](../SECURITY/03-KEY-MANAGEMENT.md)
- [Management API requirements](../PLAN/02-REQUIREMENTS.md)
