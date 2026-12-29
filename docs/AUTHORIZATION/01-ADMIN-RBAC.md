# 01 — Admin RBAC

**Status:** Grants accepted by the product owner on 2026-12-02 (ADR-026). Enforced in the management API since P3-04 for networks, nodes, pre-auth keys, users, roles, relays and health, since P3-05 for policy, since round 87 (P3-08, ADR-205) for tags, node owners, node tagging, and forced expiry, since round 88 (verified on the lab VM) for join-request lookup/confirm, approval, and rejection, and since round 90 (P3-09, ADR-209; verified on the lab VM) for DNS settings (`owner` only) and per-network DNS (`network:read` and `network:update`). P3-10 adds audit queries and export (ADR-210). P4-01 adds API tokens (ADR-213). P4-04 enforces `route:read` and `route:approve` on the four `/routes` endpoints (ADR-214; Linux agents only, verified on the lab VM). P4-05 enforces the same two permissions on the four `/exits` endpoints (ADR-216).

This document specifies the boundary between management authentication and management authorization, catalogs the named roles, and records the accepted permission contract (ADR-026). Phase 3 introduces RBAC. Phase 1 controller administration uses host privileges (ADR-075). It does not grant network packet access; that is defined in [Network ACL Policy](02-NETWORK-ACL-POLICY.md).

## Accepted requirements

1. Administrative roles are scoped per network or globally.
2. Every management API request enforces authorization on the controller.
3. Every console capability exists in the REST API.
4. Every state-changing administrative action writes its audit event in the same transaction.
5. Network boundaries apply to resource lookup, mutation and returned collections.
6. Authentication alone grants no administrative operation.
7. Until P3 authorization exists, bootstrap and interim controller administration
   require effective UID 0 on the Linux controller host (ADR-075). Bootstrap is
   one-time, remote management is denied, and each state change commits with
   its audit event in one transaction (ADR-035).

The baseline names four roles: owner, network-admin, network-auditor and member. The grants below were accepted by the product owner on 2026-12-02 (ADR-026). Any change needs a new ADR and updates this table, the [route catalog](../API/01-MANAGEMENT-API.md), and the tests together.

## Role catalog

| Role | Scope | Purpose |
|---|---|---|
| owner | Global only | Runs the installation: creates networks, manages users, relays, and every network. TOTP is required (ADR-012) |
| network-admin | One network | Runs one network: nodes, pre-auth keys, policy, routes, and auditor/member bindings in that network |
| network-auditor | One network | Reads everything in one network, including audit events and policy; changes nothing |
| member | One network | Uses the network: sees and manages only the nodes they own |

A user may hold several bindings (for example network-admin in one network and member in another). Permissions are the union of all bindings, each limited to its own scope; there are no deny grants. A node identity, node tag, pre-auth key, or OIDC claim is never a role binding by itself.

See [Identity and Sessions](00-IDENTITY-AND-SESSIONS.md) for authentication and [Management API](../API/01-MANAGEMENT-API.md) for the routes that check each permission.

## Permission table (accepted, ADR-026)

`Yes` means allowed within the role's scope. `Own` means only for resources the caller owns (their own nodes, their own tokens). `No` means denied. Everything not listed is denied.

| Permission | Routes | owner | network-admin | network-auditor | member |
|---|---|---|---|---|---|
| `network:read` | read networks, network DNS | Yes | Yes | Yes | Yes |
| `network:create` | create network | Yes | No | No | No |
| `network:update` | update network settings, network DNS | Yes | Yes | No | No |
| `network:delete` | delete network | Yes | No | No | No |
| `node:read` | list and read nodes | Yes | Yes | Yes | Own |
| `node:update` | rename, disable, enable, expire | Yes | Yes | No | Own (rename, disable) |
| `node:tag` | change tags | Yes | Yes | No | No |
| `node:approve` | approve or reject pending join request | Yes | Yes | No | No |
| `node:delete` | remove node | Yes | Yes | No | Own |
| `preauthkey:read` | list key metadata | Yes | Yes | Yes | No |
| `preauthkey:create` | create key | Yes | Yes | No | No |
| `preauthkey:revoke` | revoke key | Yes | Yes | No | No |
| `policy:read` | read, validate, history | Yes | Yes | Yes | No |
| `policy:write` | publish policy | Yes | Yes | No | No |
| `route:read` | list advertised routes | Yes | Yes | Yes | No |
| `route:approve` | approve or revoke routes | Yes | Yes | No | No |
| `user:read` | list and read users | Yes | Users bound to their network | Users bound to their network | No |
| `user:manage` | create, update, delete users | Yes | No | No | No |
| `role:read` | list bindings | Yes | Their network | Their network | No |
| `role:grant` | grant and revoke bindings | Yes | network-auditor and member in their network | No | No |
| `token:manage` | API tokens | Yes | Own | Own | Own |
| `audit:read` | query or export audit events | All events | Their network | Their network | No |
| `relay:read` | read relay map | Yes | Yes | Yes | No |
| `relay:manage` | change relay map | Yes | No | No | No |
| `system:read` | component health detail | Yes | No | No | No |

Members are kept out of policy, routes, and other people's nodes because those reveal the network's topology, which default deny also hides from their devices.

### Rules that go with the table

- **No escalation through grants.** A network-admin cannot grant network-admin or owner. The rows of the table are the limit: an owner can grant every role, a network-admin only network-auditor and member in the own network. The first role of a user in a network comes from an owner (ADR-198).
- **No escalation through tokens.** An API token's scope is a subset of its creator's permissions at creation time, and it is re-checked on every request: if the creator loses a role, the token loses it too. A role granted later never reaches an existing token (ADR-213).
- **Last owner.** The last owner binding cannot be removed or disabled. Owner transfer adds the new owner before removing the old one.
- **Bootstrap (ADR-071, ADR-075).** `zedhub-controller admin bootstrap` records
  the one-time bootstrap in the `installation` table. Root then creates the first owner with
  `zedhub-controller admin user create-owner`, only while no owner exists (ADR-195).
- **Interim administration and break-glass (ADR-035).** Until P3
  authorization exists, `zedhub-controller admin` commands on the controller
  host require effective UID 0 and access the database directly (ADR-070, ADR-075).
  Every state-changing command commits its state change and audit event
  in one transaction, recording the host command and subcommand as the actor.
  Remote management requests are denied.
- **Own nodes, owners and tags (ADR-205).** A `member` sees and may rename, disable, or delete only nodes where `owner_user_id` equals the caller's user ID in that network. A `member` is denied `enable`, `expire`, `approve`, and `tag` (`403` on own nodes; `404` on other nodes). A node has an owner or tags, never both: setting any tag clears `owner_user_id`, so the former owner loses access (`404` on direct lookup and absent from lists). Clearing the last tag does not restore the owner.
- **Tag catalog and node expiry routes (round 87).** `GET /networks/{net}/tags` and `GET /networks/{net}/tags/{tag}` check `policy:read` (`owner`, `network-admin`, `network-auditor`; `member` gets `403`). Creating, renaming, and deleting tags check `node:tag` (`owner` and `network-admin` only). `POST /networks/{net}/nodes/{node}/expire` checks `node:update` for `owner` and `network-admin` only (`node:update/expire` in code; `member` gets `403`). Creating a pre-auth key with `tagIds` checks both `preauthkey:create` and `node:tag`.
- **Internal DNS routes (round 90, ADR-209).** `GET /api/v1/networks/{net}/dns` checks `network:read` (`owner`, `network-admin`, `network-auditor`, and `member` get `200`; foreign networks get `404`). `PUT /api/v1/networks/{net}/dns` checks `network:update` (`owner` and `network-admin` only). `GET` and `PUT /api/v1/dns/settings` (the installation-wide `baseDomain`) are `owner` only (`403` for all other roles). There are no `dns:*` permissions and no per-route endpoint for split routes.
- **Members enroll through interactive login.** They do not create pre-auth keys; administrators do. Interactive login is implemented in round 88 (verified on the lab VM; console page since P4-02). A code works only for an `owner`, or for a `network-admin` or `member` of the request's network. For `reauth`, a `member` must own the node. `network-auditor` alone changes nothing, so it can neither look up nor confirm a code (ADR-215). Confirmation by `owner` or `network-admin` activates directly; confirmation by `member` waits for approval when `require_approval = true`. A global `owner` who confirms owns the node (`ADR-206` point 9). `POST /networks/{net}/nodes/{node}/reject` uses `node:approve`; `DELETE /networks/{net}/nodes/{node}` removes existing nodes only.

These rules closed PG-02. Under ADR-137 and ADR-195, `owner` and `network-admin` require TOTP with no bypass, and recovery uses one-time codes stored by the administrator. A lost or a new role ends all sessions of that user (ADR-196, ADR-198). ADR-198 states how the table is enforced.

## Authorization at the point of use

~~~text
Authenticated principal
        |
        v
Requested action + requested resource + resource's actual network
        |
        v
Approved role/scope contract
        |
   deny or allow
        |
        v
State change + audit event in the same transaction
~~~

For each request, the controller must use the resource's real network when checking scope. A caller-controlled network identifier, URL parameter or hidden console control cannot establish ownership.

Authorization must cover list filters, direct object lookups and mutations. A successful lookup in one route group must not authorize a nested resource from another network. Responses must not disclose resources outside the caller's approved scope.

Errors follow [API Standards](../API/00-API-STANDARDS.md). Error detail must not undermine cross-network isolation.

## Separation from ACL and routing

| Administrative action | Separate enforcement requirement |
|---|---|
| Assign or change tags | Tag authority must be approved; tags may affect ACL access |
| Publish policy | Validate and compile the network policy before distribution |
| Approve a subnet route | Restrict the peer's AllowedIPs to approved routes and assigned addresses |
| Approve an exit node | Require administrative route approval and applicable ACL |
| Approve enrollment | Respect pending/active lifecycle and credential restrictions |
| Change a role | Re-evaluate management authority according to the approved session contract |

An administrator role does not by itself allow that person's node to contact every peer. An ACL allow rule does not permit a node owner to change policy or approve routes.

Route advertisements remain ineffective until admin approval under ADR-015. Narrow AllowedIPs do not replace the receiving agent's packet filter.

## Sessions, API tokens and local commands

Cookie sessions exist (ADR-196), and API tokens since P4-01 (ADR-213). A scope is a permission name of the table above. A token never has `token:manage`, `user:manage` or `role:grant`. A token for one network has no scope for objects outside networks and is never treated as an `owner` of the installation.

A token must not become an alternative route around approved permission checks. Its scope is limited by the creator's permissions at issuance and on every request (ADR-026).

The controller-host admin CLI provides the ADR-035 bootstrap and interim
break-glass administration boundary: effective UID 0 on Linux (ADR-075),
one-time bootstrap, and remote management denied until P3 authorization exists.
Every state-changing command writes its audit event in the same transaction and
records the host command as actor. The agent CLI talks to
a restricted local socket and is not the controller's administrative CLI.

## Audit requirements

`GET /api/v1/audit-events` checks `audit:read` for both [JSON pages and NDJSON exports](../API/01-MANAGEMENT-API.md#audit-events) (ADR-210). Each page or export batch checks the current session and roles in the transaction that reads the rows. A cursor grants no access.

- An `owner` sees all rows, including global events (`network_id IS NULL`) and the retained history of deleted networks. `scope=global` selects only global events.
- A `network-admin` or `network-auditor` sees the union of networks where they hold either role. SQL filters on the event's stored `network_id` before sorting and paging. An explicit foreign, missing or deleted `networkId` gives the same `404`. `scope=global` gives `403`.
- `member` adds no network to that union. A caller with only member bindings or no roles gets `403` on a valid query. A missing or invalid session gives `401`.

A shared user does not make global account, TOTP or session events visible in a network. A network reader sees the `role.grant` and `role.revoke` events for that network, including a revocation when the account is deleted. The `user.delete` event and owner bindings stay global.

State-changing administrative operations and their audit events share a transaction. A failed audit write must not leave a committed administrative state change without its event.

Audit must support investigation without recording passwords, TOTP secrets, full tokens, session cookies or private keys. Event schema belongs to the [data model](../DATABASE/00-DATA-MODEL.md); retention is Q-10. Redaction requirements also apply to denied requests and diagnostics.

## Tests and completion

| Coverage | Abuse cases |
|---|---|
| Cross-network list, lookup, nested resource and mutation attempts | AB-15 |
| Cookie-authenticated mutations and session authorization | AB-14 |
| Token issuance, leakage and attempted scope escalation | AB-16 |
| Tags, enrollment approval and policy authority | AB-01, AB-11 |
| Unapproved subnet and exit advertisements | AB-18, AB-19 |
| Secret-free errors, audit and metrics | AB-21 |

Tests check every permission-table cell and every route, including cross-network cases, see the [coverage map](../../MEMORY/records/P3-ab-coverage.md).

Phase 3 introduces RBAC and its AB-15 evidence; Phase 4 adds API-token and console parity evidence. No security test may be deferred solely because its feature has a later user interface. Track all open references in the [backlog](../../TASKS/BACKLOG.md).
