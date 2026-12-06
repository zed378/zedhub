# 01 — Admin RBAC

**Status:** Specified — grants accepted by the product owner on 2026-12-02 (ADR-026).

This document specifies the boundary between management authentication and management authorization, catalogs the named roles, and records the permission contract that still needs approval. It applies equally to REST callers, the embedded console and controller administration commands. It does not grant network packet access; that is defined in [Network ACL Policy](02-NETWORK-ACL-POLICY.md).

## Accepted requirements

1. Administrative roles are scoped per network or globally.
2. Every management API request enforces authorization on the controller.
3. Every console capability exists in the REST API.
4. Every state-changing administrative action writes its audit event in the same transaction.
5. Network boundaries apply to resource lookup, mutation and returned collections.
6. Authentication alone grants no administrative operation.
7. Until P3 authorization exists, bootstrap and interim controller administration
   are permitted only to the local host OS root/Administrator. Bootstrap is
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
| `network:read` | read networks | Yes | Yes | Yes | Yes |
| `network:create` | create network | Yes | No | No | No |
| `network:update` | update network settings | Yes | Yes | No | No |
| `network:delete` | delete network | Yes | No | No | No |
| `node:read` | list and read nodes | Yes | Yes | Yes | Own |
| `node:update` | rename, disable, enable, expire | Yes | Yes | No | Own (rename, disable) |
| `node:tag` | change tags | Yes | Yes | No | No |
| `node:approve` | approve pending node | Yes | Yes | No | No |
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
| `audit:read` | query audit events | Yes | Their network | Their network | No |
| `relay:read` | read relay map | Yes | Yes | Yes | No |
| `relay:manage` | change relay map | Yes | No | No | No |
| `system:read` | component health detail | Yes | No | No | No |

Members are kept out of policy, routes, and other people's nodes because those reveal the network's topology, which default deny also hides from their devices.

### Rules that go with the table

- **No escalation through grants.** A network-admin cannot grant network-admin or owner. Nobody can grant a role they do not hold at that scope.
- **No escalation through tokens.** An API token's scope is a subset of its creator's permissions at creation time, and it is re-checked on every request: if the creator loses a role, the token loses it too (SG-15).
- **Last owner.** The last owner binding cannot be removed or disabled. Owner transfer adds the new owner before removing the old one.
- **Bootstrap (ADR-035).** The first owner is created on the controller host
  with `zerohub-controller admin bootstrap`, which works only once while no owner
  exists. Before P3 authorization exists, only the local host OS
  root/Administrator may invoke it. Remote management is denied until an
  independently authorized path exists. The exact command authorization check,
  local-only exposure mechanism, and failure behavior remain PG-01.
- **Interim administration and break-glass (ADR-035).** Until P3
  authorization exists, `zedhub-controller admin` commands on the controller
  host are available only to the local host OS root/Administrator and act as
  owner. Every state-changing command commits its state change and audit event
  in one transaction, recording the host command as actor. Remote management
  requests are denied. The exact local exposure and failure contract remain
  PG-01.
- **Members enroll through interactive login.** They do not create pre-auth keys; administrators do.

These rules closed PG-02. Under ADR-137 (`SG-07`), administrators require TOTP with no bypass, recovery uses one-time codes stored by the administrator, and logout and token revocation take effect at once in Phase 3/4. Visibility of sensitive account fields and detailed P3 session schemas stay specified in Phase 3 (`SG-07`).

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

The exact treatment of unauthorized versus nonexistent resources follows [API Standards](../API/00-API-STANDARDS.md) after PG-02 is settled. Error detail must not undermine cross-network isolation.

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

Cookie sessions and API tokens are supported management authentication modes. API tokens arrive in Phase 4; exact scope syntax, issuance limits, expiry and revocation remain SG-15.

A token must not become an alternative route around approved permission checks. The relationship between token scope, issuing principal and later role changes must be decided in SG-15 before token operations are available.

The controller-host admin CLI provides the ADR-035 bootstrap and interim
break-glass administration boundary: local host OS root/Administrator only,
one-time bootstrap, and remote management denied until P3 authorization exists.
Every state-changing command writes its audit event in the same transaction and
records the host command as actor. Exact command authorization checks,
local-only exposure, and failure behavior remain PG-01. The agent CLI talks to
a restricted local socket and is not the controller's administrative CLI.

## Audit requirements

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

The P3-04 feature specification must turn every permission-table cell into positive and negative tests, including cross-network cases. Verify state and audit atomicity together.

Phase 3 introduces RBAC and its AB-15 evidence; Phase 4 adds API-token and console parity evidence. No security test may be deferred solely because its feature has a later user interface. Track all open references in the [backlog](../../TASKS/BACKLOG.md).
