# 00 — API Standards

**Status:** Specified — baseline dated 2026-12-02.

This document defines the shared conventions for Zedhub's management REST API. It is the contract for the embedded console and other API clients; resource behavior is specified in [the management API](./01-MANAGEMENT-API.md).

## Scope and transport

The management API uses **/api/v1** on **zedhub-controller**. The controller returns `403` for every request under this path until accounts are configured (ADR-035, ADR-195). Requests and responses use JSON, except that [audit exports](./01-MANAGEMENT-API.md#audit-export) stream `application/x-ndjson` (ADR-210). The controller is the authority for management state and authorization. The console uses the same API and cannot perform privileged work through a separate server-only path.

The REST API is separate from the agent control protocol. Agents use gRPC over TLS 1.3 on port 443 for node authentication and netmap streaming; REST conventions do not redefine that protocol. See [the control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md).

## Authentication and authorization

Local accounts exist; optional OIDC is planned (ADR-138). `owner` and `network-admin` require TOTP (ADR-137, ADR-195). A browser session uses a same-origin cookie. A state-changing request with that cookie needs an `Origin` header equal to the configured public origin and the token from `GET /me` in `X-CSRF-Token`; otherwise the answer is `403` (ADR-196). A script sends a scoped API token in `Authorization: Bearer` instead. It needs no `Origin` or CSRF token. A request with both the cookie and this header gets `400` (ADR-213). Session and token details are specified in [identity and sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md).

The controller authenticates and authorizes every API request, including requests made by the console. Authorization is scoped to the relevant global or network role and resource. The console must not treat hidden controls, client-side checks, or cached permissions as enforcement.

Credentials, session cookies, API tokens, password material, TOTP secrets, and private keys must not appear in logs, errors, metrics, URLs, or audit payloads. The controller stores only a hash of an API token (ADR-213).

## Request and response conventions

- Resource paths are rooted at **/api/v1**; exact resource routes and methods are listed in [the management API](./01-MANAGEMENT-API.md).
- JSON request and response bodies use documented resource fields. The contract must not expose private keys.
- Errors use the Problem Details format defined by RFC 9457. A problem response identifies the error type and provides a safe, actionable summary without disclosing secrets or internal stack details.
- JSON field names use `camelCase`. Identifiers are opaque strings; clients must not parse them. Timestamps are RFC 3339 in UTC.
- Successful responses and error responses must be consistent across console and non-console clients. A capability is available through REST whenever it is available in the console.

### Pagination

JSON collections use cursor pagination: `GET ...?limit=50&cursor=<opaque>`. The response is `{"items": [...], "nextCursor": "<opaque>"}`, where `nextCursor` is absent on the last page. `limit` defaults to 50 and is capped at 200 (initial values). Each collection states its sort order; the default is creation time, oldest first. Audit events default to newest first by `occurredAt`, then `eventId` (ADR-210). A cursor is bound to the caller and the filter it was issued for; reusing it with another filter returns `400`. A restart of the controller also ends open listings with `400` (ADR-199); start again without a cursor.

### Idempotency

`POST` requests that create a resource or start an action accept (with the exceptions below) an `Idempotency-Key` header (1 to 128 printable ASCII characters). The controller stores the key with the caller, the route, and a hash of the request body for 24 hours (initial value). A repeat with the same key and body changes nothing and returns the current state of the same resource, if the caller may still see it (ADR-199); a repeat with the same key and a different body returns `422`. A response that returned a one-time secret (pre-auth key) is replayed **without** the secret, with a problem detail saying the secret was already delivered. `PUT`, `PATCH`, and `DELETE` are idempotent by definition and do not take the header. The routes under `/auth` and `/me` do not take it either: a login, a code or a recovery-code set is never replayed. `POST /users` and `POST /api-tokens` do not take it, because their bodies hold a password (ADR-199, ADR-213). A route that does not take the header answers `400` when it is sent.

### Concurrency and caching

Resources that administrators edit concurrently (networks, users, policy, relays, role bindings) have a strong `ETag`. A list of relays or role bindings carries it in the field `etag` of each item. Updates and deletions require `If-Match`: a missing header returns `428`, and a stale value returns `412`, after which the client must re-read before retrying. Authenticated responses carry `Cache-Control: no-store`, so no shared or browser cache keeps authorization-sensitive data.

Under ADR-128 (PG-25, `initial value`), rate limits are configurable at `5` requests per minute per source address and account for login (Phase 3, `AB-14`, `AB-25`) and `600` requests per minute for each API token, reads and changes together (`AB-16`, ADR-213), and a deprecated API version stays supported for at least `6 months` (`initial value`) after announcement. `POST /enrollments/lookup` and `POST /enrollments/confirm` share a separate `5` requests per minute per-account limit (`initial value`, ADR-206; no per-code attempt counter and no source-IP check yet). A signed-in user has `120` reads and `30` writes per minute over all sessions, and at most `32` requests run at once, of which API tokens use at most `24` (ADR-199, ADR-213, `initial values`). An audit page costs one read and each NDJSON export request costs `20` reads (ADR-210, `initial value`). Over the allowance the answer is `429`, over the shared capacity `503`, both with `Retry-After`. The login limit is implemented with P3-01: per account, and per source address where that address is trusted (ADR-195).

## Client behavior

Clients send credentials only through the documented authentication mechanism and never place them in query parameters. Request bodies contain only fields defined by the relevant resource contract; clients must not rely on undocumented fields or server defaults.

Clients distinguish an API error response from a successful operation and surface the problem summary without exposing internal details. After an ambiguous result for a state-changing request, a client checks the resource state before retrying unless the endpoint contract defines safe idempotent replay.

Clients must not treat a previously fetched role, permission, or resource state as current authorization. The server decides on every request.

## Resource and state-change rules

Each resource contract documents its identifier, fields, allowed state transitions, authorization scope, and validation errors. The controller validates input and performs authorization before applying a state change.

Every state-changing administrator action writes its audit event in the same transaction as the state change. An operation must not report success if the required audit event was not committed. Audit records must identify the actor, action, target, time, and outcome without copying secrets into the event.

List and detail responses return only fields the caller is authorized to see. Cross-network resource references are checked against the caller's network scope on every request. The controller must fail closed when authorization cannot be established.

## API inventory

The management API covers these resource groups:

| Resource group | Scope |
|---|---|
| Networks | Create and administer network tenancy and settings |
| Nodes | Enrollment state, membership, node facts, and lifecycle administration |
| Pre-auth keys | Issue and revoke enrollment credentials with configured use and expiry |
| Policy | Read, validate, test, and publish network ACL policy |
| Routes | Review and administer subnet-route and exit-node advertisements |
| Users and roles | Manage accounts, network roles, and assignments |
| API tokens | Create, inspect metadata for, scope, and revoke API credentials |
| Audit | Query or export authorized audit history |
| Relays | Read and administer relay configuration and availability metadata |
| Health | Expose operational health needed by an operator or deployment check |

The route-by-route method, field, and permission matrix is maintained in [the management API](./01-MANAGEMENT-API.md) and [admin RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md).

## Compatibility

Changes to the REST contract must preserve the **/api/v1** compatibility boundary. Additive changes must not silently change the meaning of existing fields or operations. Breaking changes require a versioned API path and a migration plan. Under ADR-128 (PG-25), a deprecated API version stays supported for at least `6 months` (`initial value`) after announcement; detailed compatibility rules are finalized before 1.0.

The REST API is not wire-compatible with other VPN products. It does not change the separately versioned control protocol contract.

## References

- [Management API](./01-MANAGEMENT-API.md)
- [Identity and sessions](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md)
- [Admin RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md)
- [Network ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md)
- [Security controls baseline](../SECURITY/05-SECURITY-CONTROLS-BASELINE.md)
- [API functional requirements](../PLAN/02-REQUIREMENTS.md)
