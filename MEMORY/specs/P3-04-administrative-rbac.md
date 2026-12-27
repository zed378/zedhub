# P3-04 — Administrative RBAC at every API boundary

**Status:** Implemented in round 83 for the routes marked **Now** in section 17 (ADR-198, ADR-199). Where this text and ADR-199 differ, ADR-199 is valid: content-based tags instead of an edit generation, replay records without stored responses, no `Idempotency-Key` on `POST /users`, the problem names of round 82, `404` for a malformed ID in a path, and fewer list filters. The test names in section 21 are the plan; the [coverage map](../records/P3-ab-coverage.md) lists the tests that exist.

An administrator of network A can disable a node in A. Putting a node from B under A's URL must neither disable it nor reveal that it exists. This specification defines how the controller makes that decision, what the caller can see and what must commit together.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Card | [P3-04](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-04--administrative-rbac-at-every-api-boundary), Phase 3, policy, identity and DNS. Surfaces: controller and database. Depends on P3-01 and P3-02. |
| Baseline | Zedhub 2026-12-02. Draft dated 2026-12-27. [Phase 2 exit](../DECISIONS.md#adr-194--phase-2-exit-accepted-phase-3-starts) accepted by delegation on the Linux NAT lab evidence at `be7d487`. PG-53 carries the remaining work. This is not production acceptance. |
| Authority | [Decisions](../DECISIONS.md): ADR-026 for grants and REST conventions, ADR-035, ADR-070, ADR-071 and ADR-075 for host administration, ADR-061, ADR-062, ADR-069 and ADR-087 for storage, ADR-195 and ADR-196 for identity and sessions, ADR-197 for the policy handoff. ADR-019 remains Proposed. |
| Requirements | [FR-10, FR-27, FR-28, FR-36 to FR-39](../../docs/PLAN/02-REQUIREMENTS.md); [NFR-10 to NFR-13, NFR-18, NFR-27 to NFR-30](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md); [C-17, C-23, C-27, C-30](../../docs/PLAN/04-CONSTRAINTS-AND-ASSUMPTIONS.md). |
| Risk and evidence | [R-05, R-08, R-11, R-17](../../docs/PLAN/07-RISK-REGISTER.md); [AC-14 and AC-18](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), with AC-13 as a prerequisite and AC-19/20 in Phase 4. [AB-15, AB-14, AB-21](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md). |
| Review | Controller and SQLite maintainers check the transaction boundary. Security review checks every permission cell and disclosure case. A self-hosting operator checks owner transfer, recovery and retries. |

[PG-44](../../TASKS/BACKLOG.md) is open even though the [progress row](../../TASKS/PROGRESS.md) lists only the preceding cards. Resolve both parts before fixing the expected test results. Sections 04–21 use the recommendations in section 22 to make the proposed behavior testable. They do not record owner approval.

## 02 — Problem and intended outcome

Today [runServe](../../internal/controller/admin/admin.go) supplies no management handler. [serve.Run](../../internal/controller/serve/serve.go) substitutes [httpapi.NewHandler](../../internal/controller/httpapi/httpapi.go). It denies `/api/v1` with `403` before reading the body. Root can administer the controller directly. That proves neither that a remote administrator has the right role nor that a query excludes other networks.

P3-04 lets a self-hosting operator delegate one network without sharing the controller host. A user may administer A and be a member of B. In B that person sees only their own nodes. If the operator revokes the A binding while a write waits for SQLite, the waiting write must fail if the revocation commits first. A retry cannot recover the old authority from a cursor, a cached response or a prior successful read.

## 03 — Scope, exclusions and dependencies

| Owner | Contract at the P3-04 boundary |
|---|---|
| [P3-01](P3-01-local-accounts-and-totp.md) and [P3-02](P3-02-sessions-and-csrf.md) | Supply accounts, bindings, password and factor checks, root recovery, sessions, CSRF, expiry and revocation. Integrate their user and self-service handlers behind the registry. Their presence alone must not open management. |
| P3-04 | Own the permission registry, real-resource resolution, filtered reads, grant and revoke operations, write-time checks, conditional requests, POST replay and audit integration. Expose the existing network, node, credential and relay operations listed as **now** in section 17, plus protected health. |
| P3-03 | Optional OIDC under Q-05. No provider endpoints by default. Claims alone never confer a role. |
| [P3-05](P3-05-acl-policy-language.md), P3-06, P3-07 | Policy reads, validation, publication and history belong to P3-05. Compilation and receiving-agent enforcement belong to P3-06/07. Authorization can be tested before the policy handlers exist. |
| P3-08 | Interactive enrollment and verified node ownership, pending approval, approval settings, tags, forced expiry and re-authentication. The existing expired state does not implement forced re-authentication. |
| P3-10 | Audit queries, filters and redaction. Writing an audit event is required **now**. |
| [Phase 4](../../TASKS/PHASE-4-CONSOLE-ROUTING-PLATFORMS.md) | P4-01 tokens, P4-02/03 console and API parity, P4-04/05 subnet and exit routes. No bearer authentication in P3-04. |

Keep the [product scope](../../docs/PLAN/01-PRODUCT-SCOPE.md): self-hosted L3, no required identity provider or SaaS, mobile app, L2 bridge, Kubernetes operator or compatibility layer for another VPN. No new admin socket or packet protocol.

## 04 — Actors, ownership and permissions

The [accepted permission table](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md#permission-table-accepted-adr-026) is the complete allow list. Unknown operations deny even for an owner. A role is a binding of one account to one scope. There is no role ordering for ordinary access, implicit network membership, deny grant or cross-network inheritance.

| Actor | Effective access |
|---|---|
| `owner` | Global only. All listed permissions, including creating and deleting networks, managing accounts and relays, granting administrative roles and reading component health. Still subject to scope consistency, last-owner, lifecycle and concurrency checks. |
| `network-admin` | Read and update the bound network. Read and manage its nodes and pre-auth keys. Read its users, roles and audit. Delegate only auditor and member there, subject to section 15. Read the shared relay map. Later, manage its policy, approvals, tags and advertised routes. |
| `network-auditor` | Read the network, nodes, key metadata, bound users, bindings, shared relay map and, when available, policy, validation, history, advertised routes and scoped audit. No administrative mutations. |
| `member` | Read the bound network. List, read, rename, disable or remove **owned** nodes there. No enable, expire, approve, tag, key issuance, policy, route, directory, role, relay or audit access. |
| Signed in without a binding | Own session and supported self-service only. No management grant. For Phase 4, apply the accepted own-token restriction to scoped roles. |
| Linux controller root | Local bootstrap and break-glass through the [host privilege check](../../internal/controller/admin/hostguard_linux.go). Never a remote principal. No root header, forwarded user, environment value or loopback exception. |
| Node, relay, service or unauthenticated client | No human role. A machine signature, tag, pre-auth key, relay token, incomplete login or client-selected user ID grants no REST authority. |

**Before interactive login:** [store.Node](../../internal/controller/store/types.go) has no account owner. Treat every current node as unowned. A member's node collection is empty. Direct reads and own-only actions find no visible node. Never infer ownership from who issued the key, who named the node, a username, an address, a tag or the only member in a network. P3-08 must supply a durable, verified `(networkId, nodeId, ownerUserId)` association. No automatic backfill. A missing association means unowned. A failed ownership query is a service failure, never permission.

## 05 — User flows and state transitions

| Initiator | Prior state | Authorization | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| Host root | Bootstrapped, no owner binding | P3-01 host check, tested again under the writer | `admin user create-owner` | Active first owner, factor enrollment required | Local confirmation. No remote setup credential. |
| Owner | Active account with no binding in A | `role:grant` on A | Grant `network-admin` | Binding in A, target must complete administrator login | `201`, binding and tag. No cookie for the target. |
| Admin of A | User already bound to A | Delegable role in A | Add `network-auditor` | Extra binding, other scopes unchanged | `201`. A matching keyed retry returns the original result. |
| Auditor of A | A visible, node active | Read only | Disable node | Unchanged | `403` for a visible node. |
| Admin of A | Node belongs to B | Parent and child do not match | Disable under A | Unchanged | Same `404` as a missing node, even for an owner using the wrong parent. |
| Admin of A | Active node in A | `node:update`, disable | Disable | Disabled, relay cutoff and revised view committed | `200` with state. Failure of any required write leaves the node active. |
| Admin of A | Disabled node in A | `node:update`, enable and unexpired key | Enable | Active, old relay cutoff retained | `200`; expired key gives `409`. |
| Member of A | Unowned node | No ownership proof | List, then try a direct rename | Unchanged | `200` with empty items, then `404`. |
| Owner | Last active owner | Invariant fails | Disable, delete or unbind self | Unchanged | `409`. Add a successor first. |
| Owner | Successor active and bound | `role:grant`, matching tag | Revoke former owner's binding | Former owner's sessions revoked with binding removal | `204`. Old cookies return `401`. |
| Queued writer | Session lost after admission | Transaction check fails | Writer acquires lock | Only the winning revocation remains | `401`. No action or replay record. |
| Key issuer | Issuance committed, connection lost | Fresh authority and same request key | Retry | Same credential, no second issue | Original metadata and already-delivered problem. Revoke and replace if the secret was lost. |

During transfer, have the successor enroll TOTP and verify a full login before removing the old owner. This is operator guidance. The database invariant counts active owners, not open sessions or successful logins.

## 06 — Functional requirements

| [Requirement](../../docs/PLAN/02-REQUIREMENTS.md) | Obligation | Observable result | Planned test |
|---|---|---|---|
| FR-10, FR-27 | Resolve a live local account, completed factors and persisted bindings | Password alone cannot exercise an administrator role | `TestAB14_RBACFactorAndSession` |
| FR-28 | Require a complete operation descriptor and an allow decision at use | No unclassified handler can serve a request | `TestRBACRegistryClosed` |
| FR-28 | Union grants only within their scope and check every referenced object | A mixed-role account cannot carry authority from A to B | `TestAB15_RBACPermissionCells`, `TestAB15_RBACNestedIDs` |
| FR-28 | Apply visibility before listing, paging and projecting fields | No foreign row, count, next page or binding detail | `TestAB15_RBACFilteredPages` |
| FR-28 | Check grant ceiling, active owners and current authority inside the write | No privilege escalation or last-owner race | `TestAB15_RBACGrantCeiling`, `TestRBACLastOwnerRace` |
| FR-36 | Commit state, audit, revocation and required publication together | A failed event leaves no mutation. P3-10 can filter by actual event scope. | `TestRBACAtomicWriteMatrix` |
| FR-37, FR-38 | Use one versioned API for all clients and enforce cookie protections | Direct HTTP and console calls face the same checks | `TestRBACRouteAvailability`, `TestAB14_RBACUnsafeMethods` |
| FR-39 | Reserve token checks without accepting tokens early | A bearer value grants nothing in P3 | `TestRBACNoEarlyTokenAccess` |

## 07 — Quality targets and measurement

NFR-11 and NFR-18 are invariants. A single leaked item or partial commit fails acceptance. The following are **`initial value`** limits, not measurements. For each, test the boundary, one over it and cancellation. Protocol versions, type widths, response codes, identifiers and schema versions describe formats, not performance estimates.

| Surface | Limit (`initial value` for each quantity) | At the limit or on overflow |
|---|---|---|
| HTTP/2 REST | 64 KiB headers, 1 MiB outer body cap, 10 s request deadline including reads, database wait and response | Reject at transport or terminate the stalled stream. Keep gRPC streams independent. |
| JSON | 4 KiB authentication and account bodies, 16 KiB other P3-04 writes, depth 8, 64 fields per object | Bound the stream before decoding. `413` for bytes, `400` for shape. No body on reads, deletes or bodyless actions. Later policy has its own limit. |
| Request target and paging | 4 KiB request target, 1 KiB encoded cursor, 50 rows by default, 200 maximum, 1 MiB encoded page | Reject malformed or oversized input. Shorten a page only at a complete row and give a continuation. Never stream a partial row. |
| Authority | 256 bindings per user, 16 initial grants per account creation | Read one extra to detect overflow. `409` on a proposed excess. Fail closed on an incomplete principal. Do not truncate rights or the owner count. |
| Authenticated management load, proposed under PG-25 | Per user across sessions: 120 reads and 30 writes per minute, 8,192 live user buckets, 32 simultaneous management requests per controller | Charge every attempt, including retries. `429` with `Retry-After` for a spent allowance. `503` on capacity exhaustion. Expire idle buckets after the window. Do not evict a live limit to admit a new caller. |
| Replay and audit | 24 h replay retention, 1,024 live replies per caller, 16,384 total, 16 KiB per stored reply, 1 KiB audit metadata, maintenance batches of at most 1,000 rows | Prune expired entries in bounded batches. Do not evict a live result. Refuse before commit if the required record cannot fit. |

The [transport](../../internal/controller/transport/server.go) uses [MaxControlMessageBytes](../../internal/controlproto/limits.go) as the outer cap. Apply stricter per-route limits inside it. Keep P3-02 stream deadlines and ADR-195 login throttles separate. Login allows 5 attempts per minute per account and per trusted source only (`initial value` each). There is no installation-wide login allowance. Never treat an unverified forwarded address as a source.

Follow the [performance method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md). Exercise local HTTP/2 against an isolated SQLite controller with the Q-02 load of 5 networks and 50 nodes per network (`initial value` each). Mix allowed, denied, paginated and competing writes with active streams. Record CPU, RAM, disk, OS, Go version, topology, concurrency, dataset, sample count, latency distribution, writer wait, rows scanned, allocations, rejection counts and stream failures. Separate direct-origin and tunnel results. Include failed requests. PG-05 supplies capacity evidence. No REST latency claim follows from relay or roaming measurements.

## 08 — Architecture and trust boundaries

```text
browser or HTTP client -> trusted TLS endpoint -> HTTP/2 dispatch
   /api/v1 -> closed route registry -> session, Origin and CSRF checks
           -> bounded input -> scoped read or authorized write
           -> repository transaction -> projected result after success
host root --------------------------> repository transaction
                                       | state + audit + replay
                                       | revision + outbox when required
                                       v
                                  committed changes -> existing publisher
```

The [controller](../../docs/ARCHITECTURE/02-CONTROLLER.md) remains the trusted membership authority under the [system design](../../docs/ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md) and [trust boundaries](../../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md). Browser and controller process management plaintext. Under ADR-034 the tunnel edge can read or change it too. ADR-147 defers origin client-certificate verification to Phase 5 (SG-17). A proxy header is never identity. Protect the database and sidecars as identity and membership data.

Only repository code runs parameterized SQL. The handler supplies a typed operation, authenticated session reference and validated selectors. It cannot pass an `isOwner` flag, an audit actor or a free-form predicate. Bind a read's decision and data to one snapshot. Bind a write's decision and effects to one serialized transaction. The controller and relays never receive plaintext user packets or node private keys.

## 09 — Control protocol contract

No new RPC, protobuf field, key challenge, retry or size limit. Keep [control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) TLS 1.3, machine-key proof bound to the server attempt, rejection of invalid proof, bounded reads and cancellation. A cookie cannot open a control stream. A stream cannot authorize REST. Preserve major-version behavior and `buf breaking` checks.

An administrative binding alone is not a [netmap](../../docs/PROTOCOL/01-NETMAP.md) grant. Under the current echo-grant model, a binding change, a network settings edit, a rename or pre-auth issuance/revocation needs no policy revision. Preserve node transition and relay publication as specified in sections 13 and 16. Publish only committed outbox rows. Do not confuse `policy_revision`, outbox `commit_pos`, `history_epoch` and per-view sequence. Preserve snapshot cutover, ordered deltas and resync on a gap. P3-05 must also cover identity changes that affect compiled views.

## 10 — Data plane and WireGuard

[WireGuard](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md) peers still use public keys. `AllowedIPs` are exactly assigned peer addresses plus approved routes. The receiving agent enforces its filter on every packet. Neither a role nor a readable node record installs a peer or permits traffic. Keep userspace wireguard-go and available Linux kernel paths under the same rule. This card supplies no backend parity evidence. No plaintext or unauthenticated fallback.

## 11 — Agent and local host integration

[zedhubd](../../docs/ARCHITECTURE/03-AGENT.md) continues to own node keys, interface, routes, resolver integration, cancellation and host cleanup. The `zedhub` CLI uses the local socket, restricted to root/Administrators and an explicitly configured operator group. No new local operation or platform permission follows from controller RBAC.

`zedhub-controller admin` remains a separate Linux root path. Keep its direct database access, schema checks and fixed command attribution. Enforce shared storage invariants there too. [Host grants](../../internal/controller/admin/admin_grants.go) change `echo_grants`, not account roles. No REST route runs a host command, accepts a caller-supplied endpoint override or exports recovery material.

## 12 — NAT traversal, roaming and path selection

No REST input becomes a candidate. [Traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md) and [disco](../../docs/PROTOCOL/02-DISCO-MESSAGES.md) retain local, reflexive and relay candidates, controller exchange, bounded concurrent authenticated encrypted probes and confirmed direct upgrades. A network change still invalidates stale paths under [P2-09](P2-09-roaming-and-recovery.md). Router mapping attempts through UPnP-IGD, NAT-PMP or PCP gain no admin authority. No birthday-paradox spraying or path exception for an administrator.

## 13 — Relay behavior and resource limits

[P2-04](P2-04-relay-tokens-and-map.md) and the [relay protocol](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md) keep ciphertext forwarding by destination node key, controller-signed authorization and latency-based home selection. TCP/TLS carries relay traffic. UDP STUN is distinct from UDP forwarding, deferred by ADR-168. Map reads neither mint tokens nor expose signing keys, revocation lists, peer associations or per-network usage.

[Relay rows](../../internal/controller/store/relays.go) are installation-wide. An admin or auditor must have a live binding in a live network. Return the shared enabled map once, independent of how many networks qualify. The owner may also inspect disabled entries. Omit removed entries. Only the owner may change the inventory. Never emulate network ownership by accepting `networkId` on a relay request.

Reuse [relay transaction behavior](../../internal/controller/store/sqlite/repo_relays.go). Add creates an enabled relay. Disable and re-enable are explicit state changes. Removal is terminal. Cap enabled relays at 16 and fan-out at 4,096 networks (`initial value` each). A change advances the map revision and each network revision, inserts `relay_map.updated` for each network and writes a global audit event in the same transaction. Refuse the whole edit if capacity, any revision, event or audit fails. Keep signing-key and manual cutoff commands host-only.

## 14 — Keys, enrollment and lifecycle

Follow [key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md) and [enrollment](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md). Nodes generate and retain separate Ed25519 machine, Curve25519 WireGuard node and Curve25519 disco private keys. Only public material crosses to the controller. Default node-key lifetime is 180 days (`initial value`). A settings change does not silently rotate existing keys.

* Issue only for the verified parent network. Use the existing [issuance flow](../../internal/controller/admin/admin_p105.go), ADR-032 and ADR-061: opaque random credential, at least 256 bits (`initial value`), single-use unless explicitly reusable, mandatory expiry of 1 second to 24 hours (`initial value` bounds). Persist only verifier material and metadata. Return the secret once after commit. A member must wait for interactive enrollment.
* [Revocation](../../internal/controller/store/sqlite/repo_credentials.go) blocks future use. It does not remove enrolled nodes. Explicitly disable or remove a node to end its access. REST replay is separate from identity-bound enrollment retry.
* [Node transitions](../../internal/controller/store/sqlite/repo_enrollment.go): disable active, enable disabled only while the key is valid, remove active, disabled or expired. Removed is terminal. Rename a nonremoved node subject to uniqueness and permission. Preserve history and address reservations. Commit the relay cutoff for disable or removal alongside revision, audit and outbox. Never clear a prior cutoff on enable.
* P3-08 owns `pending` to `active`, interactive ownership, approval, forced expiry, renewal, rotation and tag authority. Refuse requested state, key, tag, approval or ownership fields before those handlers exist. A state enum is not proof that the transition is supported. SG-01 governs offline expiry.

## 15 — Identity, admin authorization and network ACL

### 15.1 Decision inputs and order

Use [identity and sessions](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), ADR-195 and ADR-196. The following are logical shapes. They do not add a second principal type to the database.

| Input | Trusted source and check |
|---|---|
| Operation | Registry method, canonical template, exact action, required permissions, field mask, scope resolver and response projection. Derive fields from strict decoding, never a client permission string. |
| Authentication | Session reference derived from `__Host-zedhub_session`, server time, session user, auth level, expiry and revocation. The cookie is Secure, HttpOnly, SameSite=Strict. Only its SHA-256 digest is stored. |
| Principal | [AccountRepository](../../internal/controller/store/accounts.go) `AuthenticateSession` returns `Session` and fresh `Principal{User, Roles, TOTPEnabled, RemainingRecoveryCodes}`. Require matching IDs and active state. `TOTPRequired()` inspects every role. Owner and network-admin require completed second-factor authentication even on another network. Enrollment state alone is not proof. |
| Resource | Kind, persisted ID, actual parent network or explicit global scope, lifecycle, verified owner if any, target user and existing binding where applicable. Include every indirect reference and expected edit tag. |
| Result | Deny with a safe failure class, or allow the exact action and a bounded row predicate and field projection. A decision expires with this operation and its transaction. |

1. Match method and canonical path. Apply the disabled boundary or the route's declared authentication mode. On protected routes reject a missing, duplicate, revoked, expired or incomplete credential with `401`. A pending challenge can complete only its own step. Never fall back to another credential type. P3-02 checks Origin and rate limits on login and the factor step before a session exists.
2. For cookie-authenticated POST, PUT, PATCH and DELETE require exactly the configured `--public-origin` and a valid `X-CSRF-Token` before processing protected content. P3-02 derives the proof by HMAC-SHA-256 under the raw cookie with a fixed label and compares it in constant time. Missing or null Origin fails. Include logout and policy validation. Validation being a read for policy authority does not exempt the POST from CSRF.
3. Bound and parse selectors. A global operation with no possible grant can be refused without looking up any supplied target. For a nested path load the parent and child by their pair. A missing or mismatched pair is never repaired by a global search. Resolve every body reference separately. Resolve global objects as global, never by substituting a convenient network.
4. For each requested operation intersect each binding with the actual scope and any ownership or action restriction. Union only those results. Require every operation in a combined request. A renamed and retagged node requires both permissions when tags ship. A member's `node:update` cannot enable or expire. An auditor plus member may read all nodes there but may disable only their own. An admin in A plus auditor in B can read B but cannot update it.
5. Enforce visibility before existence-dependent errors, tags, replay lookup results, conflicts or output. Recheck on every page and retry. No session role snapshot, token claim, process cache, client role list or cached `GET /me` is authority. Recheck inside the writer as in section 16. Fail closed on missing dependencies, unknown roles, mismatched users, corrupt scope, excess bindings or repository error.

### 15.2 Visibility and collections

**PG-44(a), proposed:** `403` for a forbidden operation independent of object existence, or a forbidden action on an object already visible to this caller. `404` for an unknown, hidden or wrong-parent object. For example, a member asking for the user directory gets `403` before any user lookup. An auditor requesting a visible node mutation gets `403`. A user outside that network gets the same `404` for an existing or invented node there. Apply one rule for all IDs of a given visibility class. A malformed ID is a syntax error independent of storage. Do not disclose counts, alternate locations, validators, allowed actions, diagnostic strings or differing problem bodies for hidden objects. Use the same scoped query shape. Do not claim constant database latency.

| Collection or detail | Predicate before order, limit and projection |
|---|---|
| Networks | Owner: all. Otherwise distinct networks with a matching live binding. No binding grants no collection permission. Do not expose aggregate peer counts to members. |
| Nodes and keys | Require a visible parent and the resource permission. Restrict `network_id` in SQL. Include the ownership predicate for member-only reads. Filter nodes by `state`. Reject `tag` and `user` filters until P3-08 can resolve them in scope. A credential list is metadata only. |
| Users | Owner: all nondeleted accounts. Otherwise use `EXISTS` for a target binding in a network where the reader is admin or auditor. Deduplicate users. A shared binding in A never exposes the same user's B or global roles. A global owner binding alone does not put a user in A's directory. |
| Bindings | Owner: global and scoped. Otherwise only rows for networks where the reader is admin or auditor. Optional `networkId`, `userId` and `role` narrow the result. No implicit grant to enumerate one's own other roles here. Use `/me` for self. |
| Relays | Section 13. Do not join map entries to other networks' activity. |
| Later collections | Scope policy history and routes to the verified parent. P3-10 intersects event `network_id` with readable audit scopes before actor, action and time filters. Only owners see global events or events of a deleted network. P4-01 scopes token rows by their creator unless the caller is owner. |

For users allow `networkId` as a narrowing filter. For a named parent outside scope use `404`. For an ordinary filter that matches no visible rows return `200` and empty `items` without probing the hidden value. Never page an unfiltered table and discard forbidden rows in Go. Never expose an unfiltered total, next key, user factor status or timestamp of an unrelated binding through joins.

### 15.3 Grant ceiling and last owner

* A grant is `(userId, role, networkId?)`. `owner` requires absent or null scope. Every other role requires a nonzero ID of an existing network. Reject unknown roles, zero IDs, duplicate grants, disabled or deleted recipients and mismatched scope. `RoleGrant.Validate()` alone treats a non-nil zero network as absent. Enforce the stricter shape before calling it and on persisted reads.
* **PG-44(b), proposed:** use the explicit delegation ceiling. Owner may grant or revoke any listed role at its valid scope. An admin of A may grant or revoke `member` and `network-auditor` in A only. No scoped grantor may grant or revoke `network-admin` or `owner`, even for self. Auditor and member cannot delegate. Never combine the role held in B with the grant authority held in A. Use the stored binding, including its actual role and network, for revoke. Do not accept a replacement role or network on DELETE.
* **First binding, proposed:** the owner introduces an account to a network. Delegated grants require that the recipient already be bound in that same network. An arbitrary global user ID, including one visible through a different network, is insufficient. Treat an invisible recipient like a missing one. Revoking the last scoped binding is allowed under the ceiling. Check visibility before removal. Apply identical checks to every grant in account creation. Never partially create an account or accept a grant through an unguarded PATCH.
* Before removing an owner binding, disabling an owner or deleting an account, count distinct active accounts with global owner bindings **after the proposed change**, inside the same serialized write. Reject a transition to none with [store.ErrLastOwner](../../internal/controller/store/errors.go), `409`. A disabled owner, a stale session or a network-admin does not count. Recheck even on self-removal and host writes. No overwrite or delete-and-recreate shortcut. `FirstOwnerOnly` requires **no owner binding at all**. It is not a recovery path when an owner is disabled.
* Lost role, disable, deletion, password change and TOTP change end all affected sessions atomically (ADR-196). Proposed for role gains too: end the recipient's sessions and require fresh login. Never upgrade an existing password-only cookie or send the recipient's cookie to the grantor. Recheck current requirements when completing a pending login. A login serialized before revocation loses its session; one serialized after it sees only current grants.

### 15.4 Separate packet authority

[Network ACL policy](../../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md) owns source identity, destination, protocol and port checks, assertions, minimal peer views and receiving-agent default deny. A role binding does not write an echo grant. When P3-05 uses an active user's explicit network binding for selector eligibility, account or binding changes can change the compiler inputs. Recheck affected networks and update changed views transactionally before enabling that integration. Under ADR-197 a vanished selector matches nothing. Warn in status and audit on a now-failing assertion. Do not delay removal, rebind a reused name or suspend unrelated rules.

## 16 — Data model, transactions and migration

### 16.1 What exists and what is proposed

Use the [data model](../../docs/DATABASE/00-DATA-MODEL.md), Q-04 and accepted ADR-004 and ADR-024. SQLite is the single-controller backend. No PostgreSQL or HA work for this card. [Migration registration](../../internal/controller/store/sqlite/migrations.go) currently ends at [migration 8](../../internal/controller/store/sqlite/migrations/00008_relays.sql). The account interface is separate from [Repository](../../internal/controller/store/repository.go). Neither a Go interface nor a draft schema supplies a transaction that authorizes a REST caller.

| Data | Contract and access path |
|---|---|
| Existing network and node data | [Initial schema](../../internal/controller/store/sqlite/migrations/00001_p1_schema.sql): `networks`, `nodes`, `node_public_keys`, `address_allocations`, `preauth_credentials`, `enrollment_retry_bindings`, `echo_grants`, `netmap_outbox`. Use `(network_id, object ID)` consistently, including key and address joins. Preserve `node_address_reservations` and `installation`. |
| Existing relay and audit data | `relays`, `relay_map_state`, `relay_revocations`; preserve the feed and map distinctions. [Migration 3](../../internal/controller/store/sqlite/migrations/00003_audit_events_retain_deleted_network.sql) leaves `audit_events.network_id` nullable without a network FK. Historical events survive deletion (ADR-087). |
| P3-01 prerequisite | Proposed `users` and `role_bindings`. Reuse `binding_id` primary key, `user_id` FK, constrained `role`, nullable network FK with delete restriction, `created_at`, `created_by`. IDs are nonzero 16-byte BLOBs. Require NULL network exactly for owner. Keep partial uniqueness on `(user_id,role)` for global rows and `(user_id,role,network_id)` for scoped rows. Index `(network_id,role,user_id)` for shared users and owner rows by role/user for the invariant. No parallel grants table. |
| P3-02 prerequisite | Proposed `sessions` with unique digest lookup and user index for revocation. Use live user and binding reads, revocation, idle and absolute expiry. The proposed `privilege_version` is absent from the current principal and session types. Do not rely on it in place of transactional checks. |
| P3-04 proposal | Add keyset indexes on `(created_at,binding_id)` and `(network_id,created_at,binding_id)` for owner and scoped pages, and `(created_at,user_id)` for the user directory where absent. Use query plans to confirm a bounded page and indexed membership tests. Add an edit generation to mutable account, network and relay rows for section 17. Include host writes. Immutable binding IDs are never reused. |

Proposed `management_replays` is a separate STRICT table. Key it by `(actor_user_id, method, canonical_path, key_digest)`. Store the exact route including parent and action, a digest of the opaque request key, body fingerprint and scheme, target kind and ID, nullable actual network ID, original status, safe response bytes, safe response tag if present, secret-delivered flag, creation and expiry times. Enforce the size bounds, valid types, known statuses and increasing expiry. Index expiry plus the primary key for bounded pruning. The leading actor key supports per-user capacity checks. Keep historical IDs without a cascade that frees a still-live replay key. Do not use enrollment retries, sessions or audit as a response cache.

Use the next ordered embedded up-migration **after** the actual prerequisite migrations. Register new tables at that version in `laterApplicationTables`. Backfill edit generations consistently. Do not infer owners, create memberships, seed roles or alter old audit rows. Run under the existing migration lock before binding the listener. Refuse a dirty, too-new or incomplete schema. An old host CLI must refuse the new schema. Test upgrade on a protected copy, restart and interrupted migration. Roll back with a compatible backup and binary under the restore procedure, never by deleting authorization tables.

### 16.2 One decision and one commit

Today [network methods](../../internal/controller/store/sqlite/repo_networks.go), node, key and relay methods start their own transactions. Calling `AuthenticateSession`, checking a role in HTTP and then invoking one of those methods leaves a race. Add typed authorized repository operations. Factor their existing SQL into private transaction helpers shared with host operations. Do not nest a public write method, hand `*sql.Tx` to HTTP or acquire another connection for a check.

1. Do bounded decoding and expensive preparation outside the writer. Authorize before expensive hashing or generation. Keep the prepared facts tied to the request. No network calls or user waits under the lock.
2. For reads, [withReadTx](../../internal/controller/store/sqlite/open.go) must resolve the live session, account, roles, parents, target and complete projected page from the same snapshot. No success bytes until the read succeeds.
3. For writes, use `withWriteTx`, its cancellable `writeGate` and SQLite `BEGIN IMMEDIATE`. The SQLite transaction also serializes a separate host CLI process. After acquiring it, sample server time again. Re-read the same session, account, factor requirement, bindings and every relevant resource. Recompute field permissions, ownership and grant limits. Check time-dependent validity again before applying the operation. Never trust preflight role data. A role lost before this check wins over a stale tag or replay hit.
4. Check an authorized replay, then preconditions for a new operation, lifecycle, references, uniqueness, capacity and last-owner rules. Apply all requested changes. Check affected row counts. Revoke affected sessions, update edit generations and write each required audit event. Soft deletion removes account credentials, bindings and sessions per P3-01. Disabling retains bindings but they grant nothing while disabled. Refuse network deletion with bindings, credential references, node history or reservations. Never cascade a network deletion through live authority.
5. For a node state change include the applicable cutoff, `policy_revision` increment and outbox entry. For relay edits include the entire fan-out. Preserve [revision and outbox guards](../../internal/controller/store/sqlite/helpers.go). Refuse exhaustion, never wrap. Insert the safe replay result, if requested, before commit. Required audit or replay failure aborts everything.
6. Check cancellation and commit. Only then reply, deliver a one-time secret or notify subscribers. Discard speculative output on failure. Do not retry busy writes automatically (ADR-069). A lost acknowledgement is an unknown outcome, not proof of rollback. Section 19 covers reconciliation.

### 16.3 Audit contract

Build [AuditInput](../../internal/controller/store/types.go) server-side. Proposed authenticated actor: `user:<canonical UUID>` of the caller, never the affected user by default. Host actor stays `host command: admin <subcommand>` using fixed command words only. Set `outcome=success`, server UTC Unix seconds, persisted target ID and fixed action and target type. Generate the event ID in the repository. `AuditInput` has no network field. Pass the actual network separately to `insertAuditEvent`, including on delete. Use NULL for global operations.

| Operation | Action and target | Scope and permitted metadata |
|---|---|---|
| Network | `network.create`, `network.update`, `network.delete` → `network` | Network ID, including after deletion. Changed field names only. |
| Node | `node.rename`, `node.disable`, `node.enable`, `node.remove` → `node` | Actual network. Previous and resulting state where applicable. |
| Key | `preauth_key.create`, `preauth_key.revoke` → `preauth_credential` | Actual network. `reusable`, `expiresAt`. No credential fragment. |
| Account | `user.create`, `user.update`, `user.disable`, `user.enable`, `user.password_reset`, `user.delete` → `user` | Global. Changed field names or state only. Record each initial grant and each removed binding separately in its scope. |
| Binding | `role.grant`, `role.revoke` → `role_binding` | Stored network or NULL for owner. `userId`, `role`, scoped `networkId`. Capture the old row before removal. Set `created_by` from the actor. |
| Forced session loss | `session.revoke` → affected `user` for a batch | Global. Fixed reason and count only. Do not put other-network activity in a scoped event. |
| Relay | `relay.add`, `relay.update`, `relay.enable`, `relay.disable`, `relay.remove` → `relay` | Global. Changed field names or enabled state. No feed or signing data. |

Use a closed metadata type per action. Default to `{}`. Reject arbitrary maps even if valid JSON. No request body, free text, username, header, cookie, session digest, password, proof, secret, recovery material, verifier, cursor or idempotency key. Reads, denials, checked no-ops and replay hits produce no successful mutation event. Count denials operationally. ADR-196 puts failed login in operational logs only. P3-02 owns session creation, logout and any bounded last-use bookkeeping. A denied management request must not extend its own authority.

## 17 — REST API, CLI and console

### 17.1 Closed route registry

This is the single inventory for the [management catalog](../../docs/API/01-MANAGEMENT-API.md) and [API standards](../../docs/API/00-API-STANDARDS.md). Paths are relative to `/api/v1` except `/healthz`. **Now** means proposed for the P3-04 cutover, not reachable today. **Identity** means a prerequisite handler gated at cutover. **Addition** means proposed by P3-01 but absent from the catalog. Reserve it until its contract is reconciled. A later card has a descriptor and tests now, no callable handler.

| Route | Method | Permission or explicit guard | Resource | Source of the real network | Availability |
|---|---|---|---|---|---|
| `/auth/login` | POST | Public login limits | Local account | None, P3-01 lookup | Identity |
| `/auth/totp` | POST | Live challenge only | Factor step | None, challenge subject | Identity |
| `/auth/logout` | POST | Authenticated self | Current session | None, session user | Identity |
| `/auth/oidc/start` | GET | Enabled public OIDC start | Login attempt | None | P3-03 optional |
| `/auth/oidc/callback` | GET | Enabled OIDC callback checks | Login attempt | None, verified local mapping | P3-03 optional |
| `/me` | GET | Authenticated self | Current account | Session user's own bindings | Identity |
| `/auth/totp/enroll` | POST | Enrollment challenge or reauthenticated self | Own factor | None, verified subject | Addition |
| `/auth/totp/confirm` | POST | Bound enrollment proof | Own factor | None, verified subject | Addition |
| `/auth/recovery-codes/rotate` | POST | Self, fresh password and TOTP | Own codes | None, session user | Addition |
| `/me/password` | POST | Self, current password and required factor | Own password | None, session user | Addition |
| `/networks` | GET | `network:read` | Visible networks | Each network row intersected with bindings | Now |
| `/networks` | POST | `network:create` | New network | Global permission, server allocates ID | Now |
| `/networks/{net}` | GET | `network:read` | Network | Persisted network ID | Now |
| `/networks/{net}` | PATCH | `network:update` | Settings | Persisted network ID | Now, approval setting P3-08 |
| `/networks/{net}` | DELETE | `network:delete` | Empty network | Persisted network ID | Now |
| `/networks/{net}/nodes` | GET | `node:read` | Visible nodes | Parent joined to each node, plus ownership | Now |
| `/networks/{net}/nodes/{node}` | GET | `node:read` | Node | Node row under persisted parent | Now |
| `/networks/{net}/nodes/{node}` | PATCH | `node:update` for name, `node:tag` for tags | Node fields | Node row and each tag under same parent | Now name only, tags P3-08 |
| `/networks/{net}/nodes/{node}/approve` | POST | `node:approve` | Pending node | Pending row under parent | P3-08 |
| `/networks/{net}/nodes/{node}/disable` | POST | `node:update` (disable) | Active node | Node row under parent, ownership if needed | Now |
| `/networks/{net}/nodes/{node}/enable` | POST | `node:update` (enable) | Disabled node | Node row under parent | Now |
| `/networks/{net}/nodes/{node}/expire` | POST | `node:update` (expire) | Node and key | Node and current key under parent | P3-08 |
| `/networks/{net}/nodes/{node}` | DELETE | `node:delete` | Membership | Node row under parent, ownership if needed | Now |
| `/networks/{net}/preauth-keys` | GET | `preauthkey:read` | Key metadata | Parent and each credential row | Now |
| `/networks/{net}/preauth-keys` | POST | `preauthkey:create` | New credential | Loaded parent, copied into new row | Now, tags P3-08 |
| `/networks/{net}/preauth-keys/{key}` | DELETE | `preauthkey:revoke` | Credential | Credential row under parent | Now |
| `/networks/{net}/policy` | GET | `policy:read` | Document or preview | Loaded network and its policy head | P3-05 |
| `/networks/{net}/policy/validate` | POST | `policy:read` | Candidate and assertions | Loaded network, each referenced identity in it | P3-05 |
| `/networks/{net}/policy` | PUT | `policy:write` | Replacement | Network, head and resolved references | P3-05 |
| `/networks/{net}/policy/revisions` | GET | `policy:read` | History | Network and its revision rows | P3-05 |
| `/networks/{net}/routes` | GET | `route:read` | Advertisements | Parent and advertising nodes | Phase 4 |
| `/networks/{net}/routes/{route}/approve` | POST | `route:approve` | Advertisement | Route and advertising node under parent | Phase 4 |
| `/networks/{net}/routes/{route}/revoke` | POST | `route:approve` | Advertisement | Route and advertising node under parent | Phase 4 |
| `/users` | GET | `user:read` | Directory | Shared persisted bindings, or global owner | Now |
| `/users` | POST | `user:manage` plus `role:grant` per initial grant | Account | Global, verify every proposed network | Now |
| `/users/{user}` | GET | `user:read` | Account | Shared persisted bindings, or global owner | Now |
| `/users/{user}` | PATCH | `user:manage` | Account | Global, target account row | Now |
| `/users/{user}` | DELETE | `user:manage` | Account and bindings | Global, each removed binding's stored scope | Now |
| `/role-bindings` | GET | `role:read` | Grants | Each binding's network, NULL only for owner | Now |
| `/role-bindings` | POST | `role:grant` plus ceiling | New binding | Load requested network and recipient membership, or verified global owner grant | Now |
| `/role-bindings/{binding}` | DELETE | `role:grant` plus ceiling | Existing binding | Stored binding's role, network and user | Now |
| `/api-tokens` | GET | `token:manage` (own or owner) | Token metadata | Stored creator and authorized scopes | P4-01 |
| `/api-tokens` | POST | `token:manage` plus scope subset | New token | Current creator grants and resolved networks | P4-01 |
| `/api-tokens/{token}` | DELETE | `token:manage` (own or owner) | Token | Token row, creator and scopes | P4-01 |
| `/audit-events` | GET | `audit:read` | Events | Each event's stored scope, never its metadata | P3-10 |
| `/relays` | GET | `relay:read` | Shared map | Global inventory, qualifying bindings per section 13 | Now |
| `/relays` | POST | `relay:manage` | New relay | Global only | Now |
| `/relays/{relay}` | PATCH | `relay:manage` | Relay | Global relay row | Now |
| `/relays/{relay}` | DELETE | `relay:manage` | Relay | Global relay row | Now |
| `/health` | GET | `system:read` | Component health | Global only | Now |
| `/healthz` (outside API) | GET | Explicit public liveness | Listener | None | Transport |

Construct the management dispatcher only from a closed set of typed operation IDs. Keep the mux private. A handler can attach only to a known enabled ID with a nonempty guard, resolver, action, body policy, projection and mutation policy. The zero value is invalid. Public, challenge and self modes are explicit, limited to the named identity operations. Every administrative mode requires a known permission. There is no raw path registration, implicit GET-to-HEAD alias, catch-all allow, method override or handler-local opt-out.

At construction reject duplicate or ambiguous patterns, missing enabled handlers, unclassified fields, unknown permissions, nil checks and a handler on a disabled descriptor. Do not publish a partial mux. An intentionally unconfigured deployment retains the existing whole-prefix `403` before body access. An enabled but invalid configuration fails startup. In enabled mode an unknown or reserved operation returns generic `404` without dispatch. Wrong method on an enabled path gives `405` and `Allow` listing enabled methods only. Reject ambiguous encodings, duplicate separators and dot segments rather than redirecting. Compare the registry to an independent fixture and the catalog, including every public exception.

### 17.2 Proposed request and response shapes

Use UTF-8 JSON objects, exact `camelCase` keys, UTC RFC 3339 timestamps and opaque IDs. [ParseID](../../internal/controller/store/id.go) requires lowercase hyphenated UUID text (ADR-062). Reject zero, aliases, names, alternate encodings and normalization. Reject unknown, duplicated, case-aliased or trailing fields, extra JSON values, invalid UTF-8, overflow, unsupported nulls and repeated scalar filters. Require `application/json` for a body. Never bind JSON directly into store records. Reject an entire mixed PATCH if any field is unsupported or forbidden.

* **Network:** create `{name, ipv4Prefix, nodeKeyLifetimeS?}`. PATCH a nonempty subset. Return `networkId`, `name`, `ipv4Prefix`, `ipv6UlaPrefix`, `requireApproval`, `nodeKeyLifetimeS`, `createdAt`, `updatedAt`. Generate ULA server-side. Require positive whole seconds representable by the existing duration and expiry checks. No approval input yet. Use the [host name rules](../../internal/controller/admin/admin.go) for network and node rename: ASCII alphanumeric first, then alphanumeric, dot, underscore or hyphen, no UUID lookalike, 64 bytes maximum (`initial value`). Network names are unique installation-wide. A conflict must not identify the competing network.
* **Node:** PATCH `{name}` only. Names are unique per network (ADR-096). Return `nodeId`, `networkId`, `name`, `state`, `ipv4`, `ipv6`, `keyExpiresAt` and public machine, node and optional disco keys on detail. Use standard base64 for public-key bytes. Omit unsupported last-seen and route data, never fabricate them. No raw endpoints, enrollment credentials or other nodes. Disable and enable take no body.
* **Pre-auth key:** POST `{expiresInSeconds, reusable?}`. Default `reusable=false`. Return `credentialId`, `networkId`, `createdAt`, `expiresAt`, `reusable`, `useCount`, nullable `consumedAt` and `revokedAt`. Add `secret` only to first successful issuance. Never return salt, lookup tag, verifier, pepper or creator command text. A repeated revoke of a visible revoked row is a checked no-op.
* **User:** POST `{username, displayName, password, grants?}`. Each grant is `{role, networkId?}`. Apply P3-01 canonical lowercase username syntax, 3–64 bytes, display name at most 128 bytes and password 12–128 UTF-8 bytes (`initial value` each). PATCH `displayName`, `state` (`active` or `disabled`) or `password` reset, one operation per request. Reject `roles`, `resetTotp` and `deleted` as patch inputs. DELETE soft-deletes. Lost-factor reset is root-only under ADR-195. Scoped reads give `userId`, `username`, `displayName`, `state` only. Owner detail may add timestamps, `totpEnrolled` and `remainingRecoveryCodes` count. No hashes, secret bytes, throttles, codes or sessions. `/me` uses the P3-02 self projection and derived `csrfToken`.
* **Binding:** POST `{userId, role, networkId?}`. Return `bindingId`, `userId`, `role`, nullable `networkId`, `createdAt` and the item tag. No edit in place. A duplicate outside an exact replay gives `409`. Replacing authority requires explicit grant and revoke. Do not add an undocumented binding detail endpoint.
* **Relay:** POST `{name, hostname, tlsServerName, tcpPort, udpStunPort, identityPubKey, ipv4Addr?, ipv6Addr?}`. Apply store validation, including nonzero Ed25519 public key, canonical host and address syntax, nonzero TCP port, unsigned 16-bit ports and UDP relay port fixed to zero. Name and host caps are 64 and 253 bytes (`initial value` each). PATCH a nonempty settings subset or `{enabled}` separately. Return the projected settings, `relayId`, `enabled` and item tag. Only owner inventory includes disabled rows and edit metadata. No signing material.
* **Health:** owner-only `{status, database}` with bounded `ok` or `unavailable` values, no configuration dump or topology. Public liveness is separate. Identity operations use their own challenge and self-service schemas. No completion claim for missing fields or later resources.

For P3-04 resources, reads and successful updates/actions return `200`, creates `201`, deletes `204` without a body. Identity handlers retain their own statuses, including `204` on logout. Collections accept `limit` and `cursor` and return `{items: [...], nextCursor?}`. Reject a nonpositive or noninteger limit and cap larger requests at the section 07 maximum. Omit `nextCursor` on the last page. Sort oldest first by `(createdAt, id)` ascending, including relays in this REST inventory. Audit uses `(occurredAt,eventId)` when delivered. Fetch one extra **authorized** row to decide continuation.

Bind an authenticated opaque cursor to caller, route, parent, normalized filters, order, authorized scope and last returned tuple. Use a server-authenticated encoding, not the raw [storage cursor](../../internal/controller/store/sqlite/helpers.go). A changed caller, filter, scope, route or invalid encoding gives `400` after current access checks. Reauthorize each page. No snapshot promise across requests.

### 17.3 Conditional writes

Return strong quoted `ETag` values on editable representations. On lists of relays and bindings include each item's exact quoted validator as JSON `etag` so clients can edit an item without an invented GET route. A list response tag covers that page, never a member. Return a created item's tag on creation. Only an item tag can guard its update. Scope tags to kind, ID, representation and edit generation. For immutable bindings use the unique binding ID and stored tuple. Do not use a second-resolution timestamp, a page cursor or `policy_revision` alone for network settings. Advance a mutable item's generation on every material change, including local edits and password resets. Reject overflow. Do not expose a password-derived tag.

Require one strong `If-Match` on network and relay PATCH/DELETE, binding DELETE, user PATCH/DELETE and later policy PUT. For policy use the network revision per ADR-197. POST creates have no prior item and use uniqueness and replay guards. Node and credential operations still check current state in the transaction. Check authorization before reporting a missing (`428`), malformed, weak, wildcard or multiple (`400`) or stale (`412`) validator. A stale client must re-read. Do not auto-merge. A repeated identical authorized settings edit with a current tag is a no-op. No-op and already-removed handling must not duplicate audit or publication. A removed resource can give `404` on retry.

### 17.4 Idempotency and one-time delivery

Accept an optional single `Idempotency-Key` on management POST creates and actions. Require 1–128 printable ASCII characters (`initial value` bounds). Reject duplicate or invalid headers. PUT, PATCH and DELETE do not accept it. P3-02 login, challenge, logout and self-service credential flows never replay cookies, factors or codes. Reject a replay header there. P3-05 validation is a fresh read under ADR-197, not a stored action. Document these exceptions before cutover.

* Match the authenticated account, method, canonical concrete route and key digest. Compare a fingerprint of the exact bounded request bytes, including the empty body. Distinct parents cannot collide. Do not log the key or persist raw bodies. For password-bearing creation a fast unkeyed body digest would create a cheap password verifier. Use a salted P3-01 Argon2id fingerprint under the same work limits. Verify outside the writer and recheck the exact replay row under lock. If a racing insert appears, leave the writer and verify the winner before retrying the decision within the deadline.
* Reauthenticate and reauthorize the original action, scope, target visibility and returned fields before giving any replay result. Never use a stored grant as proof. If a target vanished or authority narrowed, return the normal safe failure. Do not rerun a completed transition to discover whether it is replayable. A live matching key with different bytes gives `422`. A matching authorized request returns the stored status, safe body and tag, without a second mutation or successful audit. Never replay `Set-Cookie`.
* On secret issuance store only the original metadata and a delivery marker. The proposed replay returns the original `201` metadata with an embedded `problem` of type `urn:zedhub:problem:secret-already-delivered` and detail `The secret was already delivered. Revoke and replace it if lost.` No `secret` field. A disconnected client may never have received the bytes. Do not reconstruct them. Apply the same rule to future token issuance.
* A unique replay row and the change commit together. Failed attempts reserve nothing. An unexpired row survives restart. At expiry the key is new. Without a key or after the window, inspect current state before trying again. Avoid blindly resending password resets or actions after an unknown outcome.

### 17.5 Errors and client behavior

Return `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` on management responses. Use RFC 9457 `application/problem+json` with `type` under `urn:zedhub:problem:`, fixed `title`, numeric `status` and safe `detail`. Example for both hidden and missing targets:

```json
{"type":"urn:zedhub:problem:not-found","title":"Not found","status":404,"detail":"The requested resource was not found."}
```

| Status | Type suffix and client action |
|---|---|
| `400`, `405`, `413`, `415` | `bad-request`, `method-not-allowed`, `payload-too-large`, `unsupported-media-type`. Correct syntax, method, size or type. |
| `401` | `unauthenticated`. Start a fresh login. Do not distinguish revoked, disabled, expired or unknown. |
| `403` | `forbidden`, `csrf-failed` or disabled boundary `remote-management-disabled`. Do not identify hidden objects. |
| `404` | `not-found`. No existence hint or validator. |
| `409` | `conflict` for visible duplicate, dependency, capacity, lifecycle or frozen prefix. `last-owner` tells an authorized owner to add a successor first. |
| `412`, `428` | `precondition-failed`, `precondition-required`. Fetch a fresh representation before editing. |
| `422` | `idempotency-mismatch`. Do not reuse the key for a different request. |
| `429`, `503` | `rate-limited` or `service-unavailable`. Back off. Busy, deadline or authority-store unavailability never implies permission. |
| `500` | `internal-error` for integrity, unexpected storage, audit or commit failure. No raw driver errors, SQL, paths or stack traces. |

The [console](../../docs/FRONTEND/00-CONSOLE.md) must use the same table. Show loading until scope is known, an empty view only for a successful empty page, and distinct sign-in, denied, missing, stale-edit and unavailable states. Clear stale data on scope loss. Confirm the target and effect before destructive requests. On interruption reconcile by key or re-read. Never treat hidden buttons as enforcement. The host CLI keeps its existing exit categories and direct audit contract.

## 18 — Addressing, routing and DNS

Follow [addressing and routing](../../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md). Require an explicit IPv4 prefix `/16` through `/26`. Generate the network's ULA `/48`. Preserve stable assignments. Reject an IPv4 prefix change after any node or reservation history (ADR-078). Host overlap is a warning, never an instruction to change routes. Do not disclose host interfaces in management errors.

No role installs an advertised prefix or default route. Phase 4 requires approval and applicable ACL checks. A router or exit may decrypt traffic as an authorized endpoint. A relay cannot. [DNS](../../docs/ARCHITECTURE/08-DNS.md) visibility follows authorized node data. A directory read neither publishes names nor changes resolver forwarding. P3-09 owns resolver behavior.

## 19 — Failures, recovery and compatibility

| Failure | Required behavior |
|---|---|
| Controller or database lost | No cached management access or queued offline edit. Fail unavailable. Agents retain only the last valid view under [failure modes](../../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md) and SG-01. Reconnect with fresh authentication and a current view. A partition can delay node revocation delivery. |
| Direct path or relay lost | Use an authenticated alternative or fail securely. Management scope never changes with connectivity. Member nodes need no public IP. The controller and at least one relay must be reachable for their services. |
| Request canceled, writer busy or host stopped | Cancel bounded work and roll back before commit. Release the writer. After an ambiguous commit, reopen and allow only the complete old or complete new state. Check the affected resource, matching replay and audit together. Never claim rollback from a broken socket. |
| Session, clock or factor change | Use server time. Reject expired, revoked or insufficiently proved sessions after waiting. Do not extend expiry for clock skew. Preserve independent key and relay-token rules. An in-memory challenge dies on restart. |
| Audit or outbox unavailable | No success before commit. Abort the entire requested operation. Recover storage, verify committed state and then retry safely. A later publisher outage uses committed outbox recovery, not a second admin write. |
| Restore | Follow ADR-161/195: reconcile epoch and revisions, disable active nodes, revoke pre-auth keys, sessions and tokens, clear login limits and retain protected factors and recovery codes. Review restored grants before reopening. Invalidate pre-restore cursors and replay responses. Never serve a stale success as current authority. |
| Mixed versions | Keep `/api/v1` semantics additive. A breaking change needs a versioned path and migration. ADR-128 gives at least 6 months (`initial value`) after deprecation notice. Reject unsupported schemas and methods. No fallback to host or bearer authority. |

## 20 — Threats, abuse cases, controls and detection

Use the [attack catalog](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [controls](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md) and [detection rules](../../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md). Tests below are planned for Phase 3 unless explicitly deferred.

| Case | Asset and scenario | Prevention | Detection | Negative test |
|---|---|---|---|---|
| AB-15 | Another network's node, binding, user or event appears through a list, nested ID or indirect grant | SC-10, SC-12, SC-19. Actual scope at use, filtered queries and atomic audit | DET-07 | `TestAB15_RBACNestedIDs`, `TestAB15_RBACFilteredPages`, `TestAB15_RBACGrantCeiling` |
| AB-15 | A queued write or a cached result survives revocation | SC-10, SC-12. Recheck in the same snapshot as use | DET-07 | `TestAB15_RBACRevokedWhileQueued`, `TestAB15_RBACReplayAfterScopeLoss` |
| AB-14 | Cross-site mutation, incomplete login or stale cookie | SC-10. Exact Origin, CSRF proof, factor and session checks. A valid stolen session remains a credential until it ends. | DET-07 | `TestAB14_RBACUnsafeMethods`, `TestAB14_RBACFactorAndSession` |
| AB-21 | Request data reflected through errors, audit, replay storage, logs, panic or metrics | SC-11, SC-12. Typed allow lists and synthetic sentinels | DET-08 | `TestAB21_RBACNoSecrets`, `TestAB21_RBACReplayAndPanicRedaction` |
| AB-04, AB-05 | Unbounded parsing, pagination, hashing or writer contention | SC-08. Hard caps, contextual deadlines and bounded admission | DET-02 | `TestRBACRequestBounds`, `TestRBACPressureKeepsControlStreamsLive` |
| AB-20 | Local privilege confused with remote role | Host effective UID check under ADR-075. SC-14 separately protects the agent socket. | DET-09 for local denial | `TestRBACHostBoundary` |

AB-16 token abuse remains P4-01. Test denial now. On delivery intersect explicit token scope with the creator's current authority on every request, never just at issue. AB-01/11 approval, tag and policy checks remain with the owning cards. No security test waits for a console simply because the API has no screen yet.

## 21 — Test plan, acceptance and evidence

All new names below are **planned**. Use the [test strategy](../../docs/TESTING/00-TEST-STRATEGY.md). Existing baselines include [TestAB15_AB21_AllManagementGroupsDeniedWithoutReadingBody](../../internal/controller/httpapi/abuse_round43_test.go), [TestAB15_CrossNetworkNodeMutationsPreserveAllState](../../internal/controller/store/sqlite/node_scope_abuse_test.go), [TestSQLite_AuditFaultMatrixAfterReopen](../../internal/controller/store/sqlite/audit_fault_matrix_test.go) and [TestSQLite_RelayCRUD_AuditAndOutboxAtomic](../../internal/controller/store/sqlite/relays_test.go). Retain the disabled-handler coverage. None proves an enabled RBAC matrix.

### 21.1 Fixtures and coverage

Build synthetic networks A and B, a missing network, bound and unbound accounts, an active owner and a disabled owner, administrators, auditors, members, an account without roles, a shared user, an admin-A/member-B user and an auditor-plus-member in A. Include legacy unowned nodes, same names in different networks, missing and wrong-parent IDs, disabled and expired nodes, credentials, global and scoped bindings and audit events. Use a fake clock, deterministic barriers and temporary isolated databases. For future ownership use typed resolver fixtures, never manufacture a live association in P3-04.

| Layer and acceptance | Planned assertions |
|---|---|
| Unit, AC-14 | `TestAB15_RBACPermissionCells` uses independent expected values from every ADR-026 permission × role cell. Cover yes, no, own/not-own, local/foreign, admin and auditor overlap, each node action, no roles, invalid scope and unknown permission. Check future permissions at decision level now. |
| Registration, AC-14 | `TestRBACRegistryClosed` fails construction for missing guard, missing resolver, handler-only route, unknown field, duplicate, shadow, implicit method and nil dependency. `TestRBACRouteAvailability` enumerates every section 17 operation under disabled, enabled and deferred configurations, including transport dispatch. `TestRBACNoEarlyTokenAccess` rejects bearer and mixed credentials. |
| HTTP/2, AC-13/14 | `TestAB14_RBACUnsafeMethods` varies missing, wrong, duplicate and null Origin, bad proof, every unsafe method and a valid control. `TestAB14_RBACFactorAndSession` covers challenge-only, password-only promotion, TOTP, logout, expiry and revocation. `TestRBACHostBoundary` rejects spoofed host identity and checks direct CLI invariants. |
| HTTP and repository, AC-14 | `TestAB15_RBACNestedIDs` substitutes parents, children, body IDs and indirect references, including for an owner. Compare status, body and disclosure headers for missing and hidden objects. `TestAB15_RBACFilteredPages` interleaves hidden rows across page boundaries, shared users, foreign role fields, account factors, cursors, scope changes, relay projection and empty member pages. `TestAB15_RBACMemberOwnership` covers unowned, self, foreign, missing proof and forbidden enable. |
| Concurrency, AC-14/18 | `TestRBACLastOwnerRace` races revoke, disable and delete from independent connections and the host. At least one active owner remains. `TestRBACGrantAndLoginRace` checks both serial orders, factor promotion and every previously live session. `TestRBACConcurrentReplay` checks one issue, one audit and at most one secret-bearing reply. `TestRBACStrongTags` exercises two edits in the same clock second and a concurrent host edit. |
| Storage, AC-18 | `TestRBACMigrationAndRestart` covers clean upgrade, populated upgrade, constraints, bad versions, interrupted migration, expiry pruning and preservation of IDs and audit. `TestRBACAuditProjection` verifies caller, target, actual network, action, outcome, timestamp, metadata allow list and global versus scoped records after reopen. |
| Redaction, AC-14/18 | `TestAB21_RBACNoSecrets` and `TestAB21_RBACReplayAndPanicRedaction` scan success, error, debug and panic paths, logs, traces, metric labels, replay rows, audit, captured responses and test output. Allow only the intended first delivery to the authorized recipient. Never print a sentinel on failure. |
| Parser, load and protocol | `FuzzRBACRouteAndFields`, `FuzzRBACCursor`, `FuzzRBACConditionalHeaders`, `TestRBACRequestBounds` and `TestRBACPressureKeepsControlStreamsLive` cover malformed encodings, duplicate fields, overflow, slow streams, full buckets and cancellation. Preserve existing control dispatch. Record the section 07 measurements. |
| Lab and platforms | `TestRBACCommittedNodeChangeReachesView` checks that only committed state reaches a subscriber. Repeat node disable and failed disable in the Linux lab. Verify relay-map fan-out and unchanged unrelated access. Cross-build checks compilation only. No Windows or macOS runtime acceptance follows. |

### 21.2 Zero partial change

Run `TestRBACAtomicWriteMatrix` for every enabled mutation and all applicable failures below. Snapshot the target and unrelated network, users, credentials, bindings, factors, sessions, edit generations, audit rows, replay records, relay cutoffs and revisions, network revisions, outbox rows and high-water position. Compare from another reader and again after reopening. Check subscriber output, response headers and secret delivery too. Use a fixed clock outside the session touch interval or isolate documented session bookkeeping. Account separately for a winning concurrent transaction. A refused operation makes **zero partial change**.

| Failure or interruption | Planned test or named subtest |
|---|---|
| Bad JSON, repeated field, unsupported mixed patch, oversize, rate limit or canceled body | `TestRBACInputNoChange/Decode`, `/Duplicate`, `/MixedPatch`, `/Size`, `/Rate`, `/ReadCanceled` |
| Bad factor, revoked session, wrong Origin, missing or incorrect CSRF | `TestAB14_RBACFactorAndSession`, `TestAB14_RBACUnsafeMethods` |
| Hidden or wrong parent, ownership failure, forged role or partial initial grants | `TestAB15_RBACNestedIDs`, `TestAB15_RBACMemberOwnership`, `TestAB15_RBACGrantCeiling/InitialGrantBatch` |
| Grant above ceiling, wrong scope, duplicate, first binding by scoped actor or last owner | `TestAB15_RBACGrantCeiling/Role`, `/Scope`, `/Duplicate`, `/FirstBinding`, `TestRBACLastOwnerRace` |
| Role, target, account, session or key validity changes in the queue | `TestAB15_RBACRevokedWhileQueued/Role`, `/Target`, `/Disabled`, `/Logout`, `/Expiry` |
| Missing, malformed or stale validator, frozen prefix, name collision, referenced network or illegal transition | `TestRBACPreconditionNoChange/Required`, `/Syntax`, `/Stale`, `/Frozen`, `/Name`, `/Referenced`, `/Lifecycle` |
| Changed replay body, lost scope, failed fingerprint, replay insert or full store | `TestRBACReplayNoChange/Mismatch`, `TestAB15_RBACReplayAfterScopeLoss`, `TestRBACReplayNoChange/Fingerprint`, `/Insert`, `/Capacity` |
| ID, verifier, password hashing, state write, grant write, credential cleanup or session revocation fails | `TestRBACAtomicWriteMatrix/ID`, `/Verifier`, `/Password`, `/State`, `/Binding`, `/CredentialCleanup`, `/RevokeSessions` |
| Relay cutoff, map revision, late network fan-out, revision exhaustion or outbox failure | `TestRBACAtomicWriteMatrix/Cutoff`, `/Map`, `/LastNetwork`, `/RevisionExhausted`, `/Outbox` |
| First or later audit insert, invalid metadata or pre-commit fault | `TestRBACAtomicWriteMatrix/FirstAudit`, `/LastAudit`, `/Metadata`, `/Commit` |
| Busy, read-only, canceled writer, deadline, process interruption before commit | `TestRBACInterruptedWrite/Busy`, `/ReadOnly`, `/Queued`, `/Deadline`, `/BeforeCommit` |
| Lost commit acknowledgement or failed response write | `TestRBACInterruptedWrite/UnknownCommit`, `/AfterCommit`. Require complete old or new state, never a partial result. After known commit require exactly one change despite retry. |

Reuse the existing `audit_insert`, `revision_bump`, `outbox_insert` and `commit` fault points. Session, replay, cutoff and late-row failures need additional test seams. Do not claim those hooks already exist. Each failing branch needs an authorized successful control. Later cards repeat the same matrix at their real HTTP boundary before activation.

### 21.3 Evidence required for implementation

Write the abuse and rollback tests first. Record local `make check`, `make test`, `make test-abuse`, `make build-all` and `make test-lab` on the same revision, with tool versions, host and lab details, race results, fuzz scope, failed or skipped cases, redacted matrix and durable before/after assertions. Follow [task conventions](../../TASKS/00-TASK-CONVENTIONS.md). Missing suites or lab runs leave validation incomplete. ADR-025 supplies no CI evidence. This draft reports no test run.

## 22 — Delivery, operations, documentation and open decisions

### 22.1 Cutover and operating procedure

Resolve the security decisions below, finish P3-01/02 and test the closed dispatcher before wiring it into `serve`. Ensure the first owner can finish factor enrollment. Keep the existing HTTP/2 listener and certificates. Configure `--public-origin` explicitly. No new port, installer, signing or updater behavior. On an incomplete deployment keep remote management disabled. Use the root recovery path, verify a full owner login, then delegate the minimum scope. After suspected misuse revoke the binding or disable the user, verify session loss, and check the authorized event trail. Revoke affected enrollment keys or nodes separately.

Follow [observability](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md). Monitor bounded denial, CSRF, busy, capacity, audit and rollback categories. Alert on repeated scope failures or any audit integrity failure. Keep IDs out of metric labels. Q-10 retention is 1 year for audit and 30 days for operational logs (`initial value` each). Protect database, WAL, backups and separate factor and verifier files. Include schema, replay invalidation and owner review in restore drills.

At implementation, align the catalog, RBAC text, identity documents, OpenAPI contract, schema, upgrade notes and runbooks. Update the [phase file](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md), progress and [completion record](../README.md) together with evidence. Keep changes to design intent deliberate. This draft does not close a card or a gap.

### 22.2 Contradictions and missing contracts

* **Grant authority:** ADR-026 accepts both the explicit delegation cells and a rule requiring the grantor to hold the exact role. A global owner cannot hold a network role globally. The same ambiguity affects a network-admin without an auditor or member binding. PG-44(b) remains open. PG-44(a) concerns an omission: the standards require nondisclosure but do not select status codes. The progress row omits both blockers.
* **Phase and identity:** P3-01/02 still say Phase 2 has not exited. ADR-194 supersedes those passages. FR-27 and the phase introduction name global administrators. Identity says all administrators. ADR-195 specifies owner and network-admin, no global login limit and root lost-factor reset. The management catalog and P3-01 PATCH example still offer remote TOTP reset. P3-01's active-owner bootstrap wording is weaker than the no-owner requirement. Its failed-login audit names and password-change exception for the current session conflict with ADR-196.
* **Account and session contracts:** P3-01 proposes repository extensions and `ErrConflict` for last owner. Current code separates `AccountRepository` and defines `ErrLastOwner`. P3-02 proposes a privilege version the types do not contain. P3-01 uses `user:<UUID>` as actor. P3-02 uses a bare UUID for session creation. P3-01's detail shape does not distinguish scoped factor visibility. Its extra self-service routes are missing from the catalog. P3-02 excludes authentication POSTs from generic replay. The API standards need that exception in writing.
* **Session ordering:** P3-02 describes updating last use before RBAC and rotating the session on a grant. AB-15 requires no state change on denial. Defer a due touch until authorization succeeds and never revive a revoked session. A grantor's response cannot rotate another person's browser cookie. ADR-196 mandates revocation on loss but leaves that gain case unspecified.
* **Tokens:** the catalog describes own-token access as authenticated. The permission table gives `token:manage` to named roles and denies everything else. Before P4-01 enables tokens, align the wording for a signed-in account without roles. P3-04 accepts no token, regardless of role.
* **Health and reachability:** the catalog promises unauthenticated `GET /healthz` with plain `ok`. The standalone handler also accepts HEAD and writes `ok` with a newline on GET. The transport intercepts GET/HEAD, checks `Repo.Ping` and emits JSON or `503`. Its nil REST fallback also omits fields from the regular problem shape. Keep component detail under owner-only `/health`. Catalog phase labels describe capabilities, not proof that REST is enabled.
* **Policy and storage:** P3-05 proposes suspension on a failed assertion after removal. ADR-197 instead preserves unrelated rules and requires a warning. The template still calls ADR-004 Proposed. The data model calls it accepted and its migration summary stops at 7 while code registers 8. No checked-in OpenAPI file was found to settle field-level differences. Section 17 therefore labels the proposed shapes explicitly.

### 22.3 Decisions (closed by ADR-198)

ADR-198 accepts every recommendation below.

**OD-P3-04-1 — Which denials hide existence?** PG-44(a), before matrix tests. (a) Return `404` for missing, invisible or mismatched objects and `403` for action denials independent of existence or on visible objects. This requires a visibility check separate from permission to mutate. (b) Use `404` for every object-level denial, even when the object is visible. This hides the reason a read-only operator cannot edit it. **Recommend (a)** for useful feedback without cross-network disclosure.

**OD-P3-04-2 — What does holding a role mean for delegation?** PG-44(b), before grant tests. (a) Treat the explicit grant and revoke cells as the ceiling. The prose must clarify delegation separately from possession. (b) Require the exact additional scoped binding as well as the ceiling. Owners must provision redundant roles and some grants cannot be bootstrapped without an exception. **Recommend (a)**. Owners delegate any valid role. Network-admins delegate only auditor and member in their own network.

**OD-P3-04-3 — Who can introduce a user to a network?** Before enabling scoped grants. (a) Require an owner to make the first binding there. This costs an owner action for each new participant. (b) Let admins supply any existing account UUID without a shared binding. This needs a separate nondisclosing invitation or consent flow to prevent account discovery and unsolicited membership. **Recommend (a)** for a self-hosted directory with no invitation contract.

**OD-P3-04-4 — What happens to existing sessions on a pure role gain?** SG-07, before grant and login race tests. ADR-196 settles loss, not gain. (a) Revoke all target sessions in the grant transaction. The user signs in again. (b) Retain sessions already proved to the new factor level and revoke weaker ones. An old session can acquire new power without a fresh login. **Recommend (a)**. It also avoids delivering a replacement cookie through another user's request.

**OD-P3-04-5 — Which account security fields may a scoped directory reader see?** SG-07, before freezing the user schema. (a) Limit enrollment status and remaining recovery-code count to self and global owner. Network staff must ask the owner for account support. (b) Show the P3-01 detail fields to every `user:read` holder. This reveals installation-wide recovery posture through one network. **Recommend (a)**. Omit the fields entirely from scoped responses and validators.

**OD-P3-04-6 — How should authenticated audit actors be encoded across cards?** Before writing the first account, session or RBAC event. (a) Use `user:<UUID>` consistently. P3-02 must change its bare actor example. (b) Use bare UUID text consistently. P3-01 must change and readers must infer the actor kind. **Recommend (a)** so the operator can distinguish human and fixed host-command actors without consulting a possibly deleted account.
