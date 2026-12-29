# P4-03: Console administration and API parity

**Status:** Specified and implemented in round 98 ([record](../records/2026-12-29-P4-03-round98-console-administration.md)). ADR-217 holds the decisions. PG-59 and PG-60 list what is left.

The console gets a page for every management capability of the REST API. The controller stays the only place that decides who may do what.

## 01: Metadata and traceability

| Field | Value |
|---|---|
| Task and phase | [P4-03](../../TASKS/PHASE-4-CONSOLE-ROUTING-PLATFORMS.md#p4-03--console-administration-and-api-parity), Phase 4. Surfaces: `console`, `controller` |
| Entry | P4-01 (ADR-213), P4-02 (ADR-215), P4-04 (ADR-214) and P4-05 (ADR-216) are done. The owner approved the [console design](../../console/DESIGN.md) on 2026-12-29 |
| Decisions | ADR-018, ADR-129, ADR-137, ADR-198, ADR-210, ADR-213 to ADR-217 |
| Requirements | AC-20, FR-28, hard rules 4, 5, 7 and 8 |
| Documents | [Console](../../docs/FRONTEND/00-CONSOLE.md), [management API](../../docs/API/01-MANAGEMENT-API.md), [admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) |

## 02: Problem and intended outcome

After P4-02 a person could sign in and confirm a device, and nothing else. Every other task needed a hand-written API request. After P4-03 an administrator does all daily work in the console, and a program can do the same through the API.

## 03: Scope, exclusions and dependencies

In scope: networks, devices, join requests, pre-auth keys, tags, policy, routes, exits, DNS, users, roles, API tokens, audit events, relays, system state, and the own account.

Not in scope: a graphical policy editor, a comparison of policy versions, live updates, whether a device is online (PG-60), OIDC (P4-09), and metrics (P4-08).

## 04: Actors, ownership and permissions

The roles are those of the [RBAC table](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md). The console holds a copy of that table only to leave out controls that the controller would refuse. A unit test compares the copy with the Go source.

| Role | Sees |
|---|---|
| `owner` | Every page |
| `network-admin` | The own networks with all areas; users, audit events and relays as far as the API shows them; own tokens |
| `network-auditor` | The same pages without controls that change something |
| `member` | The own networks with settings, own devices and DNS; own tokens |

## 05: User flows and state transitions

1. **Change:** the person presses a button. A step opens below it, names the target and says what will happen. A second button sends the request. The result appears at the top of the page after the controller confirmed it.
2. **One-time secret:** the secret shows once. The step closes only after the person ticks that it is saved.
3. **Policy:** the text is checked by the controller, then the publishing step opens, then it is published for the version that the person started from.
4. **Approval:** the step shows the fingerprint of the device again, as on the confirmation page.

The states of devices, keys, routes and requests are those of the API. The console adds none.

## 06: Functional requirements

- Every route of the management API has a page or a step that uses it, except the three single reads in section 17.
- A page never asks an endpoint that the role does not cover.
- Lists load page by page. They show when they are not complete.
- Every text exists in English and Indonesian.

## 07: Quality targets and measurement

WCAG 2.2 AA (`target`). Every page and every step passes axe, has controls of at least 44 px and does not scroll sideways at 360 px. No load time target was set, and none was measured.

## 08: Architecture and trust boundaries

The browser is not trusted. The console is a static app of the controller and has no access of its own. Hidden controls are no protection: the controller checks each request. The content security policy of ADR-215 is unchanged.

## 09: Control protocol contract

No change.

## 10: Data plane and WireGuard

No change. A published policy, an approval or a disabled device takes effect through the netmap as before.

## 11: Agent and local host integration

No change. The usage text of `zedhub up --login` now names the console.

## 12: NAT traversal, roaming and path selection

Not applicable. The console shows no path information, because the API has none.

## 13: Relay behavior and resource limits

Relays can be added, changed, turned off and removed, as in the API. The relay process does not change.

## 14: Keys, enrollment and lifecycle

- A pre-auth key shows once. If the answer was lost, the same request returns the key without its text, and the page says to revoke it.
- Ending the key of a device, disabling it and removing it are separate actions with their own explanation.
- The console never handles a private key.

## 15: Identity, admin authorization and network ACL

- Creating a token, changing the own password, new recovery codes and the second factor ask for the current password and, if it is on, a code.
- The console makes the first password of a user and every reset password with the random generator of the browser, and shows it once.
- The policy page names devices by ID and lists the names next to them. It never changes a text by itself.

## 16: Data model, transactions and migration

No migration. `DeleteNetwork` now also deletes the pre-auth keys and the outbox rows of a network, in the same transaction and only if no device ever joined it (ADR-217). Before, one change to a tag, the DNS settings or the policy, or one key, blocked the deletion for good.

## 17: REST API, CLI and console

No route was added. The matrix below is complete. [`contract.test.ts`](../../console/src/lib/contract.test.ts) reads the routes from the Go source and fails if one is missing here or in the console. Paths are below `/api/v1`, and `{net}` stands for `/networks/{net}`.

| Page | Action | Endpoint |
|---|---|---|
| `/networks` | List, add | `GET`, `POST /networks` |
| `/networks/<id>` | Read, edit, delete | `GET`, `PATCH`, `DELETE {net}` |
| `/networks/<id>/nodes` | List devices and waiting requests | `GET {net}/nodes` |
| | Approve, reject a request | `POST {net}/nodes/{node}/approve`, `/reject` |
| `/networks/<id>/nodes/<id>` | Read, rename, change tags, remove | `GET`, `PATCH`, `DELETE {net}/nodes/{node}` |
| | Disable, enable, end the key | `POST {net}/nodes/{node}/disable`, `/enable`, `/expire` |
| `/networks/<id>/keys` | List, make, revoke | `GET`, `POST {net}/preauth-keys`, `DELETE {net}/preauth-keys/{key}` |
| `/networks/<id>/tags` | List, add, rename, delete | `GET`, `POST {net}/tags`, `GET`, `PATCH`, `DELETE {net}/tags/{tag}` |
| `/networks/<id>/policy` | Read, check, publish, list versions | `GET`, `PUT {net}/policy`, `POST {net}/policy/validate`, `GET {net}/policy/revisions` |
| `/networks/<id>/routes` | List, approve, reject or revoke | `GET {net}/routes`, `{net}/exits`, `POST` to `/approve` and `/revoke` of each |
| `/networks/<id>/dns` | Read, edit | `GET`, `PUT {net}/dns` |
| `/users` | List, add | `GET`, `POST /users` |
| `/users/<id>` | Read, rename, disable, enable, reset the password, delete | `GET`, `PATCH`, `DELETE /users/{user}` |
| | List, give, revoke roles | `GET`, `POST /role-bindings`, `DELETE /role-bindings/{binding}` |
| `/tokens` | List, make, revoke | `GET`, `POST /api-tokens`, `DELETE /api-tokens/{token}` |
| `/audit` | List, filter, download | `GET /audit-events` |
| `/relays` | List, add, edit, turn on and off, remove | `GET`, `POST /relays`, `PATCH`, `DELETE /relays/{relay}` |
| `/system` | State of the controller, base domain | `GET /health`, `GET`, `PUT /dns/settings` |
| `/` | Own account: password, recovery codes, second factor | the `/auth` routes of ADR-195 and ADR-196 |
| `/device`, `/login` | As in P4-02 | the `/enrollments` and `/auth` routes |

Not used: `GET /api-tokens/{token}`, `GET {net}/routes/{route}` and `GET {net}/exits/{exit}`. The lists hold the same objects.

## 18: Addressing, routing and DNS

The approval of an exit says that whoever runs it can read what applications do not encrypt. Rejecting an offer and revoking an approval use the same endpoint and have their own words.

## 19: Failures, recovery and compatibility

| Case | What the page does |
|---|---|
| Somebody changed the object first (`412`) | Says so, loads the current state, sends nothing by itself |
| The answer is lost or is a server error | Says that the result is unknown and loads the state again |
| The person sends a lost creation again | Uses the same idempotency key, so nothing is made twice |
| The person opens another step before the answer comes | Loads the state again; a new secret is shown anyway |
| A load fails | Shows no old data |
| The role ended (`403`) | Checks the session again and leaves out the page |
| The policy text is not published yet | Asks before the page is left |
| The audit download is cut off | Saves no file |

## 20: Threats, abuse cases, controls and detection

| Case | Control in the console | Test |
|---|---|---|
| AB-01 | Fingerprint in the approval step; keys show once | `admin.test.ts` |
| AB-11 | Check before publication; failed policy tests stop it | `admin.test.ts` |
| AB-12, AB-15 | Only own networks and devices; foreign and unknown objects look the same | `admin.test.ts`, `contract.test.ts` |
| AB-13 | Ending a key from the page of the device | `admin.test.ts` |
| AB-14 | CSRF token on each change; disabling a user ends the sessions | `admin.test.ts`, `login.test.ts` |
| AB-16 | Token scopes no wider than the roles; proof before creation | `admin.test.ts` |
| AB-18, AB-19 | Separate approval of routes and exits | `admin.test.ts` |
| AB-21 | No secret in addresses, storage, logs or audit events | `admin.test.ts`, `login.test.ts` |

The controller tests of these cases stay the evidence for enforcement.

## 21: Test plan, acceptance and evidence

- Unit tests: route parity, rights table, token scopes, audit actions, readers of all answers, forms, loading.
- Browser tests in three engines against a real controller: each flow above, by role.
- Accessibility: axe on every page, every step and every step with errors, on a wide light English page and a 360 px dark Indonesian page. One flow with the keyboard alone.
- Go: deletion of a used network.

The [round record](../records/2026-12-29-P4-03-round98-console-administration.md) has the results.

## 22: Delivery, operations, documentation and open decisions

Nothing to configure. The pages come with the console build. All questions of this card are decided in ADR-217. Open: PG-59 (screen reader, released browsers), PG-60 (online state) and PG-61 (outbox pruning).
