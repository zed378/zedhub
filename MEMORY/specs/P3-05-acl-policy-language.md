# P3-05 — ACL policy language, validation and assertions

**Status:** Implemented in round 84 with the differences of ADR-201, which wins where this text says something else: no `policy_heads` table and no empty state (sections 05 and 16), no separate check outside the write transaction (16.2), no rate limit of its own (06.3), and only echo rules for both address families until P3-07.

An administrator can check a proposed network policy, see which assertion failed and publish the whole document against a known revision. A failed edit leaves the last accepted policy in force. The first conversion of a network with echo grants must preserve exactly the directed grants the administrator reviewed.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Card | [P3-05 — ACL policy parsing, validation, and assertions](../../TASKS/PHASE-3-POLICY-IDENTITY-DNS.md#p3-05--acl-policy-parsing-validation-and-assertions). Phase 3: controller, protocol, db. Depends on P3-04. |
| Gate | Phase 2 exit is accepted (ADR-194). P3-04 comes first ([Progress](../../TASKS/PROGRESS.md)). |
| Baseline | 2026-12-02. Drafted 2026-12-27 using the [feature template](../../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md). |
| Decisions | [Decision register](../DECISIONS.md): accepted ADR-013, ADR-131 and ADR-197 (policy), ADR-026 (API and RBAC), ADR-029, ADR-043, ADR-055 and ADR-062 (echo), ADR-030, ADR-051 and ADR-154 (publication). ADR-019 remains Proposed. [PG-03, PG-04 and SG-13 through SG-16](../../TASKS/BACKLOG.md) delimit the work. Section 22.2 records the choices closed by ADR-197. |
| Requirements | [FR-10, FR-28 through FR-32, FR-36, FR-37](../../docs/PLAN/02-REQUIREMENTS.md); [NFR-03, NFR-11 through NFR-13, NFR-18](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md); [C-18, C-27, C-28, C-30, C-31](../../docs/PLAN/04-CONSTRAINTS-AND-ASSUMPTIONS.md). |
| Risk and acceptance | [R-05, R-09, R-12, R-16, R-17](../../docs/PLAN/07-RISK-REGISTER.md); [AC-14, AC-15, AC-18 and parser evidence for AC-28](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md); [AB-11, AB-04, AB-15, AB-21](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md). |
| Review | Controller and storage maintainers review transactions. Identity and security reviewers check selector authority and rejection. The lab operator and a self-hosted administrator review conversion, recovery and diagnostics. |

## 02 — Problem and intended outcome

Today the [host grant commands](../../internal/controller/admin/admin_grants.go) create, list and revoke individual directed echo grants. The [repository](../../internal/controller/store/repository.go) has no policy document operation. The [snapshot query](../../internal/controller/store/sqlite/repo_grants_netmap.go) joins grants in both directions. The [hub](../../internal/controller/netmap/hub.go) uses `MayInitiateEcho` for outbound permission and `InboundGrantID` for inbound permission. Seeing a peer is insufficient to initiate a ping.

An administrator who wants web clients to reach a service on TCP port 443 needs to check both that permission and the absence of access to port 22. The administrator must be able to do this without sending packets or publishing a trial policy. A concurrent change must invalidate a stale edit. History must identify who actually published the policy and when.

## 03 — Scope, exclusions and dependencies

P3-05 owns the JSON contract, bounded parser, network-scoped resolution, assertion inputs and results, dry run, history, conditional replacement and echo conversion. Sections 06, 15–17 specify one exact candidate for PG-03. Section 22.2 records the choices closed by ADR-197.

P3-01/02 supply accounts and sessions. P3-04 supplies authorization at use. P3-08 supplies authoritative node ownership, lifecycle and tag assignments. Missing identity data cannot be simulated from a node name or a credential. P3-06 and P3-07 consume the interfaces in sections 09 and 10. Until both can honor a published policy, keep the P1/P2 boundary in ADR-029. A parser alone cannot enable application traffic.

The [product scope](../../docs/PLAN/01-PRODUCT-SCOPE.md) is a self-hosted L3 overlay. No bridging, other VPN syntax, mobile client, external policy service or Kubernetes operator. No route approval, DNS configuration, role administration, console implementation or general packet processing here.

## 04 — Actors, ownership and permissions

Apply [ADR-026 RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) on every request. Take the union of current bindings only within their actual scopes. Resolve the target network on the controller before exposing the policy, a precondition result, a cursor, a selector lookup or an assertion result.

| Actor | Read, validate, history (`policy:read`) | Replace, including conversion (`policy:write`) |
|---|---|---|
| Owner | All networks | All networks, one network per request |
| Network-admin | Bound network | Bound network |
| Network-auditor | Bound network | Denied |
| Member, including the owner of either node | Denied | Denied |
| Agent, relay, unauthenticated caller, pre-auth key holder | No management authority | No management authority |

Require a completed [session](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), administrator TOTP under ADR-137 and the P3-02 cookie/CSRF checks. Check CSRF on both policy POST and PUT. Never accept actor, role, network or assignment authority from the policy. `node:tag` belongs to owner and network-admin in scope. Publishing a rule does not assign a tag. A packet allow gives no management permission.

## 05 — User flows and state transitions

`R` is the current network policy revision. `D` identifies the most recent accepted document. They need not advance together. In this table a change refers only to the caller's transaction.

| Actor and prior state | Authorization | Event | Result and observation |
|---|---|---|---|
| Reader, legacy grants | Read | GET | Return the exact conversion preview and current ETag, or a conversion problem. Grants remain authoritative. |
| Writer, legacy grants | Write | Conditional PUT of that preview | Switch authority once at a higher R. A changed edge or stale revision prevents the switch. |
| Reader, current D | Read | Validate an edit | Report the checked R and assertion results. No write or reservation. |
| Caller, any state | Missing, expired or wrong scope | Any policy request | Deny before disclosing state. No mutation. |
| Writer, current D | Write | Bad syntax, unresolved selector, unsupported feature or failed test | Return the location. D and R stay put. |
| Writers with the same R | Write | Competing replacements | One changed document can commit. The loser receives `412`, fetches again and reviews the difference. |
| Writer, current D | Write | Valid conditional replacement | Commit new D, R, audit and outbox together. Return the new ETag. |
| Writer, interrupted | Recheck on every attempt | Cancel before commit, or lose response after commit | Roll back an unfinished transaction. For uncertain outcome, read current policy and history before retrying. |
| Writer, previous document available | Write | Submit its contents again against current R | Revalidate against today's identities. A changed policy receives a new higher R. Never restore a counter. |

## 06 — Functional requirements

All test names in the requirements and test plan are **planned** unless expressly marked existing. See the [functional catalog](../../docs/PLAN/02-REQUIREMENTS.md).

| Requirement | Obligation | Observable result | Planned test |
|---|---|---|---|
| FR-28, FR-37 | Enforce the route and network matrix | No foreign document or identity oracle | `TestAB15_PolicyRouteScope` |
| FR-29 | Parse one supported document and run its tests before acceptance | Dry run and PUT agree on a fixed snapshot | `TestPolicyValidatePublishParity` |
| FR-30 | Match explicit directed allows only | Unmatched service, family or direction is denied | `TestAB11_PolicyInitiationMatrix` |
| FR-31, FR-32 | Require a complete, enforceable result from the downstream interfaces | No activation of a partial or unsupported result | `TestPolicyUnavailableConsumerNoChange` |
| FR-10, FR-36 | Preserve accepted versions and atomically publish changes | Reopen shows either the old state or all new records | `TestPolicyPublishAtomicAfterReopen` |

### 6.1 Closed grammar for version 1

The request body **is** the document. The network comes from the API resource. The grammar version, REST version, document revision and control protocol version are independent. Version 1 means the JSON number `1`. No omitted version, string version, minor version, automatic upgrade or best-effort downgrade. A future grammar requires its own decoder and explicit migration. Never reinterpret a stored version under new rules.

Every object below has exactly the listed, case-sensitive members. All are required. Member order is immaterial. Arrays preserve input order for diagnostics. No `null`, extensions, aliases, deny rules, priorities, includes, expressions, wildcards or implicit protocol defaults.

| Object | Members and types |
|---|---|
| Document | `version`: `1`; `groups`: array of Group; `allow`: array of Rule; `tests`: array of Assertion. Each array may be empty. |
| Group | `name`: local name; `users`: nonempty array of distinct account UUID strings. Each name occurs once in the document. No nested groups. |
| Rule | `sources`: nonempty array of source strings; `destinations`: nonempty array of destination strings; `protocol`: protocol string; `destinationPorts`: port array as below. No repeated string within a selector array. |
| Port range | `from`, `to`: integer ports, inclusive, `from < to`. A singleton uses the integer form. |
| Assertion | `source`: one source string; `destination`: one destination string; `protocol`: protocol string; `destinationPort`: one integer port or the literal string `"none"` for echo; `expect`: exactly `"allow"` or `"deny"`. |

Minimal deny-all document:

```json
{"version":1,"groups":[],"allow":[],"tests":[]}
```

Complete synthetic example. The network prefixes are `100.64.1.0/24` and `fd12:3456:789a::/48`. Its only nodes are active. A has `100.64.1.1` and `fd12:3456:789a::1:0`. B has `100.64.1.2` and `fd12:3456:789a::1:1` (ADR-079). The example account owns A. Only B carries the example tag.

```json
{
  "version": 1,
  "groups": [
    {"name":"clients","users":["11111111-1111-4111-8111-111111111111"]}
  ],
  "allow": [
    {
      "sources":["user:11111111-1111-4111-8111-111111111111","group:clients"],
      "destinations":["tag:22222222-2222-4222-8222-222222222222"],
      "protocol":"tcp","destinationPorts":[443,{"from":8000,"to":8002}]
    },
    {
      "sources":["ip:100.64.1.1","ip:fd12:3456:789a::1:0"],
      "destinations":["cidr:100.64.1.0/29","cidr:fd12:3456:789a::1:0/120"],
      "protocol":"udp","destinationPorts":[53]
    },
    {
      "sources":["node:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"],
      "destinations":["node:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"],
      "protocol":"echo","destinationPorts":[]
    }
  ],
  "tests": [
    {"source":"group:clients","destination":"tag:22222222-2222-4222-8222-222222222222","protocol":"tcp","destinationPort":443,"expect":"allow"},
    {"source":"ip:100.64.1.1","destination":"ip:100.64.1.2","protocol":"tcp","destinationPort":22,"expect":"deny"},
    {"source":"ip:fd12:3456:789a::1:0","destination":"ip:fd12:3456:789a::1:1","protocol":"udp","destinationPort":53,"expect":"allow"},
    {"source":"ip:100.64.1.2","destination":"ip:100.64.1.1","protocol":"echo","destinationPort":"none","expect":"deny"}
  ]
}
```

### 6.2 Protocol and port forms

| Rule fragment | Corresponding assertion fragment | Meaning |
|---|---|---|
| `"protocol":"tcp","destinationPorts":[443]` | `"protocol":"tcp","destinationPort":443` | TCP to one destination port |
| `"protocol":"udp","destinationPorts":[53,123]` | `"protocol":"udp","destinationPort":123` | UDP to either destination port |
| `"protocol":"tcp","destinationPorts":[443,{"from":8000,"to":8002}]` | `"protocol":"tcp","destinationPort":8002` | Union of the singleton and the closed interval |
| `"protocol":"echo","destinationPorts":[]` | `"protocol":"echo","destinationPort":"none"` | Echo Request initiation in each matching family, no transport port |

TCP and UDP require at least one port item. Ports are decimal JSON integers from `1` through `65535`. No signs, fractions, exponents, strings, service names, port zero or source-port field. Require ascending, non-overlapping items. Adjacent ranges are legal. Keep intervals intact. Reject a reversed range, duplicate port or intersection at the later item. No range or list in a test. Never treat an empty array as all ports.

`echo` is the ADR-043 request class only: IPv4 type 8 code 0, IPv6 type 128 code 0. Only matching live replies qualify: IPv4 type 0 code 0 or IPv6 type 129 code 0, reversed addresses and identities, same network, revision, family, identifier and sequence. No reverse initiation, generic ICMP, error, fragment or IPv6 control permission. Refuse `icmp`, `any`, protocol numbers and every other token. TCP and UDP assertions concern initiation. SG-13 return-state handling must be supported by P3-07 before those permissions can be activated.

### 6.3 Strict input and work limits

Each budget in this table is an **initial value**. The first two limits are accepted in ADR-131. The other budgets are proposed under PG-03 and PG-25. Apply the same limits to validation, publication, conversion and stored-document reads.

| Measure | Inclusive limit (initial value) | Accounting |
|---|---:|---|
| Policy body | 64 KiB (65,536 bytes) | Entire UTF-8 body, including whitespace, groups and tests. Reject compressed input. Check declared length and bound actual reads with one overflow byte. |
| Rules | 1,000 | Count input entries before any merging. The byte cap still wins. |
| Container depth | 5 | Root object at depth 1; `allow` array, rule, ports array, range object reach 5. Reject before descending further, even in an unknown member. |
| Decoded string or member name | 128 UTF-8 bytes | Check while scanning, including escapes. Local group names have the tighter bound below. |
| Groups; users per group; local name | 64; 64; 32 ASCII bytes | Bound each before appending. |
| Selectors per side per rule; port items per rule | 64; 64 | Count before resolution. |
| Assertions | 256 | Independent of rule count. |
| Distinct eligible nodes read per network | 50 | Read at most one extra witness. Refuse overflow, never use a truncated membership set. |
| Expanded work per document | 100,000 units | Sum distinct directed same-family address pairs per rule times its port-item count (echo counts as one), plus one per assertion pair. Check arithmetic before materialization. |
| Validation admission | 2 concurrent candidates per controller; 30 attempts per minute per caller and network | Share between dry run and PUT. Reject excess with `429`. Bound identity reads by the document and network caps. |
| Request budget | 10 s | From admission through body read, resolution, compile check and database work. Propagate cancellation. No unbounded waiting queue. |

Accept `application/json` in UTF-8 only. Tokenize a single JSON object, then require EOF apart from JSON whitespace. Refuse a BOM, invalid UTF-8, unpaired surrogate escapes, comments, trailing commas, trailing values and truncated input. Check numeric tokens before conversion. Never round through floating point. An escaped spelling of a valid string has its decoded meaning.

Keep a set of decoded member names **per object**. Reject a second occurrence even when the values agree, including `"version"` followed by `"\u0076ersion"`. Refuse case variants such as `"Version"`. Check unknown members at every level, including range and test objects. A decoder that discards duplicate keys or matches fields without case sensitivity is insufficient. Check shape and supported version before identity lookup. Do not recover a valid prefix, skip a bad rule or replace an absent field with a zero value.

## 07 — Quality targets and measurement

Use the [performance method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md). Q-02 workload: 5 networks, 50 nodes per network and 20 concurrent relayed sessions (each an `initial value`). ADR-126 targets at that load: at most 5 s from commit to application by all eligible connected recipients and at most 256 MiB controller resident memory (each an `initial value`). These are not measurements of this feature.

Record build, Linux architecture, CPU, RAM, storage, SQLite/WAL size, policy density, churn, concurrency and direct/relay mix. Measure parse, resolution, assertion, writer wait and commit separately. Report allocations, peak memory, latency distribution, cancellations, rejections and failures. Exercise empty, dense, near-limit and over-limit bodies. For fan-out record commit, receipt and verified application using a common harness clock or stated clock uncertainty. Report disconnected recipients separately. Do not infer application from an HTTP response or outbox timestamp.

## 08 — Architecture and trust boundaries

```text
administrator -> authenticated REST request -> scoped permission check
              -> bounded policy parser + one network snapshot
              -> P3-06 candidate check -> assertions
                    | dry run: return results
                    | publish: recheck authority and snapshot, commit in store
              -> committed outbox -> netmap hub -> authenticated recipient
```

The [controller](../../docs/ARCHITECTURE/02-CONTROLLER.md) is trusted for membership and policy. Follow the [system architecture](../../docs/ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md) and [trust boundaries](../../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md). The administrator, controller and protected database can see policy text. In the ADR-034 tunnel topology the trusted TLS edge can also see and alter management traffic. Policy text contains sensitive topology, never credential fields or user packets.

Proposed `internal/controller/policy` owns pure parsing, resolution and assertions. Keep SQL behind `store.Repository` in `internal/controller/store/sqlite`. The HTTP handler supplies trusted actor context. The existing `internal/controller/admin` commands are host operations. Neither handlers nor the hub may install a candidate from request memory. Only a committed read can supply distribution.

## 09 — Control protocol contract

The policy document never enters [ControlService.Connect](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md). No new RPC, machine proof, token or protobuf field in P3-05. Keep authenticated TLS 1.3 streams, stream-bound machine challenges, cancellation and fresh proof on reconnect. Authentication failure ends authority. Retain [netmap](../../docs/PROTOCOL/01-NETMAP.md) limits including 1 MiB per outer message, 256 KiB per delta and 49 peers per view (each an `initial value`, ADR-046). These do not raise the JSON cap.

**P3-06 interface:** supply the immutable validated rules, resolved network-scoped identities and addresses, authoritative membership/key validity and approved-route snapshot, evaluation time and base R. Require either a complete candidate with a directed initiation decision for every assertion tuple and a representability check, or a bounded failure. No partial success. Distribution reads the committed document and inputs at the committed R. P3-06 owns per-node compilation, minimal reciprocal visibility, compatible encoding and SG-14 evidence.

Keep `policy_revision` distinct from `commit_pos`, `history_epoch` and per-view `seq`. The hub takes a consistent snapshot and high-water mark under the subscriber sequencer, then catches up later commits. Consecutive deltas require the installed base. ADR-154 permits combined deltas and no delta for an unchanged view. A gap, conflicting duplicate, regression or different effective authorization at the same revision requires secure resynchronization. A reconnect needs a fresh authenticated snapshot. Preserve major-version compatibility and `buf breaking` checks.

## 10 — Data plane and WireGuard

**P3-07 interface:** consume only P3-06's validated, revision-bound inbound authorization with its peer view. Require enforcement on every received packet, default deny and the ADR-029/055 deny barrier for updates. Invalid or incomplete installation keeps the gate closed. A reply is not a new initiation. No policy JSON interpreter on the agent.

The [data plane](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md) binds each peer public key to exactly its assigned addresses plus admin-approved routes. A CIDR selector never becomes a WireGuard `AllowedIPs` entry. Decrypted traffic is subject to receiving-agent checks on both wireguard-go and Linux kernel paths. No plaintext or unauthenticated fallback. Backend parity needs packet evidence from P3-07.

## 11 — Agent and local host integration

[`zedhubd`](../../docs/ARCHITECTURE/03-AGENT.md) owns interfaces, keys, routes, DNS and cleanup. No agent policy file, privileged operation, new platform hook or `zedhub` command. Local socket access stays with root/Administrators and an explicitly configured operator group. Closing an editor or cancelling validation gives the host no new state to install. Controller-host grant commands follow section 16.

## 12 — NAT traversal, roaming and path selection

[Traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md) and [disco](../../docs/PROTOCOL/02-DISCO-MESSAGES.md) use the authorized peer set. Local, reflexive, mapped and relay endpoints are never selector inputs. Roaming, authenticated probes, router mappings and relay-to-direct changes cannot add permission or satisfy an assertion. Withdrawal must reach the peer visibility interface. No new probing behavior.

## 13 — Relay behavior and resource limits

The [relay protocol](../../docs/PROTOCOL/03-RELAY-PROTOCOL.md) carries ciphertext by destination node key with controller-signed authorization. ADR-168 defers UDP relay forwarding. No change to token lifetime, quotas, home-relay choice or TCP/TLS transport. The [eligibility query](../../internal/controller/store/sqlite/repo_relays.go) currently tests either direction in `echo_grants` in addition to membership and key checks. After conversion it must consult the same committed pair visibility as the hub, retaining its independent eligibility checks. Refuse issuance on missing authority. A transport token never permits packet initiation.

## 14 — Keys, enrollment and lifecycle

[Key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md) separates Ed25519 machine identity, Curve25519 WireGuard node keys and Curve25519 disco keys. Private keys stay on the generating node. No keys, enrollment credentials or session claims are selectors. Key rotation under the same valid node identity does not turn a different node into that identity.

Use the [lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md). Only approved, active nodes with a current valid key and assigned addresses participate. Pending, expired, disabled and removed nodes cannot match. Enforce validity at evaluation time even if a state transition has not run. The default node-key lifetime is 180 days (`initial value`). Approval, re-authentication, identity continuity and authorized tag changes belong to P3-08 and SG-15. Missing bindings confer no access.

## 15 — Identity, admin authorization and network ACL

### 15.1 Selector dictionary

Use the [ACL contract](../../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md). Split a selector at its first colon only. Prefixes are literal lowercase ASCII. No trimming, name lookup, Unicode folding or interpolation. UUIDs use [store.ParseID](../../internal/controller/store/id.go) and a separate nonzero check: lowercase hyphenated RFC 9562 text, 36 characters. ADR-062 fixes this for networks and nodes. The same representation for accounts and tags is proposed. All lookups include the enclosing network, even for a global owner.

| Form and example | Where | Resolution |
|---|---|---|
| `node:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa` | Either side | One immutable node ID. Both eligible assigned addresses. Never a display name, key, hostname or DNS answer. |
| `user:11111111-1111-4111-8111-111111111111` | Source only | Shorthand for a singleton user group. Enabled account with an explicit binding to this network. Select eligible nodes owned by that account here. Global authority alone is insufficient. |
| `group:clients` | Either side | The named group in this document. Union of its users' eligible owned nodes. Name matches `[a-z][a-z0-9-]*` in full, subject to section 06. No implicit role, external group or inherited membership. |
| `tag:22222222-2222-4222-8222-222222222222` | Either side | Stable network tag ID. Only controller-approved assignments. A node claim, pre-auth lookup tag or external identity claim cannot assign it. |
| `ip:100.64.1.1`, `ip:fd12:3456:789a::1:0` | Either side | Exact assigned host address in this network. Select only that address and family. Equivalent to a host CIDR. |
| `cidr:100.64.1.1/32`, `cidr:fd12:3456:789a::1:0/128`, `cidr:100.64.1.0/29`, `cidr:fd12:3456:789a::1:0/120` | Either side | A canonical prefix entirely within the network's matching overlay prefix. Intersect with eligible assigned addresses. Never enumerate the address space. |

Use canonical dotted-decimal IPv4 and compressed lowercase IPv6. Require exact round-trip text and a masked network address for prefixes. Reject host bits, leading zeroes, zone IDs, IPv4-mapped IPv6, unspecified, multicast, default routes and off-network prefixes. Match only the selected family. A match on a node's IPv4 address cannot authorize its IPv6 address. No endpoint IP, exit, LAN or unassigned host match.

User/group ownership and explicit tag assignment are independent predicates in this proposal. A tagged node still matches its verified owner. A node without an owner cannot match any user or group. A removed identity is never rebound by a reused name. Validate all group definitions, including unused definitions. Every referenced account must exist, be enabled and bound here. Reject missing, foreign or ambiguous identities and each selector with no eligible match, including in a deny test. Return the same `unresolvedSelector` for unknown and out-of-scope references. Do not query a second network to tell them apart.

### 15.2 Directed decisions and assertions

1. Resolve the complete candidate against one consistent network snapshot and one evaluation time. For each side union the selectors, deduplicating by node ID, family and address. Form same-family pairs of distinct nodes only. Exclude self from overlapping sets. Reject a rule or test with no such pair. Never treat an empty match as a successful denial.
2. An initiation matches when **one rule** covers source, destination, family, protocol and destination port together. Any matching allow suffices. No match means deny. Rule order, duplicate equivalent rules and test order cannot grant additional access. Never combine the source of one rule with the ports of another.
3. Ask P3-06 to check the complete candidate. Evaluate tests against that result, never the current policy, independent rule fragments or a live network probe. Visit tests in array order. Within a test, order pairs by source ID, destination ID, family (IPv4 first) and address bytes. Every pair must equal `expect`. A mixed result fails both universal expectations. An expected denial creates no deny rule.
4. Run all well-formed tests within budget. Return the ordered per-test result and the first failing location. Contradictory assertions cannot both pass. A compiler error, cancellation, incomplete result or single mismatch rejects the whole candidate. An empty `tests` array reports zero checks. It never skips validation or compilation.

For example, removing port 443 from the first rule fails `/tests/0/expect`. Adding TCP port 22 fails `/tests/1/expect`. A reverse echo permission fails `/tests/3/expect`. Replacing the tag with an unknown ID fails resolution before any test runs.

### 15.3 Later changes

On a material membership, ownership, group, tag, allocation or validity change, re-evaluate the active document under the resulting facts. Dynamic sets can gain members only through authorized changes. Require the same bounds, compile check and assertions before publishing any expansion. Such changes advance R and publish through the owning transaction even if the document is unchanged. A key or membership revocation must never wait for an allow assertion to pass.

If a mandatory removal leaves a referenced user, node or tag missing, that selector matches nothing. The other rules stay in force. Because rules only allow, a selector without a match can only reduce access. Commit the removal as before with its own higher R and outbox event; it never cuts unrelated traffic and never waits for an assertion to pass. Re-run the document's tests after the change. Report failing tests and selectors without a target as a bounded list of warnings in the policy status and in the audit metadata of that change (counts and rule or test indexes only, no names). Nothing matches again by name: the stored policy refers to IDs, so a new object with an old name does not match. The active document stays in place until an administrator replaces it with an authorized PUT. On expiry the validity boundary applies immediately, independently of this reconciliation.

## 16 — Data model, transactions and migration

### 16.1 Persistent state

Use the [data model](../../docs/DATABASE/00-DATA-MODEL.md), SQLite WAL and one controller (accepted ADR-004 and ADR-024). No PostgreSQL work for 1.0. [Migration 1](../../internal/controller/store/sqlite/migrations/00001_p1_schema.sql) defines `networks.policy_revision`, `nodes`, `node_public_keys`, `address_allocations`, `echo_grants`, `audit_events` and `netmap_outbox`. [Migration 3](../../internal/controller/store/sqlite/migrations/00003_audit_events_retain_deleted_network.sql) preserves audit network IDs after deletion. [Migration 8](../../internal/controller/store/sqlite/migrations/00008_relays.sql) is the latest present. Allocate the next free Goose up-migration after preceding P3 work. Do not assume its number.

Proposed new `STRICT` tables. Fields are non-null unless stated. IDs are 16-byte UUID BLOBs. Revisions are nonnegative signed SQLite INTEGERs, exposed without loss as decimal strings over REST. Times are UTC Unix seconds in storage.

| Proposed table | Columns and constraints | Access path |
|---|---|---|
| `policy_revisions` | `document_id` primary key; `network_id` references `networks`; `revision` positive, the R at publication; `schema_version` integer checked against document version; `document_json` TEXT, valid JSON within the byte cap; `created_by` authenticated account ID; `created_at`; `origin` TEXT `publish` or `echoImport`. Unique `(network_id,revision)`. | Immutable accepted contents, groups and assertions. The unique key supports scoped reads. Index `(network_id,created_at,revision)` for history. Author is a historical ID, never a login name or mutable role. |
| `policy_heads` | `network_id` primary key references `networks`; `mode` TEXT `legacy`, `empty` or `active`; nullable `document_revision`. Composite FK `(network_id,document_revision)` to `policy_revisions`. Require a reference exactly for active mode. | One explicit authority per network. A missing row, invalid reference or future revision is an integrity error, never a legacy fallback. |

Store the exact validated UTF-8 bytes. On read check size before allocation, strict syntax, version and scoped head. JSON validity alone cannot check duplicates or assertions. History stores neither failed candidates nor a second editable copy. No private keys, tokens or credentials. Use the document revision for immutable history and the **current** `networks.policy_revision` for concurrency. Enrollment, endpoint and relay-map changes can advance R without creating a document. [Network creation](../../internal/controller/store/sqlite/repo_networks.go) starts at R zero. Create an `empty` head with that network and its audit in the same transaction. It denotes the minimal document in section 06, with no history item.

Only the existing authorized empty-network deletion may remove its head and history, in the same transaction as deletion and audit. Delete head before versions. Retain node-history, reservation and outbox restrictions. A failed deletion restores everything. Historical authors do not grant live authority. Keep prior documents for the network lifetime under the proposed retention choice in section 22.

### 16.2 One conditional publication

Extend [store.Repository](../../internal/controller/store/repository.go) with scoped snapshot, history and conditional publication operations. Pass context, authenticated actor, network, expected revision, candidate and checked snapshot identity. Never expose a sequence of independently committing setters. Use parameterized SQL only in the adapter.

1. Authorize, bound and parse. Use `withReadTx` for the candidate snapshot. Capture the head, R, all relevant identity, address, lifecycle and capability facts and their validity boundaries. For PUT, check `If-Match` against this snapshot before evaluating selectors. Run the bounded compile and assertion checks outside the writer. Dry run stops here.
2. Enter the serialized `BEGIN IMMEDIATE` boundary in [withWriteTx](../../internal/controller/store/sqlite/open.go). Recheck live session, role and network scope, head, expected R and every fact used by validation, including time-dependent expiry. Compare the bounded input snapshot or its authoritative generation, not just document ID. Reject any change. No network calls, user waits or speculative publication inside the writer.
3. For identical bytes on an active head with unchanged inputs, return current state without a new version, audit or event. Check `If-Match` first. Conversion is a real change. Call [incrementPolicyRevision](../../internal/controller/store/sqlite/helpers.go) once. Its conditional update must affect one row. Refuse exhaustion at `store.MaxSignedRevision` (`2^63−1`), never wrap.
4. Insert the immutable version at the resulting R and move the scoped head to it. Require the expected prior head. Construct [store.AuditInput](../../internal/controller/store/types.go) from trusted values. Call `insertAuditEvent` with the network, actor account ID as canonical text, action `policy.publish` or `policy.importEcho`, target type `policy`, target ID the new document ID, outcome `success` and the publication time. Allow only `previousRevision`, `revision`, `schemaVersion`, `ruleCount` and `testCount` in `MetadataJSON`. No document, selectors or free-form error text.
5. Call `insertOutboxEvent` once with the same network, resulting R, nil node scope, proposed `change_kind` `policy.updated` and the same time. `commit_pos` is database-assigned. A mandatory removal keeps the head `active` and commits with its own higher R and `policy.updated` outbox event. In the same transaction, re-run the active document's tests and record a bounded warning summary (counts and rule or test indexes only, no names or selectors) in the triggering mutation's `MetadataJSON`. Never insert a success event outside the transaction.
6. Commit before returning success. Any precommit error rolls back every write. Honor cancellation and `store.ErrBusy` without automatic business retries. An uncertain commit needs a fresh read. The [hub poller](../../internal/controller/netmap/hub.go) reads committed events through `ListOutboxEventsAfter`, not a handler callback. A postcommit delivery failure cannot undo a committed version.

### 16.3 Moving P1 echo grants

Use the [embedded migration checks](../../internal/controller/store/sqlite/migrations.go) and register both new tables in `laterApplicationTables`. ADR-036/080 require daemon-only ordered migration under lock before serving. Verify each earlier schema, integrity and foreign keys. Admin commands refuse older, dirty and newer schemas. Take a protected consistent backup before data rewriting. A failed or uncertain migration blocks serving. No automatic downgrade or automatic clearing of dirty state.

The proposed migration marks existing networks `legacy` and creates no policy revision. This records the existing source of authority. Do not publish from migration SQL. An existing network without grants previews deny-all. New networks start `empty`. Once converted, neither an absent policy nor a failed read can re-enable grants.

1. In one network snapshot, read directed `echo_grants` rows ordered by source then destination ID. Stop at the rule cap plus one overflow witness, or earlier on byte overflow. Check `grant_id`, `network_id`, `source_node_id` and `dest_node_id`. Require both composite node references, distinct endpoints and unique ordered pairs. Keep `created_at` and `created_by` as legacy provenance. Validate against current active nodes, allocations and valid keys. The [grant store](../../internal/controller/store/sqlite/repo_grants_netmap.go) excludes removed nodes on create, but rows can outlive eligibility. [Tombstone pruning](../../internal/controller/store/sqlite/repo_retention.go) can delete those rows later. Do not infer authority from row presence alone.
2. Produce one rule per directed row, preserving both address families. For A → B alone the exact preview is:

```json
{"version":1,"groups":[],"allow":[{"sources":["node:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"],"destinations":["node:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"],"protocol":"echo","destinationPorts":[]}],"tests":[]}
```

3. Neither B → A nor any service is implied. If B → A was granted, generate a separate reversed rule. Never group unrelated pairs into a Cartesian product. Preserve legacy grant IDs for compatibility where the old view needs them. Compare the exact ordered edge set and both families against the old eligible grants independently of the empty user test list. Check reciprocal visibility, `may_initiate_echo` (absent means false), matched replies only and no unrelated peer. Reject any extra, missing or changed permission.
4. Stop on a stale or ineligible endpoint, overflow witness, excessive bytes, invalid row or unsupported consumer. Report `legacyNotConvertible`. Never truncate, widen to a prefix or drop a dormant grant silently. The operator reviews the legacy list and explicitly revokes unwanted rows with the audited legacy command before retrying. A dense network may exceed the document budget even if each old view fits. Corrupt references require integrity recovery.
5. The first conditional PUT on a legacy network must equal the preview generated again from the same facts. Compare parsed values, ignoring object order and whitespace only. Recheck all rows at commit. In section 16.2 switch the head, audit and notify once. Do not call `DeleteEchoGrant` in a loop. Keep old rows inert, subject to existing tombstone pruning. Retain historical `grant.create` and `grant.revoke` audits. Subsequent edits are separate reviewed publications.
6. Check mode **inside** grant write transactions, including direct repository calls. Permit legacy maintenance only while legacy authority exists. Reject `admin grant create`, `revoke` and misleading legacy `list` results after conversion. Old binaries must refuse the newer schema. Make both `ReadNetworkSnapshotForNode` and `ReadNetworkSnapshotForNodeAt`, and `LookupRelayTokenEligibility`, select one authority from their own consistent read. Never union old grants with policy. A crash before commit leaves legacy authority; a crash after commit leaves the policy and its outbox event. Retry cannot import twice.

## 17 — REST API, CLI and console

Follow the [route catalog](../../docs/API/01-MANAGEMENT-API.md) and [API standards](../../docs/API/00-API-STANDARDS.md). Base path `/api/v1/networks/{net}/policy`. Use canonical network ID text, JSON `camelCase`, RFC 3339 UTC timestamps and `Cache-Control: no-store`. These are proposed response fields, not new routes.

| Method and suffix | Input | Successful response |
|---|---|---|
| `GET` | None | `200` with `mode`, `revision`, `documentRevision` (null before first publication), `policy` object, bounded `warnings` list and strong `ETag`. In `legacy`, `policy` is the conversion preview. When a selector has no target or a test fails after a removal, `warnings` reports fixed codes with counts and rule or test indexes (no names). |
| `POST /validate` | Raw document | `200` with `valid`, `checkedRevision` and ordered `tests` results. Run the same checks as PUT on the sampled state, including import restrictions. Never write policy, head, R, success audit, outbox or grants. No lock or proof for a future PUT. |
| `PUT` | Raw document and one strong current `If-Match` | `200` with the GET representation and ETag after commit or a checked no-op. Require write permission even on a no-op. No `Idempotency-Key`. |
| `GET /revisions` | `limit`, `cursor` | `200` with `items` of `documentId`, `revision`, `schemaVersion`, `createdBy`, `createdAt`, `origin`, `current`; `nextCursor` only when more remain. Oldest first by creation time then revision. Empty history is `{"items":[]}`. |

Bind the opaque history cursor to principal, network, route, filters, ordering and last key. Reauthorize every page. Reject a malformed or mismatched cursor with `400`. Default 50 items, maximum 200 (`initial value` each). Do not reuse an unbound storage cursor as authorization. Scope the strong ETag to network and R, for example `"policy-cccccccc-cccc-4ccc-8ccc-cccccccccccc-17"`. Missing `If-Match` returns `428`; malformed, weak, multiple or wildcard values return `400`; stale returns `412`. Never auto-merge. Validation is a read-only query in this proposal, not a queued action. Section 22 addresses the POST replay convention.

Example dry run of the section 06 document against synthetic revision 17:

```json
{"valid":true,"checkedRevision":"17","tests":[{"index":0,"passed":true},{"index":1,"passed":true},{"index":2,"passed":true},{"index":3,"passed":true}]}
```

### 17.1 Locating a failure

Return RFC 9457 `application/problem+json`. Use fixed problem types and titles. `errors` contains a fixed `code`, an RFC 6901 `pointer` into the submitted document and a zero-based UTF-8 `byteOffset` where available. Use zero-based array indices. Point to the second duplicate key, bad value or offending array element. For a missing member use its expected pointer and the enclosing object's closing brace. For unknown names use the nearest known parent and key offset so an attacker-controlled name is never echoed. Use the empty pointer for an unlocatable root error. EOF offset equals body length. Escape `~` and `/` as `~0` and `~1` in pointer segments.

Report the first structural error in input order. For semantic failures visit groups, rules and tests in array order, checking fields in the order in section 06. For failed assertions include the first mismatch and bounded per-test pass flags. Expose expected and actual decisions only, never expanded peer lists. For an invalid range in the first rule:

```json
{
  "type":"urn:zedhub:problem:invalid-policy",
  "title":"Policy validation failed",
  "status":422,
  "detail":"The end port must be greater than the start port.",
  "errors":[{"code":"invalidRange","pointer":"/allow/0/destinationPorts/1/to"}]
}
```

For an edit allowing TCP port 22 in the example:

```json
{
  "type":"urn:zedhub:problem:policy-assertion",
  "title":"Policy assertion failed",
  "status":422,
  "checkedRevision":"17",
  "errors":[{"code":"assertionFailed","pointer":"/tests/1/expect","expected":"deny","actual":"allow"}],
  "tests":[{"index":0,"passed":true},{"index":1,"passed":false},{"index":2,"passed":true},{"index":3,"passed":true}]
}
```

| HTTP | Failure |
|---|---|
| `400` | `invalidJson`, `duplicateField`, `unknownField`, `depthExceeded`, bad cursor or malformed precondition |
| `401`, `403` | Missing/invalid session, or insufficient permission/failed CSRF. No policy details. Use the same scope denial for a foreign or unavailable target outside the caller's authority. |
| `409`, `412`, `428` | Legacy conversion conflict or changed validation facts without a new R; stale R; missing precondition, respectively |
| `413`, `415` | Body overflow; unsupported media type or content encoding |
| `422` | `unsupportedVersion` at `/version`, `missingField`, `wrongType`, `invalidSelector`, `unresolvedSelector`, `emptyMatch`, `invalidProtocol`, `invalidPort`, `invalidRange`, `limitExceeded`, `assertionFailed` or unrepresentable candidate |
| `429`, `503` | Admission limit; required dependency unavailable, deadline, busy store, exhausted counter or failed transaction. No SQL, raw parser text or stack details. |

No local CLI bypass for publication. The future [console](../../docs/FRONTEND/00-CONSOLE.md) maps review, validation, history and confirmed publication to these operations. Show loading, empty, legacy, warning, denied, stale and unavailable states. Attach errors to the right field. Show the network and access change before confirmation. Preserve unsaved edits on failure and never publish on validation alone.

## 18 — Addressing, routing and DNS

[IPAM and routing](../../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) own stable per-network IPv4 and IPv6 ULA allocations. Match the actual configured prefixes, not a presumed default. ADR-142 address reservations survive tombstone pruning and are not active assignments. A prefix cannot resolve an overlap, install a route or approve transit. Subnet and exit routes await P4 approval and ACL checks. An approved router can see decrypted endpoint traffic; a relay cannot. [DNS](../../docs/ARCHITECTURE/08-DNS.md) follows authorized visibility. No DNS resolution during validation and no change to split DNS or host forwarding.

## 19 — Failures, recovery and compatibility

| Failure | Required behavior |
|---|---|
| Controller outage or partition | No new authority. Under ADR-045 use the last authenticated full snapshot for at most 24 h and never beyond key expiry minus 5 min (each an `initial value`). Deltas cannot renew it. SG-01 gives no promise of remote revocation while disconnected. |
| Direct or relay path loss | Use another authenticated encrypted path or stop. Path changes cannot alter the decision. |
| Host or controller interruption | Reopen from committed state. A corrupt head or unsupported stored version blocks affected publication and distribution. Never rebuild authority from abandoned grant rows. An agent restart needs a fresh authenticated full snapshot under ADR-057. |
| Clock skew | Use controller-issued validity and monotonic lease enforcement. A fast clock can shorten authority; a backward jump cannot extend it. Never use timestamps as revision order. |
| Mixed versions | ADR-167 preserves 1.0 and 1.1 negotiation and strict unknown-field rejection. Keep legacy echo semantics on supported streams. Never lower a family-specific or service grant to broader echo, omit a restriction or send unknown fields. Reject unsafe activation or withhold an incompatible view. |
| Partial installation or delivery | SG-16 requires a closed gate on failed install. Fetch fresh committed state. A policy rollback is a new validated publication at a higher R. A database restore follows ADR-161, including raised floors, disabled nodes and review before re-enable. |

See [failure modes](../../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md). Members need no public IP. Coordination and fallback still require reachable controller and relay infrastructure.

## 20 — Threats, abuse cases, controls and detection

Use the [abuse catalog](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [controls](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md) and [detection rules](../../docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md). Planned Phase 3 cases:

| Case | Actor and asset | Control | Detection | Negative test |
|---|---|---|---|---|
| AB-11 | A member gains access through ambiguous selectors, stale bindings or a wider conversion | SC-05, SC-06: default deny, exact family and direction, assertion gate | DET-03, DET-06 | `TestAB11_PolicyInitiationMatrix`, `TestAB11_EchoImportExactEdges` |
| AB-04 | Malformed or oversized inputs consume parser or expansion resources | SC-08: cap before allocation, bounded work and fuzzing. This is management parser evidence, not a replacement for control-message tests. | DET-02 | `TestAB04_PolicyParserBounds`, `FuzzPolicyDocument` |
| AB-15 | Caller substitutes a network, identity, document, ETag or cursor | SC-10, SC-12: check real scope at use and commit | DET-07 | `TestAB15_PolicyRouteScope`, `TestAB15_PolicyRoleRevokedBeforeCommit` |
| AB-21 | An error, rejected key or audit payload copies sensitive input | SC-11, SC-12: fixed messages, allowlisted metadata and bounded labels | DET-08 | `TestAB21_PolicyDiagnosticsRedact`, `TestAB21_PolicyAuditFailureRollsBack` |

Keep the host privilege boundary. A dry run must not open sockets to a selected address, probe a service or resolve a name. This prevents reflection and makes results reproducible. Use synthetic sentinels in invalid fields, duplicate names and storage faults. Check responses, audit, logs, traces, metrics and test output for leakage.

## 21 — Test plan, acceptance and evidence

Write compile-contract and assertion tests first. Use only synthetic network, identity and allocation fixtures. Existing regression anchors, not evidence of P3 support: [TestAB01_AB21_AdminGrantSurfaceAndAuditRollback](../../internal/controller/admin/admin_surface_test.go), [TestSQLite_AuditFaultMatrixAfterReopen](../../internal/controller/store/sqlite/audit_fault_matrix_test.go), [TestSQLite_PolicyRevisionExhaustion](../../internal/controller/store/sqlite/sqlite_test.go), [TestCompileDirectedGrantAndReplacement and TestCompileSnapshotView_ReciprocalVisibilityAndBounds](../../internal/controller/netmap/hub_test.go), [TestSQLite_RelayTokenEligibility](../../internal/controller/store/sqlite/relays_test.go).

### 21.1 Planned checks by layer

| Layer | Test and required observation |
|---|---|
| Unit, AC-15 | `TestPolicyV1Examples` parses every example and checks both directions, interval endpoints, adjacent excluded ports, TCP versus UDP, IPv4 versus IPv6, overlapping sets, echo and empty policy. `TestPolicyAssertionUniversal` covers mixed sets, no pairs, contradictory tests and a failing last test. |
| Parser, AC-28 input | `TestAB04_PolicyParserBounds` checks below, at and above each limit, chunked and false-length bodies, escaped duplicates at every level, unknown keys, trailing data, invalid Unicode, invalid numeric forms and cancellation. Isolate the rule-count guard with a bounded synthetic sequence if byte size wins first. `FuzzPolicyDocument` and `FuzzPolicySelector` replay valid and malformed seeds. Assert deterministic errors, bounded work, no panic and no accepted prefix. |
| HTTP, AC-14 | `TestPolicyValidatePublishParity`, `TestPolicyHistoryCursorScope` and `TestPolicyPreconditions` cover all roles, session expiry, CSRF, both networks, actor-bound cursors, ETag handling, no-store and precise pointers. `TestPolicyDryRunNoWrites` compares every persistent record and subscriber output on success and failure. |
| Repository, AC-18 | `TestPolicyPublishAtomicAfterReopen` checks one history row, head, author, audit, revision and network-wide outbox position. `TestPolicyConcurrentWriters` admits one winner. `TestPolicyRepeatedPutNoDuplicate` covers a stale retry and a fresh identical PUT. `TestPolicyRollbackHigherRevision` rechecks old bytes against changed membership. |
| Upgrade and control, AC-15 | `TestAB11_EchoImportExactEdges` checks empty, one-way, two-way, independent pairs, unrelated nodes, both families, live replies, grant IDs, relay eligibility and removal after conversion. `TestPolicyOutboxCutover` races a subscribe with publication and verifies committed effects, combined deltas, no-op views and reconnect. `TestPolicyMixedVersionRefusal` checks no broader legacy representation. |
| Recovery, AC-15/18 | `TestPolicyLostSelectorMatchesNothing`, `TestPolicyRemovalKeepsOtherTraffic`, `TestPolicyReusedNameDoesNotMatch` and `TestPolicyBrokenTestWarnsOnly` check that a missing user, node or tag selector matches nothing, other rules stay in force, removal commits with its own R and outbox event, a reused name does not match because the policy stores IDs, and failing tests or targetless selectors emit bounded warnings (counts and rule or test indexes, no names) in status and audit metadata. `TestPolicyCommitResponseLost` and `TestPolicyRestartBeforeDispatch` distinguish complete commit from rollback after reopen. |
| Integration and lab, AC-15 | `TestPolicyConsumerAgreement` supplies the same fixtures to P3-06 and P3-07. Compare asserted decisions with authorized views and observed IPv4/IPv6 direct and relay outcomes, including narrowing. Linux controller amd64/arm64 require repository evidence. Other agent backends need their own evidence as supported. |
| Performance | `BenchmarkPolicyValidateBounded` and `BenchmarkPolicyPublishContention` record section 07 conditions. Separate P3-05 costs from downstream application. |

### 21.2 Planned failure matrix

For every refused operation compare before and after from a second reader and after reopen: policy bytes, history, head, `networks.policy_revision`, audit, outbox rows and high-water position, grants, relay eligibility and observable hub output. No partial change, leaked candidate or success response. In races account separately for the winning transaction. For a lost commit acknowledgement allow only the complete old or complete new state.

| Injected failure | Planned test or named subtest |
|---|---|
| Unauthorized, wrong scope, CSRF or role lost while waiting | `TestAB15_PolicyRouteScope`, `TestPolicyCSRFNoChange`, `TestAB15_PolicyRoleRevokedBeforeCommit` |
| Invalid JSON, duplicate, unknown, unsupported version, byte/depth/work overflow | `TestPolicyRejectNoChange/Syntax`, `/Duplicate`, `/Unknown`, `/Version`, `/Bytes`, `/Depth`, `/Expansion` |
| Missing identity, empty selector, invalid protocol, invalid port, failed assertion | `TestPolicyRejectNoChange/Binding`, `/Empty`, `/Protocol`, `/Port`, `/Assertion` |
| Compiler failure, partial result, missing enforcement capability | `TestPolicyUnavailableConsumerNoChange/Compile`, `/Partial`, `/Unsupported` |
| Stale ETag, changed identity or key expires between check and write | `TestPolicySnapshotRace/Revision`, `/Binding`, `/Expiry` |
| Busy, admission, deadline, cancellation in queue or inside write | `TestPolicyInterruptedNoChange/Busy`, `/Admission`, `/Deadline`, `/Queued`, `/InTransaction` |
| `revision_bump` fault or signed ceiling | `TestPolicyPublishFault/RevisionBump`, `/RevisionExhausted` |
| Insert document, move head or violate composite FK | `TestPolicyPublishFault/DocumentInsert`, `/HeadUpdate`, `/ForeignHead` |
| Audit metadata, event ID or `audit_insert` failure | `TestAB21_PolicyAuditFailureRollsBack/Metadata`, `/EventID`, `/Insert` |
| `outbox_insert`, position exhaustion or `commit` fault | `TestPolicyPublishFault/OutboxInsert`, `/OutboxExhausted`, `/Commit` |
| Grant changed during preview, stale node, oversized import, unequal edge set, switch or audit failure | `TestPolicyImportRollback/RacingGrant`, `/Inactive`, `/TooLarge`, `/EdgeMismatch`, `/Switch`, `/Audit`; repeat the publication fault matrix for import |
| Legacy grant command after conversion, restart or retry | `TestPolicySingleAuthority/LegacyWrite`, `/Restart`, `/RepeatedImport` |
| Network creation or deletion audit fails, or removal-warning audit metadata fails | `TestPolicyHeadAtomic/Create`, `/Delete`, `/RemovalWarnings` |
| Interrupted DDL, dirty/newer schema, corrupt head, unreadable version | `TestPolicyMigrationRefusal/Interrupted`, `/Dirty`, `/Newer`, `/BrokenHead`, `/UnsupportedVersion`; assert no unsafe serving or automatic downgrade |

Follow the [test strategy](../../docs/TESTING/00-TEST-STRATEGY.md) and [NAT lab](../../docs/TESTING/01-NAT-LAB.md). At implementation run `make check`, `make test`, `make test-abuse`, `make test-lab` and `make build-all`, plus the parser fuzz targets and compatibility checks. Retain local commands, revision, environments, sanitized fixtures, fault traces, corpus, measured distributions and failures in the work record. A skipped suite, mock compiler or absent lab cannot establish AC-15. No tests were run for this draft.

## 22 — Delivery, operations, documentation and open decisions

Wait for P3-04. ADR-197 closes the PG-03 contract. Stage schema support before conversion. Verify backup, legacy preview, capability checks and recovery before changing authority. P3-10 assembles acceptance evidence. No new listener, certificate, signing path, updater, packaging or external service. Keep release signing and verification requirements.

Follow [observability](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md). Count bounded rejection classes, assertion failures, policy warnings (targetless selectors and failing tests), audit faults and distribution failures. Never label metrics with documents, identity values, pointers or network IDs. Investigate unexpected changes against the authorized audit history. On a bad publication, validate a known-good replacement against current facts and publish at a higher R. Protect the database, WAL and backups as membership data. Include versions and heads in restore drills. Q-10 sets audit retention to 1 year and operational logs to 30 days (each an `initial value`).

At implementation update the management schema, ACL examples, data model, upgrade and recovery instructions, abuse mapping, phase card and progress together with a [completion record](../README.md). Keep design corrections separate from implementation evidence.

### 22.1 Source discrepancies

| Sources | Difference and treatment |
|---|---|
| ADR-013, FR-30 and P3-05 versus ADR-131 and the ACL selector table | The former require user and node-IP sources. The latter list node, tag, group and CIDR on both sides. They do not specify direct user spelling. OD-P3-05-1 preserves both requirements. |
| ACL illustrative JSON versus its schema notes | The example denies an unknown-looking tag and uses a placeholder version. It does not settle missing identities or version encoding. OD-P3-05-2 and OD-P3-05-3 make those choices explicit. |
| ACL text versus ADR-026 and the management catalog | The ACL text still points validation and tag authority to PG-02. PG-02 is closed. Validation needs `policy:read`; tag changes need `node:tag`. |
| Phase 3 introduction, controls baseline and NFRs versus backlog and later decisions | The older texts leave Q-02, Q-10 or fan-out unsettled. The backlog answers scale and retention. ADR-126 sets targets. None supplies measured P3 results or document-history retention. |
| Template section 16 versus decision register and data model | The template calls ADR-004 Proposed. It is accepted. SQLite WAL is the 1.0 backend. The database status line mentions migrations 1–7, but its body and embedded migrations include 8. |
| ADR-051 versus netmap and ADR-154 | The original describes a stored snapshot and lease and stricter event delivery. ADR-154 accepts the smaller protected record and combined or omitted unchanged deltas. |
| SG-14 summary versus ADR-055, ADR-091 and the netmap | The early minimum field list omits later directional permission and endpoint metadata. The later contract applies. Reciprocal disclosure still grants no reverse initiation. |

### 22.2 Decisions (closed by ADR-197)

ADR-197 closed every decision below. SG-13 packet state, SG-14 view tests, SG-15 enrollment and SG-16 installation evidence stay with their owning cards.

**OD-P3-05-1 — How should user and node-IP sources fit ADR-131?** Decided (ADR-197 point 1): accept `user:` and `ip:` as source shorthand for a singleton group and a host CIDR alongside `node:`, `tag:`, `group:` and CIDR.

**OD-P3-05-2 — What is the version 1 surface and who defines groups?** Decided (ADR-197 point 2): use the closed version 1 objects with flat lists of users inside the policy, keeping tag assignment outside the policy.

**OD-P3-05-3 — What happens when selector membership changes?** Decided (ADR-197 points 4, 5 and 6; differs from the old recommendation to suspend the policy): refuse unknown targets on submission, let a later missing user, node or tag match nothing while other rules stay in force, report failing tests as warnings in status and audit without delaying removal, and never match a reused name because the policy stores IDs.

**OD-P3-05-4 — Which protocol and port encodings belong in version 1?** Decided (ADR-197 point 3): TCP and UDP take single ports and ranges, `echo` is one explicit form for both address families, and there is no general ICMP.

**OD-P3-05-5 — What does a test over a set prove?** Decided (ADR-197 point 7): a test covers every matching pair in both families, and a test without pairs is refused on submission.

**OD-P3-05-6 — Which additional limits protect validation?** Decided (ADR-197 point 8): the fixed limits in section 06 apply.

**OD-P3-05-7 — Which revision guards edits and how should dry-run retries work?** Decided (ADR-197 point 9): edits require `If-Match` with the network revision, and validation is a read.

**OD-P3-05-8 — How long should accepted documents remain available?** Decided (ADR-197 point 10): accepted policies are kept until the network is deleted.

**OD-P3-05-9 — When does a legacy network switch authority?** Decided (ADR-197 point 11): a network moves from echo grants to a policy when an administrator publishes the shown preview.
