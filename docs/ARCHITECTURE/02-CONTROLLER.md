# 02 — Controller

**Status:** Specified

This document specifies `zedhub-controller` as Zedhub's coordination and administration authority at the 2026-12-02 baseline. It defines controller responsibilities and security limits, leaving wire contracts to the [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md), persistence details to the [data model](../DATABASE/00-DATA-MODEL.md), and execution order to the [roadmap](../PLAN/05-IMPLEMENTATION-ROADMAP.md).

## Deployment and reachability

The deployment target is Linux amd64/arm64 as a static binary or container image.
The reference deployment places the controller behind Cloudflare Tunnel, with the planned Phase 2 relay on its own VPS (ADR-021).
One controller hostname and HTTPS endpoint serves gRPC over HTTP/2. The REST API and the console use distinct paths on that endpoint (ADR-035, ADR-039, ADR-215).
Cloudflare accepts public TCP 443 (`initial value`) and `cloudflared` connects to a private HTTPS origin on TCP 8443 (`initial value`). The origin hop is never plaintext (ADR-039). An operator private CA issues the origin certificate. ADR-084 calls for a dedicated `cloudflared` client certificate with documented rotation. The origin listener is not publicly exposed. Under ADR-121 (PG-36), controller serve enforces a `5 s` (`initial value`) shutdown timeout and a `64 KiB` (`initial value`) size limit on each certificate and CA file. With `--origin-mtls`, the listener requires a client certificate that chains to the configured CA. Phase 1 does not trust `CF-Connecting-IP` or `X-Forwarded-For`. ADR-147 defers ADR-084 origin client-certificate verification and SG-17 to Phase 5 release acceptance. P1-14 still requires the operator's long-lived tunnel stream test (ADR-085, ADR-119, ADR-147). Under ADR-124 and ADR-125, the controller logs to `stderr` as `slog` text with fixed category fields and UTC host-clock timestamps (no sensitive diagnostic mode), and is required to expose Prometheus text metrics (`zedhub_*` names, bounded category labels) only on an internal listener, never on the public tunnel.

Controller startup reads each TLS certificate, CA and companion key through `serve.ReadTLSFile` with a `10 s` deadline (`initial value`, ADR-141), in addition to the byte limit above. A read timeout fails closed without returning TLS material.

Member nodes need no public IP, but every node must reach the controller.
Phase 2 plans require reachability to at least one relay. Agents configured with only the controller URL will learn relay endpoints from the netmap (ADR-039).

For idle authenticated netmap streams, ADR-139 adds an opt-in empty application keepalive. The controller sends only after a subscriber's post-proof request sets `accepts_keepalive`, after 30 s without a netmap or keepalive send (`initial value`). It shares the bounded subscriber queue and write deadline. A full queue skips it without evicting netmap data. P1-16 implements keepalives. Earlier tunnel runs provide transport evidence only. The tunnel stream run passed on `be62601` (2026-12-22, ADR-156).
Agent control connections are outbound gRPC over TLS 1.3 through the controller HTTPS endpoint on TCP 443 (`initial value`).
The controller does not route user traffic and must never receive plaintext user packets.

## Logical responsibilities

```text
 Agent gRPC                  REST / embedded console / admin CLI
     |                                      |
 machine-key authentication            identity + authorization
     |                                      |
     +------------ domain operations --------+
                         |
           networks / membership / IPAM / policy
                         |
              repository + transactional audit
                         |
                  controller database
                         |
          authorized netmap compilation and stream
                         |
                 subscribed member agents
```

This diagram and the state ownership table include planned capabilities. They do not specify the Go package layout.
The controller is the policy decision point; agents are packet-policy enforcement points.
The Phase 2 design uses controller-issued relay admission tokens and keeps coordination with the controller.

## State ownership

| State | Required controller responsibility | Related contract |
|---|---|---|
| Networks | Tenancy, configurable address prefixes, network settings, internal DNS (`dns_settings`, `network_dns`) | [Addressing](07-ADDRESSING-AND-ROUTING.md), [DNS](08-DNS.md) |
| Nodes | Membership, public keys, assigned addresses, lifecycle state | [Lifecycle](09-ENROLLMENT-AND-NODE-LIFECYCLE.md) |
| Enrollment | Pre-auth keys, interactive admission, optional approval | [Identity](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) |
| Policy | Versioned JSON validation, test assertions, per-node compilation | [ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md) |
| Coordination | Endpoint candidates, relay map, authorized peer updates | [Netmap](../PROTOCOL/01-NETMAP.md) |
| Routing | Admin-approved subnet and exit advertisements | [Routing](07-ADDRESSING-AND-ROUTING.md) |
| Administration | Accounts, roles, sessions, API token hashes, audit | [Management API](../API/01-MANAGEMENT-API.md) |

Cross-network ULA prefix collection (`collectAllULAPrefixes`) is capped at `4096` networks (`initial value`, ADR-141); exceeding the cap fails with the fixed error `network limit exceeded` rather than using a partial collection.

Durability and retention of transient candidate/session state must follow the data-model contract; this document does not silently designate it as durable.
No table, message, or diagnostic may contain machine, node, or disco private keys.
The controller holds its TLS key. The relay-token signing key is part of the Phase 2 design.

## Control-session behavior

The agent initiates the TLS connection and verifies the controller's certificate.
Machine-key authentication follows the volatile bounded challenge attempt contract in [the control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md#challenge-security) (ADR-040).
Successful machine authentication does not override pending, expired, disabled, or removed membership restrictions.

The sole P1 RPC is the long-lived bidirectional `ControlService.Connect` stream, carrying hello, challenge, proof or enrollment, and then netmap updates. Authority belongs to that individual stream, never the shared TLS/HTTP/2 connection; there is no separate netmap RPC or portable bearer session (ADR-067).
The agent reconnects with backoff after interruption.
Stream messages have bounded sizes and parsers are fuzzed; load controls must address reconnect and subscription floods.
Snapshot/delta sequencing and resynchronization belong in the [netmap specification](../PROTOCOL/01-NETMAP.md).

## Policy and administration

Phase 1 restricted administration to the local root CLI (ADR-035, ADR-075). Remote management requires configured accounts (ADR-195, ADR-196).
Each management API request requires authorization for its route and target network.
Roles are owner, network-admin, network-auditor, and member under the [RBAC contract](../AUTHORIZATION/01-ADMIN-RBAC.md).
Scripts use scoped API tokens (ADR-213). The repository checks the scope, the network limit and the remaining roles of a token in the transaction of each request.
Every state-changing admin action writes an audit event in the same transaction as the change.
Audit failure must not produce an unaudited committed admin change.

`GET /api/v1/audit-events` serves JSON pages and NDJSON exports (P3-10, ADR-210). `QueryAuditEvents` checks the session and `audit:read` in each read transaction. SQL limits rows to the caller's networks before paging. Only owners see global events and deleted networks. The controller applies the same metadata allow-list to both formats. It releases the transaction before writing each export batch. The [last line](../API/01-MANAGEMENT-API.md#audit-export) tells the client whether to resume.

Policy reads, publication and validation report [`nodesWithoutPortFilter`](../API/01-MANAGEMENT-API.md#policy-and-routes) (PG-55, ADR-211). It lists the active nodes with `netmap_filter = 0` whose own compiled view fails `EchoOnly()`. It skips oversized views. This notice does not change publication or peer selection. They also report [`nodesWithoutSubnetRoutes`](../API/01-MANAGEMENT-API.md#policy-and-routes) (ADR-214), listing active nodes with `netmap_routes = 0` whose own compiled view has inbound or outbound route rules.

Subnet routes are stored in [`subnet_routes`](../DATABASE/00-DATA-MODEL.md) and compiled per node inside the netmap read transaction, with no stored compiled copy (ADR-214; verified on the lab VM). They are sent only on protocol [`1.5`](../PROTOCOL/01-NETMAP.md#subnet-routes-protocol-15). Approving a route, revoking an approved route, or a node withdrawing an approved route increments `policy_revision` and writes a `route.updated` outbox event in the same transaction. Unapproved advertisements do not bump `policy_revision`. `SetNodeNetmapContents` tracks both `netmap_filter` and `netmap_routes`, bumping `policy_revision` with a `node.protocol.changed` outbox event when a node crosses protocol `1.5` while approved routes exist.

Exit nodes are stored in [`exit_routes`](../DATABASE/00-DATA-MODEL.md), apart from subnet routes, and follow the same rules for approval, revision and outbox (ADR-216). They are sent only on protocol [`1.6`](../PROTOCOL/01-NETMAP.md#exit-nodes-protocol-16), as rules and never as a route of a peer. Policy responses list older nodes that miss an exit in `nodesWithoutExitNodes`.

The controller compiles default-deny policy into peer visibility and packet filters. It compiles the view of one node when it reads the netmap of that node, in the same read transaction, and keeps no compiled copy (ADR-202).
It must not distribute unrelated network peers as a convenience for traversal or DNS. Since round 90 (P3-09, ADR-209), it stores installation `base_domain` in `dns_settings` (default `zedhub.internal`, `owner` only) and per-network DNS toggle plus split routes in `network_dns` (off by default, migration 16), distributing `DnsConfig` and `node_name` on protocol `1.4` without changing `policy_revision` (verified on the lab VM).
Agent AllowedIPs are restricted to peer addresses and approved routes.
The console must use the same REST capabilities as other administrators, with no console-only authorization bypass.

## Persistence and availability

ADR-004 accepts SQLite in WAL mode as the 1.0 backend behind the repository interface. ADR-024 excludes HA from 1.0 and drops the Phase 5 PostgreSQL and HA cards, so PostgreSQL is not part of the 1.0 persistence scope; any later backend must satisfy the repository contract suite. The controller embeds versioned SQL migrations and applies them with Goose before serving, under a migration lock (ADR-036). The P1 schema, pre-auth key verifier, and SQLite connection settings follow ADR-061 and the P1-01 specification. Migration and constraint details belong in the [data model](../DATABASE/00-DATA-MODEL.md).

Maintenance pruning deletes at most `1000` rows per batch (`initial value`, ADR-141), with successive batches in separate short transactions. When audit pruning is due, `maintainedPublisher.pass` deletes one batch of events strictly older than `365 days`, oldest first (Q-10, ADR-210). Each nonempty batch commits one global `audit.prune` event with its deletions. A full batch leaves the next pass due. A short or empty batch schedules the next check in `1 h`. Failed passes retry after `1 s` to `30 s` while the controller keeps serving (ADR-153, `initial values`).

On the same poll cadence, `maintainedPublisher.pass` calls `ExpireNodes` (bounded by `1000` rows, `initial value`) to move `active` nodes whose key is within `5 minutes` of `expires_at` (`initial value`, ADR-045, ADR-205) to `expired`, emitting audit `node.expire` (actor `system:key-expiry`), a `policy_revision` increment, outbox event `node.state.expired`, and a `node_expired` relay revocation, and calls `MaintainJoinRequests` (round 88, verified on the lab VM) to expire overdue open join requests (`outcome = 'expired'`, clearing `code_hmac`) and delete closed rows older than `24 h` (`initial value`). Time never expires a `disabled` node (ADR-206). Forced expiry (`POST /networks/{net}/nodes/{node}/expire` or `admin node expire`) moves an `active` or `disabled` node to `expired` and clamps `expires_at` to at most now. Interactive login (requiring configured accounts and `--public-origin`) and manual approval (`require_approval = true`) are implemented in round 88 (verified on the lab VM); online key rotation (`RotateNodeKeyRequest`, forwarding through `observedChallenge.RotateNodeKey`), `EnrollRequest`-based re-authentication, and removal of a single expired peer on protocol `1.3` are implemented in round 89 (ADR-208, verified on the lab VM). A waiting device holds no stream and polls every `20 s` (`initial value`).

An established tunnel must survive a controller restart using the last netmap.
Controller outage prevents fresh coordination; it does not turn the controller into a mandatory data hop.
This availability requirement does not authorize indefinite use of expired keys or stale permissions.
ADR-045 bounds offline use by the snapshot lease and key expiry. A daemon restart requires a fresh authenticated full snapshot (ADR-057); the HMAC-protected record carries the revision floor, pending candidate and committed installation with digests, and never authorizes reopening from disk (ADR-058, ADR-088, ADR-089). SG-01 revocation-convergence evidence remains outstanding in the [agent document](03-AGENT.md). A restore, planned for P5-03, raises the epoch base and every `policy_revision` by a fixed margin, disables every active node and revokes every pre-auth key, admin session and API token (ADR-123, ADR-161). The administrator then enables nodes one by one.
See also [failure modes](10-RELIABILITY-AND-FAILURE-MODES.md) and [backup/restore](../DEVOPS/02-BACKUP-AND-RESTORE.md).

## Security evidence and trust limit

| Concern | Abuse-case evidence |
|---|---|
| Enrollment and machine authentication | AB-01, AB-02 |
| Protocol limits and reconnect pressure | AB-04, AB-05 |
| Policy compilation and visibility | AB-11, AB-12 |
| Expiry, session security, tenancy, brute force | AB-13, AB-14, AB-15, AB-25 |
| Secret handling and database theft | AB-21, AB-22 |
| Rogue membership from a compromised controller | AB-24 |

Until network lock, the controller is fully trusted for membership and can introduce rogue peers if compromised.
ADR-138 approves the direction of a network lock signed with offline admin keys, with its detailed design specified and approved in Phase 5; ADR-019 remains Proposed until then and is not baseline protection or implemented capability (Hard rule 19).
Controller compromise response is specified in [incident response](../SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md).

## Open architecture contract

PG-07 (partly decided by ADR-039): one controller HTTPS endpoint routes gRPC by service and REST/console by path; the reference public endpoint is TCP 443 (`initial value`) through Cloudflare Tunnel to private HTTPS origin TCP 8443 (`initial value`). Relay TCP 443 and STUN UDP 3478 are `initial value`, configurable and advertised explicitly; the relay on UDP 3479 is deferred (ADR-168, PG-50). Single-host installs bind controller and relay TCP 443 (`initial value`) to separate addresses. Certificates are operator-provisioned.
ADR-119 permits the tunnel stream experiment without origin mTLS. Phase 1 refuses Cloudflare header source attribution. The stream run required for P1-14 passed on 2026-12-22 (ADR-156). ADR-147 defers ADR-084 origin authentication and SG-17 deployment/header verification to Phase 5. ADR-050/081/093 settle P1 direct TLS and explicit HTTP CONNECT proxy support, none or Basic authentication, strict JSON configuration and no direct fallback when configured. Deployment firewall and certificate rotation details and PG-11 P2 relay mechanisms remain open. No plaintext backend or unauthenticated path is implied.
