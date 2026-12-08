# 02 — Controller

**Status:** Specified

This document specifies `zedhub-controller` as Zedhub's coordination and administration authority at the 2026-12-02 baseline. It defines controller responsibilities and security limits, leaving wire contracts to the [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md), persistence details to the [data model](../DATABASE/00-DATA-MODEL.md), and execution order to the [roadmap](../PLAN/05-IMPLEMENTATION-ROADMAP.md).

## Deployment and reachability

The controller runs on Linux amd64/arm64 as a static binary or container image.
The reference deployment places it behind Cloudflare Tunnel, with the relay on its own VPS (ADR-021).
One controller hostname and HTTPS endpoint serves gRPC on its service routes and REST/console on distinct paths over HTTP/2 (ADR-039).
Cloudflare accepts public TCP 443 (`initial value`) and `cloudflared` connects to a private HTTPS origin on TCP 8443 (`initial value`); the origin hop is never plaintext (ADR-039). An operator private CA issues the origin certificate and, under ADR-084, a dedicated `cloudflared` client certificate with documented rotation; the origin listener is not publicly exposed. Under ADR-121 (PG-36), controller serve enforces a `5 s` (`initial value`) shutdown timeout and a `64 KiB` (`initial value`) size limit on each certificate and CA file. In Phase 1, any presented client certificate must chain to the private CA, while a dedicated client-certificate identity check (configured SAN) is deferred until after the real tunnel test shows whether `cloudflared` can present a client certificate (ADR-119, ADR-121); client address headers (`CF-Connecting-IP`, `X-Forwarded-For`) remain untrusted in Phase 1 (reconciling ADR-084's conditional trust with ADR-119 and ADR-121). Deployment/header verification remains SG-17; the real long-lived tunnel stream test is required at P1-14 exit, not P1-06 (ADR-085). Under ADR-124 and ADR-125, the controller logs to `stderr` as `slog` text with fixed category fields and UTC host-clock timestamps (no sensitive diagnostic mode), and is required to expose Prometheus text metrics (`zedhub_*` names, bounded category labels) only on an internal listener, never on the public tunnel.

Controller startup reads each TLS certificate, CA and companion key through `serve.ReadTLSFile` with a `10 s` deadline (`initial value`, ADR-141), in addition to the byte limit above. A read timeout fails closed without returning TLS material.

Member nodes need no public IP, but every node must reach the controller and at least one relay.
Agents are configured with the controller URL only; relay endpoints are advertised in the netmap (ADR-039).

For idle authenticated netmap streams, ADR-139 adds an opt-in empty application keepalive. The controller sends only after a subscriber's post-proof request sets `accepts_keepalive`, after 30 s without a netmap or keepalive send (`initial value`). It shares the bounded subscriber queue and write deadline; queue-full skips it without evicting netmap data. Status: implemented in P1-16, awaiting tunnel re-run.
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

This is a logical decomposition, not an approved Go package layout.
The controller is the policy decision point; agents are packet-policy enforcement points.
Relays use controller-issued admission tokens but do not become coordination authorities.

## State ownership

| State | Required controller responsibility | Related contract |
|---|---|---|
| Networks | Tenancy, configurable address prefixes, network settings | [Addressing](07-ADDRESSING-AND-ROUTING.md) |
| Nodes | Membership, public keys, assigned addresses, lifecycle state | [Lifecycle](09-ENROLLMENT-AND-NODE-LIFECYCLE.md) |
| Enrollment | Pre-auth keys, interactive admission, optional approval | [Identity](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) |
| Policy | Versioned JSON validation, test assertions, per-node compilation | [ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md) |
| Coordination | Endpoint candidates, relay map, authorized peer updates | [Netmap](../PROTOCOL/01-NETMAP.md) |
| Routing | Admin-approved subnet and exit advertisements | [Routing](07-ADDRESSING-AND-ROUTING.md) |
| Administration | Accounts, roles, sessions, API token hashes, audit | [Management API](../API/01-MANAGEMENT-API.md) |

Cross-network ULA prefix collection (`collectAllULAPrefixes`) is capped at `4096` networks (`initial value`, ADR-141); exceeding the cap fails with the fixed error `network limit exceeded` rather than using a partial collection.

Durability and retention of transient candidate/session state must follow the data-model contract; this document does not silently designate it as durable.
No table, message, or diagnostic may contain machine, node, or disco private keys.
The controller does hold infrastructure secrets, including its TLS key and relay-token signing key.

## Control-session behavior

The agent initiates the TLS connection and verifies the controller's certificate.
Machine-key authentication follows the volatile bounded challenge attempt contract in [the control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md#challenge-security) (ADR-040).
Successful machine authentication does not override pending, expired, disabled, or removed membership restrictions.

The sole P1 RPC is the long-lived bidirectional `ControlService.Connect` stream, carrying hello, challenge, proof or enrollment, and then netmap updates. Authority belongs to that individual stream, never the shared TLS/HTTP/2 connection; there is no separate netmap RPC or portable bearer session (ADR-067).
The agent reconnects with backoff after interruption.
Stream messages have bounded sizes and parsers are fuzzed; load controls must address reconnect and subscription floods.
Snapshot/delta sequencing and resynchronization belong in the [netmap specification](../PROTOCOL/01-NETMAP.md).

## Policy and administration

Each management request requires authorization for its route and target network.
Roles are owner, network-admin, network-auditor, and member under the [RBAC contract](../AUTHORIZATION/01-ADMIN-RBAC.md).
Every state-changing admin action writes an audit event in the same transaction as the change.
Audit failure must not produce an unaudited committed admin change.

The controller compiles default-deny policy into peer visibility and inbound packet filters.
It must not distribute unrelated network peers as a convenience for traversal or DNS.
Agent AllowedIPs are restricted to peer addresses and approved routes.
The console uses the same REST capabilities as other administrators; there is no console-only authorization bypass.

## Persistence and availability

ADR-004 accepts SQLite in WAL mode as the 1.0 backend behind the repository interface. ADR-024 excludes HA from 1.0 and drops the Phase 5 PostgreSQL and HA cards, so PostgreSQL is not part of the 1.0 persistence scope; any later backend must satisfy the repository contract suite. The controller embeds versioned SQL migrations and applies them with Goose before serving, under a migration lock (ADR-036). The P1 schema, pre-auth key verifier, and SQLite connection settings follow ADR-061 and the P1-01 specification. Migration and constraint details belong in the [data model](../DATABASE/00-DATA-MODEL.md).

Maintenance pruning deletes at most `1000` rows per batch (`initial value`, ADR-141), with successive batches in separate short transactions. Audit-event pruning records each batch's audit event in the same transaction as its deletions.

An established tunnel must survive a controller restart using the last netmap.
Controller outage prevents fresh coordination; it does not turn the controller into a mandatory data hop.
This availability requirement does not authorize indefinite use of expired keys or stale permissions.
ADR-045 bounds offline use by the snapshot lease and key expiry. A daemon restart requires a fresh authenticated full snapshot (ADR-057); the HMAC-protected record carries the revision floor, pending candidate and committed installation with digests, and never authorizes reopening from disk (ADR-058, ADR-088, ADR-089). SG-01 revocation-convergence evidence remains outstanding in the [agent document](03-AGENT.md). Under ADR-123 (PG-22), restoring a controller database backup must raise `history_epoch` (ADR-114) above any value the lost database may have issued, revoke all admin sessions and API tokens, reject pre-restore netmaps, and reconcile post-snapshot revocations from the external admin audit record.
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

PG-07 (partly decided by ADR-039): one controller HTTPS endpoint routes gRPC by service and REST/console by path; the reference public endpoint is TCP 443 (`initial value`) through Cloudflare Tunnel to private HTTPS origin TCP 8443 (`initial value`). Relay TCP 443, STUN UDP 3478 and authenticated relay UDP 3479 are `initial value`, configurable and advertised explicitly. Single-host installs bind controller and relay TCP 443 (`initial value`) to separate addresses. Certificates are operator-provisioned.
ADR-084 specifies origin authentication and conditional header trust; deployment compliance is unverified. ADR-119 permits only a first stream experiment without origin mTLS, and ADR-121 leaves dedicated client identity verification open. Phase 1 refuses Cloudflare header source attribution; a stream-test pass would not close SG-17. ADR-050/081/093 settle P1 direct TLS and explicit HTTP CONNECT proxy support, none or Basic authentication, strict JSON configuration and no direct fallback when configured. Still open: SG-17 deployment/header verification, real tunnel stream evidence at P1-14 (ADR-085), deployment firewall/certificate rotation details, and PG-11 P2 relay mechanisms. No plaintext backend or unauthenticated path is implied.
