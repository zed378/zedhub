# 02 — Controller

**Status:** Specified

This document specifies `zedhub-controller` as Zedhub's coordination and administration authority at the 2026-12-02 baseline. It defines controller responsibilities and security limits, leaving wire contracts to the [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md), persistence details to the [data model](../DATABASE/00-DATA-MODEL.md), and execution order to the [roadmap](../PLAN/05-IMPLEMENTATION-ROADMAP.md).

## Deployment and reachability

The controller runs on Linux amd64/arm64 as a static binary or container image.
The reference deployment places it behind Cloudflare Tunnel, with the relay on its own VPS (ADR-021).
One controller hostname and HTTPS endpoint serves gRPC on its service routes and REST/console on distinct paths over HTTP/2 (ADR-039).
Cloudflare accepts public TCP 443 (`initial value`) and `cloudflared` connects to a private HTTPS origin on TCP 8443 (`initial value`); the origin hop is never plaintext. Origin and relay certificates are operator-provisioned (ADR-039). Origin authentication remains SG-17; gRPC streaming through Cloudflare Tunnel still requires verification (PG-07).

Member nodes need no public IP, but every node must reach the controller and at least one relay.
Agents are configured with the controller URL only; relay endpoints are advertised in the netmap (ADR-039).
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

Durability and retention of transient candidate/session state must follow the data-model contract; this document does not silently designate it as durable.
No table, message, or diagnostic may contain machine, node, or disco private keys.
The controller does hold infrastructure secrets, including its TLS key and relay-token signing key.

## Control-session behavior

The agent initiates the TLS connection and verifies the controller's certificate.
Machine-key authentication follows the volatile bounded challenge attempt contract in [the control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md#challenge-security) (ADR-040).
Successful machine authentication does not override pending, expired, disabled, or removed membership restrictions.

The controller streams netmap updates on a long-lived server-streaming RPC.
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

An established tunnel must survive a controller restart using the last netmap.
Controller outage prevents fresh coordination; it does not turn the controller into a mandatory data hop.
This availability requirement does not authorize indefinite use of expired keys or stale permissions.
SG-01 covers the still-unspecified cached-state validity and expiry behavior in the [agent document](03-AGENT.md).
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
ADR-019 proposes a Phase 5 additional signature requirement; it is not baseline protection.
Controller compromise response is specified in [incident response](../SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md).

## Open architecture contract

PG-07 (partly decided by ADR-039): one controller HTTPS endpoint routes gRPC by service and REST/console by path; the reference public endpoint is TCP 443 (`initial value`) through Cloudflare Tunnel to private HTTPS origin TCP 8443 (`initial value`). Relay TCP 443, STUN UDP 3478 and authenticated relay UDP 3479 are `initial value`, configurable and advertised explicitly. Single-host installs bind controller and relay TCP 443 (`initial value`) to separate addresses. Certificates are operator-provisioned.
Still open: SG-17 origin authentication; PG-11 proxy and TLS-inspection support; verification of gRPC through Cloudflare Tunnel; deployment firewall and certificate tables. No plaintext backend or unauthenticated path is implied.
