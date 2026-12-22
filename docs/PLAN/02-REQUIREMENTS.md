# 02 — Functional Requirements

**Status:** Specified.

This document catalogs the functional behavior required by the Zedhub baseline dated 2026-12-02. FR IDs are permanent and never reused. Phase denotes the planned delivery gate, not implementation status; conditional proposals remain subject to the linked owner decisions.

## Reading the catalog

Each requirement states an externally relevant behavior or an enforcement obligation. Detailed contracts belong to the linked architecture, protocol, API, and authorization specifications. Quality requirements are in [03](03-NON-FUNCTIONAL-REQUIREMENTS.md); constraints are in [04](04-CONSTRAINTS-AND-ASSUMPTIONS.md).

## Coordination and enrollment

| ID | Requirement | Phase |
|---|---|---|
| FR-01 | The controller manages separate networks; a node joins exactly one network in the baseline. | P1 |
| FR-02 | Administrators can issue single-use or reusable pre-auth keys with expiry and optional tags; enrollment enforces the issued restrictions. | P1; tags P3 |
| FR-03 | Enrollment also supports interactive login through the controller login page. | P3 |
| FR-04 | A network can require manual approval; an enrolled node remains `pending` until approved. | P3 |
| FR-05 | Node lifecycle supports `pending`, `active`, `expired`, `disabled`, and `removed` states with their specified effects. | P1 core; P3 lifecycle |
| FR-06 | IPAM assigns stable addresses per node per network, with configurable IPv4 prefix and IPv6 ULA addressing. | P1 |
| FR-07 | An agent opens an outbound gRPC connection over TLS 1.3 on port 443 and authenticates by signing a server nonce with its Ed25519 machine key. | P1 |
| FR-08 | The controller streams authorized netmap updates; disconnected agents reconnect with backoff. | P1 |
| FR-09 | Controller restart does not drop established tunnels; agents continue on the last netmap subject to security validity rules. | P1 |
| FR-10 | The controller persists membership, public keys, IP allocation, policy, identity, and audit state; private node keys are never submitted or stored there. | P1 onward |

See [controller](../ARCHITECTURE/02-CONTROLLER.md), [enrollment](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md), [netmap](../PROTOCOL/01-NETMAP.md), and [data model](../DATABASE/00-DATA-MODEL.md).

## Agent and data plane

| ID | Requirement | Phase |
|---|---|---|
| FR-11 | `zedhubd` configures L3 WireGuard connectivity per peer pair, using wireguard-go by default and Linux kernel WireGuard when available. | P1 |
| FR-12 | Machine, node, and disco private keys remain on their generating device; the controller distributes public keys only. | P1; disco P2 |
| FR-13 | A peer's WireGuard AllowedIPs contain exactly its assigned addresses plus admin-approved routes. | P1; routes P4 |
| FR-14 | `zedhub up`, `down`, `status`, and `ping <peer>` communicate with the local agent over its protected local socket. | P1 |
| FR-15 | Agents publish local, reflexive, and relay endpoint candidates through the controller and receive authorized peer candidates. | P2 |
| FR-16 | Agents discover reflexive addresses using STUN binding responses from relays. | P2 |
| FR-17 | Agents probe candidate pairs concurrently using authenticated, encrypted disco ping/pong messages and select the best working pair. | P2 |
| FR-18 | Agents attempt UPnP-IGD, NAT-PMP, and PCP port mapping when offered by the local router. | P2 |
| FR-19 | Agents use relay fallback from the first packet when direct connectivity is unavailable and upgrade to direct connectivity when a working path is found. | P2 |
| FR-20 | Agents handle network/address changes by updating connectivity and reselecting paths. | P2 |
| FR-21 | `zedhub netcheck` reports the connectivity information needed to diagnose traversal and relay use. | P2 |
| FR-22 | A secure-path failure never triggers plaintext or unauthenticated forwarding; the connection fails closed. | P1 onward |

See [agent](../ARCHITECTURE/03-AGENT.md), [WireGuard data plane](../ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md), and [disco messages](../PROTOCOL/02-DISCO-MESSAGES.md).

## Relay service

| ID | Requirement | Phase |
|---|---|---|
| FR-23 | `zedhub-relay` forwards already-encrypted WireGuard packets by destination node key over TLS on TCP 443 and over UDP. | P2 (TCP/TLS); UDP deferred to PG-50 (ADR-168) |
| FR-24 | Relay use requires a valid controller-signed relay token; unauthenticated or expired-token access is rejected. | P2 |
| FR-25 | The controller distributes a relay map and agents select a home relay using measured latency. | P2 |
| FR-26 | Relay forwarding cannot decrypt user traffic; the controller is not a user-traffic forwarding path. | P2 |

See [relay architecture](../ARCHITECTURE/06-RELAY.md) and [relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md).

## Identity, policy, and DNS

| ID | Requirement | Phase |
|---|---|---|
| FR-27 | Local accounts use Argon2id passwords; TOTP is required for global administrators. Optional OIDC follows Q-05. | P3 |
| FR-28 | Administrative authorization is enforced on every API request using global or network-scoped roles. | P3 |
| FR-29 | Network ACL policy is JSON, versioned, validated, and includes policy test assertions. | P3 |
| FR-30 | Policy expresses allowed sources using users, groups, tags, or node IPs, and allowed destinations and ports; unspecified access is denied. | P3 |
| FR-31 | The controller compiles per-node policy and supplies only peers the recipient is permitted to communicate with. | P3 |
| FR-32 | The receiving agent enforces the compiled inbound packet filter on every packet. | P3 |
| FR-33 | Node keys rotate and expire; expiry forces re-authentication. The default lifetime is 180 days (initial value). | P3 |
| FR-34 | The local resolver answers `<node>.<network>.<base-domain>` names; the base domain is configurable, with `zh.internal` as the initial value. | P3 |
| FR-35 | Administrators configure split DNS routes; other queries forward to the host's previous resolver. | P3 |
| FR-36 | State-changing administrative actions write audit events in the same transaction; authorized administrators can query audit through the API. | P1 audit; P3 API |

See [identity](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), [RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md), [ACL policy](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md), [keys](../SECURITY/03-KEY-MANAGEMENT.md), and [DNS](../ARCHITECTURE/08-DNS.md).

## Administration, routing, and release

| ID | Requirement | Phase |
|---|---|---|
| FR-37 | The management REST API exposes networks, nodes, pre-auth keys, policy, routes, users, roles, API tokens, audit, relays, and health under `/api/v1`. | P1–P4 by feature |
| FR-38 | Every console capability exists in the REST API; the embedded console uses same-origin cookie sessions with CSRF protection. Console stack remains Q-07. | P4 |
| FR-39 | API tokens support the authorization scope defined by the management API and RBAC specifications. | P4 |
| FR-40 | Subnet and exit-route advertisements take effect only after administrator approval and remain subject to ACL. Exit routes are `0.0.0.0/0` and `::/0`. | P4 |
| FR-41 | Windows agents use Wintun and macOS agents use utun; all targeted platforms pass the cross-platform E2E suite. First-release selection remains Q-09. | P4 |
| FR-42 | Controller and relay ship as static binaries and container images with Compose and systemd deployment guidance; platform packaging includes deb/rpm/msi/pkg as applicable. | P4 |
| FR-43 | Operators receive metrics, structured logs, alerts, and runbooks without secrets or plaintext user traffic in telemetry. | P4 |
| FR-44 | Backup and restore procedures recover controller state and have recorded drill evidence. | P5 |
| FR-45 | Release binaries are reproducible from tagged source and signed; the agent updater verifies signatures before installing. Key custody remains Q-13. | P5 |
| FR-46 | If ADR-004 and Q-11 are confirmed, PostgreSQL and HA support are added; both storage backends run the same test suite. | P5 conditional |
| FR-47 | If ADR-019 is adopted, network lock requires additional offline-admin signatures on node keys and agents reject unsigned peers. This is not a baseline guarantee. | P5 optional |

See [management API](../API/01-MANAGEMENT-API.md), [console](../FRONTEND/00-CONSOLE.md), [routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md), [release](../DEVOPS/01-CI-CD-AND-RELEASE.md), and [backup/restore](../DEVOPS/02-BACKUP-AND-RESTORE.md).

## Verification and unresolved decisions

Tasks map these requirements to [acceptance criteria](06-ACCEPTANCE-CRITERIA.md) and the fixed [AB-01 through AB-25 catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md). A security-relevant requirement is incomplete without its applicable abuse-case tests. P0 establishes the NAT lab and contract tooling used for that evidence.

Owner decisions remain in [Q-01 through Q-13](../../TASKS/BACKLOG.md). Requirements referring to a proposal do not convert it into an accepted implementation choice.
