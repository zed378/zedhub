# 00 — Assets and Trust Boundaries

**Status:** Specified — baseline dated 2026-12-02.

This document identifies what Zerohub must protect, which components are trusted for which decisions, and where untrusted input crosses a boundary. It is design intent, not evidence of an implemented control. Read it with the [actor catalog](01-THREAT-ACTORS.md), [abuse cases](02-ATTACK-SURFACE-AND-SCENARIOS.md), and [security controls](05-SECURITY-CONTROLS-BASELINE.md).

## 1. Scope and deployment premise

Zerohub is a self-hosted L3 mesh VPN using WireGuard for endpoint traffic.
Member nodes initiate outbound connections and need no public IP or port forwarding.
The controller and at least one relay must nevertheless be reachable by every node.
The reference deployment places the controller behind Cloudflare Tunnel and the relay with STUN on its own public VPS (ADR-021, ADR-034). A controller on its own public address remains supported for operators who cannot accept Cloudflare as a trusted party.
Cloudflare is an accepted trusted control-plane edge and trusted web origin in the tunnel deployment (ADR-034); direct public-address deployment does not require it.
An optional OIDC provider is an explicit identity integration, subject to Q-05.

The controller is the coordination authority, policy decision point, and membership authority.
The receiving agent is the packet policy enforcement point.
Relays forward encrypted WireGuard packets and cannot decrypt user traffic.
Local applications and endpoint hosts can access traffic before encryption and after decryption.

## 2. Asset catalog

| Asset | Custodian / location | Required protection | Related abuse cases |
|---|---|---|---|
| Machine private key, Ed25519 | Generating node, managed by `zerohubd` | Never exported to controller or relay; protected from other local users | AB-02, AB-20, AB-21 |
| Node private key, Curve25519 WireGuard | Generating node | Never exported; rotation and expiry enforced | AB-03, AB-13, AB-20 |
| Disco private key, Curve25519 | Generating node | Never exported; used for authenticated, encrypted traversal probes | AB-06, AB-20, AB-21 |
| Public machine, node, and disco keys | Node and controller; authorized peer distribution | Integrity, correct network and node binding; public does not mean unrestricted inventory access | AB-02, AB-06, AB-12 |
| Controller TLS private key | Controller deployment | Restricted custody; certificate authenticity and renewal | AB-02, AB-21 |
| Relay token signing private key | Controller deployment | Signing authority restricted; never distributed as a relay credential | AB-08, AB-21, AB-24 |
| Relay access tokens | Authorized agents and verifying relays | No logging; authenticated use and expiry checks | AB-08, AB-21 |
| Controller database | Controller storage | Confidentiality, integrity, backup protection, network isolation | AB-15, AB-22, AB-24 |
| Membership, assigned IPs, routes, compiled policy | Database, controller, authorized agents | Authorized changes, narrow distribution, atomic audit of admin changes | AB-03, AB-11, AB-12, AB-18 |
| Account password hashes and API token hashes | Controller database | No plaintext credential storage; restrict database and backup access | AB-16, AB-22, AB-25 |
| Pre-auth credentials | Enrollment caller and controller verification path | Scope, expiry, usage constraints; no logs or artifact storage | AB-01, AB-21 |
| Sessions, API tokens, passwords, TOTP secrets | Identity and administration paths | Secret handling, request authorization, CSRF defenses for cookie sessions | AB-14, AB-16, AB-25 |
| Audit records | Controller database and authorized audit readers | Admin mutation and event commit together; sensitive values excluded | AB-15, AB-21, AB-24 |
| Release signer identity and verification policy | Dedicated release OIDC identity; versioned trust roots and exact issuer/subject policy at verifier (ADR-028) | Restricted signing authority; shipped Sigstore bundle and offline verification; SG-09/PG-06 details remain open | AB-23 |
| Release binaries and update metadata | Build, distribution, agent updater | Reproducibility from tagged source; signature verification before installation | AB-23 |
| User traffic | Sending and receiving endpoints | End-to-end encryption in transit; no controller or relay plaintext access | AB-03, AB-10, AB-19 |
| Traffic metadata and endpoint candidates | Nodes, controller, relays as needed | Visibility minimization; no claim of metadata anonymity | AB-07, AB-09, AB-12 |
| Local DNS and resolver configuration | Agent and host OS | Authorized name data; preserve correct host resolution behavior | AB-17, AB-20 |

The rule that the controller stores only public keys concerns node key material.
The controller necessarily holds its own TLS and relay-token signing secrets.
It also protects identity secrets required by the accepted authentication design.
None of these exceptions permits storing a node private key at the controller.

## 3. Boundary diagram

```text
 endpoint host                                     reachable infrastructure
 +--------------------+                           +-----------------------+
 | apps / OS / users  |                           | browser / admin CLI   |
 |       | plaintext  |                           +-----------+-----------+
 |       v            |                                       | HTTPS
 | zerohubd <--- CLI  |--- outbound TLS 1.3 / gRPC ---> controller
 | keys, filter, DNS  |                           membership / policy / API
 +----+----------+----+                                       |
      |          |                                           v
      |          +--- relay transport ---> relay          database
      |                  WireGuard ciphertext
      +----------- direct WireGuard ------------> peer zerohubd

 build pipeline ---> signed release ---> updater verifies ---> endpoint
 controller <------ optional OIDC ------> configured identity provider
```

The drawing describes trust boundaries, not a requirement for separate physical hosts.
Controller and relay may share a host; compromise then crosses both roles.

In the reference tunnel deployment, the logical HTTPS/gRPC paths above pass through Cloudflare TLS termination (ADR-034). There is no inner encrypted channel. The origin path from cloudflared to the controller must be authenticated and encrypted; the exact origin authentication method remains open under SG-17.

## 4. Boundary obligations

| Boundary | Untrusted input / risk | Required check at point of use | Specification |
|---|---|---|---|
| Host user to local agent | Privileged socket requests, hostile arguments | Restrict socket to root/Administrators and explicit operator group; validate every request | [Agent](../ARCHITECTURE/03-AGENT.md) |
| Agent to controller | Enrollment claims, signed challenge, candidates, subscriptions | TLS 1.3; machine-key proof; scope every node operation; bound parsing and work | [Control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md) |
| Agent to agent | WireGuard packets, tunnel source, disco probes | Cryptographic authentication; exact AllowedIPs; inbound ACL on every packet | [Data plane](../ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md) |
| Agent to relay | Relay token, destination key, framed ciphertext | Verify controller-signed authorization and expiry; bound frames and forwarding | [Relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md) |
| Browser to controller | Cookie requests, IDs, JSON payloads | Session and CSRF validation; authorization for every API request | [Identity](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) |
| API client to controller | Bearer token and cross-network resource IDs | Token scope and network ownership checks at resource use | [RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md) |
| Controller to database | Queries, migrations, mutations and audit | Protect credentials/files; enforce constraints; commit admin state and audit together | [Data model](../DATABASE/00-DATA-MODEL.md) |
| Controller to OIDC provider | Login response and account mapping | Validate configured provider identity and response before granting local permissions | [Identity](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md) |
| Build pipeline to endpoint | Dependencies, artifacts, signatures, update metadata | Reproducible tagged source, signed release, verification before update installation | [Release process](../DEVOPS/01-CI-CD-AND-RELEASE.md) |

## 5. Trust limits

An uncompromised endpoint trusts the controller to supply membership and policy.
A compromised controller can authorize a rogue peer and change policy.
WireGuard does not independently establish that a peer was approved by an offline administrator.
Proposed ADR-019 network lock is a Phase 5 option; it is not a baseline guarantee.
AB-24 tests and documents this limit rather than claiming that encryption removes it.

Under ADR-034, anyone controlling the Cloudflare account or edge can read and alter control messages, public keys, netmaps and endpoint addresses, enrollment pre-auth keys, console passwords, TOTP submissions, session cookies, and SPA delivery. HttpOnly cookies, TOTP, CSRF tokens and redaction do not protect against the TLS terminator. Machine signatures prove possession of the machine key but do not make a malicious edge harmless; node private keys and plaintext user traffic are not exposed by this TLS termination. The proof signs a canonical, domain-separated transcript bound to a controller-created attempt/session identifier instead of TLS channel binding. Exact transcript fields/encoding and session handoff/limits remain PG-08/SG-02; origin authentication and tunnel enrollment, replay, redaction and long-lived-stream tests remain SG-17.

A malicious relay can observe source addresses, destination node keys, timing, sizes, and connection availability.
It can delay, drop, or replay ciphertext, but must not be able to decrypt or forge accepted user packets.
An authorized exit node or subnet router is an endpoint for routed traffic and can observe traffic at that endpoint.
Approval and ACLs govern that trust; relay confidentiality must not be claimed for an exit operator.

A compromised node host can expose that node's keys and endpoint plaintext.
Zerohub does not promise to protect secrets from the host's root/Administrator.
Authorization must still confine a compromised member's access to other nodes.

## 6. Failure and evidence requirements

No failed traversal, expired credential, or unavailable service permits plaintext fallback.
An unavailable controller does not by itself tear down established tunnels using the last netmap.
Offline expiry and revocation semantics must reconcile that availability behavior with default deny; see SG-01 in the [gap handoff](05-SECURITY-CONTROLS-BASELINE.md#6-open-security-gaps).
No fixed revocation deadline is specified here.

Every security feature carries AB-nn evidence under the [test strategy](../TESTING/00-TEST-STRATEGY.md).
Protocol parsers require size limits and fuzzing; early phases need parser abuse tests even though the Phase 5 campaign broadens coverage.
The [incident playbooks](04-DETECTION-AND-INCIDENT-RESPONSE.md) distinguish trusted evidence from records on a compromised host.
Unresolved choices remain in the [backlog](../../TASKS/BACKLOG.md); this document does not resolve them.
