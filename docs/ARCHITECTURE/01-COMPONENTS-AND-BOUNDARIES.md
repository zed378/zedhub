# 01 — Components and Boundaries

**Status:** Specified

This document assigns responsibilities and trust boundaries to Zedhub components at the 2026-12-02 baseline. It supplies the boundary checks for feature specifications and reviews, alongside the [system architecture](00-SYSTEM-ARCHITECTURE.md) and [assets catalog](../SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md).

## Component catalog

| Component | Binary or surface | Target host | Owns |
|---|---|---|---|
| Controller | `zedhub-controller` | Linux amd64/arm64 | Networks, membership, public keys, IPAM, policy compilation, netmap distribution, REST API, embedded console |
| Relay | `zedhub-relay` | Linux amd64/arm64 | WireGuard ciphertext forwarding, STUN binding responses |
| Agent | `zedhubd` | Linux, Windows, macOS | Node private keys, control session, WireGuard, traversal, path choice, receiving filter, local DNS |
| CLI | `zedhub` | Agent host | Local `up`, `down`, `status`, `ping <peer>`, and `netcheck` commands through agent socket |
| Admin CLI | `zedhub-controller admin ...` | Controller host | Bootstrap and break-glass administration |
| Console | Embedded browser application | Browser against controller | Administrator workflows backed by the REST API |

Linux agent architectures are amd64, arm64, and armv7.
Windows 10/11 uses Wintun; macOS uses utun (ADR-016).
Q-09 requires all three agent platforms for 1.0 (ADR-033). Windows and macOS are planned for Phase 4.
ADR-018 and Q-07 select the console stack for Phase 4.

## Responsibility limits

| Component | Must not own or do | Reason |
|---|---|---|
| Controller | Store node private keys, terminate user tunnels, forward plaintext user traffic | Coordination authority is separate from endpoint encryption |
| Relay | Decrypt WireGuard payloads, authorize network membership, grant ACL access | Transport service is not a membership or policy authority |
| Agent | Grant its own membership, approve routes, widen AllowedIPs beyond approved state | Local possession of a device is not administrator authority |
| CLI | Bypass privileged socket checks or independently mutate agent networking | Host networking and secrets belong to the daemon boundary |
| Console | Implement console-only capabilities or rely on hidden buttons for authorization | Every capability must exist in the REST API |
| Database | Serve as a data-plane transport | Stores coordination and administration state only |

All executable components are Go in one module with a pinned toolchain (ADR-001).
The planned browser console uses TypeScript strict and a static SvelteKit build embedded with `go:embed`.
The [repository structure](../ENGINEERING/01-REPOSITORY-STRUCTURE.md) defines planned source ownership; these source directories are not evidence of implementation.

## Interface catalog

| Boundary | Interface | Authentication / authorization |
|---|---|---|
| Agent to controller | Outbound gRPC over TLS 1.3, TCP 443 | Server TLS verification, machine-key signature over the attempt-bound challenge transcript (ADR-034, ADR-054), membership-scoped control access |
| Agent to peer | WireGuard UDP plus disco coordination | Node-key WireGuard identity; disco-key authenticated encryption; receiving ACL |
| Agent to relay | TLS/TCP 443 or UDP | Controller-signed relay token; no anonymous relay access |
| Agent to STUN | Binding requests to relay STUN service | STUN endpoint discovery does not confer peer identity or membership |
| CLI to agent | Local control socket | root/Administrators or explicitly configured operator group |
| Browser/API client to controller | HTTPS REST `/api/v1`, embedded console | Session cookie or API token; route authorization; CSRF protection for cookie sessions |
| Controller to database | Repository interface | Controller host/database access controls; network scope constraints |
| Controller to optional identity provider | OIDC | Provider validation and account mapping per identity specification |
| Build pipeline to artifacts | Tagged builds and signed release artifacts | Reproducibility and signature verification before updater installation |

Transport framing, nonce binding, and replay rules belong in the [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md).
Relay framing and token details belong in the [relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md).
On Linux, `/run/zedhub/agent.sock` is `root:root` mode `0600` by default or `root:<operator-group>` mode `0660` with an explicitly configured group (ADR-044). See the [agent document](03-AGENT.md).

## Secret placement

| Secret class | Custodian | Exposure rule |
|---|---|---|
| Machine, node, disco private keys | Generating node | Never sent to controller, relay, another node, or logs |
| Controller TLS private key | Controller deployment | Infrastructure secret; never part of a netmap |
| Relay-token signing key | Controller deployment | Signs admission evidence; never distributed with relay verification material |
| Password hashes, API token hashes, account/TOTP state | Controller identity and storage boundary | Protected according to identity and key-management contracts |
| Admin session/API token/pre-auth key values | Issuing/authenticating surfaces and authorized holder | Never logged or committed; exact issuance contracts are specified separately |
| Release signer identity | Dedicated GitHub release account | Planned keyless signing with Sigstore cosign and offline bundle verification (ADR-023, ADR-028, ADR-064) |

See [key management](../SECURITY/03-KEY-MANAGEMENT.md) for storage, rotation, and recovery requirements.
The prohibition on node private-key transfer does not imply that the controller has no infrastructure secrets.
User plaintext exists only at endpoints; a selected subnet router or exit node is an endpoint with the traffic exposure described in the [routing specification](07-ADDRESSING-AND-ROUTING.md).

## Tenancy and policy boundary

The controller hosts multiple networks, with one network per node in the baseline.
Every management lookup and mutation must enforce global or network-scoped authority as applicable.
The relay's ability to forward a packet is not permission for the destination agent to accept it.
The destination checks peer identity, source address binding, and inbound packet policy.

The controller supplies only peers a node is authorized to talk to.
For a one-way P1 echo grant, both endpoints receive a minimal reciprocal peer view. Only the granted direction may initiate (ADR-029, [data-plane document](04-DATA-PLANE-WIREGUARD.md)).
Unrelated nodes stay invisible.

## Boundary verification

| Boundary concern | Required evidence |
|---|---|
| Control identity and resource limits | AB-02, AB-04, AB-05 |
| Tunnel source binding | AB-03 |
| Traversal and relay admission | AB-06, AB-07, AB-08, AB-10 |
| Cross-network administration and packet policy | AB-11, AB-12, AB-15 |
| Host privilege and secret handling | AB-20, AB-21 |
| Controller membership compromise | AB-24, with pre-network-lock limitation explicit |

Test definitions come from the [abuse catalog](../SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md).
Execution evidence belongs in [MEMORY](../../MEMORY/README.md), not in a change to this target specification's status.
