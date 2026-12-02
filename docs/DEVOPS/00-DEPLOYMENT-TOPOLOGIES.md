# 00 — Deployment Topologies

**Status:** Specified

This document defines Zedhub deployment boundaries and the reference topology as of 2026-12-02. It describes the intended installation, not an available deployment artifact. Member nodes need no public IP address, but the controller and at least one relay must be reachable from every node. The reference controller is behind Cloudflare Tunnel and the relay runs on its own public VPS (ADR-021). A controller with its own public address remains supported.

## Authority and related documents

| Reference | Authority |
|---|---|
| [System architecture](../ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md) | Component relationships and trust boundaries |
| [Relay](../ARCHITECTURE/06-RELAY.md) | Ciphertext forwarding and relay selection |
| [Decisions](../../MEMORY/DECISIONS.md) | ADR-003, ADR-004, ADR-008, ADR-017, ADR-021, ADR-039 |
| [Backlog](../../TASKS/BACKLOG.md) | Q-01, Q-03, Q-04, Q-11 and deployment gaps |

## Optional single-host deployment (ADR-039)

```text
Member behind NAT ---- outbound TLS ----+
                                       | Reachable Linux VPS
Member behind CGNAT -- outbound TLS ----+-- zedhub-controller
                                       +-- zedhub-relay
Member A <====== WireGuard direct ======> Member B
Member A ---> relay: WireGuard ciphertext ---> Member B
```

| Element | Specification | Limitation |
|---|---|---|
| Controller | `zedhub-controller`, Linux amd64/arm64; shared HTTPS endpoint for gRPC service routes and REST/console paths | Single coordination authority; TCP 443 (`initial value`) binds one public address |
| Relay | `zedhub-relay`, Linux amd64/arm64 | TCP 443 (`initial value`) binds a separate address; failure affects relay paths |
| Store | SQLite WAL default proposed by ADR-004 | Q-04 must confirm storage choice |
| Packaging | Static binaries and container images | Reference service management is Compose or systemd |
| TLS | Operator-provisioned certificates | Certificate issuance and renewal are operator responsibilities |
| Agents | `zedhubd` on member hosts | Root/SYSTEM privileges require protected local control access |
| CLI | `zedhub` on agent hosts | Talks to the local daemon; no remote administration socket implied |

The reference topology uses Cloudflare as an accepted trusted edge (ADR-034); no Zedhub component calls a Cloudflare API. Controller origin and relay certificates are operator-provisioned (ADR-039).

## Connectivity contract

| Flow | Specified transport | Operator responsibility |
|---|---|---|
| Cloudflare to controller origin | HTTPS over private TCP 8443 (`initial value`), never plaintext | Operator-provisioned certificate; authentication is open SG-17 |
| Agent to controller | Outbound gRPC over TLS 1.3 through the controller HTTPS endpoint, TCP 443 (`initial value`) | Agent is configured with the controller URL only; trusted certificates and HTTP/2 support |
| Agent to relay | TLS relay on TCP 443 (`initial value`) and authenticated relay on UDP 3479 (`initial value`) | Both ports are configurable and advertised explicitly |
| Agent to STUN | STUN on UDP 3478 (`initial value`) | Permit selected port; STUN never authorizes forwarding |
| Agent to peer | Authenticated traversal and WireGuard UDP | Permit outbound traffic and corresponding return packets |
| Browser to controller | HTTPS, console and REST API on the same controller endpoint | Distinct paths and correct certificate validation |

Member installations require no inbound port-forward. Router port mappings
through UPnP-IGD, NAT-PMP or PCP are optional traversal attempts, not enrollment
prerequisites. A failed secure path must never produce a plaintext fallback.
TCP 443 alone does not guarantee passage through an authenticated HTTP proxy. Proxy and TLS-inspection support remain PG-11. gRPC through Cloudflare Tunnel requires verification under PG-07.

## Reference deployment (ADR-021)

The owner's chosen deployment splits the two reachable components:

```text
 nodes (behind NAT)                                     nodes (behind NAT)
      |  HTTPS + gRPC TCP 443 (initial value)                     STUN UDP 3478 and relay TCP 443 / UDP 3479 (`initial value`) |
      v                                                           v
 +-------------------+   outbound tunnel   +----------------------------+
 | Cloudflare edge   | <---------------- + | small VPS, public IP       |
 | (terminates TLS)  |                   | | zedhub-relay + STUN       |
 +---------+---------+                   | +----------------------------+
           | cloudflared to HTTPS origin TCP 8443 (initial value)          |
           v                             |
 +-------------------+                   |
 | controller host   |  no inbound port  |
 | zedhub-controller|-------------------+ (relay map points nodes at the VPS)
 +-------------------+
```

- The controller host opens no inbound port; `cloudflared` keeps an outbound tunnel. Cloudflare must have gRPC enabled for the hostname, and long-lived netmap streams must be tested through it (PG-07).
- The relay VPS needs TCP 443, STUN UDP 3478 and authenticated relay UDP 3479 (`initial value`), plus its operator-provisioned certificate. The UDP ports are independently configurable and advertised explicitly.
- Cloudflare terminates public TLS and is trusted for control-plane and console traffic under ADR-034. Private keys and user traffic are not exposed. SG-17 origin authentication remains open; it does not add an inner encrypted channel (ADR-034).
- A deployment without Cloudflare (controller with its own public address) stays supported.

## Controller with several relays

```text
                     controller + authoritative database
                         | signed relay map / netmaps
              +----------+-----------+
              |                      |
         relay host A            relay host B
              ^                      ^
              +----- member nodes ---+
                    outbound sessions
```

Agents select a home relay by measured latency. Relay location and bandwidth
cost are Q-03. Relay credentials authorize forwarding; they do not give a relay
access to traffic plaintext. Relays are not independent membership authorities.

Separate hosts reduce shared failure exposure but add certificate, token-key
distribution, monitoring and operating work. Capacity is measured against
[performance targets](../PERFORMANCE/00-TARGETS-AND-METHOD.md), not inferred from
host size. First-installation scale remains Q-02.

## HA is a later option

PostgreSQL and HA controller work belong to Phase 5, conditional on Q-04 and
Q-11. No baseline active-active guarantee follows from choosing PostgreSQL.
Leadership, stream ownership, migrations and routing of control sessions need
an approved design before an HA deployment can be documented as supported.
These details are open gap PG-20 in the [backlog](../../TASKS/BACKLOG.md).

Controller loss leaves established tunnels using the last netmap, subject to
local key expiry and enforcement. It prevents fresh authoritative changes.
Relay loss affects paths using that relay. See [failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md).

## Operator acceptance and unresolved choices

| Check | Required evidence |
|---|---|
| Reachability | Real member networks reach controller and a relay without member port-forwarding |
| TLS | Certificate validation and renewal failure are exercised |
| Separation | Controller and relay observe ciphertext only for user traffic |
| Persistence | Restart and isolated restore checks preserve membership and policy |
| Recovery | [Runbooks](03-RUNBOOKS.md) exercised against the selected topology |
| Port allocation | PG-07: listener ports, endpoint and initial port plan are specified by ADR-039; SG-17 origin authentication, PG-11 proxy/TLS-inspection support, gRPC-through-Tunnel verification, and firewall/certificate tables remain open |
| HA design | PG-20: controller ownership and failover semantics remain unspecified |

No Kubernetes operator, hosted offering, L2 bridge or other VPN protocol
compatibility is part of this deployment baseline.
