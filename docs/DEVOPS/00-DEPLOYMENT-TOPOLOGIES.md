# 00 — Deployment Topologies

**Status:** Specified — needs owner decision

This document defines Zerohub deployment boundaries and the reference topology as of 2026-12-02. It describes the intended installation, not an available deployment artifact. Member nodes need no public IP address, but the controller and at least one relay must be reachable from every node. A VPS with a public address is the reference; a port-forward or reverse tunnel is an alternative subject to Q-01.

## Authority and related documents

| Reference | Authority |
|---|---|
| [System architecture](../ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md) | Component relationships and trust boundaries |
| [Relay](../ARCHITECTURE/06-RELAY.md) | Ciphertext forwarding and relay selection |
| [Decisions](../../MEMORY/DECISIONS.md) | ADR-003, ADR-004, ADR-008, ADR-017 |
| [Backlog](../../TASKS/BACKLOG.md) | Q-01, Q-03, Q-04, Q-11 and deployment gaps |

## Single-host reference

```text
Member behind NAT ---- outbound TLS ----+
                                       | Reachable Linux VPS
Member behind CGNAT -- outbound TLS ----+-- zerohub-controller
                                       +-- zerohub-relay
Member A <====== WireGuard direct ======> Member B
Member A ---> relay: WireGuard ciphertext ---> Member B
```

| Element | Specification | Limitation |
|---|---|---|
| Controller | `zerohub-controller`, Linux amd64/arm64 | Single coordination authority per installation |
| Relay | `zerohub-relay`, Linux amd64/arm64 | Can share controller host; failure then affects both services |
| Store | SQLite WAL default proposed by ADR-004 | Q-04 must confirm storage choice |
| Packaging | Static binaries and container images | Reference service management is Compose or systemd |
| TLS | ACME automatic certificates or operator-supplied certificates | Domain, certificate source and validation method remain Q-01 |
| Agents | `zerohubd` on member hosts | Root/SYSTEM privileges require protected local control access |
| CLI | `zerohub` on agent hosts | Talks to the local daemon; no remote administration socket implied |

Everything is self-hosted. No third-party SaaS is a runtime dependency.
ACME and optional external OIDC have their own reachability requirements;
operator-supplied certificates and local accounts remain the specified alternatives.

## Connectivity contract

| Flow | Specified transport | Operator responsibility |
|---|---|---|
| Agent to controller | Outbound gRPC over TLS 1.3, TCP 443 | Reachability, trusted certificates and HTTP/2 support |
| Agent to relay | TLS over TCP 443 and UDP | Reachability for the supported relay transports |
| Agent to STUN | STUN binding requests answered by relays | Permit selected STUN transport and port once PG-07 is closed |
| Agent to peer | Authenticated traversal and WireGuard UDP | Permit outbound traffic and corresponding return packets |
| Browser to controller | HTTPS, console and REST API | Same-origin access and correct certificate validation |

Member installations require no inbound port-forward. Router port mappings
through UPnP-IGD, NAT-PMP or PCP are optional traversal attempts, not enrollment
prerequisites. A failed secure path must never produce a plaintext fallback.
TCP 443 alone does not guarantee passage through an authenticated HTTP proxy;
proxy and TLS-inspection behavior remain PG-07.

## Reference deployment (ADR-021)

The owner's chosen deployment splits the two reachable components:

```text
 nodes (behind NAT)                                     nodes (behind NAT)
      |  HTTPS + gRPC 443                     UDP relay + STUN,   |
      v                                       TLS 443 fallback    v
 +-------------------+   outbound tunnel   +----------------------------+
 | Cloudflare edge   | <---------------- + | small VPS, public IP       |
 | (terminates TLS)  |                   | | zerohub-relay + STUN       |
 +---------+---------+                   | +----------------------------+
           | cloudflared tunnel          |
           v                             |
 +-------------------+                   |
 | controller host   |  no inbound port  |
 | zerohub-controller|-------------------+ (relay map points nodes at the VPS)
 +-------------------+
```

- The controller host opens no inbound port; `cloudflared` keeps an outbound tunnel. Cloudflare must have gRPC enabled for the hostname, and long-lived netmap streams must be tested through it (PG-07).
- The relay VPS needs its relay UDP port, the STUN port, and TCP 443 open, and its own certificate (ACME on the VPS).
- Cloudflare terminates TLS and can read control-plane traffic, including pre-auth keys and console logins. Private keys and user traffic are not exposed. Whether an end-to-end layer is added inside TLS is SG-17, decided before P1-05.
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
| Port allocation | PG-07: listener ports, TCP 443 sharing, STUN ports, proxy support and ACME validation remain unspecified |
| HA design | PG-20: controller ownership and failover semantics remain unspecified |

No Kubernetes operator, hosted offering, L2 bridge or other VPN protocol
compatibility is part of this deployment baseline.
