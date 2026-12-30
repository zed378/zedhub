# 00 — Deployment Topologies

**Status:** Specified

This document defines Zedhub deployment boundaries and the reference topology as of 2026-12-02. It describes the intended installation, not an available deployment artifact. Relay and STUN services are planned for Phase 2. In the target system, member nodes need no public IP address, but the controller and at least one relay must be reachable from every node. The reference controller is behind Cloudflare Tunnel and the relay runs on its own public VPS (ADR-021). A controller with its own public address remains a supported topology.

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
| Store | SQLite WAL accepted by ADR-004 and Q-04 | Single controller with backup/restore; HA and PostgreSQL excluded from 1.0 (ADR-024) |
| Packaging | Static binaries and container images | Reference service management is Compose or systemd |
| TLS | Operator-provisioned certificates | Certificate issuance and renewal are operator responsibilities; controller startup reads certificates, CA material and companion keys through `serve.ReadTLSFile` with a `10 s` deadline (`initial value`, ADR-141), failing closed on timeout |
| Agents | `zedhubd` on member hosts | Root/SYSTEM privileges require protected local control access |
| CLI | `zedhub` on agent hosts | Talks to the local daemon; no remote administration socket implied |

The reference topology uses Cloudflare as an accepted trusted edge (ADR-034); no Zedhub component calls a Cloudflare API. Controller origin and relay certificates are operator-provisioned (ADR-039).

## Connectivity contract

| Flow | Specified transport | Operator responsibility |
|---|---|---|
| Cloudflare to controller origin | HTTPS over private TCP 8443 (`initial value`), never plaintext | ADR-049 and ADR-084 require origin certificate validation, a dedicated cloudflared client certificate and a private listener. With `--origin-mtls`, the controller requires a client certificate chaining to the configured CA (`<= 64 KiB` cert/CA files, `5 s` shutdown timeout, `initial value`, ADR-121). Verification of the dedicated client identity is deferred to Phase 5 (ADR-147). |
| Agent to controller | Direct outbound TLS 1.3 or explicitly configured HTTP CONNECT proxy, then gRPC over end-to-end TLS 1.3 through the controller HTTPS endpoint, TCP 443 (`initial value`) | Agent validates the configured server identity; TLS-inspection certificates are rejected; proxy authentication is explicit (ADR-050) |
| Agent to relay | TLS relay on TCP 443 (`initial value`); the relay on UDP 3479 is deferred (ADR-168, PG-50) | The port is configurable and advertised explicitly |
| Agent to STUN | STUN on UDP 3478 (`initial value`) | Permit selected port; STUN never authorizes forwarding |
| Agent to peer | Authenticated traversal and WireGuard UDP | Permit outbound traffic and corresponding return packets |
| Browser to controller | HTTPS, console and REST API on the same controller endpoint | Distinct paths and correct certificate validation |

Member installations require no inbound port-forward. Router port mappings
through UPnP-IGD, NAT-PMP or PCP are optional traversal attempts, not enrollment
prerequisites. A failed secure path must never produce a plaintext fallback.
TCP 443 alone does not guarantee passage through an authenticated HTTP proxy. ADR-050 specifies direct TLS 1.3 and explicit HTTP CONNECT with end-to-end identity validation and no TLS-inspection trust. The agent uses strict JSON for proxy configuration and supports no authentication or Basic authentication (ADR-081, ADR-093). The operator's gRPC tunnel run remains a Phase 1 exit requirement (ADR-147).

## Required origin mTLS certificates (ADR-084)

The tunnel runs of 2026-12-07 and 2026-12-22 (P1-14, ADR-156) verified idle streams and netmap delivery only. ADR-147 defers ADR-084 origin client-certificate verification and SG-17 to Phase 5 release acceptance. Whether the installed cloudflared can present the required client certificate remains unverified.

The operator's private CA must issue both the controller origin certificate and
the dedicated `cloudflared` client certificate. Keep the CA signing key outside
both service hosts. For certificate rotation, issue replacements from the
operator CA, install the new CA trust material where needed before switching
certificates, replace the controller origin certificate and reload the
controller, then replace the `cloudflared` client certificate and reload
`cloudflared`. Verify the tunnel's mutual-TLS connection and confirm the origin
listener remains private; remove superseded certificates and trust material
after the new connection is verified. No certificate lifetime is prescribed
here.

Under ADR-084, the controller would trust `CF-Connecting-IP` only on a connection
authenticated with the dedicated `cloudflared` client certificate. Under ADR-119
and ADR-121 (PG-36), client address headers (`CF-Connecting-IP`, `X-Forwarded-For`)
remain untrusted in Phase 1 until the real tunnel test shows whether `cloudflared`
can present a client certificate and the dedicated SAN identity check is decided.
The origin listener must not be publicly exposed (ADR-084); this is a deployment requirement, not an observed installation result. Deployment checks must
verify the mandatory tunnel path and header overwrite condition before enabling
per-source admission limits (SG-17).

Controller and relay metrics (Prometheus text `zedhub_*`, ADR-124, ADR-221) are served on a
loopback address only, off by default, and never through the public tunnel. Under ADR-130 (PG-28),
operators run Prometheus and Alertmanager with the alert rule examples in
[`deploy/prometheus`](../../deploy/prometheus/zedhub-alerts.yml); the controller has no built-in notifier.

## Reference deployment (ADR-021)

The owner's chosen deployment splits the two reachable components:

```text
 nodes (behind NAT)                                     nodes (behind NAT)
      |  HTTPS + gRPC TCP 443 (initial value)                     STUN UDP 3478 and relay TCP 443 (`initial value`)
      v                                                           v
 +-------------------+   outbound tunnel   +----------------------------+
 | Cloudflare edge   | <---------------- + | small VPS, public IP       |
 | (terminates TLS)  |                   | | zedhub-relay + STUN       |
 +---------+---------+                   | +----------------------------+
           | cloudflared to HTTPS origin TCP 8443 (initial value)          |
           v                             |
 +-------------------+                   |
 | controller host   |  no inbound port  |
 | zedhub-controller |-------------------+ (relay map points nodes at the VPS)
 +-------------------+
```

- The controller host opens no inbound port; `cloudflared` keeps an outbound tunnel. Cloudflare must have gRPC enabled for the hostname, and long-lived netmap streams must be tested through it (PG-07).
- The relay VPS needs TCP 443 and STUN UDP 3478 (`initial value`), plus its operator-provisioned certificate and an outbound connection to the controller (ADR-166). Authenticated relay UDP 3479 (`initial value`) is deferred and needs no open port in Phase 2 (ADR-168). The UDP ports are independently configurable and advertised explicitly.
- Cloudflare terminates public TLS and is trusted for control-plane and console traffic under ADR-034. Private keys and user traffic are not exposed. Under ADR-049, the origin hop must use mutual TLS, and the listener must be restricted to the tunnel host or network, and the Cloudflare client-address header is trusted for admission limits only when the tunnel path is mandatory and the header is overwritten by Cloudflare; under ADR-119 and ADR-121, Phase 1 keeps client address headers untrusted and uses machine-identity and global limits until dedicated `cloudflared` client-certificate identity is verified. This does not add an inner encrypted channel (ADR-034).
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
host size. Q-02 sets the initial scale [targets](../PERFORMANCE/00-TARGETS-AND-METHOD.md).

## HA is a later option

PostgreSQL and HA controller work (`P5-01`, `P5-02`) were dropped for 1.0 by
Q-04, Q-11, and ADR-024. Any future post-1.0 HA option has no baseline
active-active guarantee. Leadership, stream ownership, migrations and routing
of control sessions need an approved design before an HA deployment can be
documented as supported. ADR-024 closed PG-20 in the
[backlog](../../TASKS/BACKLOG.md).

Controller loss leaves established tunnels using the last netmap, subject to
the offline lease and local key expiry (ADR-045). It prevents fresh authoritative changes.
Relay loss affects paths using that relay. See [failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md).

## Operator acceptance and unresolved choices

| Check | Required evidence |
|---|---|
| Reachability | Real member networks reach controller and a relay without member port-forwarding |
| TLS | Certificate validation and renewal failure are exercised |
| Separation | Controller and relay observe ciphertext only for user traffic |
| Persistence | Restart and isolated restore checks preserve membership and policy |
| Recovery | [Runbooks](03-RUNBOOKS.md) exercised against the selected topology |
| Port allocation | ADR-039 specifies listener ports and endpoints. ADR-084 covers private-CA certificate issuance and rotation. ADR-121 sets a `5 s` shutdown timeout and `64 KiB` cert/CA bounds (`initial value`). ADR-050, ADR-081 and ADR-093 cover TLS and proxy behavior. The P1 tunnel stream run passed on 2026-12-22 (ADR-156). Origin mTLS and header verification are due at P5 release acceptance (ADR-147). Firewall tables remain open. |
| HA design | PG-20 closed. Version 1.0 uses a single controller with backup and restore (ADR-024). |

No Kubernetes operator, hosted offering, L2 bridge or other VPN protocol
compatibility is part of this deployment baseline.
