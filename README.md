# Zerohub

A self-hosted mesh VPN. Devices behind NAT, CGNAT, home routers, or mobile hotspots join a private network without port forwarding and without a public IP address. Traffic between devices is end-to-end encrypted with WireGuard and goes directly from device to device when NAT traversal succeeds. When it fails, the traffic goes through a relay you host, which forwards ciphertext it cannot read.

> **Status: specification only.** The production design is written in [`docs/`](docs/README.md). No code exists yet. The active phase is Phase 0, Foundation (see [`TASKS/PROGRESS.md`](TASKS/PROGRESS.md)).

## What it does

- Groups devices into **networks**. Each network has its own address range (IPv4 from 100.64.0.0/10 by default, plus an IPv6 ULA prefix), its own access policy, and its own administrators. One controller hosts many networks.
- Runs an **agent** on every device. The agent holds the device's private keys and opens only outbound connections, so a device behind several layers of NAT can still join.
- Connects devices **directly** where possible: agents discover their public addresses through STUN, exchange candidates through the controller, and punch through NAT with authenticated probes. Router port mapping (UPnP-IGD, NAT-PMP, PCP) is used when the router offers it.
- Falls back to a **self-hosted relay** when no direct path exists, for example between two symmetric NATs. Relays carry WireGuard ciphertext over UDP or over TLS on TCP 443, so they also work on networks that block UDP.
- Applies a **default-deny policy**: a device is told about a peer only if it may talk to it, and the receiving agent filters every inbound packet.
- Gives devices **names** (`<node>.<network>.zh.internal` by default) through a resolver inside the agent.
- Adds **subnet routers and exit nodes** in a later phase, each one active only after an administrator approves it.

## The rendezvous point

Member devices need no public IP. The controller and at least one relay do need to be reachable from every device, because that is where devices find each other. The reference deployment (ADR-021) puts the controller behind a Cloudflare Tunnel, so its host has no open inbound port, and runs the relay with STUN on its own small VPS, because STUN must see real UDP source addresses. A controller with its own public address also works; Zerohub does not depend on Cloudflare.

```text
       laptop (home NAT)                      server (office, CGNAT)
   +---------------------+                 +---------------------+
   | zerohubd            |                 | zerohubd            |
   | private keys stay   |                 | private keys stay   |
   | here                |                 | here                |
   +----+-----------+----+                 +----+-----------+----+
        |           |   WireGuard, direct      |           |
        |           +========(after hole ======+           |
        |                     punching)                    |
        | outbound TLS 443                                 | outbound TLS 443
        v (control: keys, policy, peer list)               v
   +---------------------------------------------------------------+
   |  VPS with a reachable address (self-hosted)                   |
   |  zerohub-controller   networks, nodes, public keys, policy,   |
   |                       netmap stream, REST API, web console    |
   |  zerohub-relay        STUN + forwarding of WireGuard          |
   |                       ciphertext when no direct path exists   |
   +---------------------------------------------------------------+
```

## How a device joins

1. An administrator creates a pre-auth key in the console or API, or the user signs in interactively through the controller's login page.
2. `zerohub up` starts the agent, which generates its keys locally and connects outbound to the controller over TLS on port 443.
3. The agent proves its identity by signing a server challenge with its machine key. If the network requires approval, the device waits as `pending` until an administrator approves it.
4. The controller assigns stable addresses and streams the **netmap**: the peers this device may reach, their public keys, their endpoint candidates, and the inbound packet filter.
5. The agent configures WireGuard, starts on the relay path immediately, and upgrades to a direct path when a probe succeeds.

If the controller goes down, established tunnels keep working with the last netmap. New devices, policy changes, and key rotation wait until it returns.

## Components

| Component | Binary | Runs on | Role |
|---|---|---|---|
| Controller | `zerohub-controller` | Linux server, reachable address | Networks, nodes, public keys, IP allocation, policy compilation, netmap distribution, REST API, embedded web console |
| Relay | `zerohub-relay` | Linux server, reachable address | STUN responses and forwarding of encrypted packets between nodes without a direct path |
| Agent | `zerohubd` | Linux, Windows, macOS | Private keys, control session, WireGuard interface, NAT traversal, packet filter, local DNS |
| CLI | `zerohub` | Same hosts as the agent | `up`, `down`, `status`, `ping <peer>`, `netcheck` through a local socket restricted to administrators |
| Admin CLI | `zerohub-controller admin ...` | Controller host | Bootstrap and break-glass administration |
| Console | embedded in the controller | Browser | Administration UI. Every console action also exists in the REST API |

Everything is written in Go, shipped as static binaries and container images, and deployed with Docker Compose or systemd. The reasons for these choices are recorded in [`MEMORY/DECISIONS.md`](MEMORY/DECISIONS.md) (ADR-001 to ADR-020).

## Security model in brief

- Private keys never leave the device that generated them. The controller stores public keys only.
- The controller and relays never see plaintext user traffic. If no secure path can be built, the connection fails; there is no plaintext fallback.
- The controller decides membership. Until the optional network lock (Phase 5, ADR-019) exists, a compromised controller can add a rogue device to a network. The threat model in [`docs/SECURITY/`](docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md) states this limit, and the abuse-case catalog lists 25 cases with the phase that tests each one.

## Not in scope

L2/Ethernet bridging and broadcast or multicast emulation, iOS and Android apps, compatibility with ZeroTier, Tailscale, or any other VPN client or protocol, a hosted SaaS offering, and Kubernetes operators. Those projects are compared as prior art in [`docs/PLAN/08-PRIOR-ART.md`](docs/PLAN/08-PRIOR-ART.md); no code is taken from them.

## Repository layout

| Path | Contents | State |
|---|---|---|
| [`docs/`](docs/README.md) | The specification: plan, architecture, protocol, API, database, security, authorization, observability, console, DevOps, engineering, testing, performance | Specified |
| [`TASKS/`](TASKS/README.md) | Task conventions, the progress board, the backlog of open questions and gaps, and six phase files with 66 task cards | No task started |
| [`MEMORY/`](MEMORY/README.md) | Decision log (20 ADRs), change records, changelog, templates, feature specifications | Baseline 2026-12-02 |
| [`AGENTS.md`](AGENTS.md) | Rules for AI coding agents and contributors | Active |
| `cmd/`, `internal/`, `pkg/`, `proto/`, `console/`, `deploy/`, `scripts/`, `test/lab/` | Go commands, packages, protocol schemas, console source, deployment files, the network-namespace NAT lab | Not created yet (P0-01) |

## Roadmap

| Phase | Goal |
|---|---|
| P0 Foundation | Go module, CI, cross-platform builds, the NAT lab, protobuf checks, release-signing skeleton |
| P1 Core overlay | Controller, control protocol, Linux agent, CLI, direct connectivity when one side is reachable |
| P2 NAT traversal and relay | STUN, hole punching, relay over UDP and TCP/TLS, path upgrade, roaming, `netcheck` |
| P3 Policy, identity, DNS | Local accounts with TOTP, optional OIDC, admin roles, ACL policy, key expiry, internal DNS, audit API |
| P4 Console, routing, platforms | Web console, API tokens, subnet routers, exit nodes, Windows and macOS agents, packages |
| P5 Hardening and release | Backup and restore, network lock, fuzzing, external review, 1.0 (no HA controller for 1.0, ADR-024) |

A phase starts only after the previous one meets its exit criteria ([`docs/PLAN/05-IMPLEMENTATION-ROADMAP.md`](docs/PLAN/05-IMPLEMENTATION-ROADMAP.md)).

## Where to start

1. [`docs/PLAN/00-PROJECT-CONTEXT.md`](docs/PLAN/00-PROJECT-CONTEXT.md) and [`docs/ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md`](docs/ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md) for the design.
2. [`TASKS/PROGRESS.md`](TASKS/PROGRESS.md) for what is in scope now, and [`TASKS/BACKLOG.md`](TASKS/BACKLOG.md) for the remaining open questions and gaps.
3. [`AGENTS.md`](AGENTS.md) before changing anything.

## License

Apache-2.0 ([ADR-022](MEMORY/DECISIONS.md)). The `LICENSE` file is added before the first public release.
