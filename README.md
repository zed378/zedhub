# Zedhub

A self-hosted L3 mesh VPN under development. The design uses WireGuard for encrypted traffic between devices, with direct paths where NAT traversal succeeds and self-hosted relays where it does not.

> **Status: Phase 3, policy, identity and DNS, is complete in the lab; Phase 4, console, routing and platforms, has started.** The owner accepted the Phase 3 exit (ADR-212). Linux agents connect through NAT, use a relay over TCP/TLS when no direct path works, and recover after a network change. This was tested in a NAT lab on one Linux VM, not on real networks. It is no production release. See [`TASKS/PROGRESS.md`](TASKS/PROGRESS.md) for card status.

## Intended capabilities

This list describes the target system. Implemented so far, for Linux only: an overlay with policies for ping, TCP and UDP ports, NAT traversal and relays. The controller also has local accounts with a second factor and an HTTP API to manage networks, nodes, keys, users, roles, relays and policies, to approve devices and to read the audit log. Scripts can use that API with scoped tokens. Keys expire, and devices can find each other by name. A device can give others access to the network behind it, or to the internet as an exit node, after an administrator approves it. The web console lets people sign in, set up the second factor and confirm a device. Its administration screens and the Windows and macOS agents are not available yet.

- Groups devices into **networks**. Each network has its own address range (IPv4 from 100.64.0.0/10 by default, plus an IPv6 ULA prefix), its own access policy, and its own administrators. One controller hosts many networks.
- Runs an **agent** on every device. The agent holds the device's private keys and opens only outbound connections, so a device behind several layers of NAT can still join.
- Connects devices **directly** where possible: agents discover their public addresses through STUN, exchange candidates through the controller, and punch through NAT with authenticated probes. Router port mapping (UPnP-IGD, NAT-PMP, PCP) is used when the router offers it.
- Falls back to a **self-hosted relay** when no direct path exists, for example between two symmetric NATs. Relays carry WireGuard ciphertext over UDP or over TLS on TCP 443, so they also work on networks that block UDP.
- Applies a **default-deny policy**: a device is told about a peer only if it may talk to it, and the receiving agent filters every inbound packet.
- Gives devices **names** (`<name>.<network>.zedhub.internal`, ADR-209) through a resolver inside the Linux agent. An administrator turns it on for each network.
- Has **subnet routers** and **exit nodes**, each active only after an administrator approves it. An exit node can read what applications do not encrypt themselves. If it fails, internet traffic is blocked until the user decides otherwise.

## The rendezvous point

In the target system, member devices need no public IP. The controller and at least one relay must be reachable from every device. The reference design (ADR-021) puts the controller behind a Cloudflare Tunnel with no public inbound origin port and the relay with STUN on its own VPS, because STUN must see real UDP source addresses. A controller with its own public address is an alternative specified topology; Zedhub does not require Cloudflare. The December 7 tunnel checks verified idle streams and netmap delivery only. ADR-147 defers origin mTLS verification (ADR-084) and trusted source attribution (SG-17) to Phase 5.

```text
       laptop (home NAT)                      server (office, CGNAT)
   +---------------------+                 +---------------------+
   | zedhubd            |                 | zedhubd            |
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
   |  zedhub-controller   networks, nodes, public keys, policy,   |
   |                       netmap stream, REST API, web console    |
   |  zedhub-relay        STUN + forwarding of WireGuard          |
   |                       ciphertext when no direct path exists   |
   +---------------------------------------------------------------+
```

## Planned full-system enrollment

The sequence below describes the target system, including administration in the console. Today a separately running Linux daemon handles enrollment through the local CLI. For an interactive login, a person confirms the code of the device in the console.

1. An administrator creates a pre-auth key in the console or API, or the user signs in interactively through the controller's login page.
2. `zedhub up` asks the running agent to enroll; the agent generates its keys locally and connects outbound to the controller over TLS on port 443.
3. The agent proves its identity by signing a server challenge with its machine key. If the network requires approval, the device waits as `pending` until an administrator approves it.
4. The controller assigns stable addresses and streams the **netmap**: the peers this device may reach, their public keys, their endpoint candidates, and the inbound packet filter.
5. The agent configures WireGuard, starts on the relay path immediately, and upgrades to a direct path when a probe succeeds.

Established tunnels are required to continue with the last netmap only within the offline lease and key-expiry bounds (ADR-045). The S6 controller restart test on `615a4b8` lost one probe, within the ADR-140 budget. New devices, policy changes, and key rotation require the controller.

## Target components

Roles and platforms below describe the intended system, not shipped platform support. Only the Linux userspace WireGuard backend is wired (ADR-118). The console has no administration screens yet, and local DNS works on Linux only.

| Component | Binary | Runs on | Role |
|---|---|---|---|
| Controller | `zedhub-controller` | Linux server, reachable address | Networks, nodes, public keys, IP allocation, policy compilation, netmap distribution, REST API, embedded web console |
| Relay | `zedhub-relay` | Linux server, reachable address | STUN responses and forwarding of encrypted packets between nodes without a direct path |
| Agent | `zedhubd` | Linux, Windows, macOS | Private keys, control session, WireGuard interface, NAT traversal, packet filter, local DNS |
| CLI | `zedhub` | Same hosts as the agent | `up`, `down`, `status`, `ping <node-id\|overlay-address\|name>`, `netcheck` through a local socket restricted to administrators and an explicitly configured operator group |
| Admin CLI | `zedhub-controller admin ...` | Controller host | Bootstrap, network, pre-auth key, node and grant administration |
| Console | embedded in the controller | Browser | Administration UI. Every console action also exists in the REST API |

The Go services are intended to ship as binaries and container images managed with Docker Compose or systemd. The console uses SvelteKit and TypeScript (ADR-018). Packaging and platform support require release evidence (ADR-133); compilation alone does not establish runtime support. Decisions are recorded in [`MEMORY/DECISIONS.md`](MEMORY/DECISIONS.md).

## Security model in brief

- Private keys never leave the device that generated them. The controller stores public keys only.
- The controller and relays never see plaintext user traffic. If no secure path can be built, the connection fails; there is no plaintext fallback.
- The controller decides membership. A compromised controller can add a rogue device to a network. The optional network lock is proposed for Phase 5 (ADR-019). The threat model in [`docs/SECURITY/`](docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md) states this limit, and the abuse-case catalog lists 26 cases with the phase that tests each one.

## Not in scope

L2/Ethernet bridging and broadcast or multicast emulation, iOS and Android apps, compatibility with ZeroTier, Tailscale, or any other VPN client or protocol, a hosted SaaS offering, and Kubernetes operators. Those projects are compared as prior art in [`docs/PLAN/08-PRIOR-ART.md`](docs/PLAN/08-PRIOR-ART.md); no code is taken from them.

## Repository layout

| Path | Contents | State |
|---|---|---|
| [`docs/`](docs/README.md) | The specification: plan, architecture, protocol, API, database, security, authorization, observability, console, DevOps, engineering, testing, performance | Specified |
| [`TASKS/`](TASKS/README.md) | Task conventions, progress board, backlog, and phase cards | Phase 4 active; see progress board |
| [`MEMORY/`](MEMORY/README.md) | Decisions, change records, changelog, templates, feature specifications | Ongoing implementation evidence |
| [`AGENTS.md`](AGENTS.md) | Rules for AI coding agents and contributors | Active |
| `cmd/`, `internal/`, `pkg/`, `proto/`, `console/`, `deploy/`, `scripts/`, `test/lab/` | Commands, packages, protocol schemas, web console, deployment assets, and lab tooling | Foundation and Phase 1 Go code, systemd unit (`deploy/systemd/zedhubd.service`), and lab tooling exist (`pkg/` is a placeholder); capability acceptance remains phase-gated |

## Roadmap

| Phase | Goal |
|---|---|
| P0 Foundation | Go module, local gates (no CI, ADR-025), cross-platform builds, the NAT lab, protobuf checks, release-signing skeleton |
| P1 Core overlay | Controller, control protocol, Linux agent, CLI, direct connectivity when one side is reachable |
| P2 NAT traversal and relay | STUN, hole punching, relay over UDP and TCP/TLS, path upgrade, roaming, `netcheck` |
| P3 Policy, identity, DNS | Local accounts with TOTP, optional OIDC, admin roles, ACL policy, key expiry, internal DNS, audit API |
| P4 Console, routing, platforms | Web console, API tokens, subnet routers, exit nodes, Windows and macOS agents, packages |
| P5 Hardening and release | Backup and restore, proposed network lock, fuzzing, external review, 1.0 (no HA controller for 1.0, ADR-024) |

A phase starts only after the previous one meets its exit criteria ([`docs/PLAN/05-IMPLEMENTATION-ROADMAP.md`](docs/PLAN/05-IMPLEMENTATION-ROADMAP.md)).

## Where to start

1. [`docs/PLAN/00-PROJECT-CONTEXT.md`](docs/PLAN/00-PROJECT-CONTEXT.md) and [`docs/ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md`](docs/ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md) for the design.
2. [`TASKS/PROGRESS.md`](TASKS/PROGRESS.md) for what is in scope now, and [`TASKS/BACKLOG.md`](TASKS/BACKLOG.md) for the remaining open questions and gaps.
3. [`AGENTS.md`](AGENTS.md) before changing anything.

## License

Apache-2.0 ([LICENSE](LICENSE), [ADR-022](MEMORY/DECISIONS.md)).
