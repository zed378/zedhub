<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="icon/4-lockup/zedhub-horizontal-dark.svg">
    <img src="icon/4-lockup/zedhub-horizontal-light.svg" alt="Zedhub" width="260">
  </picture>
</h1>

Zedhub is a self-hosted mesh VPN built on WireGuard. It gives your devices private IP addresses and connects them directly where NAT allows it, or through a relay that you run yourself. It works at the IP level (L3). The services are written in Go, the web console in SvelteKit and TypeScript.

> **Pre-release.** There is no signed release, download or package yet; you build from source. The Linux parts are verified by tests and in a NAT lab on one Linux VM, not on real networks or in production. Phases 0 to 3 are accepted and Phase 4 is active. Card status is in [`TASKS/PROGRESS.md`](TASKS/PROGRESS.md).

## Status

| Part | Platform | State on 2026-12-30 |
|---|---|---|
| Agent `zedhubd` and CLI `zedhub` | Linux | Work in the NAT lab |
| Agent and CLI | Windows 10 22H2 and 11, `amd64` | Written, but not run on a Windows test machine yet. No subnet routes or exit nodes ([guide](docs/DEVOPS/04-WINDOWS-AGENT.md)) |
| Agent and CLI | macOS | Written, but never run on a Mac. No subnet routes or exit nodes ([guide](docs/DEVOPS/06-MACOS-AGENT.md)) |
| Controller `zedhub-controller` with web console | Linux | Works in the lab. The console is tested in the browser engines of Playwright, not yet with a screen reader or released browsers |
| Relay `zedhub-relay` | Linux | Works in the lab over TLS on TCP. A UDP relay is not built |
| Linux packages | Linux | You can build them, but their installation is not tested |
| Container images | Linux | Planned |

The build also produces Windows and macOS programs for `arm64`. A successful build does not show that they run.

## What works on Linux today

- Direct connections through NAT with STUN and hole punching, and router port mapping where the router offers it. Some NAT pairs, such as two symmetric NATs, always use a relay.
- Several networks on one controller, each with its own address range and access policy. Policies allow ping, TCP ports and UDP ports; everything else is denied.
- Enrollment with a pre-auth key, or by login with a short code that a person confirms in the console. A network can require approval by an administrator. Node keys expire and can be renewed.
- Names for devices and split DNS, turned on per network.
- Subnet routers and exit nodes, each active only after an administrator approves it. An exit node can read whatever applications do not encrypt themselves.
- Local accounts with a second factor (TOTP), admin roles, scoped API tokens and an audit log with export. Every action in the console is also in the REST API.
- Metrics and Prometheus alert rules. The metrics listeners of the controller and the relay are off by default and accept loopback addresses only ([details](docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md)).

Not built yet: OIDC login (optional), backup and restore tooling, and an updater. L2 bridging, mobile apps, a hosted service, Kubernetes operators and compatibility with other VPN clients are [out of scope](docs/PLAN/01-PRODUCT-SCOPE.md#excluded-capabilities).

## How it works

```mermaid
flowchart LR
    A["Device A<br/>zedhubd"]
    B["Device B<br/>zedhubd"]
    C["zedhub-controller<br/>networks, policy, public keys"]
    R["zedhub-relay<br/>STUN and forwarding"]
    A -- "control, outbound TLS" --> C
    B -- "control, outbound TLS" --> C
    A <== "WireGuard, direct" ==> B
    A -. "WireGuard inside TLS" .-> R
    B -. "WireGuard inside TLS" .-> R
```

1. The agent creates its keys on the device and enrolls with the controller. It opens outbound connections only, so devices need no public address.
2. The controller sends each agent its addresses, the peers it may talk to, and its packet filter rules.
3. With a relay configured, traffic starts on the relay path and moves to a direct path once a probe succeeds. If the direct path is lost, traffic returns to the relay.

Every device must be able to reach the controller and at least one relay. The [reference deployment](docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md) puts the controller behind a Cloudflare Tunnel and the relay on its own server. Zedhub does not require Cloudflare.

## Build

You need Git, Bash and the Go version in [`go.mod`](go.mod). The console also needs Node 26 and npm 12. On Windows, use Git Bash or WSL.

```bash
make console                  # optional; without it the controller serves a placeholder page
go build -o bin/ ./cmd/...    # the four programs for this computer
./bin/zedhub --help
```

`make build-all` compiles for every platform in the build matrix, into `dist/`.

## Test

The `make` targets need GNU make. `make test` and `make test-abuse` also need a C compiler for the race detector.

| Command | What it does |
|---|---|
| `bash scripts/setup.sh --install` | Installs the pinned development tools in `.tools/bin` |
| `make check` | Formatting, lint, static analysis, vulnerability and protocol checks |
| `make test` | Unit tests and integration tests that need no privileges |
| `make test-abuse` | Tests for the abuse cases of the threat model. A complete run needs root on Linux |
| `make console-check` | Console unit tests, and browser tests against a real local controller |
| `make site-check` | Tests of the landing page and the documentation pages |
| `make test-lab` | Checks the simulated NAT types. Needs root on a dedicated Linux machine |

For the browser tests, first run `make console`, then `npx playwright install chromium firefox webkit` in `console/`. There is no CI, so contributors record the results of their local runs ([ADR-025](MEMORY/DECISIONS.md#adr-025--no-ci-for-now)).

## Try it in the lab

The shortest way to see an overlay run is the lab script. Use a Linux VM that you can throw away. It needs root, Go, Python 3, iproute2, `strace` and `nftables` 1.1.3 or 1.1.6, the only versions that the Linux agent accepts.

```bash
sudo bash test/lab/overlay/run.sh
```

The script builds the programs and starts a controller and several agents in separate network namespaces with synthetic keys. It enrolls the agents, sends traffic between them, and removes the namespaces at the end. If `sudo` does not find Go, add its folder to the `PATH` of root. The [overlay lab guide](test/lab/overlay/README.md) explains the scenarios, and the [NAT lab guide](test/lab/README.md) covers relays, DNS, subnet routes and exit nodes.

The [Linux installation guide](docs/DEVOPS/05-LINUX-INSTALLATION.md) covers packages that you build yourself with `make packages`. Their installation is tested in containers of Debian 13, Ubuntu 26.04 and Fedora 43 only. The agent does not support Ubuntu 24.04, whose `nftables` is too old. To set up a host without them, read the [agent configuration](docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md#local-agent-invocation-contract) and the commands in the lab script. Once `zedhubd` runs, enrollment looks like this:

```bash
sudo ./bin/zedhub up --controller https://controller.example.invalid \
    --network <network-uuid> --preauth-key-file <path>
sudo ./bin/zedhub status
sudo ./bin/zedhub ping <node-id>
```

## Security model in brief

- Private keys stay on the device that created them. The controller stores public keys only.
- The controller and the relays never see user traffic in plaintext. If no secure path exists, the connection fails.
- The receiving agent checks every packet against the policy. An agent learns about a peer only if the policy lets the two communicate.
- You must trust the controller for membership: whoever takes it over can add a device to a network. A network lock against this is only [proposed](MEMORY/DECISIONS.md) (ADR-019).
- A relay sees which devices exchange traffic, and how much, but not the content.
- In the reference deployment, Cloudflare terminates TLS and can read control traffic, including console passwords. It cannot read private keys or user traffic.

The [threat model](docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md) and the [abuse cases](docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) have the details. No external security review has taken place; it is planned for Phase 5. To report a vulnerability, follow [SECURITY.md](SECURITY.md).

## Repository map

| Path | Contents |
|---|---|
| `cmd/` | Entry points of the four programs |
| `internal/` | Agent, controller, relay, CLI and shared packages |
| `proto/` | Protocol definitions and generated Go code |
| `console/` | Source of the web console |
| [`site/`](site/README.md) | Landing page and documentation pages, served at <https://zedhub.zedth.my.id> |
| [`deploy/`](deploy/README.md) | systemd files, Prometheus example and alert rules |
| [`icon/`](icon/README.md) | The mark of Zedhub and how to use it |
| `scripts/`, `test/` | Build and check scripts, abuse tests, NAT lab |
| [`docs/`](docs/README.md) | Specification: architecture, protocol, API, security, operations |
| [`TASKS/`](TASKS/README.md) | Task cards, progress and open questions |
| [`MEMORY/`](MEMORY/README.md) | Decisions, change records and feature specifications |

## Read more

- [Project context](docs/PLAN/00-PROJECT-CONTEXT.md) and [system architecture](docs/ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md)
- [Management API](docs/API/01-MANAGEMENT-API.md) and [web console](docs/FRONTEND/00-CONSOLE.md)
- [Access policies](docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md)
- [Roadmap](docs/PLAN/05-IMPLEMENTATION-ROADMAP.md) and [open questions and gaps](TASKS/BACKLOG.md)

The documents in `docs/` describe the target system, so they can be ahead of the code. `TASKS/PROGRESS.md` says what is done.

## Contributing

Read [`AGENTS.md`](AGENTS.md) first. Its rules apply to people and to coding agents. In short:

- Start from a task card in `TASKS/` and the documents that it names. If they leave a question open, add it to the [backlog](TASKS/BACKLOG.md) instead of deciding it silently.
- Changes to keys, protocol, policy, enrollment, the relay or the data model need a written specification and tests for their abuse cases.
- Write documents, comments and commit messages in English. A commit subject starts with the task ID ([conventions](docs/ENGINEERING/03-GIT-AND-REVIEW-CONVENTIONS.md)).
- Never commit secrets, real keys or real user data, and do not copy code from other VPN projects.

## License

Apache-2.0, see [LICENSE](LICENSE).
