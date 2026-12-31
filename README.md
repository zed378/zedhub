<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="icon/4-lockup/zedhub-horizontal-dark.svg">
    <img src="icon/4-lockup/zedhub-horizontal-light.svg" alt="Zedhub" width="260">
  </picture>
</h1>

Zedhub is a mesh VPN that you host yourself. It is built on WireGuard. Your laptops, servers and home machines get private IP addresses and talk to each other as if they were on one network, wherever they are. Traffic goes directly from device to device when their routers allow it, and through a relay of your own when they do not. No hosted service is involved.

> **Pre-release.** There is no signed release or download yet, so you build Zedhub from source. The Linux parts are tested in a lab on one Linux machine and in containers, not on real networks or in production. Nobody outside the project has reviewed the code yet.

Website and documentation, in English and Indonesian: <https://zedhub.zedth.my.id>

**Contents:** [What it is for](#what-it-is-for) · [How it works](#how-it-works) · [Features](#features) · [Security](#security) · [Platforms](#platforms) · [Requirements](#requirements) · [Get started](#get-started) · [Commands](#commands) · [Development](#development) · [Limits](#limits)

## What it is for

- Reach a server or a home machine that has no public address, without opening a port on its router.
- Connect servers in different places over an encrypted private network.
- Open one office or home subnet to selected devices, through a machine that already stands there.
- Send the internet traffic of a device out through another machine of yours.
- Decide per device, person or group which ports are open, instead of trusting everybody who is connected.

Zedhub carries IP traffic (layer 3). It does not bridge Ethernet and does not forward broadcasts.

## How it works

Zedhub consists of four programs:

| Program | Runs on | What it does |
|---|---|---|
| `zedhubd` | Every device | The agent. Holds the keys, runs the WireGuard tunnel, finds paths and filters packets |
| `zedhub` | Every device | The command line for the agent: join, status, ping, exit nodes |
| `zedhub-controller` | One Linux server | Keeps networks, devices, public keys, addresses and access rules. Serves the web console and the REST API. Stores its data in SQLite |
| `zedhub-relay` | One or more Linux servers | Tells devices their outside address (STUN) and forwards encrypted packets when no direct path exists |

```mermaid
flowchart LR
    A["Device A<br/>zedhubd"]
    B["Device B<br/>zedhubd"]
    C["zedhub-controller<br/>networks, rules, public keys"]
    R["zedhub-relay<br/>STUN and forwarding"]
    A -- "control, outbound TLS" --> C
    B -- "control, outbound TLS" --> C
    A <== "WireGuard, direct" ==> B
    A -. "WireGuard inside TLS" .-> R
    B -. "WireGuard inside TLS" .-> R
```

**Joining.** The agent creates its keys on the device and sends only the public keys to the controller. The controller gives the device its addresses. The device opens outbound connections only, so it needs no public address and no open port.

**Learning about others.** The controller works out for each device which other devices it may talk to, and sends it only those, together with the rules for its packet filter. When a rule changes, connected devices receive the change.

**Finding a path.** Traffic starts on the relay, so two devices can talk at once. Meanwhile both collect the addresses where they might be reached: their own, the outside address that the relay sees, and a port that the router opens on request. They send test packets to each other. When a direct path answers reliably, traffic moves to it. If a second direct path is clearly faster, traffic moves there. If a direct path fails, traffic returns to the relay.

**When something is down.** Without a direct path and a relay, the connection fails. It never continues unencrypted. If the controller is unreachable, devices keep their existing connections for a limited time, at most 24 hours, and then stop until they reach it again.

## Features

### Networks and addresses

- Several separate networks on one controller, each with its own IPv4 range, IPv6 range, devices and rules.
- Fixed addresses for each device, assigned by the controller. You choose the IPv4 range, from `/16` to `/26`.

### Joining and device lifetime

- Join with a key that expires and, unless you choose otherwise, works once, or by login: the device shows a short code, and a person confirms it in the web console.
- A network can require the approval of an administrator for each new device.
- Device keys expire, after 180 days by default. They can be replaced without joining again.
- Administrators can disable, expire or remove a device.

### Access rules

- Everything is denied until a rule allows it.
- Rules are one JSON document per network. They name devices, tags, groups, users or address ranges, and allow ping, TCP ports or UDP ports.
- A policy can contain its own tests, such as "this device must not reach that port". A policy that fails them is refused.
- Earlier versions of a policy are kept.

This policy lets one device open port 443 on another, and checks that port 22 stays closed:

```json
{
  "version": 1,
  "groups": [],
  "allow": [
    {
      "sources": ["node:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"],
      "destinations": ["node:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"],
      "protocol": "tcp",
      "destinationPorts": [443]
    }
  ],
  "tests": [
    {
      "source": "node:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      "destination": "node:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      "protocol": "tcp",
      "destinationPort": 22,
      "expect": "deny"
    }
  ]
}
```

### Connections

- NAT traversal with STUN and hole punching, and port requests to the router over PCP, NAT-PMP and UPnP.
- A relay over TLS on TCP port 443 for pairs that cannot connect directly, such as two devices behind symmetric NATs.
- Recovery after a device changes its network.
- Devices behind an HTTP `CONNECT` proxy can reach the controller and the relay through it.
- `zedhub netcheck` shows what a device can reach.

### Names, subnets and exit nodes

- Names for devices, and split DNS that sends chosen domains to chosen servers. Both are off until you turn them on for a network.
- Subnet routers make a local network behind a device reachable.
- Exit nodes carry the internet traffic of other devices. If the exit node is lost, that traffic stops instead of leaving another way.
- A subnet route or an exit node works only after an administrator approves it.

### Administration

- A web console and a REST API. Every action in the console is also in the API.
- Four roles: owner, network administrator, network auditor and member.
- Local accounts with a second factor (TOTP) and recovery codes. The second factor is required for owners and network administrators.
- API tokens limited to chosen permissions and, if you want, to one network.
- An audit log of every change, with filters and export. Entries are kept for 365 days.
- Prometheus metrics and ready-made alert rules. The metrics are off by default and are served on loopback addresses only.

## Security

- **Private keys stay on the device that created them.** The controller stores public keys only.
- **The controller and the relays cannot read your traffic.** WireGuard encrypts it from device to device.
- **The receiving device checks every packet** against the rules. Access does not depend on the sender behaving well.
- **A device learns only about devices that share a rule with it.**
- **Logs and metrics contain no keys, passwords, tokens or session cookies.** Automated tests look for them.

You should also know what Zedhub does not protect against:

- The controller decides who is a member. Whoever takes it over can add a device to a network.
- A relay sees which devices exchange traffic, when and how much, but not the content.
- An exit node can read whatever applications do not encrypt themselves.
- If you put a service in front of the controller that ends TLS, such as a tunnel provider, that service can read and change control traffic and read console passwords. It cannot read private keys or traffic between devices.

The [threat model](docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md) has the details. To report a vulnerability, follow [SECURITY.md](SECURITY.md).

## Platforms

| Part | Platform | State |
|---|---|---|
| Agent and command line | Linux `amd64`, `arm64`, `armv7` | Tested in the lab and in containers on `amd64`. The other two are only compiled |
| Agent and command line | Windows 10 and 11, `amd64` | Tested once on one Windows 11 virtual machine, with a Linux device on the other side. Windows 10 is not tested. No subnet routes or exit nodes ([guide](docs/DEVOPS/04-WINDOWS-AGENT.md)) |
| Agent and command line | macOS | Written, but never run on a Mac. No subnet routes or exit nodes ([guide](docs/DEVOPS/06-MACOS-AGENT.md)) |
| Controller and web console | Linux `amd64`, `arm64` | Tested in the lab on `amd64`. The console is tested in automated browsers, not with a screen reader |
| Relay | Linux `amd64`, `arm64` | Tested in the lab on `amd64` |
| Packages (deb, rpm, tar) and container images | Linux | You build them yourself. Packages are tested in `amd64` containers of Debian 13, Ubuntu 26.04 and Fedora 43, images with Docker. The agent has no image |

In the lab, all 25 ordered pairs of five common router types connected: 20 directly and 5 through the relay. The [test evidence](https://zedhub.zedth.my.id/docs/evidence/) shows each pair, the measured times and what the lab cannot show.

## Requirements

**Devices (Linux):** systemd, root access, and `nftables` 1.1.3 or 1.1.6. The agent refuses other versions. Debian 13, Ubuntu 26.04 and Fedora 43 have a supported one; Ubuntu 24.04 does not.

**Servers:** a controller that every device can reach over HTTPS, and at least one relay with a public address. Both can share one server. The usual ports:

| Port | For |
|---|---|
| TCP 443, or another port that you choose | Controller |
| TCP 443 on the relay | Forwarded traffic |
| UDP 3478 on the relay | STUN |
| UDP 51820 on a device | WireGuard. You do not need to open it on the router |

The controller needs a TLS certificate, from a public or a private authority. It can also run behind a tunnel or a proxy that speaks HTTP/2 over TLS 1.3 to it ([deployment options](docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md)).

## Get started

### Build

You need Git, Bash and the Go version named in [`go.mod`](go.mod). The web console also needs Node 26 and npm 12, and the packages need GNU make. On Windows, use Git Bash or WSL.

```bash
git clone https://github.com/zed378/zedhub.git
cd zedhub
bash scripts/setup.sh --install   # development tools, in .tools/bin
make console                      # optional; without it the controller shows a placeholder page
make wintun                       # optional; adds the Wintun driver for a Windows archive
make packages                     # deb, rpm, tar, images and the Windows zip, in dist/packages
```

The Windows zip holds both programs, the driver and `INSTALL.txt` with the steps. It is not signed.

To build only the programs for your own computer, run `go build -o bin/ ./cmd/...`.

### Set up a network

The [quickstart](https://zedhub.zedth.my.id/docs/quickstart/) has every command for one server and two devices. In short:

1. Install `zedhub-controller` and `zedhub-relay` on the server and start the controller.
2. Create a network:

   ```bash
   zedhub-controller admin bootstrap
   zedhub-controller admin network create --name home --ipv4-prefix 100.64.10.0/24
   ```

   Then register the relay and start it. The quickstart shows its configuration.

3. Create one key for each device:

   ```bash
   zedhub-controller admin preauth-key create --network home \
     --pepper-file /etc/zedhub/controller.pepper
   ```

4. Install `zedhub` on each device, name the controller in `/etc/zedhub/agent.json`, and join:

   ```bash
   sudo systemctl enable --now zedhubd
   sudo zedhub up --network NETWORK_ID --preauth-key-file /root/zedhub.key
   ```

5. Allow the first device to reach the second, then try it:

   ```bash
   zedhub-controller admin grant create --network home \
     --source FIRST_NODE_ID --dest SECOND_NODE_ID    # on the server
   sudo zedhub ping SECOND_NODE_ID                   # on the first device
   ```

For a lasting setup with accounts and the console, read the [Linux installation guide](docs/DEVOPS/05-LINUX-INSTALLATION.md).

### Try it without two devices

This script builds a controller and several devices inside one Linux machine, sends traffic between them and removes everything at the end. Use a machine that you can throw away. It needs root, Go, Python 3, iproute2, `strace` and a supported `nftables`.

```bash
sudo bash test/lab/overlay/run.sh
```

## Commands

On a device:

| Command | What it does |
|---|---|
| `zedhub up` | Joins a network or connects again. `--login` joins with a short code, `--rotate-key` replaces the keys |
| `zedhub down` | Disconnects. The agent keeps running |
| `zedhub status` | Shows the addresses, the devices you may reach and the kind of path to each |
| `zedhub ping <device>` | Tests a device by name, ID or address |
| `zedhub netcheck` | Shows what the device can reach: relays, outside address, router |
| `zedhub exit list`, `exit set <device>`, `exit clear` | Shows, selects or leaves an exit node |
| `zedhub metrics` | Prints the metrics of the agent |

Add `--json` for output that a script can read. On the server, `zedhub-controller admin` manages networks, devices, keys, relays and users without the console. Every command explains its options with `--help`. The [command reference](https://zedhub.zedth.my.id/docs/cli/) lists them all.

## Development

The services are written in Go, the web console in SvelteKit and TypeScript. The protocol between devices, controller and relays is defined with Protocol Buffers.

| Path | Contents |
|---|---|
| `cmd/` | Entry points of the four programs |
| `internal/` | Agent, controller, relay, command line and shared packages |
| `proto/` | Protocol definitions and the generated Go code |
| `console/` | Web console |
| [`deploy/`](deploy/README.md) | systemd units, Compose files, package inputs, Prometheus alert rules |
| `test/` | Security tests, package tests and the [network lab](test/lab/README.md) |
| [`docs/`](docs/README.md) | Architecture, protocol, API, security and operations |
| [`site/`](site/README.md) | Website and user documentation |

| Command | What it does |
|---|---|
| `make check` | Formatting, static analysis, vulnerability and protocol checks |
| `make test` | Unit tests and integration tests that need no root. Needs a C compiler |
| `make test-abuse` | Tests that attack the programs. A complete run needs root on Linux |
| `make console-check` | Tests of the console in three browser engines |
| `make test-lab` | Complete networks with simulated routers, from joining to routing. Needs root on a Linux machine that you can throw away. `LABS="relay acl"` runs only some of them |

To learn how the parts fit together, start with the [system architecture](docs/ARCHITECTURE/00-SYSTEM-ARCHITECTURE.md), the [management API](docs/API/01-MANAGEMENT-API.md) and the [access policies](docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md). The documents describe the complete design, so some parts are ahead of the code.

Contributions are welcome. Read the [contributor instructions](AGENTS.md) first. Never commit secrets, real keys or real user data.

## Limits

Not built yet:

- Signed releases. The updater for the Linux archive exists, and refuses everything until there is a release signature to check
- Login through an external identity provider (OIDC)
- A relay over UDP

Not planned: phone apps, Ethernet bridging, a hosted service, Kubernetes operators, and compatibility with the clients of other VPN products.

## License

Apache-2.0, see [LICENSE](LICENSE).
