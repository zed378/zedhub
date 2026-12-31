# 05 — Linux installation

**No signed release exists yet. Installation, upgrade, downgrade, removal and
purge are tested in amd64 containers of Debian 13, Ubuntu 26.04 and Fedora 43
([round 111](../../MEMORY/records/2026-12-30-P4-09-round111-agent-from-packages.md)),
not on real hosts and not on ARM. This is no production deployment
acceptance (ADR-222).**

Install only the roles needed on a host:

| Package | Architectures | Service | State (root, 0700) |
|---|---|---|---|
| `zedhub` (daemon and CLI) | amd64, arm64, armv7 | `zedhubd.service` | `/var/lib/zedhub/agent` |
| `zedhub-controller` | amd64, arm64 | `zedhub-controller.service` | `/var/lib/zedhub/controller` |
| `zedhub-relay` | amd64, arm64 | `zedhub-relay.service` | `/var/lib/zedhub/relay` |

The agent needs `nftables` 1.1.3 or 1.1.6 and refuses every other version
(ADR-227). Debian 13, Fedora 43 and Ubuntu 26.04 have one of them. **The agent
cannot be installed on Ubuntu 24.04**, which has 1.0.9; the controller and
the relay can. Check with `nft --version` before an update of the system: with
an unlisted version the agent keeps its gate closed after the next start.

Programs go in `/usr/bin`, units in `/usr/lib/systemd/system`. Packages do
not create users or groups, change networking, generate keys, enable or
start services. You supply configuration and certificates.

## Check before installing

Keep the source commit, build manifest, SBOM and `SHA256SUMS`. In the
package output folder, verify all files:

```sh
sha256sum --check SHA256SUMS
```

Stop on any missing or changed file. A checksum does **not** authenticate
the builder; obtain it through a trusted channel. Do not treat unsigned
artifacts as production releases. Future signed releases also need the
offline Sigstore checks in [the release policy](01-CI-CD-AND-RELEASE.md).

Install one exact file for your role and architecture; replace this filename:

```sh
sudo apt install ./zedhub_VERSION_linux_amd64.deb
# Or, on an RPM host:
sudo dnf install ./zedhub_VERSION_linux_amd64.rpm
```

`apt` and `dnf` also install what the package needs, which `dpkg` and `rpm` do
not. The `./` is required.

Use `zedhub-controller` or `zedhub-relay` in the filename for those roles.

## Agent

Create a root-owned 0600 regular `/etc/zedhub/agent.json`. Keep `/etc/zedhub`
root-owned 0755. Replace the example hostname and supply the trusted CA:

```json
{
  "controllerURL": "https://controller.example.invalid",
  "controllerID": "controller.example.invalid",
  "caFile": "/etc/zedhub/controller-ca.crt",
  "stateDir": "/var/lib/zedhub/agent"
}
```

If the certificate of a relay comes from a private CA, add `"relayCAFile"` with
that CA. Without it the agent uses the CA list of the operating system for
relays, not `caFile` (ADR-177).

Keep pre-auth keys out of this file and proxy credentials in a separate
root-only file. Then:

```sh
sudo systemctl enable --now zedhubd.service
sudo systemctl status zedhubd.service
sudo zedhub status
sudo zedhub up --network NETWORK_UUID --login
```

Replace `NETWORK_UUID` with the network ID shown in the controller console
or management API. Confirm the device in the console. The socket stays
root-only unless you explicitly configure an existing operator group;
the package grants no access.

### Plain `/etc/resolv.conf` (ADR-209)

With `systemd-resolved`, no exception is needed. For a plain
`/etc/resolv.conf`, internal DNS needs this drop-in:

```sh
sudo systemctl edit zedhubd.service
```

```ini
[Service]
ReadWritePaths=/etc
```

```sh
sudo systemctl daemon-reload
sudo systemctl restart zedhubd.service
sudo zedhub status
```

This permits atomic resolver-file replacement. Without it, `/etc` stays
read-only and DNS is reported unavailable. Stopping the agent restores
managed host settings without overwriting an externally replaced resolver file.

## Controller

Edit `/etc/zedhub/controller.env` (root, 0600). It is one systemd options
variable, not a shell script. Replace the example ID; never put secrets in it.
Defaults:

- `/var/lib/zedhub/controller/controller.db` for SQLite and its sidecars;
- `/etc/zedhub/controller.pepper`, an existing root-owned 0600, 32-byte file;
- `/etc/zedhub/controller.crt` and `/etc/zedhub/controller.key` for the
  operator-provisioned TLS chain and root-only private key;
- `127.0.0.1:8443` for the private HTTPS origin.

Provision the pepper outside the database folder and retain it for upgrades
and backups; never regenerate it to fix startup. Keep private keys root-owned
0600. The service can write its state folder and private temporary directory,
not `/etc`.

```sh
sudo systemctl start zedhub-controller.service
sudo zedhub-controller admin bootstrap
sudo systemctl enable zedhub-controller.service
sudo systemctl status zedhub-controller.service
```

Bootstrap once; the first start creates and migrates SQLite. For accounts
and the console, add `--totp-key-file` (a separate root-owned 0600, 32-byte
file outside the database folder) and `--public-origin` (the real HTTPS
origin). Use `admin user create-owner --help` for owner setup, not a password
in the environment. For relays, use `admin relay-key` commands and set
`--relay-key-dir` outside the database folder. Restart after changing options
or controller TLS files.

For a public listener or Cloudflare Tunnel, follow
[deployment topologies](00-DEPLOYMENT-TOPOLOGIES.md). The controller answers
HTTPS with TLS 1.3 and HTTP/2 only. A tunnel therefore needs an `https://`
service, the CA of the controller certificate as its CA pool, the name in that
certificate as the origin server name, and "HTTP2 connection" switched on.
Without them the tunnel answers 400 or 502. Origin mTLS verification
and SG-17 remain open for Phase 5. Do not expose the private origin or disable
TLS checks. Metrics are off unless explicitly configured on loopback.

## Relay

Create a root-owned 0600 regular `/etc/zedhub/relay.json`. Start with:

```json
{
  "stunListen": ["0.0.0.0:3478"],
  "identityDir": "/var/lib/zedhub/relay"
}
```

```sh
sudo install -d -o root -g root -m 0700 /var/lib/zedhub/relay
sudo zedhub-relay --config /etc/zedhub/relay.json --print-identity
```

This operator command creates the identity if absent and prints its public
key only. Register it using the controller's `admin relay add`. Add `relayId`,
`controllerId`, `controllerUrl` and (for a private CA) `caFile` to the JSON.
For authenticated TLS forwarding, add this field to the same object:

```json
"relay": {
  "listen": ["0.0.0.0:443"],
  "tlsCertFile": "/etc/zedhub/relay.crt",
  "tlsKeyFile": "/etc/zedhub/relay.key"
}
```

Use regular PEM files, not renewal symlinks; keep the private key root-owned
0600. `identityDir` must stay within `/var/lib/zedhub/relay`; CA and TLS files
can stay under `/etc/zedhub`. Open the chosen TCP relay and UDP STUN ports
yourself; the package does not change the firewall. STUN alone does not relay.

```sh
sudo systemctl enable --now zedhub-relay.service
sudo systemctl status zedhub-relay.service
# After replacing the regular certificate and key files safely:
sudo systemctl reload zedhub-relay.service
```

Reload sends SIGHUP for TLS; JSON changes need a restart. Check state freshness
and TLS reload events with [the relay runbooks](03-RUNBOOKS.md).

## Upgrade and rollback

**Back up first.** For the controller, run
`sudo systemctl start zedhub-controller-backup.service` and check the new file
with `admin restore --check` ([backup and restore](02-BACKUP-AND-RESTORE.md)).
Keep a restricted, offline copy of `/etc/zedhub` and any external key and
certificate paths, and for agents and relays also of their state. Keep the
previous verified package.

Verify checksums, then use `dpkg --install` or `rpm --upgrade` with one exact
filename. A running service restarts once; a stopped service stays
stopped. Start explicitly if stopped for backup. Agent restarts
interrupt tunnels. Check service status and redacted logs: a failed start
does not fail the package transaction. Review `.rpmnew` files or dpkg config
prompts before restarting.

Rollback installs the previous package (`rpm --oldpackage --upgrade` for RPM).
Agent and relay downgrade is allowed. Controller migrations cannot be undone;
an older controller refuses a newer schema. Do not delete state or force a
schema downgrade to make it start.

## Remove and purge

```sh
sudo dpkg --remove zedhub-controller
# Or:
sudo rpm --erase zedhub-controller
```

Substitute `zedhub` or `zedhub-relay` as needed. Removal stops and disables
the service; scripts leave operator-created files and state untouched.
`dpkg --remove` retains the packaged configuration. A later
`dpkg --purge zedhub-controller` removes the package-owned `controller.env`,
**not** operator-created keys, certificates or databases.

With RPM, an upgrade keeps your changes to `controller.env`. Erasing the
package removes an unchanged `controller.env` and renames a changed one to
`controller.env.rpmsave`. Rename it back before you install the package again.
Other roles may still use the shared parent folders.

## Containers

The controller and the relay also exist as images for amd64 and arm64, with
Compose files in [`deploy/compose`](../../deploy/compose/controller.yaml).
They are tested with Docker 29 on amd64, but not yet with the network of the
host and not on arm64. There is no image of the agent.

An image holds one static program and its license texts, no shell and no
certificates. It uses the folders, files and modes of this guide, so keep
to the sections above, but without the package on the same host: both would
use the same state and ports. Create the state folder first; Compose
refuses to start without it.

```sh
sha256sum --check SHA256SUMS
sudo install -d -o root -g root -m 0700 /var/lib/zedhub/controller
sudo docker load --input zedhub-controller_VERSION_linux_amd64.image.tar
export ZEDHUB_VERSION=VERSION   # as "docker load" prints it, with "-" for "~"
sudo -E docker compose --file deploy/compose/controller.yaml up --detach
sudo -E docker compose --file deploy/compose/controller.yaml exec zedhub-controller \
  /usr/bin/zedhub-controller admin bootstrap
```

Options of the controller are in `command` of the Compose file, not in
`controller.env`. Replace the example ID there.

For the relay use `relay.yaml` and `/var/lib/zedhub/relay`. Always set `caFile`
in `relay.json`, also for a public certificate, because the image has no list
of public authorities. Then:

```sh
sudo -E docker compose --file deploy/compose/relay.yaml run --rm zedhub-relay \
  --config /etc/zedhub/relay.json --print-identity
sudo -E docker compose --file deploy/compose/relay.yaml kill --signal HUP zedhub-relay
```

The second command reloads the certificate. Both services use the network of
the host: the controller stays on `127.0.0.1`, and STUN sees the real address of
a node. The root of the container is read-only, and `NET_BIND_SERVICE` is the
only capability. User namespace remapping and rootless engines are not
supported, because key files must belong to root of the host.

Images have names below `localhost/`, so no registry can answer for them. To
upgrade, back up as described above, load the new image, change `ZEDHUB_VERSION`
and run `up --detach` again. Keep the previous image for a rollback; the limits
for controller migrations are the same.

## Tarball

Verify checksums, inspect the file list and read the included role README.
Copy `usr/` and `etc/` to `/usr/` and `/etc/`, preserving recorded root ownership
and modes; never overwrite existing configuration. Run `systemctl daemon-reload`
and configure/start as above, or supervise the command yourself without
systemd. Tarball upgrades and removal are manual: stop first, replace/remove
only the role's binaries and unit, and retain configuration and state.
