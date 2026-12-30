# 06 — macOS agent

**This agent has never run on a Mac and is not verified. Platform runs
M-01 to M-10 are open. No signed or notarized package exists. Do not use
this agent in production (ADR-223).**

This guide is an administrator's development verification procedure for
`zedhubd` and `zedhub`, not evidence that installation, networking or recovery
works on macOS. The intended host behavior and platform checks are in the
[macOS specification](../../MEMORY/specs/P4-07-macos-agent.md) and
[ADR-223](../../MEMORY/DECISIONS.md#adr-223--macos-agent).

## Check before installing

- Use a test Mac whose routes and resolver files may be changed, with local
  console access and a backup. No minimum macOS version has been verified.
- Installation, service control and removal require `sudo` (uid 0).
- Build separate `arm64` and `amd64` programs. Start platform verification
  on `arm64`; neither architecture is verified and no universal binary is
  provided (ADR-033).
- Obtain the source, both programs and the controller CA through a trusted
  channel. A checksum detects changes but does not authenticate a builder.
  Unsigned development builds are not releases. Do not disable macOS security
  controls to make an untrusted program run.
- For a local build, use Go 1.27.5 and already provisioned module dependencies.
  For enrollment, have a reachable controller, its identity and CA, and a network ID from its console or API.

## Programs and folders

Build from the repository root on a prepared build host, for example for
Apple silicon:

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o ./dist/macos-arm64/zedhubd ./cmd/zedhubd
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o ./dist/macos-arm64/zedhub ./cmd/zedhub
```

Use `GOARCH=amd64` and a separate output folder for an Intel Mac. A failed
offline build needs its prerequisites supplied before retrying; it is not
an installation success.

Copy the two programs into a dedicated root-owned folder on the Mac:

```sh
sudo install -d -o root -g wheel -m 0755 /Library/Zedhub /Library/Zedhub/bin
sudo install -o root -g wheel -m 0755 ./dist/macos-arm64/zedhubd /Library/Zedhub/bin/zedhubd
sudo install -o root -g wheel -m 0755 ./dist/macos-arm64/zedhub /Library/Zedhub/bin/zedhub
```

Inspect an existing destination before copying or replacing anything. The
daemon program must be a regular executable owned by root, with no group or
other write permission. Every parent up to `/` must also be root-owned and
not writable by group or others. Sticky parents are refused too. No component
may be a symbolic link. Run the copied program by its full path; the installer
does not resolve links in the path returned by `os.Executable` (AB-20).

Do not install the daemon through a Homebrew symlink or assume `/usr/local/bin`
is safe: on Intel Macs with Homebrew, that folder is often writable by a user.
That user could replace what launchd runs as root. A dedicated folder such as
`/Library/Zedhub/bin` avoids changing Homebrew's ownership or permissions.

| Purpose | Path | Owner and mode |
|---|---|---|
| Configuration | `/Library/Application Support/Zedhub/agent.json` | root, 0600 regular file |
| State and private keys | `/Library/Application Support/Zedhub/agent` | root, 0700 directory; files 0600 |
| Local control socket | `/private/var/run/zedhub/agent.sock` | root, 0600, or 0660 for the configured operator group |
| LaunchDaemon | `/Library/LaunchDaemons/com.zedhub.zedhubd.plist` | root, 0644 regular file |
| Error log | `/private/var/log/zedhubd.log` | root, 0600 regular file |
| Managed DNS zones | `/etc/resolver/<zone>` | marked files recorded in `dns-backup.state` |

`/var/log/zedhubd.log`, the plist's error-log path, names the same location
through macOS's `/var` link. The installer creates and checks the log through
the physical `/private/var/log` path without following that link.

## Configuration

Create the folders before loading the configuration:

```sh
sudo install -d -o root -g wheel -m 0755 "/Library/Application Support/Zedhub"
sudo install -d -o root -g wheel -m 0700 "/Library/Application Support/Zedhub/agent"
```

Save the following as a root-owned 0600 regular `agent.json` in that folder.
Replace the example controller values and supply its trusted CA as a
root-owned regular file, not writable by group or others:

```json
{
  "controllerURL": "https://controller.example.invalid",
  "controllerID": "controller.example.invalid",
  "caFile": "/Library/Application Support/Zedhub/controller-ca.crt",
  "stateDir": "/Library/Application Support/Zedhub/agent",
  "dnsMode": "auto",
  "dnsListen": "127.0.0.1:5553"
}
```

Keep pre-auth keys out of the JSON and command arguments. Proxy credentials,
if needed, belong in a separate protected file. Configuration is strict UTF-8
JSON of at most 4096 bytes; unknown or duplicate keys are refused.

Use the default state folder shown above for this procedure. Uninstall's
DNS recovery reads that folder, even when installation used `--config` to
select another configuration file. Do not expect it to discover a custom
`stateDir` after a crash.

The local socket admits root only unless `operatorGroup` explicitly names an
existing group. Membership permits local agent commands, not access to keys
or configuration. Use full paths below so an administrator does not execute
a different program from `PATH`.

## Install and inspect the service

```sh
sudo /Library/Zedhub/bin/zedhubd --install-service
sudo /bin/launchctl print system/com.zedhub.zedhubd
sudo tail -n 100 /private/var/log/zedhubd.log
```

An alternative configuration file can be selected with
`--install-service --config /absolute/path/agent.json`. The installer checks
the program and loads the configuration before writing the plist. It refuses
an existing plist or loaded job. It atomically creates the plist and asks
`launchctl bootstrap system` to load it; a failed bootstrap removes that plist.
The log must already be safe or be absent so installation can create it.
Installation does not truncate an existing log.

`RunAtLoad` means **installation requests an immediate start**. A loaded job
is not proof of a running daemon, and a running daemon is not proof of an
open tunnel. The plist requests restart after a crash or non-zero exit,
with a 10-second throttle and a 25-second exit timeout (initial values).

## Login and daily checks

These are steps to verify on a Mac (M-02), not proven examples:

```sh
sudo /Library/Zedhub/bin/zedhub status
sudo /Library/Zedhub/bin/zedhub up --network NETWORK_UUID --login
sudo /Library/Zedhub/bin/zedhub status
sudo /Library/Zedhub/bin/zedhub ping PEER_NODE_UUID
sudo /Library/Zedhub/bin/zedhub netcheck
sudo /Library/Zedhub/bin/zedhub metrics
```

Replace `NETWORK_UUID` and `PEER_NODE_UUID` with authorized IDs. Confirm the
displayed code and machine fingerprint in the controller console. A pre-auth
key can instead arrive through `--preauth-key-stdin` or a caller-owned 0600
regular file named by `--preauth-key-file`; never put the key in shell history.

Check the actual `utunN` interface reported by status. Its number comes from
the kernel and can change between starts. `interfaceName` does not select a
fixed macOS interface (ADR-223).

## DNS checks

The agent writes one marked `/etc/resolver/<zone>` file
for each internal or split zone. These files direct the system resolver to
`127.0.0.1`, port `5553` (initial value). The agent does not replace the default
resolver or set a search domain. `dnsMode: "none"` leaves host DNS integration
off; `systemd-resolved` and `resolv.conf` modes are not supported on macOS.

Inspect and test through the system resolver, replacing the example name
with a visible node's full DNS name:

```sh
scutil --dns
dscacheutil -q host -a name NODE.NETWORK.zedhub.internal
```

`dig`, `host` and `nslookup` do **not** use `/etc/resolver` files. A direct
query to port 5553 can test the agent listener, but cannot prove that macOS
routes application lookups there. Verify system lookups, unrelated host DNS
and split-zone failure behavior separately (M-08 and M-10).

The state folder's `dns-backup.state` records the filenames and content hashes
before managed files are created. Restore may delete only files whose marker
and hash still match. Externally edited and unrelated files stay untouched.
Do not delete that record to silence a cleanup error, or remove all of
`/etc/resolver`.

## Application firewall

The agent does not change the macOS Application Firewall or `pf`. Both still
apply outside the agent's packet filter. On a test Mac with the Application
Firewall enabled, review its options in System Settings and explicitly allow
the trusted `/Library/Zedhub/bin/zedhubd` for inbound tunnel transport as
needed. Also allow only the server applications this Mac should expose over
the overlay. System Settings labels vary by macOS version.

The Zedhub network policy must allow the same traffic. Keep the firewall
enabled and test both allowed and denied connections; a firewall exception
does not grant Zedhub authorization. Record local exceptions for later removal.

## Stop and remove

`zedhub down` stops the overlay and leaves the daemon and its local socket
running:

```sh
sudo /Library/Zedhub/bin/zedhub down
```

To unload the daemon without deleting its plist:

```sh
sudo /bin/launchctl bootout system/com.zedhub.zedhubd
sudo /bin/launchctl print system/com.zedhub.zedhubd
```

The plist remains for the next boot. After a confirmed stop, this loads the
service again:

```sh
sudo /bin/launchctl bootstrap system /Library/LaunchDaemons/com.zedhub.zedhubd.plist
```

For removal, keep the binaries and state in place until cleanup succeeds:

```sh
sudo /Library/Zedhub/bin/zedhubd --uninstall-service
```

Uninstall requests `bootout`, waits up to 30 seconds (initial value) for the
job to disappear, and only then removes a regular root-owned plist. If the
job stays loaded, it reports busy and removes nothing. The log, configuration
and identity stay. After the job is gone, the command also asks host DNS
recovery to restore managed resolver files, even when the service was already
missing. A repeat can therefore finish DNS cleanup; `service is not installed`
alone is not a DNS cleanup error. Verify this behavior on a Mac.

Do not delete state until DNS recovery is complete. To retain membership for
reinstallation, retain the protected state folder. If retiring the machine,
remove its node in the controller and then run
`sudo /Library/Zedhub/bin/zedhubd --reset-identity` while the service is gone.
After confirming removal, delete only the two installed programs if no longer
needed and review the firewall exceptions you added. No package manager or
uninstaller removes operator-created files for you.

## After a crash

1. Inspect launchd status and the root-only log. Repeated failed starts need
   investigation, not repeated installation or deleting keys.
2. Inspect interfaces and routes with `ifconfig` and `netstat -rn`. The kernel
   is expected to destroy the process's `utunN` with its addresses and routes;
   that cleanup still needs verification on a Mac (M-07).
3. Inspect `scutil --dns`, the managed resolver files and the backup record.
   Stale files can point lookups to an absent listener. The next start
   removes them, and so does `--uninstall-service`. Do not overwrite files another
   administrator changed.
4. Confirm unrelated DNS still works. After a verified restart, check status,
   names and allowed traffic again. A fresh authenticated controller snapshot
   is required before the gate can reopen; cached state is not authorization.

Keep error reports free of keys, pre-auth keys, cookies and configuration
contents. Record the macOS version, architecture, source revision, exit status
and the specific M-01 to M-10 checks actually run. Recovery is unverified.

## Limits

- No advertised subnet routes (`advertiseRoutes`), advertised exit node
  (`advertiseExit`) or use of an exit node. Approved subnet routes offered by
  other nodes are intended to be used as a client; verify them in M-03.
- No signed or notarized `.pkg`, updater, App Store build or NetworkExtension.
- No verified macOS installation, tunnel, DNS, sleep/wake or crash recovery
  result. Cross-compilation and Linux filesystem tests cannot establish these.

See [the test strategy](../TESTING/00-TEST-STRATEGY.md) for evidence boundaries
and [the release policy](01-CI-CD-AND-RELEASE.md) before distributing binaries.
