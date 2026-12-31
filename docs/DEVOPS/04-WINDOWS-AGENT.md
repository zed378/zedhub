# 04 — Windows Agent

**Status:** The platform runs W-01 to W-08 passed on one Windows 11 Pro (build 26200) test machine on 2026-12-31, except the parts under [Not tested](#not-tested). Windows 10 has not been tested. There is no signed release, so do not use this agent in production.

This guide explains how an administrator installs, configures, runs, and removes `zedhubd` and `zedhub` on Windows. Decisions are recorded in ADR-218, ADR-219, ADR-220 and ADR-235.

## Requirements

- Windows 10 22H2 or Windows 11, `amd64`. Only Windows 11 has been tested.
- An elevated prompt (Administrator) for installation, permissions, service control, and removal.
- Windows `arm64` is compiled only (PG-30).
- Windows Server and Windows versions older than 10 22H2 are out of scope.

## Files

`make wintun`, `make build-all` and `make packages` write `zedhub_<version>_windows_amd64.zip` with the files below, both licenses and a short `INSTALL.txt`. You can also copy the files by hand.

Put these three files together in `C:\Program Files\Zedhub`:

- `zedhubd.exe`
- `zedhub.exe`
- `wintun.dll`

`wintun.dll` must be Wintun release `0.14.1`. The agent compares its SHA-256 with the value built into `zedhubd.exe`. If the file is missing or different, `--install-service` refuses. If it changes later, the service still starts, but it does not load the file and `zedhub up` fails.

| Architecture | Built-in SHA-256 for `wintun.dll` (`0.14.1`) |
|---|---|
| `amd64` | `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce` |
| `arm64` | `f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80` |

Create the folder and copy the files from an elevated prompt. If other users can change the program or its folder, `--install-service` refuses.

On a build host, `make wintun` (or `bash scripts/wintun.sh [archive.zip]`) checks the archive and writes `wintun.dll` and `wintun-LICENSE.txt` into `dist\windows-amd64` and `dist\windows-arm64`. Keep `wintun-LICENSE.txt` with the distributed files.

## Configuration and state

The agent reads its configuration from `%ProgramData%\Zedhub\agent.json` and keeps its keys and state in `%ProgramData%\Zedhub\agent`. It finds the ProgramData folder through Windows, not through the environment variable.

### Protected folders

Only SYSTEM (`*S-1-5-18`) and Administrators (`*S-1-5-32-544`) may have access. Create both folders from an elevated prompt before you save any file:

```cmd
mkdir "C:\ProgramData\Zedhub\agent"
icacls "C:\ProgramData\Zedhub" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
icacls "C:\ProgramData\Zedhub\agent" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
```

If `mkdir` says that the folder already exists, find out who created it. The agent refuses a folder that belongs to another account.

Files that you create in these folders from an elevated prompt get the same protection. A file that you move there keeps its old access list, so copy it instead. After saving `agent.json`, set its access list as well:

```cmd
icacls "C:\ProgramData\Zedhub\agent.json" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F"
```

`icacls` with only a path shows the result. No other account may appear.

`caFile` and `proxyFile` may be readable by other users, but not writable.

### Example `agent.json`

Save this file as `C:\ProgramData\Zedhub\agent.json`, replacing the placeholders with your controller values:

```json
{
  "controllerURL": "https://controller.example",
  "controllerID": "controller.example",
  "caFile": "C:\\ProgramData\\Zedhub\\ca.pem"
}
```

Required fields:

- `controllerID`: opaque controller identity string.
- `caFile`: absolute Windows path (with a drive letter) to the controller CA bundle.

Optional fields accepted by the Windows agent:

- `controllerURL`: `https://` URL with no path, query, fragment, or userinfo. If omitted, pass `--controller` on the first `zedhub up`.
- `relayCAFile`: absolute path to a relay CA bundle.
- `proxyFile`: absolute path to a proxy configuration file.
- `stateDir`: defaults to `%ProgramData%\Zedhub\agent`.
- `operatorGroup`: local group name allowed to use the local control pipe (see [Operators](#operators)).
- `listenPort`: UDP port, default `51820`.
- `interfaceName`: adapter name (1 to 15 ASCII letters, digits, `_`, or `-`), default `zedhub0`.
- `portMapping`: `true` (default) or `false`.
- `dnsMode`: `auto` (default) or `none`.
- `dnsListen`: numeric loopback `address:port`, default `127.0.0.55:53`. Windows NRPT requires port `53`.

The configuration file must be valid UTF-8 JSON, at most 4096 bytes, with no unknown or duplicate keys.

## Service

From an elevated prompt, install and start the service:

```cmd
"C:\Program Files\Zedhub\zedhubd.exe" --install-service
sc.exe start zedhubd
```

The service runs as `LocalSystem`, starts automatically with Windows, and restarts after a failure: after 2 s, then 10 s, then 60 s for every further failure within a day. A restart closes the tunnel until the controller has answered. Messages are in the Windows event log `Application`, source `zedhubd`. Another configuration path is possible with `--install-service --config <path>`; the service keeps it.

To stop the service, run `sc.exe stop zedhubd`.

## Enrollment and daily commands

Run `zedhub.exe` from an elevated prompt, or as a member of the configured `operatorGroup`.

### Enroll and bring the overlay up

Pass the pre-auth key through standard input or a protected file. Raw pre-auth key flags are rejected.

From standard input (one line, at most 4096 bytes):

```cmd
"C:\Program Files\Zedhub\zedhub.exe" up --network <network-uuid> --preauth-key-stdin
```

From a file (at most 4096 bytes; readable and writable only by the caller, SYSTEM, and Administrators):

```cmd
"C:\Program Files\Zedhub\zedhub.exe" up --network <network-uuid> --preauth-key-file <path>
```

If `controllerURL` is omitted from `agent.json`, add `--controller <domain|https-url>`. For interactive login instead of a pre-auth key, use `--login` and confirm the displayed code in the controller console.

### Status and down

Check status:

```cmd
"C:\Program Files\Zedhub\zedhub.exe" status
```

Bring the overlay down while keeping the node membership:

```cmd
"C:\Program Files\Zedhub\zedhub.exe" down
```

## Operators

The local control pipe is `\\.\pipe\ProtectedPrefix\Administrators\Zedhub\agent`. Only administrators can create names under that prefix. Remote clients are always rejected.

Without `operatorGroup`, the pipe admits only SYSTEM and Administrators. When `operatorGroup` is set in `agent.json`, `zedhubd` resolves the group name to a Windows SID and grants that group access mask `0x120083` (read, write, read attributes, read control, and synchronize). It deliberately omits the usual Windows write right so an operator cannot create another instance of the pipe and intercept administrator requests (AB-20).

The group name must be at most 255 bytes and cannot contain spaces, `/`, `\`, tabs, or newlines. Use a local group name without spaces, such as `ZedhubOperators`. `zedhubd` refuses to start if the group lookup fails.

Before sending a secret, `zedhub.exe` checks that the pipe is owned by SYSTEM or Administrators. Operators still cannot read `%ProgramData%\Zedhub\agent.json` or `%ProgramData%\Zedhub\agent`.

## Windows Defender Firewall

The agent enforces the network policy inside `zedhubd` on packets entering and leaving the tunnel. It does not change Windows Defender Firewall.

Windows Defender Firewall still applies to incoming traffic that the Zedhub policy allows. Add a rule for each kind of incoming traffic that this computer should accept, and limit it to the tunnel adapter. While the agent is connected, run in an elevated PowerShell, for example for ping and Remote Desktop:

```powershell
New-NetFirewallRule -DisplayName "Zedhub ping" -Direction Inbound -Action Allow -InterfaceAlias zedhub0 -Protocol ICMPv4 -IcmpType 8
New-NetFirewallRule -DisplayName "Zedhub RDP" -Direction Inbound -Action Allow -InterfaceAlias zedhub0 -Protocol TCP -LocalPort 3389
```

The policy of the network must allow the same traffic. The agent does not remove these rules. For ping over IPv6, add a rule with `-Protocol ICMPv6 -IcmpType 128`.

Direct connections usually need no rule, because both sides send first. If the other device is behind a router that hides its real port, this computer has to accept the first packet. Without this rule such a pair stays on the relay:

```powershell
New-NetFirewallRule -DisplayName "Zedhub direct connections" -Direction Inbound -Action Allow -Program "C:\Program Files\Zedhub\zedhubd.exe" -Protocol UDP -LocalPort 51820
```

## Limits

- Offered subnet routes (`advertiseRoutes`) are not supported and are refused (PG-62).
- Exit nodes are not supported: `advertiseExit` and exit routes are refused (PG-62).
- Supported `dnsMode` values are `auto` and `none`. `systemd-resolved` and `resolv.conf` are refused.
- In `auto` mode, the agent creates one rule in the Name Resolution Policy Table (NRPT) for the internal and split zones, pointing to `127.0.0.55:53` (or the configured `dnsListen` on port `53`). It does not change any adapter's DNS server. If Group Policy already manages NRPT, DNS is unavailable and the tunnel works without names.
- Windows `arm64` is compiled only (PG-30).

## Not tested

- Windows 10 22H2.
- Sleep and resume: the test machine is virtual and has no sleep state.
- Two Windows computers with each other, and a real router. The other side was a Linux node in a container.

## Removal

Run these steps from an elevated prompt:

1. Remove the service. The command stops it first, and it also removes the DNS rule that a crashed agent can leave behind:

   ```cmd
   "C:\Program Files\Zedhub\zedhubd.exe" --uninstall-service
   ```

2. To give up the identity of this computer, remove its keys. Skip this step and the next one if you want to install the agent again later:

   ```cmd
   "C:\Program Files\Zedhub\zedhubd.exe" --reset-identity
   ```

3. Delete the program and data folders:

   ```cmd
   rmdir /s /q "C:\Program Files\Zedhub"
   rmdir /s /q "C:\ProgramData\Zedhub"
   ```

Remove the firewall rules that you made: `Get-NetFirewallRule -DisplayName "Zedhub*" | Remove-NetFirewallRule`.

The Wintun driver stays installed on Windows because other programs may use it (ADR-219). An administrator should also remove the node in the controller.
