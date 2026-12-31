# P4-06: Windows Agent and Local CLI

**Status:** Accepted for implementation with ADR-218 on 2026-12-29, by delegation of the product owner. ADR-219 and ADR-220 add to it. Where this text and these decisions differ, the decisions apply. Nothing in this document claims that the Windows agent is implemented or tested.

This specification describes how `zedhubd` and `zedhub` run on Windows 10 and 11 with Wintun under the same control and security contracts as on Linux. It follows the [feature specification template](../../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md). Limits are the ones of the Linux agent unless this text says otherwise.

## 01 — Metadata and traceability

| Field | Value |
|---|---|
| Task and phase | P4-06, Phase 4; surfaces: agent, cli, infra, lab |
| Preceding gate | Phase 3 exit accepted (ADR-212); P4-04 (ADR-214) and P4-05 (ADR-216) are on `main` |
| Baseline | Specification of 2026-12-02 with ADR-001 to ADR-217; written 2026-12-29 |
| Decisions | ADR-218, ADR-219 and ADR-220 (this task), ADR-016, ADR-033, ADR-038, ADR-044, ADR-055, ADR-057, ADR-059, ADR-111, ADR-118, ADR-133, ADR-162, ADR-204, ADR-209 |
| Traceability | [FR-41](../../docs/PLAN/02-REQUIREMENTS.md), [NFR-25](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md), [C-21](../../docs/PLAN/04-CONSTRAINTS-AND-ASSUMPTIONS.md), [AC-22](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md); AB-03, AB-10, AB-11, AB-13, AB-17, AB-20, AB-21 |
| Backlog | Answers the Windows parts of SG-06 and SG-10; PG-15 and the arm64 part of PG-30 stay open; new PG-62 |
| Review | Implementation, security, and an operator who knows Windows services |

## 02 — Problem and intended outcome

Both programs compile for Windows, but every part that touches the host is a stub that refuses to work. A Windows computer therefore cannot join a network. After this task an administrator starts the service, enrolls the computer, and exchanges permitted traffic with Linux nodes. An unprivileged user of the same computer can neither control the agent nor read its keys, and a peer cannot send a packet that the policy does not allow.

## 03 — Scope, exclusions and dependencies

**Included:** enrollment with a pre-auth key and with login, key custody and rotation, identity reset, `up`, `down`, `status`, `ping`, `netcheck`, direct and relay paths, roaming, expiry, the receiving filter, internal and split DNS, use of approved subnet routes, running as a service, and cleanup after stop, crash and uninstall.

**Excluded:**

- Offering subnet routes and exits, and using an exit. The agent refuses these settings with a clear error (PG-62).
- The MSI package, code signing and the updater (PG-15, P4 packaging and P5).
- Windows arm64 beyond compilation (PG-30), Windows Server, Windows before 10 22H2.
- WireGuardNT. The backend is wireguard-go, as on Linux (ADR-118).

**Prerequisite:** a Windows computer or VM on which tests may run as administrator. Without it the parts that touch the network stack stay unverified, and the task stays open.

## 04 — Actors, ownership and permissions

| Actor | May |
|---|---|
| `LocalSystem` | Run the service |
| Elevated member of Administrators | Everything that root may do on Linux |
| Member of the configured operator group | The operations of the Linux operator group (ADR-044) |
| Any other local user, a non-elevated administrator, any remote user | Nothing |
| Remote peer | Send only what the compiled policy allows |

Roles in the controller do not change.

## 05 — User flows and state transitions

The states and codes are those of the Linux agent. Differences:

| Event | Result |
|---|---|
| Service start on an enrolled computer | The filter exists and is closed before the adapter comes up. It opens only after a fresh snapshot (ADR-057) |
| Service stop | The gate closes; routes, addresses, DNS rule and adapter are removed |
| Process killed | Windows removes the adapter with its routes and addresses. The DNS rule stays, and the next start or `--clear-dns` removes it |
| `zedhub` without rights | Exit with the text that the command needs an elevated prompt or membership in the operator group |
| `advertiseRoutes`, `advertiseExit` or `zedhub exit` | Refused as not supported on this platform |

## 06 — Functional requirements

| Requirement | Obligation | Observable result | Test |
|---|---|---|---|
| FR-41 | Tunnel through Wintun with the control protocol of Linux | Two nodes exchange permitted traffic | Platform test W-02 |
| FR-41 | Same filter decisions as nftables | The shared table of packets gives the same verdicts | Unit test of the packet filter |
| Hard rule 5 | Every packet in both directions passes the filter | No path from the adapter to WireGuard without it | Unit test of the wrapped device, W-05 |
| Hard rule 6 | `AllowedIPs` and routes are exact | Read back after each change | W-03 |
| Hard rule 10 | Local control only for Administrators and the operator group | Other users get "access denied" | W-06 |

## 07 — Quality targets and measurement

No new target. Throughput on Windows is unmeasured; a first number is recorded with hardware and path type in the platform run and labelled as a measurement of that machine only.

## 08 — Architecture and trust boundaries

```
 zedhub ──named pipe──► zedhubd (LocalSystem)
                         │  control, traversal, relay: unchanged
 applications            │
     │                   ▼
 Windows stack ─► Wintun ─► packet filter ─► wireguard-go ─► UDP / relay
               ◄─        ◄─  (both ways)  ◄─
```

The filter is a wrapper around the `tun.Device` that wireguard-go reads and writes. Plaintext exists in the Windows stack, the adapter and the agent process, as on Linux. Private keys exist in the agent and its state directory only.

## 09 — Control protocol contract

No change and no new protocol version. The agent sends the versions and features of the Linux agent, without the route offers of ADR-214 and ADR-216.

## 10 — Data plane and WireGuard

- **Adapter:** Wintun, name from `interfaceName`, with a fixed GUID derived from that name, so that Windows does not create a new network profile at every start.
- **Driver file:** `wintun.dll` must lie next to `zedhubd.exe`. The agent reads it from the directory of the program only, compares its SHA-256 with the value built into the program, and refuses to start on a difference. The release is Wintun 0.14.1 (ADR-219). The build fetches the signed file from the project that publishes it and checks the same value. The repository does not contain the file.
- **Filter:** package `internal/agent/pktfilter`, plain Go without operating system calls. It implements `filter.Manager`, so the installer and its deny barrier (ADR-055) stay the same. Its rules are those of the nftables table: gate with lifetime, fragments and options dropped, source and destination bound to peer and own address, echo with a table of open requests, TCP and UDP with flow tables of the same sizes and lifetimes, and replies through subnet routers.
- **Default:** a new filter is closed. Any packet that no rule accepts is dropped and counted. A closed gate drops both directions.
- **Atomic change:** a policy is one immutable value. A packet sees the old or the new policy, never a mix. Replacing the policy clears the open echo requests, as the nftables transaction does.
- **No forwarding:** packets whose destination is not an own address are dropped, so that a computer with IP forwarding enabled does not become a router.
- **MTU:** the value of the Linux agent.

## 11 — Agent and local host integration

- **Service:** `zedhubd` detects that the service manager started it. Start type, recovery and removal are set by `zedhubd --install-service` and `zedhubd --uninstall-service`, which need an elevated prompt. Without the service manager it runs in the console, for tests.
- **Files:** configuration in `%ProgramData%\Zedhub\agent.json`, state in `%ProgramData%\Zedhub\agent`. The folder is taken from the known-folder API, not from the environment.
- **Access list:** owner Administrators or SYSTEM, inheritance off, full access for SYSTEM and Administrators, nothing for others. The agent opens each file without following reparse points and checks owner, access list, file type and link count on the open handle. It fails closed on any difference.
- **Local control:** named pipe `\\.\pipe\ProtectedPrefix\Administrators\Zedhub\agent`. Only administrators can create names under that prefix, so another program cannot take the name first. The access list admits SYSTEM, Administrators and the operator group; remote clients are rejected. Operators get the right to read and write, but not the usual Windows right to write, because that one also allows a program to serve the same pipe and collect the requests of others. The client checks that the owner of the pipe is SYSTEM or Administrators before it sends a secret.
- **Framing, limits, deadlines and panic handling** are those of the Unix socket.
- **One agent per state directory:** a byte lock on `agent.lock` (ADR-111). A second lock, `state.lock`, protects the order of the steps on the files, as the lock on the folder does on Linux.

## 12 — NAT traversal, roaming and path selection

Unchanged in logic. The agent learns of network changes from the IP Helper notifications for addresses and routes, and treats them as the netlink events of ADR-189. Port mappings use the gateway of the default route from IP Helper. The agent's own connections stay outside the tunnel (ADR-219): sockets for the controller, proxy, relays, lookups, checks and port mappings are tied to the interface that leads to the address without the tunnel. The packet filter drops UDP packets from the WireGuard port, so that no probe can confirm a path through the tunnel itself.

## 13 — Relay behavior and resource limits

No change.

## 14 — Keys, enrollment and lifecycle

- Machine, node and disco keys are files in the state directory with the access list above. They are written to a new file with that access list, flushed, and renamed over the old one.
- **No DPAPI.** The service must start without a user. A machine-wide DPAPI key is available to every administrator, so it would protect against nobody whom the access list does not already stop. The reasoning is that of ADR-038.
- Rotation (ADR-208), pending enrollment (ADR-105) and identity reset (ADR-162) keep their order of steps and their files.

## 15 — Identity, admin authorization and network ACL

No change in the controller. The compiled policy is the one that Linux nodes get. A Windows node reports that it enforces port rules only when the filter of section 10 is in use.

## 16 — Data model, transactions and migration

No change to the controller database. The state files keep their formats.

## 17 — REST API, CLI and console

No change to the REST API or the console. `zedhub` keeps its commands, outputs and exit codes. The pre-auth key is read from standard input, or from a file that only the caller, SYSTEM and Administrators can open.

## 18 — Addressing, routing and DNS

- Addresses `/32` and `/128` and one route per peer prefix are set through IP Helper on the adapter only, and read back.
- Router discovery, DHCP, automatic metric and IPv6 link-local use are off on the adapter.
- **DNS:** the resolver listens on `127.0.0.55:53`, as on Linux. One rule in the Name Resolution Policy Table sends the names of the internal zone and the split zones there. The rule carries a fixed identifier of the agent. The agent changes no DNS server of any adapter, so other names are not affected by a crash.
- If a policy of the organization already manages that table, or the port is taken, DNS reports the reason in `status` and the tunnel works without names.

## 19 — Failures, recovery and compatibility

| Failure | Behavior |
|---|---|
| `wintun.dll` missing or different | Start refused, no adapter |
| Access list or owner wrong | Start refused; the text names the file, never its content |
| Address or route cannot be set or read back | Gate stays closed, adapter removed, `up` fails |
| Killed process | Adapter gone with the process; stale DNS rule removed at the next start |
| Sleep and resume | The lease uses a clock that counts sleep, so an expired lease keeps the gate closed |
| Uninstall | Service, DNS rule and adapter removed; the state directory stays unless identity reset is asked for |

Linux behavior does not change. Code shared by both platforms moves into files without build constraint only with its tests.

## 20 — Threats, abuse cases, controls and detection

| Case | Control | Test |
|---|---|---|
| AB-03 peer sends traffic beyond the policy | Filter on both directions, default drop | Packet table, fuzzing, W-05 |
| AB-10, AB-11 forged source, wider `AllowedIPs` | Exact prefixes; the filter binds source to peer | Packet table, W-03 |
| AB-13 stale rights after revocation or expiry | Gate lifetime, clock that counts sleep | Unit test with a clock, W-07 |
| AB-17 malformed network input | Bounded parser that never reads past the packet | Fuzzing of the packet parser |
| AB-20 unprivileged local user | Pipe access list, file access list, protected pipe prefix | W-06 as a normal user |
| AB-21 secrets in logs or errors | Errors without paths of secrets or packet bytes | Hygiene tests |
| Planted DLL | Fixed directory and SHA-256 check before loading | Unit test, W-01 |

Denied local access is logged as DET-09 where Windows reports it. A connection that the access list refuses never reaches the agent, so it is not in the agent log; Windows object auditing can record it.

## 21 — Test plan, acceptance and evidence

**Without administrator rights** (every development machine): packet filter with a table shared with the nftables tests, fuzzing, access list checks on files of the test user, the pipe with an access list for the test user, the DLL check, CLI errors, stubs replaced by real errors.

**Platform runs** on a Windows test machine, as administrator:

| Run | Content |
|---|---|
| W-01 | Install, start, stop, uninstall the service; missing and changed DLL |
| W-02 | Enroll, `up`, `status`, `ping`, `netcheck` against a Linux node and controller |
| W-03 | Read back addresses, routes and `AllowedIPs` |
| W-04 | Direct and relay path, change of network, sleep and resume |
| W-05 | Allowed and refused ping, TCP and UDP from a hostile peer |
| W-06 | A normal user, a non-elevated administrator and an operator use the pipe and the files |
| W-07 | Expiry, removal, killed process, restart without controller |
| W-08 | Internal names and split DNS; the host's other names during and after a crash |

The task is done when W-01 to W-08 pass on Windows 10 22H2 and Windows 11 amd64, and the full Linux gate still passes.

**Result on 2026-12-31** (round 117, Windows 11 Pro build 26200, amd64, virtual machine, commits `80f1de7` and `b21582b`): W-01 to W-03, W-05, W-06 and W-08 passed. W-04 passed except sleep and resume, which this machine does not offer. W-07 passed. The runs found three faults, now fixed (ADR-235). Windows 10 22H2, sleep and resume, and the start of the service together with Windows are open. See the [record](../records/2026-12-31-P4-P5-round117-windows-runs-backup-and-hardening.md).

## 22 — Delivery, operations, documentation and open decisions

Delivery in rounds: (1) packet filter; (2) files, keys, state, lock and pipe; (3) adapter, addresses, routes, network changes; (4) DNS, service, uninstall; (5) platform runs. A round lands on `main` only with the Linux gate green, and `zedhubd` keeps refusing to start on Windows until round 4 is complete.

**Windows Defender Firewall** still applies to traffic that the filter accepts. The agent does not change it; the operator guide says which rules an administrator needs for inbound ping and services.

**Open:** PG-15 (package), PG-30 (arm64), PG-62 (offering routes and exits, using an exit), and the test machine for section 21.
