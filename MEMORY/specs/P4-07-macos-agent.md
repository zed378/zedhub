# P4-07: macOS Agent and Local CLI

**Status:** Accepted for implementation with ADR-223 on 2026-12-30, by delegation of the product owner. Where this text and ADR-223 differ, ADR-223 applies. Nothing in this document claims that the macOS agent is implemented, tested, or working on macOS. Every statement about macOS behavior is marked "to verify on a Mac" unless the repository or the Go standard library proves it.

This specification describes how `zedhubd` and `zedhub` run on macOS with `utun` under the same control and security contracts as on Linux and Windows. It follows the [feature specification template](../../docs/PLAN/09-FEATURE-SPECIFICATION-TEMPLATE.md) and the model of [P4-06](P4-06-windows-agent.md). Limits are those of the Linux agent unless this text says otherwise.

## 01 — Metadata and traceability

| Field | Value |
|---|---|
| Task and phase | P4-07, Phase 4; surfaces: agent, cli, infra, lab |
| Preceding gate | Phase 3 exit accepted (ADR-212); P4-04 (ADR-214) and P4-05 (ADR-216) are on `main`; P4-06 (ADR-218 to ADR-220) is in progress |
| Baseline | Specification of 2026-12-02 with ADR-001 to ADR-221; drafted 2026-12-30 |
| Decisions | ADR-223 (this task), ADR-033, ADR-038, ADR-044, ADR-055, ADR-057, ADR-059, ADR-111, ADR-118, ADR-133, ADR-141, ADR-145, ADR-162, ADR-204, ADR-209, ADR-218, ADR-219, ADR-220 |
| Traceability | [FR-41](../../docs/PLAN/02-REQUIREMENTS.md), [NFR-25](../../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md), [C-21](../../docs/PLAN/04-CONSTRAINTS-AND-ASSUMPTIONS.md), [AC-22](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md); AB-03, AB-10, AB-11, AB-13, AB-17, AB-20, AB-21 |
| Backlog | Targets macOS parts of SG-06, SG-10, PG-15, PG-30, and PG-62 |
| Review | Implementation, security, and an operator who knows macOS LaunchDaemons |

## 02 — Problem and intended outcome

Both binaries compile for `darwin` (`amd64` and `arm64`, ADR-033), but every host-facing package falls through to stubs that refuse to run. A Mac therefore cannot join a Zedhub network. After this task, root installs the LaunchDaemon, enrolls the Mac, and exchanges permitted traffic with Linux and Windows nodes. An unprivileged local user can neither control the agent nor read its keys, and a remote peer cannot send a packet that the policy does not allow.

## 03 — Scope, exclusions and dependencies

**Included:** enrollment with a pre-auth key and with login, key custody and rotation, identity reset, `up`, `down`, `status`, `ping`, `netcheck`, `metrics`, direct and relay paths, roaming, expiry, the in-process receiving filter, internal and split DNS via `/etc/resolver`, client use of approved subnet routes, running as a LaunchDaemon, and cleanup after stop, crash, and uninstall.

**Excluded:**

- Offering subnet routes and exits, and using an exit. The agent refuses these settings with an explicit error (extends PG-62, proposed).
- The `.pkg` installer, code signing, notarization (P4-09, PG-15), and the updater (P5, PG-06).
- The App Store, sandboxed builds, or a `NetworkExtension` / `NEPacketTunnelProvider` target.
- Universal binaries; `amd64` and `arm64` stay separate builds (ADR-033, PG-30).
- L2 bridging, mobile apps, third-party VPN code or compatibility, SaaS, and Kubernetes.

**Prerequisite:** a real Mac (at least one `arm64` and one `amd64`, or owner narrowing under PG-30) where tests may run as root and modify routes and `/etc/resolver`. Without it, platform checks stay unverified and P4-07 stays open.

## 04 — Actors, ownership and permissions

| Actor | May |
|---|---|
| `root` (`uid 0`, LaunchDaemon) | Run `zedhubd`, manage `utunN`, routes, `/etc/resolver`, and keys |
| `root` (`zedhub` caller) | All local control operations |
| Member of configured `operatorGroup` | Operations allowed to the Linux operator group (ADR-044) |
| Any other local user, or any remote user | Nothing |
| Remote peer | Send only what the compiled policy allows |

Controller roles and RBAC ([AUTHORIZATION/01](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md)) do not change. UI hiding is not used and grants no authority.

## 05 — User flows and state transitions

States and CLI exit codes match Linux. Differences:

| Event | Result |
|---|---|
| LaunchDaemon start on an enrolled Mac | Filter exists and is closed before `utunN` is created. Gate opens only after a fresh snapshot (ADR-057) |
| Daemon stop | Gate closes; routes, addresses, `/etc/resolver` files, and `utunN` are removed |
| Process killed | Kernel destroys `utunN` with its addresses and routes (to verify on a Mac). Managed `/etc/resolver` files may remain; next start or `--uninstall-service` removes them |
| `zedhub` without rights | Exit `3` (permission denied) |
| `advertiseRoutes`, `advertiseExit`, `dnsMode` `systemd-resolved`/`resolv.conf`, or `zedhub exit` | Refused as not supported on macOS (PG-62) |
| Resume after sleep | Gate lease clock counts sleep; an expired lease keeps the gate closed and triggers reconnect/roaming |

## 06 — Functional requirements

| Requirement | Obligation | Observable result | Test |
|---|---|---|---|
| FR-41 | Tunnel through `utun` with the Linux control protocol | Two nodes exchange permitted traffic | M-02 |
| FR-41 | Same filter decisions as nftables | Shared packet table gives identical verdicts | `pktfilter` unit tests |
| Hard rule 5 | Every packet both ways passes `pktfilter` | No path from `utunN` to WireGuard without it | `pktfilter.Wrap` test, M-05 |
| Hard rule 6 | `AllowedIPs` and routes are exact | Read back after each apply | M-03 |
| Hard rule 10 | Local socket admits only `root` and `operatorGroup` | Other users get permission denied | M-06 |

## 07 — Quality targets and measurement

No new target. Throughput, latency, memory, and reconnect timing on macOS are unmeasured (PG-05). Record first measurements with hardware, macOS version, architecture, and path type during M-01..M-10, labelled as single-machine measurements only.

## 08 — Architecture and trust boundaries

```text
 zedhub ──Unix socket──► zedhubd (root, LaunchDaemon)
                           │  control, traversal, relay: unchanged
 applications              │
     │                     ▼
 macOS stack ─► utunN ─► pktfilter ─► wireguard-go ─► UDP / relay
             ◄─       ◄─ (both ways) ◄─
```

`pktfilter` wraps the `tun.Device` passed to `wireguard-go`. Plaintext exists in the macOS network stack, `utunN`, and the `zedhubd` process. Private keys exist only in `zedhubd` and its root-owned state directory. Controller and relays never see plaintext user traffic ([SECURITY/00](../../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md)).

## 09 — Control protocol contract

No change and no new protocol version. `zedhubd` advertises the Linux versions and features without the route and exit offers of ADR-214 and ADR-216. `buf breaking` is unaffected.

## 10 — Data plane and WireGuard

- **`utun` device (recommended):** use `golang.zx2c4.com/wireguard/tun` (already in `go.mod`) by calling `tun.CreateTUN("utun", TunnelMTU)`. The library accepts only `utun` or `utun<number>`; with `utun` the kernel picks the number. A name like `zedhub0` is refused. The manager calls `dev.Name()` immediately after creation, stores the real `utunN` string, and publishes it to `ping`, `hostdns`, `netmon`, `portmap`, and `roaming`. *Rejected alternative:* asking for a fixed number, because another VPN program may already use it.
- **Configuration:** reuse the in-process UAPI helper (`internal/agent/wg/uapi_windows.go`, widened to `windows || darwin`). No WireGuard control socket is opened on disk, removing a second privileged socket to defend.
- **Packet filter (recommended):** reuse `internal/agent/pktfilter` in the process, as on Windows (ADR-218). It wraps `utunN`, implements `filter.Manager`, defaults to closed/drop, enforces exact peer source/dest binding, fragments, options, echo/TCP/UDP flow limits, and drops packets from `OwnPort`. *Rejected alternative:* configuring `pf` anchors via `/sbin/pfctl`, because `pf` duplicates every policy rule, depends on host `pf` enablement and ordering, and leaves persistent rules after a crash (to verify on a Mac).
- **No forwarding:** packets not addressed to `self` are dropped in `pktfilter`, matching Windows.
- **MTU:** `TunnelMTU` (`1280`, initial value, ADR-092).

## 11 — Agent and local host integration

### Darwin package matrix

| Package | File to add or build line to change | Linux / Windows behavior | macOS mechanism | Testable without a Mac |
|---|---|---|---|---|
| `internal/agent/pktfilter` | None (pure Go) | In-process filter (Windows); unused on Linux | Same in-process filter | Pure logic that runs everywhere |
| `internal/agent/filter` | None (`nft_other.go` stays stub) | nftables (Linux); stub (Windows) | Not used (`pktfilter` implements `filter.Manager`) | Pure logic that runs everywhere |
| `internal/agent/darwinfile` (new) | Add `darwinfile.go` (or shared POSIX helper) | Inline syscalls (Linux); `winfile` (Windows) | `O_NOFOLLOW`, `O_DIRECTORY`, `O_NONBLOCK`, `O_CLOEXEC`, `F_FULLFSYNC`, `renamex_np`/`RENAME_EXCL` (to verify on a Mac) | Cross-compiled only; pure helper tests everywhere |
| `internal/agent/agentlock` | Add `lock_darwin.go`; narrow `lock_other.go` to `!linux && !windows && !darwin` | `flock` on `agent.lock` (Linux); `LockFileEx` (Windows) | `flock(LOCK_EX\|LOCK_NB)` on `agent.lock` (to verify on a Mac) | Cross-compiled only; needs a Mac and root |
| `internal/agent/filelock` | Only `lock_linux.go` exists; share it with `darwin` | `flock` with 5 s wait (Linux); `winfile` (Windows) | `flock(LOCK_EX\|LOCK_NB)` with 5 s wait (to verify on a Mac) | Cross-compiled only; needs a Mac |
| `internal/agent/keys` | Add `storage_darwin.go`; update `storage_other.go` | `0700`/`0600` + `Renameat2` (Linux); `winfile` (Windows) | `0700`/`0600` + `F_FULLFSYNC` + `renamex_np`/`RENAME_EXCL` (to verify on a Mac) | Cross-compiled only; needs a Mac and root |
| `internal/agent/identity` | Add `store_darwin.go`; update `store_other.go` | `0700`/`0600` + `Renameat2` (Linux); `winfile` (Windows) | Same as `keys` | Cross-compiled only; needs a Mac and root |
| `internal/agent/state` | Add `store_darwin.go`; update `store_other.go` | `0700`/`0600` + `boot_id` (Linux); `winfile` + `BootId` (Windows) | Same as `keys` + `kern.bootsessionuuid` sysctl, because `kern.boottime` moves with the clock (to verify on a Mac) | Cross-compiled only; needs a Mac and root |
| `internal/agent/identityreset` | Add `reset_darwin.go`; update `reset_other.go` | Marker + `Unlinkat` + `Fsync` (Linux); `winfile` (Windows) | Marker + `Unlinkat` + `F_FULLFSYNC` (to verify on a Mac) | Cross-compiled only; needs a Mac and root |
| `internal/agent/config` | Add `paths_darwin.go`, `load_darwin.go`; update `paths_other.go` and `load_other.go` | `/etc/zedhub` (Linux); `%ProgramData%\Zedhub` (Windows) | `/Library/Application Support/Zedhub` (proposed); root-owned `0600` checks (to verify on a Mac) | Cross-compiled only; `Parse` runs everywhere |
| `internal/agent/cafile` | Add `load_darwin.go`; update `load_other.go` | `openat` chain + `Uid==0` (Linux); `winfile.ReadShared` (Windows) | Same `openat` chain + `Uid==0`, no group/other write | Cross-compiled only; needs a Mac and root |
| `internal/agent/control` | Add `proxy_darwin.go`; update `proxy_other.go` | `openat` chain (Linux); `winfile` (Windows) | Same `openat` chain + `Uid==0` | Cross-compiled only; needs a Mac and root |
| `internal/agent/localapi` | Widen `server.go` to `linux \|\| windows \|\| darwin`; add `server_darwin.go`; update `server_other.go` | Unix socket + `SO_PEERCRED` (Linux); named pipe (Windows) | Unix socket `/private/var/run/zedhub/agent.sock` + `LOCAL_PEERCRED` (to verify on a Mac) | Cross-compiled only; needs a Mac and root |
| `internal/cli` | Add `secret_darwin.go`; update `secret_other.go` | `O_NOFOLLOW` + `0600` (Linux); `winfile.ReadOwn` (Windows) | Same as Linux | Cross-compiled only; needs a Mac |
| `internal/cli/localclient` | Add `dial_darwin.go`; update `dial_other.go` | Unix socket dial (Linux); named pipe + owner check (Windows) | Unix socket dial `/private/var/run/zedhub/agent.sock` | Cross-compiled only; needs a Mac |
| `internal/agent/bsdroute` (new) | Add `bsdroute_darwin.go` + pure parser `parse.go` | Netlink (Linux); `winroute` (Windows) | `PF_ROUTE` socket + `golang.org/x/net/route` (to verify on a Mac) | Parser runs everywhere; socket needs a Mac |
| `internal/agent/wg` | Add `device_darwin.go`, `hostnet_darwin.go`; widen `uapi_windows.go` to `windows \|\| darwin`; update `device_other.go` | `tun` + netlink + wgctrl (Linux); Wintun + IP Helper + in-proc UAPI (Windows) | `tun.CreateTUN("utun")` + `dev.Name()` + `PF_ROUTE`/`ioctl` + in-proc UAPI (to verify on a Mac) | Cross-compiled only; needs a Mac and root |
| `internal/agent/hostlinux` | Add `host_darwin.go`; update `host_other.go` | `wg` + `filter` (Linux); `wg` + `pktfilter` (Windows) | `wg` + `pktfilter` with sleep-counting clock (to verify on a Mac) | Cross-compiled only; needs a Mac and root |
| `internal/agent/hostdns` | Add `hostdns_darwin.go`; update `hostdns_other.go` | `resolvectl`/`resolv.conf` (Linux); NRPT (Windows) | Files in `/etc/resolver/<zone>` + backup state (to verify on a Mac) | Renderer runs everywhere; apply needs a Mac and root |
| `internal/agent/netmon` | Add `netmon_darwin.go`; update `netmon_other.go` | Netlink (Linux); `NotifyRouteChange2` (Windows) | `PF_ROUTE` socket events + 5 s poll (to verify on a Mac) | Cross-compiled only; needs a Mac |
| `internal/agent/portmap` | Add `gateway_darwin.go`; update `gateway_other.go` | `/proc/net/route` (Linux); `winroute` (Windows) | `bsdroute` default IPv4 gateway (to verify on a Mac) | Cross-compiled only; needs a Mac |
| `internal/agent/bypass` | Add `interface_darwin.go`; update `mark_other.go` | `SO_MARK` (Linux); `IP_UNICAST_IF` (Windows) | `IP_BOUND_IF` / `IPV6_BOUND_IF` (to verify on a Mac) | Cross-compiled only; needs a Mac |
| `internal/agent/ping` | Add `socket_darwin.go`; update `socket_unsupported.go` | Raw ICMP + `SO_BINDTODEVICE` (Linux); raw ICMP + `IP_UNICAST_IF` (Windows) | Raw ICMP + `IP_BOUND_IF`/`IPV6_BOUND_IF` (to verify on a Mac) | Cross-compiled only; needs a Mac and root |
| `internal/agent/launchd` (new) | Add `launchd_darwin.go` + pure plist renderer | systemd unit (Linux); `winservice` (Windows) | LaunchDaemon plist + `/bin/launchctl` `bootstrap`/`bootout` (to verify on a Mac) | Plist renderer runs everywhere; launchctl needs a Mac and root |
| `internal/agent/bootstrap` | Widen `run_agent.go`, `reset_agent.go`, `dns_agent.go` to include `darwin`; update `run_other.go`; propagate `utunN` name | Shared Linux/Windows composition | Same composition; reads actual `utunN` from dataplane | Cross-compiled only; needs a Mac and root |
| `cmd/zedhubd` | Add `service_darwin.go`; narrow `service_other.go` to `!windows && !darwin` | No install flags (Linux); SCM flags (Windows) | `--install-service` and `--uninstall-service` via `launchd` (to verify on a Mac) | Cross-compiled only; needs a Mac and root |

`winfile`, `winroute`, and `winservice` stay Windows-only.

### Design choices

- **Key and state files (recommended):** store root-owned `0700` state directory and `0600` single-link regular files opened with `O_NOFOLLOW`, `O_DIRECTORY`, `O_NONBLOCK`, and `O_CLOEXEC`, matching Linux (ADR-038, ADR-073). Flush files and parent directories with `F_FULLFSYNC` (`fcntl`) because plain `fsync` may not flush the drive write cache on macOS (to verify on a Mac). Use atomic no-replace creation where needed (`unix.RenamexNp` with `RENAME_EXCL`). *Rejected alternative:* macOS Keychain, because a headless LaunchDaemon still grants root full access, adding platform-specific keychain unlock failure modes with no protection beyond root-only files.
- **Local control socket (recommended):** Unix socket at `/private/var/run/zedhub/agent.sock` in a root-owned directory, following the ADR-059 creation/lock/stale-removal/inode-matched unlink order (`root:wheel` `0600` without `operatorGroup`, or `root:<operatorGroup>` `0660`). Check peer credentials with `LOCAL_PEERCRED` (`getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED)`) without cgo, admitting `uid 0` and members of `operatorGroup` (primary or supplementary groups) (to verify on a Mac). *Rejected alternative:* `getpeereid` (requires cgo and does not expose peer PID) or a loopback TCP port (reachable by every local user).
- **Service (recommended):** LaunchDaemon plist at `/Library/LaunchDaemons/com.zedhub.zedhubd.plist` with `RunAtLoad`, `KeepAlive` on non-zero exit or crash, `ThrottleInterval` (`10` s initial value), and `ExitTimeOut` (`25` s initial value, covering the two `10` s ADR-145 shutdown budgets). `zedhubd --install-service [--config <path>]` checks that the binary and all parent directories are root-owned and not group/world writable, writes the plist atomically with mode `0644`, and runs `/bin/launchctl bootstrap system <plist>`. `--uninstall-service` runs `/bin/launchctl bootout system/com.zedhub.zedhubd`, waits, removes the plist, and cleans managed `/etc/resolver` files (all `launchctl` flags and exit codes to verify on a Mac). *Rejected alternative:* deprecated `launchctl load`/`unload` or a separate installer wrapper script.

## 12 — NAT traversal, roaming and path selection

Traversal, disco, relay selection, and path hysteresis logic stay unchanged.

- **Network change detection (recommended):** open a `PF_ROUTE` socket via `golang.org/x/sys/unix` and parse messages with `golang.org/x/net/route` (already in `go.mod`) for address, route, and interface events (`RTM_NEWADDR`, `RTM_DELADDR`, `RTM_ADD`, `RTM_DELETE`, `RTM_IFINFO`), feeding the existing `netmon` debounce and 5 s fallback poll (to verify on a Mac). *Rejected alternative:* `SCDynamicStore` callbacks, which require cgo and CoreFoundation run loops.
- **Default route and socket bypass (recommended):** read IPv4/IPv6 default routes via `PF_ROUTE` / `golang.org/x/net/route` (ignoring `utunN`) in `bsdroute` for `portmap` and `bypass`. Tie agent sockets (controller, proxy, relays, lookups, checks, port mappings) to the egress interface with `IP_BOUND_IF` / `IPV6_BOUND_IF` (`setsockopt` with interface index; exact behavior for TCP/UDP and option numbers to verify on a Mac). `pktfilter` also drops outbound UDP from `OwnPort` so no probe confirms a path through the tunnel. *Rejected alternative:* installing per-controller and per-relay host routes, which mutate host routing and survive crashes.
- **Sleep and wake (recommended):** supply `pktfilter` a monotonic clock that counts sleep: `unix.ClockGettime(CLOCK_MONOTONIC_RAW)` (that it advances during sleep is to verify on a Mac). On wake, trigger `netmon` roaming check immediately if the lease is still valid; if the lease expired during sleep, keep the gate closed until a fresh snapshot arrives (AB-13). *Rejected alternative:* Go `time.Since` / `CLOCK_UPTIME_RAW` if it pauses during sleep (to verify on a Mac), because an expired lease would keep the gate open after wake.

## 13 — Relay behavior and resource limits

No change.

## 14 — Keys, enrollment and lifecycle

Machine (Ed25519), node (Curve25519), and disco (Curve25519) keys live in the root-owned state directory with mode `0600`. Key generation, rotation (`keys.next`/`keys.commit`, ADR-208), pending enrollment (ADR-105), and identity reset (ADR-162) keep the exact Linux file formats and step order. Private keys never leave the node. No Keychain is used (same reasoning as ADR-038 and ADR-218).

## 15 — Identity, admin authorization and network ACL

No change in the controller. macOS receives the same compiled policy as Linux and Windows and reports port-filter enforcement only while `pktfilter` is active.

## 16 — Data model, transactions and migration

No controller database change. Agent state file formats stay unchanged.

## 17 — REST API, CLI and console

No REST API or console change. `zedhub` keeps its commands, JSON output, and exit codes. `--preauth-key-file` uses `O_NOFOLLOW`, `O_NONBLOCK`, regular-file, and `0600` checks matching Linux. `zedhub exit` is refused as unsupported (PG-62).

## 18 — Addressing, routing and DNS

- **Addresses and routes (recommended):** configure `/32` and `/128` addresses and exact peer/approved-subnet routes on `utunN` using `ioctl` (`SIOCAIFADDR`, `SIOCDIFADDR`, `SIOCAIFADDR_IN6`, `SIOCDIFADDR_IN6`; `golang.org/x/sys/unix` has no constants for the IPv6 calls, so the package defines them) and `PF_ROUTE` (`RTM_ADD`, `RTM_DELETE`) via `golang.org/x/sys/unix` and `golang.org/x/net/route`, then read back via `PF_ROUTE` dump (exact darwin struct layouts, `utun` point-to-point destination requirement, and prefix flags to verify on a Mac). No subprocess parsing. *Rejected alternative:* calling `/sbin/ifconfig` and `/sbin/route` with fixed absolute paths, which adds subprocess timeouts, error-text fragility, and shell/path exposure.
- **Host resolver (recommended):** run the existing loopback resolver on `127.0.0.1:5553` (initial value). The address `127.0.0.55` of ADR-209 needs an alias on `lo0`, which would be one more change to clean up after a crash. For internal and split DNS zones, write one file per zone in `/etc/resolver/<zone>` containing `nameserver 127.0.0.1`, `port 5553`, and a fixed marker header so macOS `mDNSResponder` routes only those zones to the agent (behavior, reload timing, and non-53 `port` support to verify on a Mac). Record every created filename and hash in `dns-backup.state` (`0600`) before creating files; on stop, crash recovery, or `--uninstall-service`, delete only files carrying our marker and matching hash, leaving externally modified or unrelated files untouched. Full DNS override (`.` zone, used only by exit nodes) is out of scope because exit nodes are excluded (PG-62); if requested later, `/etc/resolver` alone does not cleanly override the default resolver (to verify on a Mac). *Rejected alternative:* editing interface DNS via `networksetup` or `scutil`, which hijacks all lookups and breaks host DNS after a crash.
- **Ping sockets (recommended):** open raw ICMP/ICMPv6 sockets bound to `utunN` with `IP_BOUND_IF`/`IPV6_BOUND_IF`, preserving IPv4 headers for fragment and source checks via `ReadMsgIP` (exact darwin behavior for ICMPv4 header inclusion and ICMPv6 checksums to verify on a Mac). *Rejected alternative:* unprivileged `SOCK_DGRAM` ICMP sockets, because they strip IPv4 headers needed by the existing parser (to verify on a Mac).

## 19 — Failures, recovery and compatibility

| Failure | Behavior |
|---|---|
| `utun` creation fails | Start refused; no routes or DNS files written |
| Bad owner, mode, symlink, or hard link | Start refused; error names the category, never secret content |
| Address/route apply or readback fails | Gate stays closed, `utunN` closed, `up` fails |
| Killed process | Kernel drops `utunN` (to verify on a Mac); next start or `--uninstall-service` removes marked `/etc/resolver` files |
| Sleep and resume | Sleep-counting clock expires overdue leases and keeps the gate closed |
| Uninstall | `bootout`, wait, delete plist and marked `/etc/resolver` files; state directory stays unless `--reset-identity` runs |

Linux and Windows behavior does not change.

## 20 — Threats, abuse cases, controls and detection

| Case | Control | Test and where it runs |
|---|---|---|
| AB-03 peer sends traffic beyond policy | `pktfilter` on both directions, default drop, exact `self`/`peer` binding | Shared packet table + fuzzing (everywhere); M-05 (Mac, root) |
| AB-10, AB-11 forged source, wider `AllowedIPs` | Exact `/32`/`/128` + approved routes; readback verification; fail closed | Unit tests (everywhere); M-03 (Mac, root) |
| AB-13 stale rights after revocation or expiry | Gate TTL with sleep-counting clock; fresh snapshot on restart | Clock unit test (everywhere); M-07, M-09 (Mac, root) |
| AB-17 DNS hijack / malformed DNS / leftover resolver | Loopback-only resolver; `/etc/resolver/<zone>` marker+hash; no fallback on split route failure | Renderer + resolver unit/fuzz tests (everywhere); M-08 (Mac, root) |
| AB-20 unprivileged local user / symlink / planted binary | Root-only `0700`/`0600` files, `O_NOFOLLOW`, ADR-059 socket order, `LOCAL_PEERCRED`, `CheckProgram` | Pure path/permission logic (everywhere); M-06 (Mac, root + normal user) |
| AB-21 secrets in logs or errors | Fixed error texts, redacted `Change`, no raw paths/keys in stderr/logs | Hygiene tests (everywhere); log inspection in M-01..M-08 (Mac, root) |

Denied `LOCAL_PEERCRED` checks log `DET-09` as on Linux. Kernel socket permission refusals never reach `zedhubd` and therefore are not in the agent log.

## 21 — Test plan, acceptance and evidence

**Without a Mac:** `pktfilter` packet matrix and fuzzing, `bsdroute` parser tests with synthetic `PF_ROUTE` bytes, `/etc/resolver` renderer and `dns-backup.state` codec tests, LaunchDaemon plist renderer and validator tests, `config.Parse` tests, and `GOOS=darwin GOARCH=arm64/amd64` cross-compilation (`make build-all`).

**Platform runs** on real macOS hosts, as root:

| Run | Content |
|---|---|
| M-01 | `--install-service`, start, stop, crash restart, `--uninstall-service`; refuse writable binary or parent dir |
| M-02 | Enroll, `up`, `status`, `ping`, `netcheck`, `metrics` against Linux controller and peer; verify `utunN` name propagation |
| M-03 | Read back `utunN` addresses, routes, MTU, and `AllowedIPs`; reach the own overlay address from the same Mac |
| M-04 | Direct and relay path, Wi-Fi/Ethernet switch, `IP_BOUND_IF` with overlapping subnet route |
| M-05 | Allowed and refused ping, TCP, and UDP from a hostile peer |
| M-06 | Normal user, non-root admin, and `operatorGroup` member test Unix socket (`LOCAL_PEERCRED`) and state files. Read the owner and mode of `/private/var/run`: the agent refuses a parent that a group can write to |
| M-07 | Key expiry, node removal, killed process, restart while controller is offline |
| M-08 | Internal and split DNS via `/etc/resolver`; non-overlay lookup during and after crash; external edit left untouched |
| M-09 | Sleep past lease timeout and wake; confirm gate stays closed until fresh snapshot |
| M-10 | Confirm that lookups reach the resolver on port 5553, and `ping` raw socket header/checksum behavior |

P4-07 is done when M-01 to M-10 pass on the macOS architectures required by PG-30 and the Linux gate passes. Until then, documents must state that the macOS agent is not verified.

## 22 — Delivery, operations, documentation and open decisions

**Delivery in rounds:**
1. Pure logic needing no Mac: `bsdroute` parser, `/etc/resolver` renderer and backup codec, LaunchDaemon plist renderer/validator, `utunN` interface-name propagation seam in `bootstrap`.
2. POSIX custody, locks, keys, identity, state, reset, config, cafile, proxy, CLI secret file, Unix socket, and `LOCAL_PEERCRED` (`GOOS=darwin` cross-compile + unit tests).
3. `utun` manager, `PF_ROUTE`/`ioctl` addresses and routes, `netmon`, `portmap`, `bypass` (`IP_BOUND_IF`), `ping`, and `hostdns` (`/etc/resolver`).
4. `hostlinux/host_darwin.go`, `bootstrap` build lines, `cmd/zedhubd/service_darwin.go`, and `docs/DEVOPS/06-MACOS-AGENT.md`. Keep `zedhubd` refusing to start on macOS until round 4 completes.
5. Platform runs M-01 to M-10 on real macOS.

**Operations:** macOS Application Firewall and `pf` still apply outside `pktfilter`; the agent does not modify them. Operator documentation will note how to permit inbound overlay traffic if enabled.

**Decided with ADR-223:** configuration and state under `/Library/Application Support/Zedhub/`; `interfaceName` is accepted and ignored, and `status` shows the real name; no routes, exits or use of an exit (PG-62); errors go to `/var/log/zedhubd.log`, which the service installation creates with mode `0600`; `arm64` is tested first.

**Open:** a Mac on which tests may run as root and change routes and `/etc/resolver`. The owner has to provide it.
