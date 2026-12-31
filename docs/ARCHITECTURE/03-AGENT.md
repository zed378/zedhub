# 03 — Agent

**Status:** Phase 1 in progress. The coordinator reports that S1 to S6, S8, the abandonment lifecycle and the P1-15 omitted-`controllerURL` scenario passed on `615a4b8`. S6 lost one probe during reconnect, within ADR-140. S7 has in-process coverage only (ADR-115). The P1-14 tunnel stream run passed on `be62601` (ADR-156). ADR-147 defers ADR-084 origin mTLS verification and SG-17 to Phase 5.

This document specifies `zedhubd` as the privileged endpoint agent, updated from the 2026-12-02 baseline for `ADR-104` through `ADR-119` and the P1 process contract. It covers local ownership, control coordination, networking responsibilities, and evidence requirements; detailed transport behavior is in the [data-plane](04-DATA-PLANE-WIREGUARD.md) and [NAT-traversal](05-NAT-TRAVERSAL.md) documents.

## Host role

The agent holds node private keys and configures the host's virtual network attachment.
It initiates outbound control connections. P1 requires reachable, administrator-configured UDP endpoints (ADR-091).
Phase 2 plans outbound relay connections for nodes without a working direct path.
Local application traffic is encrypted before it leaves the endpoint and decrypted only at the receiving endpoint.

| Platform | Target support | Network attachment |
|---|---|---|
| Linux | amd64, arm64, armv7 (first packaged target: deb, rpm, tarball; P4/P5) | P1: wireguard-go userspace only (ADR-118) |
| Windows | Windows 10/11 (MSI with signed Wintun in P4/P5; Windows arm64 waits for Wintun verification under PG-30, ADR-133) | Wintun with WireGuard userspace integration |
| macOS | macOS agent (signed and notarized pkg in P4/P5, ADR-133) | utun with WireGuard userspace integration |

Linux core overlay arrives in P1; Windows and macOS arrive in P4 (ADR-133).
No platform is claimed supported before it ships and is tested (Hard rule 19).
No mobile agent is in the baseline.

## Logical responsibilities

```text
 zedhub CLI ---- privileged local socket ---- zedhubd
                                                |
                  +-----------------------------+------------------+
                  |                             |                  |
             key custody                  control session    local DNS
                  |                             |                  |
                  +---- WireGuard + receiving packet filter -------+
                                    |
                      traversal and transport path selection
                              /                  \
                       direct UDP          relay ciphertext path
```

These are responsibility boundaries, not a fixed goroutine or package design.
Implementation must keep cancellation, resource limits, and errors explicit according to the [Go standards](../ENGINEERING/00-GO-STANDARDS.md).

## Identity and control state

| Material or state | Agent requirement |
|---|---|
| Machine key | Generate and retain long-lived Ed25519 private identity locally; sign controller nonce |
| Node key | Generate and retain Curve25519 WireGuard private key locally; support rotation and expiry |
| Disco key | Generate and retain Curve25519 traversal private key locally; authenticate and encrypt disco messages |
| Netmap | Consume only authenticated controller updates; configure authorized peers, addresses, routes, and filter |
| Relay token | Present controller-signed admission evidence; never log its value |
| Enrollment evidence | Use pre-auth key or interactive login without logging credentials |

Node-key default expiry is 180 days (initial value), and expiry forces re-authentication (ADR-006).
Private keys never leave the generating node; the controller receives public keys only.
Exact key-file protection, replacement, and recovery rules belong in [key management](../SECURITY/03-KEY-MANAGEMENT.md).
The agent must not treat possession of a machine key as permission to ignore lifecycle restrictions.
In P1 on Linux, `zedhubd` runs as root and stores state under `/var/lib/zedhub/agent` by default (directory mode `0700`, root-owned, with `0600` root-owned key files); the path is configurable via `stateDir` in the strict JSON (`<= 4 KiB`) agent configuration (`ADR-073`, `ADR-097`). This privilege is required for WireGuard and nftables management in P1; reduced-privilege daemon operation is not provided in this phase.

The agent configuration (`ADR-097`, `ADR-104`, `ADR-209`, `ADR-214`, `ADR-216`) holds `controllerURL`, `controllerID`, `caFile`, optional `proxyFile` (`ADR-081`, `ADR-093`), `stateDir` (default `/var/lib/zedhub/agent`), `operatorGroup`, `listenPort` (default `51820`), optional `interfaceName` (default `zedhub0`, max `15` bytes; macOS ignores it and numbers the interface itself, `ADR-223`), optional `portMapping` (default `true`; `false` turns off router port mappings, `ADR-187`), optional `dnsMode` (default `"auto"`; `"auto"`, `"systemd-resolved"`, `"resolv.conf"`, or `"none"`), optional `dnsListen` (default `"127.0.0.55:53"`, on macOS `"127.0.0.1:5553"`, numeric loopback only), and optional `advertiseRoutes` (list of canonical masked CIDR prefixes behind this node, default empty). `advertiseRoutes` accepts any order in `agent.json`, rejects `null`, duplicates, overlapping entries, forbidden prefixes, and more than `16` entries (`initial value`). Forbidden prefixes and operator steps are in [addressing and routing](07-ADDRESSING-AND-ROUTING.md#subnet-routers--phase-4). On every protocol `1.5` stream, the agent sends the full list (or an empty list to withdraw earlier offers). Subnet routes work on Linux agents only; verified in the NAT lab only. Optional `advertiseExit` (a list with `"ipv4"`, `"ipv6"` or both) offers this node as an [exit node](07-ADDRESSING-AND-ROUTING.md#exit-nodes--phase-4). `controllerURL` may be omitted for first enrollment under ADR-113; `controllerID` and `caFile` remain required. Unknown fields are rejected. `caFile` is a root-owned PEM CA bundle (`<= 64 KiB`, not writable by group or others, `ADR-102`). Two agents on one host require distinct `stateDir`, `interfaceName`, `dnsListen`, and `--socket` paths (`ADR-104`, `ADR-111`, `ADR-209`).

State files inside `stateDir` (root-owned `0600` regular files, no symlink following):

| File | Contract |
|---|---|
| `agent.lock` | Process-lifetime ownership lock (`ADR-111`, implemented in `internal/agent/agentlock` and `internal/agent/bootstrap`): holds no data; acquired via non-blocking exclusive `flock` **first** before any stale dataplane recovery or state mutation and released **last** after overlay teardown and socket close (`TestAB10_AgentLock*`, `TestAB20_AgentLock*`, `TestAB20_AB21_ZedhubdProcess`, and overlay lab S1). A second daemon targeting the same `stateDir` fails closed without touching the directory, interface, or filter. |
| `enrollment-pending.json` | Pending enrollment binding (`ADR-105`, `ADR-113`): versioned strict JSON written atomically before sending `ENROLL`, holding `client_op_id`, `controller_id`, optional `controller_url`, and `network_id` (never the pre-auth key). Removed after `identity.json` is saved. On retry after restart, the operator must supply the pre-auth key again; `up --abandon-pending` (`ADR-117`) discards an idle pending enrollment only on an unenrolled node (wired through `cli`, `localapi`, `lifecycle`, `daemon` `Supervisor`/`ForwardingHandler`, `bootstrap` `prepareAndBind`, `runtime`, `enrollflow`, and `identity`, with unit, `test/abuse` and overlay lab lifecycle coverage), then requires protected pre-auth key input and creates a new client operation ID. |
| `identity.json` | Completed enrollment identity (`ADR-101`, `ADR-113`): versioned strict JSON (`<= 4 KiB`) holding `controller_id`, optional `controller_url`, `network_id`, `node_id`, and `client_op_id`, written atomically after the initial protected installation record (`ADR-108`) and never silently overwritten by a different identity. |
| `identity-reset.pending` | Interrupted identity reset marker (`ADR-162`): root-owned `0600` empty regular file created and synced before the first removal by `zedhubd --reset-identity` and unlinked after the removals are synced. While any entry exists under this name, `zedhubd` refuses to start and repeating `--reset-identity` completes the reset. |
| `dns-backup.state` | Linux host DNS backup record (`ADR-209`): root-owned `0600` single-link regular file (`<= 32 KiB`, strict JSON) written atomically before modifying `/etc/resolv.conf` or `systemd-resolved`, and used on stop, crash recovery, or `--reset-identity` to restore the prior configuration. |
| Protected installation record | Single versioned HMAC-SHA-256 record under a separate 32-byte node-local key holding the nondecreasing revision floor, pending candidate, and last committed installation with `ADR-088` canonical digests (`ADR-058`, `ADR-089`). Created at successful enrollment before `identity.json` (`ADR-108`); once `identity.json` exists, a missing or corrupt record is always an error. Under `ADR-057`, P1 never reopens traffic from disk after restart; the record supplies the revision floor and diagnostics only. |

Agent state and key-storage directory `flock` acquisition retries non-blocking exclusive attempts for at most `5 s` (`initial value`, ADR-141), then fails closed with fixed errors (`state storage: lock failed` or `key storage: cannot serialize identity access`). This bounded storage wait is separate from the fail-fast process-lifetime `agent.lock` above.

## Operating flow

### Process entry and exit contract

`zedhubd` takes optional flags `--config <path>` and `--socket <path>` (`--config` defaults to `/etc/zedhub/agent.json` per `ADR-112`; `--socket` defaults to empty on the flag and resolves to `/run/zedhub/agent.sock` in `localapi.NewServer` per `ADR-044`; explicit empty `--config` or `--socket` is usage error exit `2`). `zedhubd --reset-identity [--config <path>]` removes the local enrollment identity, protected record, private keys, and interrupted-write temporaries of a stopped agent and exits without starting the daemon (`ADR-162`); combining `--reset-identity` with `--socket` is usage error exit `2`. On Windows and macOS, `--install-service [--config <path>]` and `--uninstall-service` manage the service and exit (`ADR-220`, `ADR-223`); other systems answer that they are not supported. `--version`/`-version` and `--help`/`-h` remain side-effect-free. Process exit codes are:

| Exit code | Meaning |
|---|---|
| `0` | Clean shutdown via `SIGINT` or `SIGTERM` within twice `ShutdownTimeout` (`10 s` initial value per budget; `ADR-145` supersedes `ADR-098` for total duration only), or completed `--reset-identity` (also when nothing needed removal, `ADR-162`) |
| `1` | Startup failure (including `agent.lock` already held, `identity-reset.pending` present, invalid configuration/trust/permissions, or socket bind failure), incomplete shutdown, or refused/failed/incomplete `--reset-identity` (`ADR-162`) |
| `2` | CLI usage error (including `--socket` with `--reset-identity`, `ADR-162`) |

The [systemd unit](../../deploy/systemd/zedhubd.service) sets `TimeoutStopSec=25s` (`initial value`), allowing a `5 s` margin over the two ADR-145 budgets (`20 s` total, `initial value`).

P1 uses direct UDP only; relay fallback, traversal and roaming rows below describe P2. In P1 the host administrator sets a numeric UDP endpoint per node through `zedhub-controller admin`, matched by an explicit agent UDP bind setting (`listenPort`, default `51820`). Endpoint changes commit atomically with audit, revision and outbox, are disclosed only under existing grants, are never inferred from control connection addresses and grant no authorization (ADR-091). Dynamic discovery remains P2.

ADR-094 selects wireguard-go for the userspace backend, wgctrl for peer configuration (P1 uses only wireguard-go per ADR-118), and netlink through `golang.org/x/sys` for links, addresses and routes. Under ADR-120 (PG-35), the total budget for one host netlink dump is `256 KiB` and `16,384` headers (`initial value`, set in `internal/agent/wg/netlink_linux.go`, while per-message `parseAttrs` retains `64 KiB`), failing closed above that ceiling (`AB-05`; boundary test verification is tracked separately under PG-35). nftables remains one `nft -f` transaction. Pin new modules in `go.mod` with licence and vulnerability checks; this document does not establish implementation or dependency-check results.

ADR-092 sets tunnel MTU 1280 and supported underlay MTU at least 1360 bytes (`initial values`). TUN and UDP queues retain documented backend defaults; excess packets drop without fallback. Exact defaults for the pinned backend/host and P1 userspace MTU/drop evidence (ADR-118) must be recorded under PG-14 before completion; no queue size is invented here.

| Event | Required behavior | Contract |
|---|---|---|
| `zedhubd` start | Acquire `agent.lock` (`ADR-111`), refuse startup if `identity-reset.pending` exists (`ADR-162`), verify keys (`0700`/`0600`), close/clear any stale agent-owned WG/`nftables` state, bind `/run/zedhub/agent.sock` (`ADR-044`/`ADR-059`); if `identity.json` exists, begin connecting the overlay automatically (`ADR-109`), else remain listening in `down` state | [Reliability](10-RELIABILITY-AND-FAILURE-MODES.md), `ADR-109`, `ADR-111`, `ADR-162` |
| `zedhub up` | Begin or resume the local overlay workflow through the daemon; first enrollment requires `--network <uuid>` and either a pre-auth key (`--preauth-key-file`/`--preauth-key-stdin`) or `--login` (round 88, verified on the lab VM; `ADR-107`, `ADR-205`, `ADR-206`) and takes the controller from `--controller <domain\|https-url>` (`ADR-113`, implemented and unit/abuse tested in `P1-15`; `controllerID` and `caFile` stay in the configuration; conflicting configured addresses are refused), while enrolled nodes use `identity.json` and refuse a different `--network`. With `--login`, the device holds no stream while waiting: it prints `login_origin`, `user_code` (sent once), local `machine_fingerprint`, and expiry, and polls every `20 s` (`initial value`) with `new_code = false` until connected, rejected (exit `5`), expired (exit `5`), or interrupted (exit `7`). On `rejected`, `enrollment-pending.json` is removed; on `expired`, it stays. Reports success only once the first netmap is installed and the gate is open within `60 s` (`initial value`, else `NOT_CONNECTED` while connecting continues, `ADR-110`). Round 89 (`ADR-208`, verified on the lab VM, Linux only) adds `zedhub up --rotate-key` (replaces node and disco keys, keeps expiry, no operation ID) and `zedhub up --reauth` (with `--preauth-key-file`, `--preauth-key-stdin`, or default `--login`, via `EnrollRequest`), staging keys in `keys.next`/`keys.commit` and restarting under `agent.lock` (brief tunnel interruption). Keys change only by command, never automatically. | [Lifecycle](09-ENROLLMENT-AND-NODE-LIFECYCLE.md), `ADR-107`, `ADR-110`, `ADR-205`, `ADR-206`, `ADR-208` |
| Control connect | Verify TLS 1.3 server against `caFile` (`ADR-102`), answer machine-key challenge (`P1-07`), subscribe to netmap (`P1-08`) and advertise application keepalive support (`ADR-139`) | [Control](../PROTOCOL/00-CONTROL-PROTOCOL.md) |
| Netmap received | Configure assigned addresses, allowed peers/routes, and inbound policy behind the `ADR-029` deny barrier | [Netmap](../PROTOCOL/01-NETMAP.md) |
| Peer traffic begins (P2, verified in the NAT lab) | Use encrypted relay fallback while discovering a direct path | [Relay](06-RELAY.md) |
| Traversal succeeds (P2, verified in the NAT lab) | Select the best working candidate pair and upgrade to direct transport | [Traversal](05-NAT-TRAVERSAL.md) |
| Host network changes (P2, verified in the NAT lab) | Drop the addresses of the old network, close affected connections, check direct paths and look for new ones ([roaming](05-NAT-TRAVERSAL.md#roaming), ADR-189) | [Failure modes](10-RELIABILITY-AND-FAILURE-MODES.md) |
| Controller unavailable | Reconnect with backoff while established tunnels use the last netmap within `ADR-045` bounds (`24 h` / `not_after - 5 min`, `initial values`); restarts during an outage stay closed (`ADR-057`) | SG-01 below |
| `zedhub down` | Tear down **only** the overlay (gate closed, control stopped, owned WG peers/routes/interface and agent-owned `nftables` table removed); **keep `zedhubd` and `/run/zedhub/agent.sock` running** (`ADR-109`); `down` state is not persisted across restarts. The client defaults to `25 s` (`initial value`) unless `--timeout` overrides it. | `ADR-109`, `ADR-151`, SG-06 below |
| `SIGINT` / `SIGTERM` | Stop accepting socket requests, drain/cancel active handlers, close the gate before either wait, then allow one `ShutdownTimeout` for the control join and one for teardown containment (`10 s` initial value each). Close and unlink the bound socket inode (`ADR-059`) and release `agent.lock` last (`ADR-111`) | `ADR-098`, `ADR-145`, `ADR-111`, SG-06 below |

There is no plaintext or unauthenticated fallback.
Failed secure setup fails closed; path selection never grants membership or packet authorization.

## Packet and DNS responsibilities

The receiving agent checks every packet against its compiled inbound filter. On Linux, the filter runs after decryption in an agent-owned `inet` nftables table (`zedhub_filter` in production; `zhlab-`-prefixed in the NAT lab) scoped to the configured tunnel `interfaceName` (default `zedhub0`, max `15` bytes, `ADR-104`) on input and forward paths (`ADR-042`, `ADR-055`). P1 tests these policy semantics on wireguard-go TUN only (ADR-118); direct and P2 relayed packets converge on this filter. Policy updates are atomic, and the drop gate remains closed until the ADR-029 deny-barrier installation sequence verifies. The agent supports `nftables` 1.1.3 and 1.1.6 only (`ADR-100`, `ADR-227`). If the `nftables` version is refused, the agent may run at most one command that closes its own gate (`gate_open`) without opening it or creating/modifying any other object, stays not ready, and reports failure (`ADR-106`; `filter.NFTManager.CloseGateOnVersionRefusal` is exposed through `internal/agent/hostlinux` and called by `internal/agent/install/barrier.go`, and the R39 coordinator reports S4(e1) passing); on any other filter/barrier failure, the agent detaches its owned interface and reports `filter_unavailable` (`ADR-055`). The agent manages only its own table and never modifies other nftables tables.
Peer AllowedIPs are exactly the peer's assigned addresses plus approved routes (`/32` and `/128` only in P1; protocol `1.5` subnet routes on Linux agents only, see [data plane](04-DATA-PLANE-WIREGUARD.md#subnet-route-data-plane-protocol-15-linux-only)). The exit node that the user selected also gets the default routes, for the families that the policy allows ([policy routing](04-DATA-PLANE-WIREGUARD.md#policy-routing-and-exit-nodes-linux-only)).
The Linux userspace WireGuard UAPI socket serves at most `8` concurrent connections (`initial value`, ADR-141); excess connections are closed immediately without waiting for a slot.
With a published policy the filter enforces ping, TCP and UDP rules (ADR-204). Only the node that opens a connection keeps state, at most `32,768` entries for each protocol and address family (`initial value`). Entries survive a policy update and are cleared when the agent starts or stops. A removed rule stops its connections with the next packet.
Any later kernel integration must preserve the same security invariants; remaining integration details are tracked under PG-14 in the [data-plane document](04-DATA-PLANE-WIREGUARD.md).

Local DNS (implemented for Linux in rounds 90 and 91, `ADR-209`, verified on the lab VM) runs a loopback-only resolver (`127.0.0.55:53` default, never the overlay address) when a network turns DNS on, answering `<node>.<network>.<base-domain>` (`zedhub.internal` default) only for `self` and visible peers, handling up to `32` split DNS routes (longest suffix wins, `SERVFAIL` with no fallback), forwarding other queries over plain UDP/TCP to captured previous resolvers, and restoring host DNS on stop, crash recovery, or `--reset-identity`. Host DNS changes exist on Linux only (`systemd-resolved` via `resolvectl` in PID 1's network namespace, tested with a fake command runner only; or regular `/etc/resolv.conf` — no `resolvconf` backend; no search domain). `deploy/systemd/zedhubd.service` adds `CAP_NET_BIND_SERVICE` and keeps `ProtectSystem=strict`, so a plain `/etc/resolv.conf` host needs a drop-in with `ReadWritePaths=/etc`. See [DNS](08-DNS.md).

## Local control and diagnostics

| CLI command | Required purpose | Exposure restriction |
|---|---|---|
| `zedhub up` / `zedhub down` | Start/resume (`--network <uuid>` on first enrollment per `ADR-107`, with a pre-auth key or `--login` since round 88; `--rotate-key` and `--reauth` on Linux since round 89, `ADR-208`, verified on the lab VM; succeeding when gate opens within `60 s` `initial value` per `ADR-110`) or tear down the overlay while keeping `zedhubd` and `/run/zedhub/agent.sock` alive (`ADR-109`) | Privileged socket caller |
| `zedhub status` | Show local participation and connectivity state (`ADR-099` fields), key expiry fields (`ADR-208`), `dnsState` and `dnsBaseDomain` (`disabled`, `active`, `manual`, `expired`, `unavailable`; `ADR-209`), `interfaceName` on Windows and macOS, optional subnet route fields (`advertisedRoutes`, `advertisedState` with values `waiting`, `accepted`, `refused`, or `unsupported`, `forwardingOff`, `routeConflicts`; `ADR-214`, Linux only), and the kind of path to each peer: `direct`, `relay` or `none` (`ADR-191`). `accepted` means the controller stored the list, not that an administrator approved it. Exit fields (`ADR-216`): `exitOffered`, `exitOfferedState`, `exitForwardingOff`, `exitSelected`, `exitState` (`active`, `offline`, `blocked` or `revoked`; only `active` lets traffic out), `exitAllowLAN`, `exitBlockedFamilies` and `exitDNS`. | No private keys, credentials, or unauthorized peer list |
| `zedhub exit list`, `exit set <node>`, `exit clear` | List the exit nodes that the policy allows, send the internet traffic of this host through one, or send it directly again (`ADR-216`, Linux only). `exit set` takes `--allow-lan` and `--dns <address>`. It says that the exit can read what an application does not encrypt. | Privileged socket caller, as for `down`. The controller never learns the choice |
| `zedhub ping <peer>` | Diagnose WireGuard connectivity to an authorized visible peer and name the path in use, `mixed` when it changed (`ADR-191`; `--ipv4`/`--ipv6` default `ipv4` per `ADR-099`; accepts canonical node ID, visible-peer overlay address, or peer DNS name resolved strictly from the installed view without DNS queries per `ADR-209`; tested in `ab_ping_selector_test.go` and `FuzzResolvePeerSelector`) | Does not bypass policy |
| `zedhub netcheck` | Run one STUN round to the relays of the installed view and show UDP reachability, the observed NAT mapping, relay latency and the port mapping (`ADR-191`, verified in the NAT lab only) | Takes no target; one call at a time; shows the own public address, never one of a peer |
| `zedhub metrics` | Print counters and gauges as Prometheus text: control stream, packet filter, peers by kind of path, event lines and process values (`ADR-221`) | Same access as `status`. Totals only, without names or addresses. The agent opens no listener for it |

On Linux, the local control socket is `/run/zedhub/agent.sock` (overridable via `--socket <path>`) in a root-owned, non-root-writable `/run/zedhub` directory. The socket is `root:<operator-group>` mode `0660` when an operator group is explicitly configured, otherwise `root:root` mode `0600`. The daemon also checks Linux peer credentials and group membership, accepts root, and exposes only documented control operations (ADR-044). The socket is accessible only to root/Administrators and an explicitly configured operator group.
The CLI cannot bypass the daemon's caller checks.

### Linux socket creation and cleanup (ADR-059, ADR-111)

Before socket creation or stale dataplane recovery, `zedhubd` acquires the process-lifetime exclusive `flock` on `stateDir/agent.lock` (`ADR-111`, implemented in `internal/agent/agentlock` and `internal/agent/bootstrap`) and holds it until overlay teardown finishes and the local socket is closed. With `agent.lock` held, creation of `/run/zedhub/agent.sock` follows the normative `ADR-059` order:

1. Open `/run` with `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` and require root ownership and no group or other write permission. If absent, create `zedhub` relative to that directory fd with `mkdirat("zedhub", 0755)`. Open `zedhub` with the same directory/no-follow/close-on-exec flags; `fstat` must confirm a directory owned by uid 0 with `mode & 0o022 == 0`.
2. Open `agent.sock.lock` relative to the verified directory fd with `O_CREAT|O_NOFOLLOW|O_CLOEXEC`, mode `0600`. Verify a root-owned regular file with no group/other permissions, and hold a nonblocking exclusive `flock` for the listener lifetime. Reuse an unlocked valid lock file after a crash; refuse a malformed file or lock error. If the lock is held, exit without probing or touching the socket.
3. With the lock held, inspect `agent.sock` using `fstatat(..., AT_SYMLINK_NOFOLLOW)`. Unlink an existing entry only if it is a root-owned socket. Refuse symlinks, non-sockets and foreign ownership.
4. Set process umask `0077`, bind at the verified directory-relative path, and use `fstatat(..., AT_SYMLINK_NOFOLLOW)` to verify a socket and record its device/inode. Apply `fchownat(dirfd, "agent.sock", 0, configuredGID-or-0, AT_SYMLINK_NOFOLLOW)` first, then `fchmodat` with no-follow flags and mode `0660` with an operator group or `0600` otherwise. ADR-059 overrides the R10/U53 zero-flags `fchmodat` spelling; no symlink-following fallback is permitted.
5. Recheck device, inode, owner and mode before accepting connections. Any mismatch or failed check fails closed without a permissive listener.

On orderly shutdown (`SIGINT`/`SIGTERM`), `zedhubd` closes the gate before either wait. The control join gets one `ShutdownTimeout` (`10 s` initial value), then teardown containment gets one fresh `ShutdownTimeout` to tear down any active overlay. The total is bounded by twice that value with no third wait (`ADR-145` supersedes `ADR-098` for total duration only). `zedhubd` closes the listener and unlinks `agent.sock` only when the current entry's device/inode still matches the socket this daemon bound, closes `agent.sock.lock`, and releases `stateDir/agent.lock` last (`ADR-111`). Local `zedhub down` tears down only the overlay and leaves both the socket listener and `agent.lock` intact (`ADR-109`). A crash releases both `flock` locks; if systemd runtime-directory cleanup leaves stale entries, the next start follows the same locked procedure. Uninstall stops the service and removes only the service-owned socket and lock; leave `/run/zedhub` if other entries remain. `localapi` socket/AB-20 tests, `agentlock` tests, `zedhubd` process contract checks, and overlay lab S1 to S4(d) pass on the lab VM, while systemd `RuntimeDirectory` cleanup verification (`PG-15`/`SG-06`) remains open. AB-20 covers a symlinked `/run/zedhub`, foreign-owned stale socket, held lock and non-socket path, plus stale replacement and inode-matched shutdown cleanup (ADR-059), as well as `agent.lock` exclusion (`ADR-111`).

Logs, errors, metrics, and test output must omit private keys, pre-auth keys, API tokens, cookies, passwords, and TOTP secrets.

After an authenticated subscription, the agent accepts the empty controller keepalive only when it was advertised in the request. It changes no view, sequence, history epoch, revision, lease, gate, install state, or status; more than six messages in any rolling 60 s window closes the stream (`initial value`). When a stream has carried a keepalive and then stays silent for 90 s (`initial value`), the agent closes it and connects again (ADR-189). Keepalive messages are not logged individually. The P1-16 tunnel runs on 2026-12-07 verified five minutes of idle connectivity and update delivery twice. They provide transport evidence only (ADR-147).
On Linux, the agent also emits `subnet_routes` operational events with fixed reasons and no prefixes; see [observability](../OBSERVABILITY/00-LOGS-METRICS-ALERTS.md#agent-events-zedhubd).

Under ADR-125, `zedhubd` logs to `stderr` as `slog` text with fixed category fields and UTC host-clock timestamps, relying on `journald` or the service manager for rotation and retention, with no sensitive diagnostic mode. Under ADR-124, agent Prometheus text metrics (`zedhub_*` names, bounded category labels only) are exposed solely through a root-protected local path (not implemented until the metrics catalog work lands). Under ADR-132 (PG-06, Phase 5), the planned updater fetches a manifest and binary, verifies the cosign keyless signature (ADR-023, ADR-064) and cryptographic hash before installing, refuses lower versions, installs atomically, and rolls back to the previous version if the new binary fails to start (unimplemented in P1).
Diagnostic output must respect peer visibility minimization.

## Historical rounds 30 to 33 contracts and evidence limits

The run and wiring descriptions in this section record that earlier state. The status at the top supersedes the earlier lab results.

Controller serve, S1, S2, S3, and S4(a) to S4(d) pass on the lab VM after
round 33; S4(e1) fails because `CloseGateOnVersionRefusal` (`ADR-106`) has no
caller outside `internal/agent/filter`; S5, S6, and S8 have not run after S4.

ADR-116 ping selector enforcement (`TestAB12_PeerAddressSelectorPinsProbeAddress`,
`FuzzResolvePeerSelector`, and `TestAB12_AB21_PingSelectorRefusesNamesWithoutLookupOrEcho`)
is implemented and tested, giving a fixed refusal for names and invalid
selectors without input echo or name lookup.

ADR-117 `zedhub up --abandon-pending` is implemented and tested in `internal/cli`,
`internal/agent/localapi` (`abandon_pending` boolean and `FuzzLocalSocketDecode`),
`internal/agent/lifecycle` (`PendingAbandoner`), `internal/agent/runtime`
(`Managed.AbandonPending`), `internal/agent/enrollflow` (`Preparer.AbandonPending`),
`internal/agent/identity` (`FileStore.AbandonPending`), and `test/abuse`
(`ab_abandon_cli_test.go`, `ab_abandon_pending_test.go`, `ab_round31_review_test.go`).
In round 33 `internal/agent/daemon` and `internal/agent/bootstrap` did not yet
delegate `AbandonPending`; `daemon` (`Supervisor`, `ForwardingHandler`) and
`bootstrap` (`prepareAndBind`) now delegate `AbandonPending`. The lifecycle
passed on `615a4b8`; the lab observed the live `abandoning` state on `a4ec6e4` (ADR-143).

ADR-113 (`P1-15`) optional `controllerURL` in `agent.json`, additive
`controller_url` in v1 `identity.json` and `enrollment-pending.json`, CLI
normalization (`FuzzNormalizeController`), `ResolveControllerURL`, and `AB-01`/`AB-21`
abuse tests (`ab_cli_controller_flag_test.go`, `ab_controller_binding_test.go`,
`ab_controller_flag_redirect_test.go`) are implemented and pass unit/abuse
suites. The omitted-`controllerURL` lab scenario passed on `615a4b8`.
Legacy address-less v1 records remain parseable without a migration backfill.

S7 has in-process coverage only (ADR-115). `TestAB13_*` tests in
receiver, runtime, installer, admission, bootstrap, daemon, and `test/abuse`
use injected clocks for ADR-045/AB-13 evidence. Never change the shared VM clock
or add a binary clock hook. P1-14 must cite those in-process tests without
claiming an S7 lab pass. `test/lab/lease.sh` runs the lease expiry with
real tunnels since round 123 (ADR-241); the backward clock stays in process.

ADR-114's durable epoch base (`serve.NewNetmapHub` calling `NextHistoryEpoch`
once per `serve` start, failing closed on error, and `netmap.Hub` emitting
`history_epoch = (base << 32) + n`) is implemented in `store/sqlite`, `serve`,
`admin`, and `netmap`, and passes SQLite/serve/netmap/abuse tests (`TestAB10_*`).
Overlay lab `s6.sh` failed its former zero-loss assertion on reconnect (initially
about nine seconds in R39, reduced to one lost probe `seq=9, rc=6` after U233
per the R40 coordinator record). Restoring a backup can lower the counter:
agents refuse until it is raised beyond their installed history; one startup is
not necessarily sufficient.

The first tunnel experiment tooling (`test/lab/tunnel/`, ADR-119) uses test
origin `127.0.0.1:9999`, TLS 1.3 and operator private-CA verification by
cloudflared (`caPool`, `originServerName`), without origin mTLS, `noTLSVerify`,
or trusted `CF-Connecting-IP`; `cloudflare-overwrites-ip` is refused. The
transport runs on 2026-12-07 do not prove ADR-084
or close SG-17. See the [NAT lab](../TESTING/01-NAT-LAB.md) for the evidence
boundary.

## Verification boundaries

P1 evidence covers control authentication, direct connectivity, local privilege isolation, bounded parsers, and secret redaction: AB-02, AB-03, AB-04, AB-20, AB-21.
P2 evidence adds traversal spoofing/reflection, relay admission, roaming, and fail-closed transport: AB-06 through AB-10.
P3 evidence adds ACL, visibility, expiry, and DNS: AB-11, AB-12, AB-13, AB-17.
P4 routing and platform evidence includes AB-18 and AB-19; P5 updater evidence includes AB-23.
The [test strategy](../TESTING/00-TEST-STRATEGY.md) and [NAT lab](../TESTING/01-NAT-LAB.md) define execution evidence; integrated acceptance requires P1-10/P1-13 evidence on the Linux lab VM, with S7 covered in process only (ADR-115).

## Unresolved contracts

| Gap | Required resolution before affected implementation |
|---|---|
| SG-01 | ADR-045 settles lease/key-expiry/clock bounds; ADR-057 requires a fresh authenticated full snapshot after every restart. ADR-058/089/108 require one HMAC-protected versioned floor/pending/committed record (initialized at enrollment before `identity.json`), with ADR-088 canonical SHA-256 digests; missing/corrupt state never resets the floor. Revocation-convergence evidence remains open. |
| SG-06 | ADR-044 settles path, ownership, modes and peer/group checks; ADR-059 settles the directory-fd, socket lock, stale-socket and inode-matched cleanup sequence; ADR-073 sets root execution and `/var/lib/zedhub/agent`; ADR-109 keeps daemon/socket across `down`; ADR-209 settles Linux DNS integration and `dns-backup.state` restoration (verified on the lab VM; `systemd-resolved` tested with a fake runner only, `PG-56`). Still open: systemd `RuntimeDirectory` cleanup verification (`PG-15`), full integrated AB-20 evidence, other platform transports (P4), and non-Linux DNS/interface/route restoration. |
| PG-37 | ADR-106 permits one close-only command on `gate_open` when the nftables version is refused (`ADR-100`, `ADR-227`). `filter.NFTManager.CloseGateOnVersionRefusal` is exposed through `internal/agent/hostlinux` and called by `internal/agent/install/barrier.go`, and the R39 coordinator reports S4(e1) passing. |
| PG-38 | ADR-111 decides `stateDir/agent.lock` taken first and released last; implemented in `internal/agent/agentlock` and `internal/agent/bootstrap` and tested in `ab_agentlock_test.go`, `ab_zedhubd_process_test.go`, and overlay lab S1. |
| PG-39 | Decided by ADR-116/117: P1 ping accepts canonical node ID or visible-peer overlay address and refuses names (implemented and tested in `internal/agent/adapters`, `ab_ping_selector_test.go`, `FuzzResolvePeerSelector`). `up --abandon-pending` is wired through `cli`/`localapi`/`lifecycle`/`daemon`/`bootstrap`/`runtime`/`enrollflow`/`identity` and tested in `test/abuse`. The lab verified the lifecycle. Live observation of `abandoning` remains pending (ADR-143). |

These gaps are tracked in the [backlog](../../TASKS/BACKLOG.md).
Neither a new timeout value nor a platform privilege mechanism is selected here.
