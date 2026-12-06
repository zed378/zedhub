# 03 — Agent

**Status:** Specified (P1 Linux bootstrap and end-to-end overlay remain planned, not yet running)

This document specifies `zedhubd` as the privileged endpoint agent, updated from the 2026-12-02 baseline for `ADR-104` through `ADR-111` and the P1 process contract. It covers local ownership, control coordination, networking responsibilities, and evidence requirements; detailed transport behavior is in the [data-plane](04-DATA-PLANE-WIREGUARD.md) and [NAT-traversal](05-NAT-TRAVERSAL.md) documents. Component packages exist for parts of the Linux agent, while the integrated `zedhubd` process bootstrap and end-to-end overlay connectivity remain planned and unverified until the full suite and Linux lab pass (Hard rule 19).

## Host role

The agent holds node private keys and configures the host's virtual network attachment.
It initiates outbound control and relay connections so member hosts require neither public IP addresses nor inbound router configuration.
The controller and at least one relay must still be reachable from every node; Q-01 selects that infrastructure.
Local application traffic is encrypted before it leaves the endpoint and decrypted only at the receiving endpoint.

| Platform | Target support | Network attachment |
|---|---|---|
| Linux | amd64, arm64, armv7 | wireguard-go by default; kernel WireGuard when available |
| Windows | Windows 10/11 | Wintun with WireGuard userspace integration |
| macOS | macOS agent | utun with WireGuard userspace integration |

Linux core overlay arrives in P1; Windows and macOS arrive in P4.
First-release platform priority remains Q-09.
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

The agent configuration (`ADR-097`, `ADR-104`) holds `controllerURL`, `controllerID`, `caFile`, optional `proxyFile` (`ADR-081`, `ADR-093`), `stateDir` (default `/var/lib/zedhub/agent`), `operatorGroup`, `listenPort` (default `51820`), and optional `interfaceName` (default `zedhub0`, max `15` bytes). Unknown fields are rejected. `caFile` is a root-owned PEM CA bundle (`<= 64 KiB`, not writable by group or others, `ADR-102`). Two agents on one host require distinct `stateDir`, `interfaceName`, and `--socket` paths (`ADR-104`, `ADR-111`).

State files inside `stateDir` (root-owned `0600` regular files, no symlink following):

| File | Contract |
|---|---|
| `agent.lock` | Process-lifetime ownership lock (`ADR-111`, planned in process bootstrap): holds no data; acquired via non-blocking exclusive `flock` **first** before any stale dataplane recovery or state mutation and released **last** after overlay teardown and socket close. A second daemon targeting the same `stateDir` fails closed without touching the directory, interface, or filter. |
| `enrollment-pending.json` | Pending enrollment binding (`ADR-105`): versioned strict JSON written atomically before sending `ENROLL`, holding `client_op_id`, `controller_id`, and `network_id` (never the pre-auth key). Removed after `identity.json` is saved. On retry after restart, the operator must supply the pre-auth key again; abandoning/replacing a failed pending file remains OPEN in `PG-39`. |
| `identity.json` | Completed enrollment identity (`ADR-101`): versioned strict JSON (`<= 4 KiB`) holding `controller_id`, `network_id`, `node_id`, and `client_op_id`, written atomically after the initial protected installation record (`ADR-108`) and never silently overwritten by a different identity. |
| Protected installation record | Single versioned HMAC-SHA-256 record under a separate 32-byte node-local key holding the nondecreasing revision floor, pending candidate, and last committed installation with `ADR-088` canonical digests (`ADR-058`, `ADR-089`). Created at successful enrollment before `identity.json` (`ADR-108`); once `identity.json` exists, a missing or corrupt record is always an error. Under `ADR-057`, P1 never reopens traffic from disk after restart; the record supplies the revision floor and diagnostics only. |

## Operating flow

### Process entry and exit contract (planned bootstrap)

`zedhubd` takes optional flags `--config <path>` and `--socket <path>` (`--socket` defaults to `/run/zedhub/agent.sock` per `ADR-044`), while `--version`/`-version` and `--help`/`-h` remain side-effect-free. Process exit codes are:

| Exit code | Meaning |
|---|---|
| `0` | Clean shutdown via `SIGINT` or `SIGTERM` within the `10 s` (`initial value`, `ADR-098`) shutdown deadline |
| `1` | Startup failure (including `agent.lock` already held, invalid configuration/trust/permissions, or socket bind failure) |
| `2` | CLI usage error |

*(Note: as of the Round 27 baseline, `cmd/zedhubd` still outputs the startup-unavailable stub and exits `1`; the process bootstrap composition is planned and not yet running end-to-end.)*

P1 uses direct UDP only; relay fallback, traversal and roaming rows below describe P2 (planned, not implemented in P1). In P1 the host administrator sets a numeric UDP endpoint per node through `zedhub-controller admin`, matched by an explicit agent UDP bind setting (`listenPort`, default `51820`). Endpoint changes commit atomically with audit, revision and outbox, are disclosed only under existing grants, are never inferred from control connection addresses and grant no authorization (ADR-091). Dynamic discovery remains P2.

ADR-094 selects wireguard-go for the userspace backend, wgctrl for peer configuration on both backends, and netlink through `golang.org/x/sys` for links, addresses and routes. nftables remains one `nft -f` transaction. Pin new modules in `go.mod` with licence and vulnerability checks; this document does not establish implementation or dependency-check results.

ADR-092 sets tunnel MTU 1280 and supported underlay MTU at least 1360 bytes (`initial values`). TUN and UDP queues retain documented backend defaults; excess packets drop without fallback. Exact defaults for the pinned backend/host and both-backend MTU/drop evidence must be recorded under PG-14 before completion; no queue size is invented here.

| Event | Required behavior | Contract |
|---|---|---|
| `zedhubd` start | Acquire `agent.lock` (`ADR-111`), verify keys (`0700`/`0600`), close/clear any stale agent-owned WG/`nftables` state, bind `/run/zedhub/agent.sock` (`ADR-044`/`ADR-059`); if `identity.json` exists, begin connecting the overlay automatically (`ADR-109`), else remain listening in `down` state | [Reliability](10-RELIABILITY-AND-FAILURE-MODES.md), `ADR-109`, `ADR-111` |
| `zedhub up` | Begin or resume the local overlay workflow through the daemon; first enrollment requires `--network <uuid>` and pre-auth key (`ADR-107`) and takes the controller from `--controller <domain|https-url>` (`ADR-113`, planned in P1-15; `controllerID` and `caFile` stay in the configuration; today the flag is only compared with `controllerURL`), while enrolled nodes use `identity.json` and refuse a different `--network`; reports success only once the first netmap is installed and the gate is open within `60 s` (`initial value`, else `NOT_CONNECTED` while connecting continues, `ADR-110`) | [Lifecycle](09-ENROLLMENT-AND-NODE-LIFECYCLE.md), `ADR-107`, `ADR-110` |
| Control connect | Verify TLS 1.3 server against `caFile` (`ADR-102`), answer machine-key challenge (`P1-07`), subscribe to netmap (`P1-08`) | [Control](../PROTOCOL/00-CONTROL-PROTOCOL.md) |
| Netmap received | Configure assigned addresses, allowed peers/routes, and inbound policy behind the `ADR-029` deny barrier | [Netmap](../PROTOCOL/01-NETMAP.md) |
| Peer traffic begins (P2, planned) | Use encrypted relay fallback while discovering a direct path | [Relay](06-RELAY.md) |
| Traversal succeeds (P2, planned) | Select the best working candidate pair and upgrade to direct transport | [Traversal](05-NAT-TRAVERSAL.md) |
| Host network changes (P2, planned) | Refresh candidates, probe paths, and recover connectivity | [Failure modes](10-RELIABILITY-AND-FAILURE-MODES.md) |
| Controller unavailable | Reconnect with backoff while established tunnels use the last netmap within `ADR-045` bounds (`24 h` / `not_after - 5 min`, `initial values`); restarts during an outage stay closed (`ADR-057`) | SG-01 below |
| `zedhub down` | Tear down **only** the overlay (gate closed, control stopped, owned WG peers/routes/interface and agent-owned `nftables` table removed); **keep `zedhubd` and `/run/zedhub/agent.sock` running** (`ADR-109`); `down` state is not persisted across restarts | `ADR-109`, SG-06 below |
| `SIGINT` / `SIGTERM` | Stop accepting socket requests, drain/cancel active handlers and tear down the overlay within `10 s` (`initial value`, `ADR-098`), close and unlink the bound socket inode (`ADR-059`), and release `agent.lock` last (`ADR-111`) | `ADR-098`, `ADR-111`, SG-06 below |

There is no plaintext or unauthenticated fallback.
Failed secure setup fails closed; path selection never grants membership or packet authorization.

## Packet and DNS responsibilities

The receiving agent checks every packet against its compiled inbound filter. On Linux, the filter runs after decryption in an agent-owned `inet` nftables table (`zedhub_filter` in production; `zhlab-`-prefixed in the NAT lab) scoped to the configured tunnel `interfaceName` (default `zedhub0`, max `15` bytes, `ADR-104`) on input and forward paths (`ADR-042`, `ADR-055`). The same policy semantics apply to wireguard-go TUN and kernel WireGuard; direct and P2 relayed packets converge on this filter. Policy updates are atomic, and the drop gate remains closed until the ADR-029 deny-barrier installation sequence verifies. Phase 1 supports `nftables 1.1.6` only (`ADR-100`). If the `nftables` version is refused, the agent may run at most one command that closes its own gate (`gate_open`) without opening it or creating/modifying any other object, stays not ready, and reports failure (`ADR-106`); on any other filter/barrier failure, the agent detaches its owned interface and reports `filter_unavailable` (`ADR-055`). The agent manages only its own table and never modifies other nftables tables.
Peer AllowedIPs are exactly the peer's assigned addresses plus approved routes (`/32` and `/128` only in P1).
P3 introduces the full ACL compiler/filter evidence; P1 must already test peer source-address spoofing (AB-03).
The kernel and userspace paths must preserve the same security invariants; remaining integration details are tracked under PG-14 in the [data-plane document](04-DATA-PLANE-WIREGUARD.md).

Local DNS (planned for P3, not implemented in P1) will provide a resolver for `<node>.<network>.<base-domain>` with default base domain `zh.internal` (`initial value`, configurable) and forward other queries to the host's previous resolver or configured split DNS routes. Resolver installation, failure, and restoration behavior follows the [DNS specification](08-DNS.md), including AB-17 (`PG-17`).

## Local control and diagnostics

| CLI command | Required purpose | Exposure restriction |
|---|---|---|
| `zedhub up` / `zedhub down` | Start/resume (`--network <uuid>` on first enrollment per `ADR-107`, succeeding when gate opens within `60 s` `initial value` per `ADR-110`) or tear down the overlay while keeping `zedhubd` and `/run/zedhub/agent.sock` alive (`ADR-109`) | Privileged socket caller |
| `zedhub status` | Show local participation and connectivity state (`ADR-099` fields) | No private keys, credentials, or unauthorized peer list |
| `zedhub ping <peer>` | Diagnose direct WireGuard connectivity to an authorized visible peer (`--ipv4`/`--ipv6` default `ipv4` per `ADR-099`; resolves node ID or IP; peer names OPEN in `PG-39`) | Does not bypass policy |
| `zedhub netcheck` | Diagnose NAT and relay reachability (planned for P2; rejected as unimplemented in P1) | No unrestricted third-party probe service |

On Linux, the local control socket is `/run/zedhub/agent.sock` (overridable via `--socket <path>`) in a root-owned, non-root-writable `/run/zedhub` directory. The socket is `root:<operator-group>` mode `0660` when an operator group is explicitly configured, otherwise `root:root` mode `0600`. The daemon also checks Linux peer credentials and group membership, accepts root, and exposes only documented control operations (ADR-044). The socket is accessible only to root/Administrators and an explicitly configured operator group.
The CLI cannot bypass the daemon's caller checks.

### Linux socket creation and cleanup (ADR-059, ADR-111)

Before socket creation or stale dataplane recovery, `zedhubd` acquires the process-lifetime exclusive `flock` on `stateDir/agent.lock` (`ADR-111`, planned in process bootstrap) and holds it until overlay teardown finishes and the local socket is closed. With `agent.lock` held, creation of `/run/zedhub/agent.sock` follows the normative `ADR-059` order:

1. Open `/run` with `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` and require root ownership and no group or other write permission. If absent, create `zedhub` relative to that directory fd with `mkdirat("zedhub", 0755)`. Open `zedhub` with the same directory/no-follow/close-on-exec flags; `fstat` must confirm a directory owned by uid 0 with `mode & 0o022 == 0`.
2. Open `agent.sock.lock` relative to the verified directory fd with `O_CREAT|O_NOFOLLOW|O_CLOEXEC`, mode `0600`. Verify a root-owned regular file with no group/other permissions, and hold a nonblocking exclusive `flock` for the listener lifetime. Reuse an unlocked valid lock file after a crash; refuse a malformed file or lock error. If the lock is held, exit without probing or touching the socket.
3. With the lock held, inspect `agent.sock` using `fstatat(..., AT_SYMLINK_NOFOLLOW)`. Unlink an existing entry only if it is a root-owned socket. Refuse symlinks, non-sockets and foreign ownership.
4. Set process umask `0077`, bind at the verified directory-relative path, and use `fstatat(..., AT_SYMLINK_NOFOLLOW)` to verify a socket and record its device/inode. Apply `fchownat(dirfd, "agent.sock", 0, configuredGID-or-0, AT_SYMLINK_NOFOLLOW)` first, then `fchmodat` with no-follow flags and mode `0660` with an operator group or `0600` otherwise. ADR-059 overrides the R10/U53 zero-flags `fchmodat` spelling; no symlink-following fallback is permitted.
5. Recheck device, inode, owner and mode before accepting connections. Any mismatch or failed check fails closed without a permissive listener.

On orderly shutdown (`SIGINT`/`SIGTERM`), `zedhubd` tears down any active overlay within the `10 s` (`initial value`, `ADR-098`) shutdown budget, closes the listener and unlinks `agent.sock` only when the current entry's device/inode still matches the socket this daemon bound, closes `agent.sock.lock`, and releases `stateDir/agent.lock` last (`ADR-111`). Local `zedhub down` tears down only the overlay and leaves both the socket listener and `agent.lock` intact (`ADR-109`). A crash releases both `flock` locks; if systemd runtime-directory cleanup leaves stale entries, the next start follows the same locked procedure. Uninstall stops the service and removes only the service-owned socket and lock; leave `/run/zedhub` if other entries remain. Component-level `localapi` socket/AB-20 tests exist, while full daemon bootstrap, `agent.lock` process enforcement, and systemd `RuntimeDirectory` cleanup remain planned checks under `PG-15`/`PG-38`/`SG-06`, not yet observed end-to-end. AB-20 must cover a symlinked `/run/zedhub`, foreign-owned stale socket, held lock and non-socket path, plus stale replacement and inode-matched shutdown cleanup (ADR-059), as well as `agent.lock` exclusion (`ADR-111`).

Logs, errors, metrics, and test output must omit private keys, pre-auth keys, API tokens, cookies, passwords, and TOTP secrets.
Diagnostic output must respect peer visibility minimization.

## Verification boundaries

P1 evidence covers control authentication, direct connectivity, local privilege isolation, bounded parsers, and secret redaction: AB-02, AB-03, AB-04, AB-20, AB-21.
P2 evidence adds traversal spoofing/reflection, relay admission, roaming, and fail-closed transport: AB-06 through AB-10.
P3 evidence adds ACL, visibility, expiry, and DNS: AB-11, AB-12, AB-13, AB-17.
P4 routing and platform evidence includes AB-18 and AB-19; P5 updater evidence includes AB-23.
The [test strategy](../TESTING/00-TEST-STRATEGY.md) and [NAT lab](../TESTING/01-NAT-LAB.md) define execution evidence; integrated `zedhubd` overlay scenarios remain planned and unrun until `P1-10`/`P1-13` pass on the Linux lab VM.

## Unresolved contracts

| Gap | Required resolution before affected implementation |
|---|---|
| SG-01 | ADR-045 settles lease/key-expiry/clock bounds; ADR-057 requires a fresh authenticated full snapshot after every restart. ADR-058/089/108 require one HMAC-protected versioned floor/pending/committed record (initialized at enrollment before `identity.json`), with ADR-088 canonical SHA-256 digests; missing/corrupt state never resets the floor. Revocation-convergence evidence remains open. |
| SG-06 | ADR-044 settles path, ownership, modes and peer/group checks; ADR-059 settles the directory-fd, socket lock, stale-socket and inode-matched cleanup sequence; ADR-073 sets root execution and `/var/lib/zedhub/agent`; ADR-109 keeps daemon/socket across `down`. Still open: systemd `RuntimeDirectory` cleanup verification (`PG-15`), full integrated AB-20 evidence, other platform transports (P4), and interface/route/DNS restoration on down, crash, or uninstall. |
| PG-37 | ADR-106 permits one close-only command on `gate_open` when the nftables version is refused (`!= 1.1.6`, `ADR-100`). Component filter/installer seam exists; process-level evidence remains pending. |
| PG-38 | ADR-111 decides `stateDir/agent.lock` taken first and released last; process bootstrap implementation and end-to-end/abuse evidence remain pending. |
| PG-39 | OPEN: source of visible peer names for `zedhub ping <name>` (installed peer view has no name), and operator flow to abandon or replace a failed pending enrollment (`ADR-105`). |

These gaps are tracked in the [backlog](../../TASKS/BACKLOG.md).
Neither a new timeout value nor a platform privilege mechanism is selected here.
