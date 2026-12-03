# 03 — Agent

**Status:** Specified

This document specifies `zedhubd` as the privileged endpoint agent at the 2026-12-02 baseline. It covers local ownership, control coordination, networking responsibilities, and evidence requirements; detailed transport behavior is in the [data-plane](04-DATA-PLANE-WIREGUARD.md) and [NAT-traversal](05-NAT-TRAVERSAL.md) documents.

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
In P1 on Linux, `zedhubd` runs as root and stores state under `/var/lib/zedhub/agent` by default (directory mode `0700`, root-owned, with `0600` root-owned key files); the path is configurable by flag (`ADR-073`). This privilege is required for WireGuard and nftables management in P1; reduced-privilege daemon operation is not provided in this phase.

## Operating flow

P1 uses direct UDP only; relay fallback, traversal and roaming rows below describe P2. In P1 the host administrator sets a numeric UDP endpoint per node through `zedhub-controller admin`, matched by an explicit agent UDP bind setting. Endpoint changes commit atomically with audit, revision and outbox, are disclosed only under existing grants, are never inferred from control connection addresses and grant no authorization (ADR-091). Dynamic discovery remains P2.

ADR-094 selects wireguard-go for the userspace backend, wgctrl for peer configuration on both backends, and netlink through `golang.org/x/sys` for links, addresses and routes. nftables remains one `nft -f` transaction. Pin new modules in `go.mod` with licence and vulnerability checks; this document does not establish implementation or dependency-check results.

ADR-092 sets tunnel MTU 1280 and supported underlay MTU at least 1360 bytes (`initial values`). TUN and UDP queues retain documented backend defaults; excess packets drop without fallback. Exact defaults for the pinned backend/host and both-backend MTU/drop evidence must be recorded under PG-14 before completion; no queue size is invented here.

| Event | Required behavior | Contract |
|---|---|---|
| `zedhub up` | Begin the requested local connection/enrollment workflow through the daemon | [Lifecycle](09-ENROLLMENT-AND-NODE-LIFECYCLE.md) |
| Control connect | Verify TLS 1.3 server, answer machine-key challenge, subscribe to netmap | [Control](../PROTOCOL/00-CONTROL-PROTOCOL.md) |
| Netmap received | Configure assigned addresses, allowed peers/routes, and inbound policy | [Netmap](../PROTOCOL/01-NETMAP.md) |
| Peer traffic begins | Use encrypted relay fallback while discovering a direct path | [Relay](06-RELAY.md) |
| Traversal succeeds | Select the best working candidate pair and upgrade to direct transport | [Traversal](05-NAT-TRAVERSAL.md) |
| Host network changes | Refresh candidates, probe paths, and recover connectivity | [Failure modes](10-RELIABILITY-AND-FAILURE-MODES.md) |
| Controller unavailable | Reconnect with backoff while established tunnels use the last netmap within validity rules | SG-01 below |
| `zedhub down` | End the requested local connection workflow | Host teardown details remain SG-06 |

There is no plaintext or unauthenticated fallback.
Failed secure setup fails closed; path selection never grants membership or packet authorization.

## Packet and DNS responsibilities

The receiving agent checks every packet against its compiled inbound filter. On Linux, the filter runs after decryption in an agent-owned `inet` nftables table on the managed tunnel interface's input and forward paths (ADR-042). The same policy semantics apply to wireguard-go TUN and kernel WireGuard; direct and relayed packets converge on this filter. Policy updates are atomic, and the drop gate remains closed until the ADR-029 deny-barrier installation sequence verifies. The agent manages only its own table and never modifies other nftables tables.
Peer AllowedIPs are exactly the peer's assigned addresses plus approved routes.
P3 introduces the full ACL compiler/filter evidence; P1 must already test peer source-address spoofing (AB-03).
The kernel and userspace paths must preserve the same security invariants; remaining integration details are tracked under PG-14 in the [data-plane document](04-DATA-PLANE-WIREGUARD.md).

The agent provides a local resolver for `<node>.<network>.<base-domain>`.
The default base domain is `zh.internal` (initial value); the base domain is configurable.
Other queries are forwarded to the host's previous resolver; administrators may configure split DNS routes.
Resolver installation, failure, and restoration behavior follows the [DNS specification](08-DNS.md), including AB-17.

## Local control and diagnostics

| CLI command | Required purpose | Exposure restriction |
|---|---|---|
| `zedhub up` / `zedhub down` | Control local network participation | Privileged socket caller |
| `zedhub status` | Show local participation and connectivity state | No private keys, credentials, or unauthorized peer list |
| `zedhub ping <peer>` | Diagnose connectivity to an authorized peer | Does not bypass policy |
| `zedhub netcheck` | Diagnose NAT and relay reachability | No unrestricted third-party probe service |

On Linux, the local control socket is `/run/zedhub/agent.sock` in a root-owned, non-root-writable `/run/zedhub` directory. The socket is `root:<operator-group>` mode `0660` when an operator group is explicitly configured, otherwise `root:root` mode `0600`. The daemon also checks Linux peer credentials and group membership, accepts root, and exposes only documented control operations (ADR-044). The socket is accessible only to root/Administrators and an explicitly configured operator group.
The CLI cannot bypass the daemon's caller checks.

### Linux socket creation and cleanup (ADR-059)

The following order is normative for `/run/zedhub/agent.sock` (ADR-059; R10/U53 SG-06 option A):

1. Open `/run` with `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` and require root ownership and no group or other write permission. If absent, create `zedhub` relative to that directory fd with `mkdirat("zedhub", 0755)`. Open `zedhub` with the same directory/no-follow/close-on-exec flags; `fstat` must confirm a directory owned by uid 0 with `mode & 0o022 == 0`.
2. Open `agent.sock.lock` relative to the verified directory fd with `O_CREAT|O_NOFOLLOW|O_CLOEXEC`, mode `0600`. Verify a root-owned regular file with no group/other permissions, and hold a nonblocking exclusive `flock` for the listener lifetime. Reuse an unlocked valid lock file after a crash; refuse a malformed file or lock error. If the lock is held, exit without probing or touching the socket.
3. With the lock held, inspect `agent.sock` using `fstatat(..., AT_SYMLINK_NOFOLLOW)`. Unlink an existing entry only if it is a root-owned socket. Refuse symlinks, non-sockets and foreign ownership.
4. Set process umask `0077`, bind at the verified directory-relative path, and use `fstatat(..., AT_SYMLINK_NOFOLLOW)` to verify a socket and record its device/inode. Apply `fchownat(dirfd, "agent.sock", 0, configuredGID-or-0, AT_SYMLINK_NOFOLLOW)` first, then `fchmodat` with no-follow flags and mode `0660` with an operator group or `0600` otherwise. ADR-059 overrides the R10/U53 zero-flags `fchmodat` spelling; no symlink-following fallback is permitted.
5. Recheck device, inode, owner and mode before accepting connections. Any mismatch or failed check fails closed without a permissive listener.

On orderly shutdown, close the listener and unlink only when the current entry's device/inode still matches the socket this daemon bound; remove the lock entry only while holding its lock. A crash releases `flock`; if systemd runtime-directory cleanup leaves stale entries, the next start follows the same locked procedure. Uninstall stops the service and removes only the service-owned socket and lock; leave `/run/zedhub` if other entries remain. Go/Linux support for no-follow `fchmodat` and systemd `RuntimeDirectory` cleanup remain implementation checks under SG-06/PG-15, not observed capabilities. AB-20 must cover a symlinked `/run/zedhub`, foreign-owned stale socket, held lock and non-socket path, plus stale replacement and inode-matched shutdown cleanup (ADR-059).

Logs, errors, metrics, and test output must omit private keys, pre-auth keys, API tokens, cookies, passwords, and TOTP secrets.
Diagnostic output must respect peer visibility minimization.

## Verification boundaries

P1 evidence covers control authentication, direct connectivity, local privilege isolation, bounded parsers, and secret redaction: AB-02, AB-03, AB-04, AB-20, AB-21.
P2 evidence adds traversal spoofing/reflection, relay admission, roaming, and fail-closed transport: AB-06 through AB-10.
P3 evidence adds ACL, visibility, expiry, and DNS: AB-11, AB-12, AB-13, AB-17.
P4 routing and platform evidence includes AB-18 and AB-19; P5 updater evidence includes AB-23.
The [test strategy](../TESTING/00-TEST-STRATEGY.md) and [NAT lab](../TESTING/01-NAT-LAB.md) define execution evidence.

## Unresolved contracts

| Gap | Required resolution before affected implementation |
|---|---|
| SG-01 | ADR-045 settles lease/key-expiry/clock bounds; ADR-057 requires a fresh authenticated full snapshot after every restart. ADR-058/089 require one HMAC-protected versioned floor/pending/committed record, with ADR-088 canonical SHA-256 digests; missing/corrupt state never resets the floor. P1-08 owns exact encoding under PG-09. Revocation-convergence evidence remains open. |
| SG-06 | ADR-044 settles path, ownership, modes and peer/group checks; ADR-059 settles the directory-fd, lock, stale-socket and inode-matched cleanup sequence above. Still open: implementation verification of no-follow `fchmodat` and systemd `RuntimeDirectory` cleanup (PG-15), AB-20 evidence, other platform transports, local key-storage integration, and interface/route/DNS restoration on down, crash, or uninstall. |

Both gaps are tracked in the [backlog](../../TASKS/BACKLOG.md).
Neither a new timeout value nor a platform privilege mechanism is selected here.
