# 11 — Restricted Linux Local Control Socket

**Status:** Specified — Linux socket creation and cleanup decided by `ADR-059`, agent configuration fields by `ADR-097`, `10 s` shutdown deadline (`initial value`) by `ADR-098`, and `status`/`ping` schemas by `ADR-099`; `SG-06` implementation checks and AB-20 evidence remain open, as do remaining upstream integration gaps.

This feature specification defines the Phase 1 (`P1-11`) target contract for the Linux local control socket exposed by `zedhubd` and consumed by the `zedhub` CLI (`P1-12`). It specifies the socket path, directory and file ownership and POSIX modes, kernel peer-credential and operator-group verification, the bounded local request/response protocol and parser fuzzing requirements, and mandatory `AB-20`, `AB-21`, and `AB-04` abuse-case tests. It connects [card P1-11](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-11--restricted-linux-local-control-socket), [Agent](../../docs/ARCHITECTURE/03-AGENT.md), [Components and boundaries](../../docs/ARCHITECTURE/01-COMPONENTS-AND-BOUNDARIES.md), [Security controls baseline](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), [Attack surface and scenarios](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), and [ADR-044](../DECISIONS.md#adr-044--linux-local-control-socket-on-the-filesystem-with-group-access). It is design specification material only and does not claim that any local socket listener, peer-credential check, or abuse test is implemented or executed.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P1-11 — Restricted Linux local control socket](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-11--restricted-linux-local-control-socket); Phase 1, Core Overlay; surfaces: `agent`, `cli`. Depends on accepted Phase 0 exit (`P0-10`) and [P1-10 Linux agent lifecycle](P1-10-linux-agent.md) ([card P1-10](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-10--linux-agent-lifecycle-and-direct-connectivity)). |
| Baseline and authoring date | Zedhub baseline `2026-12-02`; authored `2026-12-02`. |
| Decision status | **Accepted (specification/owner):** `ADR-001` (Go module), `ADR-002` (L3 WireGuard), `ADR-006` (private keys stay local), `ADR-010` (single-network tenancy), `ADR-016` (Linux P1; Windows/macOS P4), `ADR-020` (no copied VPN code), `ADR-025` (no CI for now), `ADR-029` (P1 ping-only grants, minimal reciprocal view, deny barrier), `ADR-032` (P1 enrollment & lifecycle), `ADR-038` (Linux owner-only key files), `ADR-041` (Zedhub rename), `ADR-042` (agent-owned `inet` nftables table), `ADR-043` (echo-request initiation with matched replies), `ADR-044` (Linux socket path/modes and peer/group checks), `ADR-059` (directory-fd checked creation, exclusive lock and inode-matched cleanup), `ADR-097` (strict JSON `<= 4 KiB` agent config supplying `operatorGroup` and `stateDir`; enrollment writes `networkID` and `nodeID` to `stateDir`), `ADR-098` (`1 s` lease check interval and `10 s` shutdown deadline, `initial values`), `ADR-099` (`status` and `ping` response fields and `ping` `family` `ipv4`/`ipv6` default `ipv4`). **Proposed (unresolved):** `ADR-019` (network lock, P5). **Open blocking gaps:** `SG-06` (no-follow `fchmodat` and systemd cleanup implementation verification, AB-20 evidence; Windows/macOS local transport and DNS lifecycle restoration remain P4/P3), `PG-05` (numeric performance targets), `PG-19` (P5 severity/coverage; P1 bar accepted by ADR-082), `PG-29` (operational log rotation and clock sync). Upstream dependencies remain governed by `PG-08`, `SG-01`, `SG-03`, `SG-13`, `PG-14`, and `SG-16`. |
| Traceability | **FR:** `FR-11`, `FR-12`, `FR-14`, `FR-22` (preserving P2 `FR-21` `netcheck` and P3 `FR-34`/`FR-35` DNS boundaries). **NFR:** `NFR-08`, `NFR-10`, `NFR-12`, `NFR-13`, `NFR-14`, `NFR-22`, `NFR-25`, `NFR-27`. **Constraints:** `C-01`, `C-08`, `C-21`, `C-28`, `C-29`, `C-30`, `C-31`, `C-32`, `C-33`, `C-37`. **Risks:** `R-15`, `R-16`, `R-17`. **Acceptance:** `AC-06`, `AC-08` (`AC-22` extends cross-platform local-socket boundary tests in P4). **Security controls:** `SC-04`, `SC-08`, `SC-11`, `SC-14`, `SC-18`, `SC-20`. **Abuse cases:** `AB-20` (local socket privilege escalation, primary P1 gate), `AB-21` (secrets in telemetry/errors), `AB-04` (malformed/oversized/fuzzed protocol requests), `AB-12` (peer visibility minimization on status/ping), `AB-01` (enrollment secret hygiene). |
| Review roles | Agent/CLI implementation review, Linux host-security review, security review (`AB-20`, `AB-21`, `AB-04`), and operator review. No named assignees. |

## 02 — Problem and intended outcome

`zedhubd` runs with elevated Linux host privileges to manage WireGuard interfaces, tunnel routes, owner-only private keys (`ADR-038`), and an agent-owned `nftables` packet-filter table (`ADR-042`). Operators and authorized non-root automation need a local CLI (`zedhub` in `P1-12`) to start and stop network participation (`up`/`down`), inspect status (`status`), and probe authorized peers (`ping`), without giving unprivileged local users on a shared host any ability to mutate host networking, read status or peer inventories, trigger enrollment, extract node private keys, or exploit request parsing to gain root execution.

**Current repository state versus specified target:** As of `2026-12-02`, [cmd/zedhubd/main.go](../../cmd/zedhubd/main.go) and [cmd/zedhub/main.go](../../cmd/zedhub/main.go) contain only Phase 0 `--version`/`--help` skeletons, [internal/agent/doc.go](../../internal/agent/doc.go) and [internal/cli/doc.go](../../internal/cli/doc.go) are package placeholders, and no Unix domain socket listener, peer-credential verifier, or local RPC codec exists.

When the `ADR-059` implementation checks and `P1-11` implementation are complete, the observable outcomes will be:
1. `zedhubd` exposes local control exclusively on `/run/zedhub/agent.sock` (with test-path configurability preserving identical ownership/mode invariants), inside a `root`-owned non-user-writable `/run/zedhub` directory (`ADR-044`), with zero network-accessible TCP/HTTP/loopback equivalent (`P1-11` DoD).
2. Socket permissions are `root:<operator-group>` mode `0660` when an explicit operator group is configured, or `root:root` mode `0600` otherwise (`ADR-044`, Hard rule 10).
3. `zedhubd` enforces a second independent gate on every accepted connection using Linux kernel `SO_PEERCRED` (`uid`/`gid`/`pid`) and verified group membership, accepting only `root` (`uid == 0`) or verified members of the configured operator group (`ADR-044`).
4. Only documented local control operations (`up`, `down`, `status`, `ping` in P1) are exposed over a strictly size-bounded, deadline-bounded, fuzzed request/response protocol; no key-export, arbitrary-command, or ACL-bypass endpoint exists (`SC-14`, `AB-20`).
5. Errors, status outputs, and operational logs omit private keys, pre-auth keys, tokens, cookies, passwords, and TOTP secrets (`AB-21`), and unauthorized local access attempts emit `DET-09` signals without secrets.

This task belongs in Phase 1 because `P1-12` (`zedhub up`, `down`, `status`, `ping`) and `AC-06`/`AC-08` require a hardened local control boundary before Phase 1 overlay acceptance (`P1-13`).

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included in `P1-11`** | Linux `AF_UNIX` `SOCK_STREAM` local control socket at `/run/zedhub/agent.sock` (`ADR-044`); root-owned non-nonroot-writable `/run/zedhub` directory checks; conditional `root:<operator-group>` `0660` vs `root:root` `0600` socket access control; explicit operator-group resolution at startup (failing closed on unresolvable/invalid group); Linux `SO_PEERCRED` peer-credential and supplementary-group authorization check on every connection; bounded length-framed request/response protocol with pre-allocation size limits, request/idle deadlines, concurrency bounds, strict field validation, and `go test -fuzz` target (`C-28`); P1 RPC surface strictly limited to `up`, `down`, `status`, and `ping`; secret-free `DET-09` denial logging and `internal/diag` sanitization; automated `AB-20`, `AB-21`, and `AB-04` tests. |
| **Excluded (later phases or out of scope)** | `zedhub netcheck` local RPC (`P2`, `FR-21`, `P1-12` DoD); DNS / split-DNS local state fields and resolver lifecycle (`P3`, `PG-17`); Windows named pipes / Administrators ACL and macOS Unix socket / launchd integration (`P4`, `ADR-016`, `PG-15`, `SG-06` P4 scope); controller-host `zedhub-controller admin ...` local exposure (`P1-03`, `PG-01` — strictly separate component); remote TCP/gRPC/HTTP local-control proxy or loopback HTTP API (`P1-11` DoD forbids network-accessible equivalents); private-key export/backup/injection operations (`SC-14`, Hard rule 1); L2 bridging, mobile clients, SaaS dependencies, Kubernetes operators, and copied third-party VPN code (`01-PRODUCT-SCOPE.md`, Hard rule 17). |
| **Prerequisites** | `P0-10` (Phase 0 exit gate accepted); [P1-02](P1-02-node-keys.md) (node-local key generation and `ADR-038` key-file boundary); [P1-08](P1-08-netmap-delivery.md) (netmap sync status metadata); [P1-09](P1-09-peer-admission.md) (minimal reciprocal peer visibility and echo-only grant rules); [P1-10](P1-10-linux-agent.md) (Linux daemon lifecycle, WireGuard device, `nftables` packet gate, and offline lease). |
| **Downstream consumers** | `P1-12` (`zedhub` CLI `up`, `down`, `status`, `ping` commands); `P1-13` (core overlay integration and `AB-20`/`AB-21` evidence); `P2` (`netcheck` RPC extension); `P4` (cross-platform `SG-06` socket/pipe parity under `AC-22`). |
| **Open gaps affecting `P1-11`** | **`SG-06`:** creation/cleanup sequence settled by `ADR-059` (§11); Go/Linux no-follow `fchmodat` support, systemd `RuntimeDirectory` cleanup/packaging alignment (`PG-15`), AB-20 evidence and P4 Windows/macOS transport contracts remain open. **`PG-05`:** numeric performance targets. **`PG-19`:** P1 corpus replay plus 60 s per target (`initial value`, ADR-082); execution evidence and later severity/coverage remain required. **`PG-29`:** log storage/rotation and clock-sync expectations. |

## 04 — Actors, ownership and permissions

| Actor | Scope | Authority and boundaries |
|---|---|---|
| **`zedhubd` daemon** (`root` / privileged Linux service) | Local host OS | Owns `/run/zedhub`, `/run/zedhub/agent.sock`, node private keys (`P1-02`), WireGuard interface, routes, and `nftables` table (`ADR-042`). Enforces both filesystem permissions and kernel `SO_PEERCRED` checks. Never trusts client-supplied PID/UID/GID strings or CLI arguments to bypass authorization. |
| **Host `root` (`uid == 0`)** | Local host OS | Always permitted to connect to `/run/zedhub/agent.sock` and invoke all documented local control RPCs (`up`, `down`, `status`, `ping`), subject to controller/network authorization (`zedhubd` cannot self-grant ACLs or network membership). Host `root` compromise is an explicit baseline trust limit (`00-ASSETS-AND-TRUST-BOUNDARIES.md` §5). |
| **Configured operator-group member** (non-root user in `<operator-group>`) | Local host OS (only when operator group is explicitly configured) | Permitted by both socket mode `0660` and `SO_PEERCRED` group check to invoke **only** the defined local control RPCs (`up`, `down`, `status`, `ping`). **Denied:** direct filesystem access to `zedhubd` private key files (`0700`/`0600` owned by daemon, `P1-02`), private-key export, arbitrary host command execution, arbitrary `nftables`/route modification, or viewing ungranted peers (`AB-20`, `AB-12`, `SC-14`). |
| **Unprivileged local OS user** (non-root, outside configured operator group; or any non-root user when no operator group is configured) | Local host OS | **Denied all access:** cannot connect to `/run/zedhub/agent.sock` (`EACCES` on `0600`/`0660`), rejected by `SO_PEERCRED` even if file permissions were misconfigured, cannot write inside `/run/zedhub`, and cannot read status, trigger enrollment, or stop the daemon (`AB-20`). |
| **Local host attacker with pre-existing `/run` access (e.g., symlink/stale-socket race)** | Local host OS | Untrusted. `zedhubd` must detect non-root directory ownership, unsafe group/world write bits, or symlink substitution and fail closed (`SG-06`, `AB-20`). |
| **Remote network caller / overlay peer** | Network | **Zero access.** No TCP, UDP, or WireGuard interface listener exposes the local control protocol (`P1-11` DoD). |

## 05 — User flows and state transitions

### Operational flows

1. **Daemon socket startup (operator group unset vs set):**
   - `zedhubd` reads its strict JSON (`<= 4 KiB`) configuration (`ADR-097`). If `operatorGroup` is configured, `zedhubd` resolves the group name to a numeric GID (`getgrnam` / `/etc/group` lookup), rejecting empty names, `"root"` if intended as non-privileged alias ambiguity is disallowed or explicitly handled, `"wheel"`/`"users"` only if explicitly configured by operator, and **failing closed** if the group does not exist or resolves to multiple/invalid entries. (Also refuse numeric-only misconfigurations or unresolvable GIDs unless explicitly supported cleanly; never fall back to `0660` with GID `0` silently or `0666`.)
   - `zedhubd` follows the exact directory-fd, exclusive-lock, stale-entry and no-follow bind sequence in §11 (`ADR-059`), then checks device/inode, ownership and final mode before accepting connections.
   - If any ownership, permission, group-resolution, or symlink check fails, `zedhubd` **fails closed** (does not listen on a permissive socket, logs a `DET-09` startup error without secrets, and exits non-zero).
2. **Authorized local caller (`root` or verified operator-group member):**
   - Caller connects via `AF_UNIX` `SOCK_STREAM` to `/run/zedhub/agent.sock`.
   - `zedhubd` checks concurrency budget (`max_concurrent_clients`, `initial value`), sets initial handshake/read deadline, and queries kernel `SO_PEERCRED` (`getsockopt(fd, SOL_SOCKET, SO_PEERCRED)` -> `ucred{pid, uid, gid}`).
   - `zedhubd` authorizes caller if `ucred.Uid == 0` OR (an operator group is configured AND (`ucred.Gid == operatorGID` OR caller `ucred.Uid` / supplementary peer groups include `operatorGID`)). Note: supplementary group lookup must handle both `SO_PEERGROUPS` (when available on Linux kernel) or authoritative passwd/group membership resolution for `ucred.Uid`, failing closed on lookup error and never accepting `ucred.Pid == 0` / invalid credentials.
   - `zedhubd` reads one bounded request frame (or rejects oversized length before allocation), decodes strictly, dispatches `up`/`down`/`status`/`ping`, writes bounded response frame, and closes (or processes bounded sequential requests per connection within idle deadline).
3. **Denied local caller (`AB-20`):**
   - **Gate 1 (Filesystem DAC):** Unprivileged user outside operator group receives `EACCES` from the kernel before reaching `accept()`.
   - **Gate 2 (Daemon `SO_PEERCRED` defense-in-depth):** Even if socket file permissions were temporarily broadened externally or a connection crossed an unexpected descriptor, `zedhubd` rejects the connection immediately after `SO_PEERCRED` verification fails, returns no operational data (or closes immediately / returns structured permission-denied frame without state disclosure), emits a `DET-09` access-denial log entry (`uid`, `gid`, no secrets), and closes the socket descriptor.
4. **Malformed, oversized, or flooded local requests (`AB-04`, `AB-20`):**
   - If a connected caller sends an invalid frame length (`> maxRequestBytes` or `0`), unknown RPC method, trailing unparsed bytes, unknown JSON/proto fields, control characters, or stalls past the read deadline, `zedhubd` rejects the request before large buffer allocation or state mutation, returns a safe bounded error (or drops the connection on framing corruption), and logs `DET-02`/`DET-09` without echoing raw payloads or secrets.
   - If concurrent client connections reach `maxConcurrentClients` (`initial value`), `zedhubd` refuses/closes excess connections immediately without starving active daemon control loops or WireGuard tunnels.
5. **Daemon restart and shutdown (`SG-06`):**
   - On clean shutdown (`SIGTERM`/`SIGINT`), `zedhubd` stops accepting, cancels/drains handlers within the `10 s` (`initial value`, `ADR-098`) shutdown deadline, closes the listener, and unlinks only its bound device/inode; it removes the lock entry only while holding its lock (§11, `ADR-059`).
   - On restart after crash, reuse an unlocked valid lock file and remove only a root-owned stale socket after taking the lock. A held lock causes exit without touching the socket; every restart follows §11 (`ADR-059`).

### Local control socket state transitions

| Initiating actor | Prior state | Authorization / check | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| `zedhubd` startup | `Stopped` | `/run/zedhub` `uid==0`, `mode & 0o022 == 0`, no symlink; operator group (if set) resolves cleanly | Create/verify socket (`0660` or `0600`) + start accept loop (`ADR-059` sequence in §11) | `Listening` | Socket ready at `/run/zedhub/agent.sock`; zero permissive window |
| `zedhubd` startup | `Stopped` | Bad dir owner/mode, symlink detected, unresolvable operator group, or active conflicting daemon | Preflight / bind check fails | `FailedClosed` | Non-zero daemon exit; no socket opened; `DET-09` error without secrets |
| OS user (outside group) | `Listening` | Kernel DAC (`0600`/`0660`) | `connect(/run/zedhub/agent.sock)` | `Listening` (unchanged) | Kernel returns `EACCES`; zero bytes read by daemon |
| Connected peer | `Listening` | `SO_PEERCRED` fails (`uid != 0` and not in `operator-group`) | `accept()` + `SO_PEERCRED` check | Connection closed immediately | `PermissionDenied` / immediate close; `DET-09` log (`uid`/`gid`); zero status disclosed |
| Authorized peer (`root` or operator group) | `Listening` | `SO_PEERCRED` passes + valid bounded request | `up` / `down` / `status` / `ping` | Request executed against `zedhubd` state | Bounded response without private keys, pre-auth keys, or ungranted peers |
| Authorized peer (or hostile group member) | `Listening` | `SO_PEERCRED` passes | Oversized frame, malformed payload, unknown method (e.g. `export-keys`, `netcheck` in P1) | Request rejected; state unchanged | Bounded invalid/unsupported error (`AB-04`, `AB-20`); zero secrets leaked |
| `zedhubd` shutdown | `Listening` | Process signal (`SIGTERM`/`SIGINT`) | Drain handlers + close listener + unlink owned socket | `Stopped` | Socket removed cleanly; unrelated host files untouched |

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| [FR-14](../../docs/PLAN/02-REQUIREMENTS.md) | Expose `up`, `down`, `status`, and `ping` operations over `/run/zedhub/agent.sock` (`ADR-044`) for `zedhub` CLI (`P1-12`). | `zedhub` CLI performs all four P1 operations solely through the local socket. | `P1-11`/`P1-12` integration tests; `AC-06`, `AC-08`. |
| [FR-12](../../docs/PLAN/02-REQUIREMENTS.md), [FR-11](../../docs/PLAN/02-REQUIREMENTS.md) | Keep machine, node, and disco private keys and raw WireGuard config internals strictly inside `zedhubd`; provide no socket RPC to read, export, or inject private keys or widen `AllowedIPs`. | Local socket schema contains zero key-export or raw-key fields; status returns public/operational summaries only. | `P1-11` contract inspection & `AB-20`/`AB-21` tests (`AC-08`). |
| [FR-22](../../docs/PLAN/02-REQUIREMENTS.md) | Fail closed on unsafe directory permissions, non-root ownership, unresolvable operator group, symlink substitution (`SG-06`), `SO_PEERCRED` mismatch, or malformed requests; provide no TCP/loopback fallback. | Misconfigured/tampered socket state prevents listener startup; unauthorized callers and malformed payloads perform zero state changes. | `P1-11` negative startup & `AB-20`/`AB-04` tests. |
| [FR-21](../../docs/PLAN/02-REQUIREMENTS.md), [FR-34](../../docs/PLAN/02-REQUIREMENTS.md), [FR-35](../../docs/PLAN/02-REQUIREMENTS.md) | Preserve phase boundaries without weakening later requirements: reject `netcheck` in P1 (`P2` feature) and omit P3 DNS configuration fields until P3 (`PG-17`). | Calling unimplemented `netcheck` over P1 socket returns explicit `Unimplemented`/unsupported error without side effects. | `P1-11` unknown/future-method rejection test. |

No existing functional requirement in [02-REQUIREMENTS.md](../../docs/PLAN/02-REQUIREMENTS.md) is weakened or relaxed.

## 07 — Quality targets and measurement

Applicable NFRs: `NFR-08` (private keys local), `NFR-10` (fail closed), `NFR-12` (no secrets in logs/errors/fixtures), `NFR-13` (size-bounded & fuzzed parsers), `NFR-14` (local control limited to root/Administrators and configured operator group), `NFR-22` (pinned Go toolchain), `NFR-25` (cross-platform contract continuity; Windows/macOS in P4), and `NFR-27` (secret-free operational diagnostics).

- **Pending performance targets (`PG-05`):** No local-RPC latency or throughput target is approved or claimed (`PG-05` OPEN). Per [Performance targets and method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md), future measurements must not present unmeasured numbers as SLAs.
- **Proposed local protocol bounds (ALL labelled `initial value` pending `SG-06` / `SG-03` confirmation):**

| Parameter | Value and status | Rationale |
|---|---|---|
| Max request message size (`maxLocalRequestBytes`) | `64 KiB` (`65536` bytes, `initial value`) | Bounds allocations before decode (`C-28`, `AB-04`); ample for `up` (including bounded pre-auth key), `down`, `status`, and `ping` args. |
| Max response message size (`maxLocalResponseBytes`) | `1 MiB` (`1048576` bytes, `initial value`) | Matches `ADR-046` 1 MiB message ceiling for Q-02 scale (`<= 50` peers). |
| Max concurrent local socket connections | `16` (`initial value`) | Prevents local client flood from exhausting daemon goroutines/FDs (`AB-20`). |
| Socket handshake + request read deadline | `5 s` (`initial value`) | Prevents slow-loris local client from holding a connection slot indefinitely. |
| Operation execution deadlines | `status`/`down`: `10 s` (`initial value`; daemon shutdown deadline is `10 s` `initial value` per `ADR-098`); `up`: `30 s` (`initial value` for TLS/auth/enroll attempt or async status handoff); `ping`: bounded by `count * per_probe_timeout + 5 s` (`initial value`, max `60 s` `initial value`) | Ensures every socket handler obeys context cancellation (`02-ERRORS-LOGGING-AND-CONTEXT.md`). |
| Max string lengths (pre-auth key input, peer target, controller URL) | Pre-auth key: `128` bytes (hard parser cap, `ADR-072`); peer selector: `256` bytes (`initial value`); controller URL: `2048` bytes (`initial value`) | Enforce the pre-auth cap before parsing/forwarding; `P1-05` validates the exact canonical `ADR-072` form. Other bounds prevent unbounded string parsing (`C-28`). |

## 08 — Architecture and trust boundaries

```text
+-----------------------------------------------------------------------------+
| Linux Agent Host OS                                                         |
|                                                                             |
|  [Unprivileged User] --X (Gate 1: EACCES on /run/zedhub/agent.sock          |
|                           0600 root:root or 0660 root:<operator-group>)     |
|                                                                             |
|  [Root / Operator Group] ---> zedhub CLI (P1-12)                            |
|                                    |                                        |
|                                    | AF_UNIX SOCK_STREAM                    |
|                                    | /run/zedhub/agent.sock                 |
|                                    v                                        |
|  +-----------------------------------------------------------------------+  |
|  | zedhubd Local Control Boundary (P1-11)                                |  |
|  |  1. Gate 2: SO_PEERCRED (uid == 0 || member of configured group)      |  |
|  |  2. Bounded framing & strict schema decoder (fuzzed, max 64 KiB req)  |  |
|  |  3. Method allowlist: up | down | status | ping (NO key export/shell) |  |
|  |  4. Secret redaction boundary (internal/diag; never returns secrets)   |  |
|  +---------------------------------+-------------------------------------+  |
|                                    | in-process Go interface                |
|                                    v                                        |
|  +-----------------------------------------------------------------------+  |
|  | zedhubd Core (P1-02 keys [0700/0600], P1-08 netmap, P1-09/P1-10 WG)   |  |
|  +-----------------------------------------------------------------------+  |
+-----------------------------------------------------------------------------+
```

- **Plaintext and secret boundaries:** `up` transiently carries a caller-provided pre-auth key across the local Unix socket into `zedhubd` memory so `zedhubd` can perform `P1-05` enrollment; `zedhubd` must never echo that key back in responses, errors, logs, or status output (`AB-21`), and must zero temporary buffers after use. Private machine/node/disco keys never cross the local socket in either direction (`SC-14`).
- **Two-gate defense (`ADR-044`):** Filesystem mode (`0600`/`0660` in `root`-owned `/run/zedhub`) blocks unauthorized connections in kernel VFS; `SO_PEERCRED` + group check verifies the connecting process identity independently inside `zedhubd`.
- **Host trust limit:** Protection does not defend against a compromised host `root` user (`00-ASSETS-AND-TRUST-BOUNDARIES.md` §5, `ADR-038`).

## 09 — Control protocol contract

`P1-11` defines a **host-local IPC protocol** between `zedhub` and `zedhubd`; it does **not** modify `zedhub.control.v1` gRPC messages (`P1-06`, `P1-07`, `P1-08`) and introduces no `.proto` breaking changes (`NFR-21`, `buf breaking` unaffected).

### Local Unix socket wire contract (P1-11)

- **Transport:** `AF_UNIX`, `SOCK_STREAM` on `/run/zedhub/agent.sock`. No HTTP/TCP/loopback fallback (`P1-11` DoD).
- **Framing:** Length-prefixed binary framing (`uint32` big-endian payload length followed by payload bytes). The daemon reads the 4-byte length header under the read deadline, rejects `length == 0` or `length > maxLocalRequestBytes` (`64 KiB` `initial value`) **before allocating** the payload buffer (`C-28`, `AB-04`), and then reads exact `length` bytes via `io.ReadFull`. Responses use the same framing capped at `maxLocalResponseBytes` (`1 MiB` `initial value`).
- **Payload encoding:** Versioned JSON envelope (`api_version: 1`) decoded with `encoding/json` `DisallowUnknownFields()` and trailing-token rejection (a single JSON object only; no trailing data). *(Note: JSON over length-prefixed framing avoids coupling local CLI evolution to remote gRPC `zedhub.control.v1` while remaining trivially fuzzable via `go test -fuzz`.)*
- **Request envelope fields:**
  - `version` (`uint32`, must equal `1`; unsupported versions fail explicitly).
  - `method` (`string`, enum: `"up"`, `"down"`, `"status"`, `"ping"` in P1; `"netcheck"` rejected as `UNIMPLEMENTED` in P1).
  - `payload` (bounded method-specific struct; absent/empty for `down`/`status`).
- **Method contracts (P1):**

| Method | Request payload (bounded) | Authorization & action | Response payload (secret-free) |
|---|---|---|---|
| `up` | Optional `controller_url` (bounded `<= 2048` bytes), optional `preauth_key` (transiently supplied for enrollment when un-enrolled; bounded `<= 128` bytes before parsing/forwarding, exact form per `ADR-072`; cleared from buffer after use). | `root` or configured operator group (`ADR-044`). Starts/resumes `zedhubd` participation (`P1-10`): uses existing enrolled identity (`P1-02`/`P1-05`) or enrolls via `P1-05` if un-enrolled and pre-auth key provided; fails closed if un-enrolled without key or if enrollment fails. | Sanitized state (`state`, `node_id`, `network_id`, `addresses`, safe message); **never echoes `preauth_key`**. |
| `down` | Empty `{}`. | `root` or configured operator group. Stops active overlay participation cleanly: closes packet gate, closes control stream, tears down owned WireGuard peers/routes/interface (`P1-10`), preserves local keys (`P1-02`) and controller membership (`09-ENROLLMENT-AND-NODE-LIFECYCLE.md`). Idempotent if already down. | `{ "state": "down" }`. |
| `status` | Empty `{}`. | `root` or configured operator group. Returns `state`, `controllerConnected`, `nodeID`, `networkID`, own `addresses`, `gateOpen`, `leaseExpires` (Unix seconds), and `peers` (`nodeID`, `addresses`, `lastHandshake` Unix seconds, `0` for none) for **authorized visible peers only** (`ADR-029`, `ADR-099`, `SG-14`). | Structured status summary (`ADR-099`); zero private keys, zero pre-auth keys, zero ungranted peers. |
| `ping` | `target` (`string`, `1..256` chars: node ID, visible node name if unique, or overlay IP), `count` (`uint32`, `1..20` `initial value`, default `4`), `timeout_ms` (`uint32`, `100..10000` `initial value`, default `2000`), `family` (`"ipv4"` or `"ipv6"`, default `"ipv4"` per `ADR-099`). | `root` or configured operator group. Resolves `target` strictly within local visible peer list (`AB-12`), verifies local outbound/echo grant (`ADR-029`) without bypassing policy, sends ICMP/ICMPv6 Echo Requests via WireGuard tunnel (`ADR-043`), and matches Echo Replies against recorded request state (`SG-13`). | `transmitted`, `received`, `rttMinMs`, `rttAvgMs`, and `rttMaxMs` (`ADR-099`); reports direct path only. |

- **Response error contract:**
  - Every error response returns `{ "version": 1, "ok": false, "error": { "code": "<machine_code>", "message": "<safe_redacted_message>" } }`.
  - Canonical `code` values consumed by `P1-12` CLI: `PERMISSION_DENIED`, `INVALID_ARGUMENT`, `UNIMPLEMENTED`, `NOT_ENROLLED`, `ENROLLMENT_FAILED`, `CONTROLLER_UNREACHABLE`, `PEER_NOT_FOUND`, `POLICY_DENIED`, `GATE_CLOSED`, `TIMEOUT`, `BUSY`, `INTERNAL`.
  - All error messages pass through `internal/diag.Redact` and omit stack traces, raw key material, pre-auth keys, and internal SQL/path internals (`02-ERRORS-LOGGING-AND-CONTEXT.md`, `AB-21`).
- **Fuzzing (`Hard rule 9`, `C-28`):** Dedicated `FuzzLocalSocketDecode(f *testing.F)` target exercises frame-header decoding, JSON envelope decoding, and all method payload validators against arbitrary/truncated/oversized/nested inputs (`PG-19`).

## 10 — Data plane and WireGuard

`P1-11` never modifies WireGuard crypto, `AllowedIPs`, or receiving-agent packet filtering directly; it dispatches validated commands into `zedhubd`'s `P1-09`/`P1-10` data-plane coordinator:
- **`up` / `down`:** `up` triggers control authentication and netmap installation behind the `ADR-029` deny barrier; `down` closes the packet gate and cleanly tears down only the `zedhubd`-owned interface, routes, and `inet` `nftables` table (`ADR-042`).
- **`ping`:** Sends ICMP/ICMPv6 Echo Requests through the `zedhubd`-configured WireGuard tunnel only; never creates temporary bypasses, never widens `AllowedIPs` beyond exact `/32` and `/128` peer addresses (`Hard rule 6`), and never disables the receiving-agent inbound filter (`Hard rule 5`).
- **Fail closed:** No socket error or malformed client request can leave the packet gate open or disable encryption (`FR-22`, `AB-10`).

## 11 — Agent and local host integration

### Linux socket filesystem & peer-credential contract (`ADR-044`, `SG-06`)

1. **Socket path and directory ownership:**
   - Default socket path: `/run/zedhub/agent.sock` (`ADR-044`). Test environments may configure an isolated temporary directory path via daemon flag/config, enforcing the exact same ownership/mode invariants against the daemon's own effective UID (while production Linux requires `uid == 0` for `/run/zedhub` per `ADR-044`).
   - Directory `/run/zedhub` MUST be `root`-owned (`uid == 0`) and **not writable by group or others** (`mode & 0o022 == 0`): e.g., `0750` `root:<operator-gid>` when an operator group is configured (so group members can traverse into `/run/zedhub` without letting unrelated local users list or probe the directory), or `0700` `root:root` when no operator group is configured.
2. **Socket ownership and POSIX mode:**
   - When `operator-group` is explicitly configured: `chown(0, operatorGID)` and mode `0660` (`rw-rw----`).
   - When `operator-group` is not configured (default): `chown(0, 0)` and mode `0600` (`rw-------`).
   - Socket creation MUST follow the normative `ADR-059` sequence below, with umask `0077` before bind, ownership before final mode, and no permissive window.
3. **Peer-credential and operator-group check (`SO_PEERCRED`):**
   - On every accepted `AF_UNIX` connection, `zedhubd` calls `unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)`. Failure to retrieve `ucred` fails closed and closes the connection.
   - **Root acceptance:** `ucred.Uid == 0` is authorized.
   - **Operator-group acceptance:** Only if `operator-group` is explicitly configured (non-empty and resolved at startup to `operatorGID != 0`, or validated explicit group): authorize if `ucred.Gid == operatorGID` OR the peer's verified supplementary groups include `operatorGID` (querying `SO_PEERGROUPS` when supported by the kernel, or `user.LookupId` + `GroupIds` for `ucred.Uid` on Linux; if lookup fails or `ucred.Uid` cannot be verified, fail closed).
   - **No implicit default group:** If no operator group is configured, non-root callers (`ucred.Uid != 0`) are **always** rejected even if `ucred.Gid == 0`.
4. **Normative Linux creation sequence (`ADR-059`; R10/U53 SG-06 option A):**
   1. Open `/run` with `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`, requiring root ownership and no group or other write permission. If `zedhub` is absent, use `mkdirat("zedhub", 0755)` relative to that fd. Open the child with the same flags; `fstat` must confirm a directory owned by uid 0 with `mode & 0o022 == 0`.
   2. Open `agent.sock.lock` relative to the verified directory fd with `O_CREAT|O_NOFOLLOW|O_CLOEXEC`, mode `0600`; verify a root-owned regular file with no group/other permissions. Hold nonblocking exclusive `flock` for the listener lifetime. Reuse an existing unlocked valid lock file after a crash; fail closed on a malformed file or lock error. If the lock is held, exit without probing or touching the socket.
   3. With the lock held, inspect `agent.sock` with `fstatat(..., AT_SYMLINK_NOFOLLOW)`. Unlink an existing entry only if it is a root-owned socket. Refuse symlinks, non-sockets and foreign ownership.
   4. Set process umask `0077`, bind at the verified directory-relative path, then `fstatat(..., AT_SYMLINK_NOFOLLOW)` to verify a socket and record device/inode. Apply `fchownat(dirfd, "agent.sock", 0, configuredGID-or-0, AT_SYMLINK_NOFOLLOW)` first, then `fchmodat` with no-follow flags, mode `0660` with an operator group or `0600` otherwise. `ADR-059` overrides U53's zero-flags `fchmodat`: no symlink-following fallback is allowed.
   5. Recheck device, inode, owner and mode before accepting. Fail closed on any mismatch or failed check.
5. **Cleanup and implementation checks (`ADR-059`, `SG-06`):**
   - On orderly shutdown close the listener, unlink only if the current entry's device/inode matches the bound socket, and remove the lock entry only while holding its lock. Unrelated or substituted entries are left untouched.
   - On crash the kernel releases `flock`. systemd runtime-directory cleanup is expected to remove `/run/zedhub`; if it does not, the next start follows the same locked stale-entry sequence. Uninstall stops the service and removes only its owned socket and lock, leaving `/run/zedhub` if other entries remain.
   - Go/Linux support for no-follow `fchmodat` and systemd `RuntimeDirectory=zedhub` cleanup/alignment (`PG-15`) MUST be verified during implementation; these are not established by this specification. AB-20 evidence and Windows/macOS local transports (`P4`) remain open under `SG-06`.

## 12 — NAT traversal, roaming and path selection

Not applicable to `P1-11`. `P1-11` operates strictly over the host-local Unix domain socket. `zedhub netcheck` (diagnosing NAT/STUN/relay reachability) is a **Phase 2** feature (`FR-21`, `P1-12` DoD) and is explicitly rejected (`UNIMPLEMENTED`) on the P1 local socket.

## 13 — Relay behavior and resource limits

Not applicable to `P1-11`. Relays (`zedhub-relay`) run in Phase 2 (`PG-11`, `SG-04`), never connect to an agent's local socket, and never expose local agent operations.

## 14 — Keys, enrollment and lifecycle

- **Private key custody (`P1-02`, `ADR-038`, `Hard rule 1`):** `zedhubd` key files (`0700`/`0600`) are isolated from the operator group. Even when an operator group has `0660` access to `/run/zedhub/agent.sock`, operator-group members cannot read key files and cannot call any socket RPC to export private keys (`SC-14`, `AB-20`).
- **Enrollment over local socket (`P1-05`):** `up` accepts a transient pre-auth key only when initiating enrollment for an un-enrolled node. `zedhubd` passes the key only to the `P1-05` enrollment RPC over TLS 1.3 (`P1-06`/`P1-07`), clears the transient buffer, and never persists the pre-auth key to disk or exposes it via `status` or error responses (`AB-21`).
- **Lifecycle vs `down` (`09-ENROLLMENT-AND-NODE-LIFECYCLE.md`):** Calling `down` over the local socket changes local participation only (`Stopped`/`Down`); it never deletes controller membership (`removed`) or destroys local machine/node keys (`P1-02`).

## 15 — Identity, admin authorization and network ACL

- **Two-layer local authorization (`ADR-044`, `Hard rule 10`):** Filesystem DAC (`0600`/`0660`) + `SO_PEERCRED` UID/group check inside `zedhubd`.
- **Visibility minimization (`ADR-029`, `SG-14`, `AB-12`):** `status` and `ping` expose only peers present in `zedhubd`'s authenticated, controller-compiled minimal reciprocal peer view. Ungranted peers in the network remain invisible even to `root` on the local socket because the controller never sent them (`P1-08`/`P1-09`).
- **Echo-grant enforcement (`ADR-029`, `ADR-043`):** Invoking `ping <peer>` over the local socket never grants packet admission; if no active `self -> peer` grant exists (or the peer's receiving filter drops it), the probe fails closed without altering filter rules.

## 16 — Data model, transactions and migration

Not applicable to `P1-11`. `P1-11` introduces no controller database tables (`P1-01`, `PG-12`) and persists no SQLite state on the agent. All socket state is volatile runtime IPC attached to the running `zedhubd` process. Persisted node keys remain under P1-02/ADR-038. ADR-058/089 require one versioned protected record containing the revision floor, pending candidate and committed installation with digests under one HMAC; ADR-088 defines canonical binary SHA-256 digest direction and P1-08 owns exact encoding under PG-09. The socket creates no parallel cache. Missing/corrupt state never resets the floor; after every daemon restart local operations remain closed to traffic until a fresh authenticated full snapshot is installed (ADR-057). SG-01 revocation-convergence evidence remains open.

## 17 — REST API, CLI and console

- **REST API & Web Console:** Not applicable (`P1-11` is strictly a host-local IPC surface; Hard rule 7 API/console parity applies to controller management capabilities, whereas `zedhub` CLI commands are local host operations per `01-COMPONENTS-AND-BOUNDARIES.md`). No controller REST endpoint or remote network service ever proxies or duplicates the agent local socket (`P1-11` DoD).
- **CLI integration (`P1-12`):** `cmd/zedhub` (`internal/cli`) is the primary consumer of `/run/zedhub/agent.sock`. Detailed CLI flags, output formatting, exit codes, safe secret input, and error messages are specified in [P1-12 CLI specification](P1-12-cli.md).

## 18 — Addressing, routing and DNS

- **`status` / `ping` addressing:** `status` reports the node's own `P1-04` assigned IPv4/IPv6 tunnel addresses and visible peers' assigned `/32` and `/128` addresses. `ping` targets peers by node ID, visible name, or assigned tunnel IP.
- **Routing & DNS boundaries:** No local socket RPC in P1 accepts arbitrary host routes, subnet advertisements (`P4`, `ADR-015`, `PG-16`), or split-DNS overrides (`P3`, `PG-17`). Host interface/route cleanup on `down` or crash must leave unrelated host routes and DNS untouched (`SG-06`).

## 19 — Failures, recovery and compatibility

| Failure class | Required `P1-11` behavior |
|---|---|
| **Controller loss or partition** | Local socket stays available: `status` reports controller disconnect / offline lease status (`ADR-045`, `SG-01`); `down` still tears down local overlay cleanly; `ping` continues working against already-authorized direct peers within the active `24h` (`initial value`) offline lease (`SG-01`); `up` for a *new* un-enrolled node fails closed with `CONTROLLER_UNREACHABLE`. |
| **Relay / direct-path loss** | Local socket continues operating locally; `ping` reports timeout / direct path failure without claiming relay fallback (`P2`) or falling back to plaintext (`AB-10`). |
| **Host / daemon interruption (`SG-06`)** | Follow §11 (`ADR-059`): clean stop closes the listener and unlinks only its bound inode; crash restart takes the exclusive lock before removing a root-owned stale socket. A held lock leaves the active socket untouched. No-follow syscall and systemd cleanup verification plus AB-20 evidence remain open. |
| **Clock skew** | Socket request deadlines and connection timeouts use Go monotonic clocks (`time.Now()` monotonic component / `context.WithTimeout`), never failing open on wall-clock jumps. Offline lease clock-skew rules follow `ADR-045` (`SG-01`). |
| **Mixed versions** | Versioned envelope (`version: 1`) rejects unknown major/protocol versions explicitly with `INVALID_ARGUMENT` / version-mismatch error rather than misparsing unknown fields. `netcheck` (`P2`) fails with `UNIMPLEMENTED` in P1. |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| **`AB-20`** | `zedhubd` root authority & node secrets; unprivileged local user connects to socket, abuses group config, swaps `/run/zedhub` or `agent.sock` with symlink, or attempts key export / arbitrary command execution. | `SC-14`, `ADR-044`: root-owned non-user-writable `/run/zedhub`; `0600` (`root:root`) or `0660` (`root:<operator-group>`); `SO_PEERCRED` + group membership verification; fail-closed startup on unsafe dirs/symlinks/missing group; allowlisted RPCs only (`up`/`down`/`status`/`ping`). | `DET-09`: denied local socket connection (`uid`/`gid`), unsafe directory/socket startup rejection without secrets. | **P1 primary gate (`P1-11`)**: `TestAB20_*` suite below (`AC-08`). |
| **`AB-21`** | Pre-auth keys (`up`), private keys, tokens; hostile or normal local caller triggers errors, malformed inputs, or `status` dumps hoping to read secrets. | `SC-11`, `internal/diag`: zero private keys in socket structs; `up` clears pre-auth buffer and never echoes/logs it; `diag.Redact` + `diag.ScanForSecretPatterns` on errors/logs/outputs. | `DET-08`: canary sentinel checks across socket responses, daemon logs, and errors. | **P1 mandatory (`P1-11`)**: `TestAB21_LocalSocket_*` (`AC-08`). |
| **`AB-04`** | `zedhubd` availability; local client (compromised operator-group process or race) sends `> 64 KiB` frame, zero-length/truncated header, deeply nested JSON, unknown fields, or connection flood. | `SC-08`, `C-28`: pre-allocation length check (`<= 64 KiB` `initial value`), read/write deadlines (`5 s` `initial value`), `DisallowUnknownFields()`, bounded concurrency (`16` `initial value`), fuzz target. | `DET-02`: parser rejection & connection-limit counters. | **P1 mandatory (`P1-11`)**: `TestAB04_LocalSocket_*` + `FuzzLocalSocketDecode`. |
| **`AB-12`** | Peer inventory; authorized operator-group caller runs `status` or `ping` to enumerate peers outside permitted grants. | `SC-05`, `ADR-029`: `zedhubd` holds only controller-filtered minimal reciprocal peer view and reports only visible peers. | `DET-06`: peer visibility bounded by controller revision. | **P1 regression**: `status` & `ping` against ungranted peer ID/IP return `PEER_NOT_FOUND` without disclosing existence (`P1-09`/`P1-11`). |

### Mandatory abuse-case test list (`P1-11`)

All tests use synthetic identities/sentinels (`Hard rule 12`) and run on Linux under `make test` / `make test-abuse` (`scripts/test-abuse.sh` `TestABnn_` mapping) before `P1-11` is marked complete:

1. **`TestAB20_LocalSocket_UnprivilegedUserDenied`** — Start `zedhubd` socket listener with no operator group (`0600` `root:root`) and with an explicit operator group (`0660` `root:<group>`); spawn an unprivileged OS process outside `<group>` attempting to connect and invoke `status`, `up`, `down`, and `ping`. Assert connection fails (`EACCES`) and zero daemon state changes occur.
2. **`TestAB20_LocalSocket_PeerCredGateIndependentOfMode`** — Verify the second gate (`SO_PEERCRED`): in a test harness where socket file mode is artificially relaxed (`0666`) or a non-member connects, assert `zedhubd` still rejects the caller at `SO_PEERCRED` verification, closes the socket without returning status, and emits a sanitized `DET-09` denial signal.
3. **`TestAB20_LocalSocket_OperatorGroupAuthorizedOnlyForDefinedRPCs`** — Connect as an OS user belonging to the configured `<operator-group>`: assert `status`, `up`, `down`, and `ping` succeed within policy, while unknown/privileged operations (e.g., synthetic `"export_keys"`, `"exec"`, `"netcheck"` in P1) are rejected (`UNIMPLEMENTED` / `INVALID_ARGUMENT`) and key files (`P1-02`) remain `EACCES`.
4. **`TestAB20_LocalSocket_UnsafeDirPermissionsSymlinkAndMissingGroupFailClosed`** — Test daemon startup against: (a) world/group-writable parent directory (`0777`, `0775`), (b) non-root directory owner, (c) symlink at `/run/zedhub` or `agent.sock`, and (d) nonexistent `operator-group` name. Assert startup fails closed without listening, traversing the symlink, modifying its target or creating a fallback socket (`ADR-059`).
5. **`TestAB20_LocalSocket_NoNetworkListenerExposed`** — Inspect bound sockets during `zedhubd` local-control runtime and assert no TCP/loopback/HTTP control listener is opened.
6. **`TestAB04_LocalSocket_OversizedMalformedAndFuzzedRequests`** — Send length prefix `> 64 KiB` (`0xFFFFFFFF`, `65537`), `0`-length frame, truncated payload, trailing JSON garbage, unknown JSON fields, deeply nested payloads, and stalled slow-loris connections; assert bounded rejection before OOM/panic, deadline enforcement, and `FuzzLocalSocketDecode` corpus stability.
7. **`TestAB20_LocalSocket_ConcurrentClientFloodBounded`** — Open `> 16` (`initial value`) concurrent socket connections from an authorized caller; assert excess connections are bounded/rejected cleanly without hanging or disrupting active daemon control/tunnel loops.
8. **`TestAB21_LocalSocket_SecretsRedactedInResponsesErrorsAndLogs`** — Exercise `up` with a `SYNTHETIC_SECRET_*` pre-auth key (both success and enrollment-failure paths), malformed inputs carrying synthetic private-key blocks, and `SO_PEERCRED` denials; run `diag.ScanForSecretPatterns` over all socket responses, daemon logs, and errors to confirm zero secret leakage.
9. **`TestAB20_LocalSocket_ForeignOwnedStaleSocketRefused`** — With a valid unlocked lock file, place a foreign-owned socket at `agent.sock`. Assert failure before unlink/bind and preservation of that inode (`ADR-059`).
10. **`TestAB20_LocalSocket_HeldLockPreservesActiveSocket`** — Hold exclusive `flock` on a valid `agent.sock.lock` and start a second daemon. Assert non-zero exit without connect-probing, unlinking, rebinding or changing active socket metadata; the original listener remains usable (`ADR-059`).
11. **`TestAB20_LocalSocket_NonSocketAndMalformedLockRefused`** — Place a regular file at `agent.sock`; separately exercise a symlink, foreign owner, non-regular file or group/other permissions at the lock path. Assert failure with no socket/path substitution and no mutation of those entries (`ADR-059`).
12. **`TestAB20_LocalSocket_StaleRecoveryAndInodeMatchedCleanup`** — After crash, reuse an unlocked valid lock file, replace only a root-owned stale socket and check final owner/mode and device/inode. Inject failures at bind, ownership, no-follow mode-setting and recheck; assert no accepting listener. Replace the socket entry before orderly shutdown and verify cleanup leaves the replacement and unrelated files untouched. Exercise normal shutdown and systemd cleanup separately; retain no-follow syscall and `RuntimeDirectory` evidence (`ADR-059`, `SG-06`, `PG-15`).

## 21 — Test plan, acceptance and evidence

No runtime local socket code or test has been run by authoring this specification. Per [Test strategy](../../docs/TESTING/00-TEST-STRATEGY.md) and [Acceptance criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), completion of `P1-11` requires:

| Test layer | Planned cases and assertions | Acceptance / AB mapping |
|---|---|---|
| **Unit / fuzz** | Length-prefixed frame codec round-trip and over-limit/zero/truncated rejection; JSON strict decode (`DisallowUnknownFields`, trailing tokens, version mismatch); operator-group config validation; `FuzzLocalSocketDecode` (`go test -fuzz`). | `AB-04`, `NFR-13`, `C-28` |
| **Linux component integration** | Real `AF_UNIX` socket creation (`0600` vs `0660`), restart/cleanup, real OS multi-UID/GID `SO_PEERCRED` + supplementary-group verification, concurrency cap (`16` `initial value`), read/write deadlines, and `up`/`down`/`status`/`ping` dispatch boundaries. | `AC-08`, `AB-20`, `NFR-14` |
| **Abuse suite (`make test-abuse`)** | All `TestAB20_*`, `TestAB04_*`, and `TestAB21_*` cases above executed under `scripts/test-abuse.sh` on Linux with `-race` and zero skipped `AB` assertions. | `AB-20`, `AB-21`, `AB-04` |
| **Static & cross-build checks** | `make check` (`gofmt`, `golangci-lint`, `go vet`, `staticcheck`, `gosec`, `govulncheck`, `gitleaks`, proto checks) and `make build-all` (`ADR-033` matrix; P1 socket code gated with Linux build tags cleanly while P4 Windows/macOS adapters await P4). | `NFR-22`, `NFR-25` |
| **NAT lab (`make test-lab`, Linux VM)** | Integrated verification in `P1-12` / `P1-13`: `zedhub up`/`status`/`ping`/`down` executed inside lab namespaces over `/run/zedhub/agent.sock` (or isolated test socket path with identical permissions). | `AC-06`, `AC-08` |
| **Performance** | No P1 local-socket latency/throughput claim (`PG-05` open). | N/A (`PG-05`) |

**Evidence to retain in `MEMORY/records/`:** Git commit hash, Linux host OS/kernel, Go toolchain version (`go1.27.4 (ADR-053)`), full outputs of `make check`, `make test` (`-race`), `make test-abuse`, `FuzzLocalSocketDecode` run summary, and sanitized `AB-20`/`AB-21` log captures.

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| **Phase work** | Creation/cleanup is decided by `ADR-059` (§11). Do not begin `P1-11` implementation until `P0-10` is accepted and [P1-10](P1-10-linux-agent.md) dependencies are satisfied; verify no-follow syscalls and systemd cleanup during implementation and retain AB-20 evidence. `P1-11` unblocks `P1-12` and `P1-13`. Do not implement P2 `netcheck`, P3 DNS or P4 local transports in this task. |
| **Deployment / release** | Linux systemd service packaging (`P4`, `PG-15`) must provision `/run/zedhub` (e.g., `RuntimeDirectory=zedhub`, `root`-owned, non-world-writable) and optional operator group consistently with `ADR-044`. |
| **Operation** | Emit secret-free `DET-09` (access denial / unsafe socket dir) and `DET-02` (malformed/oversized local requests) operational signals. Retention follows `Q-10` (`30 days` `initial value`); log rotation and clock sync remain `PG-29`. |
| **Documentation** | Record completion evidence and local `make` runs (`ADR-025`) in `MEMORY/records/` and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md` in the same commit when `P1-11` completes. Never edit `docs/PLAN/` or `docs/SECURITY/` as a side effect of implementation (`C-33`). |
| **Open decisions / checks** | **`SG-06`:** Linux sequence settled by `ADR-059`; no-follow `fchmodat` and systemd `RuntimeDirectory` verification, AB-20 evidence and P4 Windows/macOS contracts remain open. **`PG-32` / `PG-33` / `PG-34`:** `ADR-097` settles config fields and enrollment identity persistence (CA file form and identity state format remain `PG-32`); `ADR-098` settles `1 s` lease check and `10 s` shutdown `initial values` (`PG-34` measurement); `ADR-099` settles `status`/`ping` schemas and `family` (`PG-33` retains hidden pre-auth key prompt). **`SG-03` / `PG-05` / `PG-19` / `PG-29`:** local socket bounds remain proposed `initial values` (`64 KiB` req, `1 MiB` resp, `16` conns, `5 s` read deadline); `ADR-060` decides controller admission budgets only. Numeric performance targets and log rotation remain open; ADR-082 sets the P1 fuzz bar to corpus replay plus 60 s per target (`initial value`), with evidence still required. |
