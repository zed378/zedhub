# 02 — Node Key Generation, Local Storage, and Safe Diagnostics

**Status:** Implemented (in `REVIEW`) — `P1-02` key generation, `ADR-038` Linux storage, diagnostics, and Round 24 `wg.PrivateKey` handoff (`internal/agent/keys/handoff.go`) are implemented and verified on the Lab VM (`MEMORY/records/2026-12-04-P1-round24-bootstrap-parts.md`). `ADR-101` (`identity.json`) and `ADR-102` (`caFile` PEM bundle) are accepted; `zedhubd` still has no process bootstrap and `SG-10` (recovery/rotation, disco lifecycle, Windows/macOS) remains open.

This feature specification defines the Phase 1 (`P1-02`) contract for node-local cryptographic key generation, persistent Linux key storage, public-key-only export, and secret-free diagnostics in `zedhubd` and `internal/diag`. It connects [card P1-02](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-02--node-key-generation-local-storage-and-safe-diagnostics), [Key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md), [Agent](../../docs/ARCHITECTURE/03-AGENT.md), [Errors, logging, and context](../../docs/ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md), and [Logs, metrics, and alerts](../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) with accepted decisions ([ADR-006](../DECISIONS.md#adr-006--key-model-machine-key-node-key-private-keys-never-leave-the-device), [ADR-038](../DECISIONS.md#adr-038--linux-node-private-keys-in-owner-only-persistent-files), [ADR-101](../DECISIONS.md#adr-101--enrollment-identity-state-is-strict-json), [ADR-102](../DECISIONS.md#adr-102--the-agent-ca-file-is-a-pem-bundle)). Local verification evidence is recorded in `MEMORY/records/`; no CI runs (`ADR-025`), and `zedhubd` process bootstrap remains unfinished.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P1-02 — Node key generation, local storage, and safe diagnostics](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-02--node-key-generation-local-storage-and-safe-diagnostics); Phase 1, Core Overlay; surface: `agent` (plus shared `internal/diag` helpers). Depends on accepted Phase 0 exit (`P0-10`). |
| Baseline and authoring date | Zedhub baseline `2026-12-02`; authored `2026-12-02`; updated `2026-12-04` for `ADR-101`, `ADR-102`, and Round 24 (`MEMORY/records/2026-12-04-P1-round24-bootstrap-parts.md`). |
| Decision status | **Accepted (specification/owner):** `ADR-001` (Go module), `ADR-005` (machine-key challenge auth), `ADR-006` (key separation, `180 days` `initial value` node-key expiry, private keys stay local), `ADR-020` (no copied VPN source), `ADR-025` (no CI for now), `ADR-033` (agent architecture matrix), `ADR-034` (trusted edge, domain-separated transcript), `ADR-038` (Linux persistent key files, atomic replacement, fail closed), `ADR-053` (`go1.27.4`), `ADR-073` (root-owned `/var/lib/zedhub/agent`, mode `0700`; root `zedhubd` in P1), `ADR-101` (`identity.json` strict JSON `<= 4 KiB` enrollment state, root-only `0600`, no integrity protection beyond ownership/permissions), `ADR-102` (`caFile` PEM bundle `<= 64 KiB`, root-owned, not writable by group/others). **Proposed (unresolved):** `ADR-019` (network lock, P5). **Open gaps:** `SG-10` (machine-key recovery and rotation, disco-key lifecycle, Windows and macOS storage in P4, AB-06/AB-20 evidence), `SG-06` (local socket integration and runtime evidence), `SG-01` (offline expiry enforcement), `PG-08` (control wire schema for public keys), `PG-18` (rotation/re-authentication beyond P1), `PG-29` (log storage, rotation, timestamp/clock sync, any future sensitive diagnostic mode), and the pending-enrollment on-disk form before a `node_id` exists (`PG-32` / `ADR-101` follow-up). |
| Traceability | **FR:** `FR-07`, `FR-10`, `FR-11`, `FR-12`, `FR-14`, `FR-22` (preserving P2 `FR-17` and P3 `FR-33` boundaries). **NFR:** `NFR-08`, `NFR-10`, `NFR-12`, `NFR-14`, `NFR-22`, `NFR-25`, `NFR-27`. **Constraints:** `C-01`, `C-07`, `C-08`, `C-09`, `C-21`, `C-24`, `C-25`, `C-29`, `C-30`, `C-31`, `C-32`, `C-33`, `C-37`. **Risks:** `R-12`, `R-15`, `R-17`. **Acceptance:** `AC-05`, `AC-08` (P3 extends to `AC-16`; P4 extends to `AC-22`). **Security controls:** `SC-02`, `SC-04`, `SC-11`, `SC-14`, `SC-18`, `SC-20`. **Abuse cases:** `AB-20` (key-storage privilege isolation), `AB-21` (secrets in telemetry), `AB-06` (disco-key custody boundary; runtime traversal tests in P2), `AB-02` (machine-key signing boundary), `AB-13` (node-key expiry contract boundary). |
| Review roles | Agent/cryptography implementation review, Linux host-security review, security review (`AB-20`, `AB-21`, `AB-06`), and operator review. No named assignees. |

## 02 — Problem and intended outcome

Every `zedhubd` agent must establish and retain cryptographic device and tunnel identities locally on the endpoint host so it can authenticate control sessions, encrypt WireGuard traffic, and later protect NAT-traversal discovery probes (`P2`) without ever sending private keys to `zedhub-controller` or `zedhub-relay`. On a shared Linux host, permissive key files, symlink races, partial writes across restarts, or verbose diagnostic errors can expose private keys or enrollment/session credentials to unprivileged local users or log readers.

**Current repository state versus specified target:** As of Round 24 (`MEMORY/records/2026-12-04-P1-round24-bootstrap-parts.md`), `internal/agent/keys` implements CSPRNG Ed25519 machine, Curve25519 WireGuard node, and Curve25519 disco key generation, `ADR-038` owner-only Linux key storage, public-key export, challenge signing, and the Round 24 `Identity.WireGuardPrivateKey()` handoff (`internal/agent/keys/handoff.go`) returning a redacting `wg.PrivateKey` holder (`internal/agent/wg`). Diagnostic redaction and sentinel scanning live in `internal/diag`, and `ADR-101`/`ADR-102` parts live in `internal/agent/identity` (`identity.json`) and `internal/agent/cafile` (`caFile` PEM bundle). However, `zedhubd` ([cmd/zedhubd/main.go](../../cmd/zedhubd/main.go)) still has no process bootstrap wiring configuration, keys, identity, CA bundle, or lifecycle together, and `internal/agent/cafile` is not yet called by any binary (`internal/agent/config` still checks `caFile` only by metadata as of Round 24).

When implemented after `P0-10` passes, `P1-02` delivers:
1. Local CSPRNG generation and separation of Ed25519 machine, Curve25519 WireGuard node, and Curve25519 disco key pairs on the endpoint, with private material retained exclusively on that node (`Hard rule 1`, `ADR-006`).
2. Persistent Linux key storage in the agent's state directory enforced under `ADR-038`: owner-only directory and key-file permissions, restrictive creation mode, safe symlink checks, atomic file replacement, identity reuse across restarts, and fail-closed startup if permissions or ownership cannot be established or verified.
3. A public-key-only export boundary for enrollment (`P1-05`), control authentication (`P1-07`), WireGuard configuration (`P1-09`), and status reporting (`P1-12`), plus local Ed25519 signing without exporting raw private bytes.
4. Structural non-serialization of secrets combined with `internal/diag` redaction and sentinel scanning across success, startup failure, malformed input, and reconnect diagnostic paths (`AB-20`, `AB-21`).

This task belongs in Phase 1 because `P1-05` (enrollment), `P1-06` (TLS control), `P1-07` (machine-key challenge), `P1-09`/`P1-10` (WireGuard data plane and Linux daemon lifecycle), and `P1-11`/`P1-12` (local socket and CLI) all depend on local node keys and safe diagnostics.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included in `P1-02`** | Local CSPRNG generation of Ed25519 machine keys, Curve25519 WireGuard node keys, and Curve25519 disco keys; Linux persistent state-directory key storage per `ADR-038` (owner-only directory/file modes, restrictive creation mode, atomic replacement, symlink rejection, fail-closed verification); restart identity persistence; preservation of node-key validity metadata (`created_at`, `expires_at` with `180 days` `initial value`); public-key-only export and local challenge-signing interface; structural secret protection in Go types plus `internal/diag` redaction/scanning across startup, failure, malformed-input, and reconnect paths; automated `AB-20` and `AB-21` tests. |
| **Excluded (later phases or out of scope)** | Machine-key recovery and rotation (`SG-10` open, `PG-18`, P3+); disco-key rotation/lifecycle cadence (`SG-10` open) and runtime disco protocol/probes (`P2`, `PG-10`, `SG-11`, `AB-06` live traversal tests); node-key expiry enforcement, renewal, and interactive re-authentication (`P3`, `PG-18`, `SG-01`, `AB-13`); Windows and macOS key storage (`P4`, `SG-10`, `PG-15`); controller-side DB/backup encryption (`P1-01`/`P5`, `SG-05`); network-lock offline admin keys (`ADR-019` Proposed, `P5`, `SG-08`); L2 bridging, mobile clients, SaaS dependencies, Kubernetes operators, and copied third-party VPN code (`ADR-020`, Hard rule 17). |
| **Prerequisites** | `P0-10` (Phase 0 Foundation exit gate accepted); foundation `internal/diag` package (`P0-01`/`P0-05`). |
| **Downstream consumers** | `P1-05` (pre-auth enrollment), `P1-06` (control transport), `P1-07` (machine-key challenge), `P1-09` (WireGuard peer setup), `P1-10` (Linux agent lifecycle), `P1-11` (restricted local socket), `P1-12` (`zedhub` CLI diagnostics). |
| **Open gaps affecting `P1-02`** | `SG-10` (open items: machine-key recovery/rotation, disco-key lifecycle, Windows/macOS storage), `SG-06` (local socket integration and implementation evidence; state directory and P1 service identity are set by `ADR-073`), `SG-01` (offline node-key expiry/clock handling), `PG-08` (protobuf encoding of public keys), `PG-18` (P3+ rotation/recovery), `PG-29` (log rotation, clock-sync expectations, sensitive diagnostic mode). |

## 04 — Actors, ownership and permissions

| Actor | Scope | Authority and boundaries |
|---|---|---|
| **`zedhubd` service identity** (Linux daemon UID) | Local agent host state directory | Sole legitimate reader and writer of persisted private key files under `ADR-038`. Generates keys, verifies directory/file permissions on every startup/load, signs controller challenges in memory, and exposes public keys only. |
| **Host `root` / Administrator** | Local host OS | Explicit trust boundary ([03-KEY-MANAGEMENT.md](../../docs/SECURITY/03-KEY-MANAGEMENT.md) §3, `ADR-038`): `zedhub` does not protect host-local secrets against a compromised host `root` user. |
| **Unprivileged local OS user** | Local host OS | Must have **zero** read, write, list, or traverse access to the key-storage directory and key files (`AB-20`), and zero access to the privileged daemon socket (`P1-11`). |
| **Configured operator-group member** (`zedhub` CLI via `P1-11`) | Local host OS | Authorized in `P1-11`/`P1-12` for defined daemon control/status commands over the local socket, but **never** granted filesystem access to key files or any RPC/command to export private keys (`SC-14`, `AB-20`). |
| **`zedhub-controller` & `zedhub-relay`** | Coordination / forwarding | Receive **only** public keys (machine, node, and P2 disco public keys) and machine-key challenge signatures. Cannot request, store, escrow, backup, or recover node private keys (`Hard rule 1`, `NFR-08`). |
| **Trusted Cloudflare edge (`ADR-034`) & network attackers** | Network transit | May observe public keys and control signatures in tunnel deployments (`ADR-034`); never observe private keys. |

## 05 — User flows and state transitions

### Operational flows

1. **Initial startup (no existing key store):**
   - `zedhubd` inspects the configured Linux state directory without following symlinks (`Lstat` / `O_NOFOLLOW`).
   - If the key-storage directory does not exist, `zedhubd` creates it with mode `0700` owned by the service UID and verifies ownership and exact mode (`perm & 0o077 == 0`, owner == `euid`).
   - `zedhubd` generates an Ed25519 machine keypair, a Curve25519 WireGuard node keypair (with `created_at` and `expires_at = created_at + 180 days` `initial value`), and a Curve25519 disco keypair from `crypto/rand` (`CSPRNG`).
   - Each key record is written via atomic replacement: create a unique temporary file in the **same** directory using `O_RDWR|O_CREATE|O_EXCL|O_NOFOLLOW` with mode `0600`, verify `fstat` ownership and `0600` mode, write versioned key data, `fsync` the file descriptor, close, atomically `rename` to the target filename, `fsync` the parent directory, and re-verify permissions.
2. **Normal restart (existing protected key store):**
   - `zedhubd` checks every key-directory/file security invariant before reading key material: not a symlink, regular directory (`0700`) and regular files (`0600`, link count `== 1`), owned by the active service UID (`uid == euid`, no group/other bits `mode & 0o077 == 0`).
   - `zedhubd` parses the bounded, versioned key files, validates cryptographic key integrity (32-byte/64-byte Ed25519 lengths, non-zero Curve25519 public keys and valid clamped scalars), and loads the exact persisted identities without regenerating keys.
3. **Denied startup — permission, ownership, or symlink violation (`AB-20`):**
   - If the state directory or any key file is readable/writable/searchable by group or others (`mode & 0o077 != 0`), is owned by another UID, has `nlink > 1`, is a symlink or non-regular file, or sits on a filesystem where restrictive permissions cannot be established or verified, `zedhubd` **fails closed** immediately.
   - `zedhubd` must not silently `chmod` tampered/wrong-owner files, must not fall back to ephemeral in-memory keys, and must emit a sanitized `DET-09` startup failure diagnostic containing zero key bytes.
4. **Denied startup — malformed or truncated key file (`AB-21`):**
   - If a key file is empty, oversized, truncated, has an unknown format version, or fails structural/cryptographic validation, `zedhubd` **fails closed** rather than silently overwriting the identity or panicking. Machine-key recovery procedures for lost/corrupt state remain **OPEN (`SG-10`, `PG-18`)**.
5. **Interrupted write / atomic replacement crash:**
   - If the process crashes while writing a temporary file before `rename`, the previously committed target key file remains intact and valid on restart. Uncommitted temporary files left in the directory must never be loaded as active keys and are safely ignored or removed only after symlink/ownership verification.
6. **Diagnostic emission on failure or reconnect (`AB-21`):**
   - Startup failures, malformed-input rejections, permission errors, and control-session reconnect errors propagate typed Go errors (`02-ERRORS-LOGGING-AND-CONTEXT.md`) without interpolating key bytes, pre-auth keys, tokens, cookies, passwords, or TOTP secrets, and pass through `internal/diag.Redact` before output.

### Local key-storage state transitions

| Initiating actor | Prior state | Authorization / check | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| `zedhubd` startup | `Uninitialized` | State dir absent or empty; owner UID matches `euid`; `0700` dir created & verified | Generate CSPRNG keys + atomic `0600` write + `fsync` | `Valid` | Public identities loaded; zero private keys logged (`AB-21`) |
| `zedhubd` startup | `Valid` (on disk) | Dir `0700`, files `0600`, `uid == euid`, no symlinks, `nlink == 1`, valid bounded parse | Load existing key files on restart | `Valid` (same identity) | Exact same machine/node/disco public keys reused (`P1-02` DoD) |
| `zedhubd` startup | Any on-disk state | Group/other bits set, wrong owner UID, symlink, `nlink > 1`, or unverifiable FS modes | Permission/symlink verification fails | `FailedClosed` | Daemon exits non-zero; no tunnel/control start; sanitized `DET-09` error |
| `zedhubd` startup | `Valid` (tampered/corrupt) | Permissions valid, but file exceeds size cap, bad version, or invalid key bytes | Bounded key parser fails | `FailedClosed` | Daemon exits non-zero without overwriting identity; sanitized error (`AB-21`) |
| Authorized future rotation (`SG-10`/`PG-18`) | `Valid` | Authorized rotation trigger (P3+); dir/perms valid | Atomic temp `0600` write -> `fsync` -> `rename` -> dir `fsync` | `Valid` (new node key) or prior `Valid` on pre-rename failure | Atomic swap without permissive permission window (`ADR-038`) |
| Unprivileged local user | `Valid` | OS DAC (`0700` dir, `0600` files) or local socket boundary (`P1-11`) | Attempt `open`/`read`/export key | Unchanged (`Valid`); access denied | `EACCES`/`EPERM` on filesystem; denied on local socket (`AB-20`) |

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| [FR-07](../../docs/PLAN/02-REQUIREMENTS.md) | Generate a local Ed25519 machine keypair and expose a local challenge-signing method (`SignChallenge`) without exporting the Ed25519 private seed. | Control authentication signs canonical challenge transcripts (`P1-07`) with the persisted machine key across restarts. | `P1-02` unit sign/verify & restart-persistence tests; `AC-05`. |
| [FR-10](../../docs/PLAN/02-REQUIREMENTS.md), [FR-12](../../docs/PLAN/02-REQUIREMENTS.md) | Generate Curve25519 WireGuard node and Curve25519 disco key pairs locally (`ADR-006`); retain all private keys strictly on the generating node; expose public keys only to controller/enrollment/CLI callers. | Public-key export structs contain 32-byte public keys only; zero private-key fields exist in network RPCs or status responses. | `P1-02` public-export inspection & sentinel tests; `AC-08`, `AB-21`. |
| [FR-11](../../docs/PLAN/02-REQUIREMENTS.md) | Provide the local Curve25519 WireGuard node private key strictly inside the privileged `zedhubd` host boundary to initialize the WireGuard data plane (`P1-09`/`P1-10`). | WireGuard device receives local private key in-process/privileged kernel netlink only; never transmitted over network or local CLI socket. | `P1-09`/`P1-10` integration + `AB-21` log/error scan. |
| [FR-14](../../docs/PLAN/02-REQUIREMENTS.md) | Prevent `zedhub` CLI / local socket commands (`P1-11`, `P1-12`) from accessing or exporting raw private key material, and preserve Linux `0700`/`0600` storage isolation (`ADR-038`). | Unprivileged OS users cannot read key files; local status displays public metadata only; no export command exists. | `P1-02` Linux permission tests & `AB-20` tests; `AC-08`. |
| [FR-22](../../docs/PLAN/02-REQUIREMENTS.md) | Fail closed on key-generation failure, CSPRNG error, invalid/permissive file permissions, symlink detection, or malformed key files; never fall back to plaintext, default keys, or permissive `chmod` auto-repair on untrusted files. | Insecure permissions or corrupt key files cause immediate startup failure with zero network connectivity. | `P1-02` negative permission/symlink/corruption tests; `AB-20`. |
| [FR-17](../../docs/PLAN/02-REQUIREMENTS.md), [FR-33](../../docs/PLAN/02-REQUIREMENTS.md) | Preserve boundaries for later phases without implementing them early: generate/store disco keypair locally (`P2` traversal) and persist node-key `created_at`/`expires_at` (`180 days` `initial value`, `P3` expiry enforcement). | Disco private key stays protected locally; node-key validity timestamps survive restart; P2 disco protocol and P3 re-auth remain deferred. | `P1-02` storage metadata persistence test; `SG-10`. |

No existing functional requirement in [02-REQUIREMENTS.md](../../docs/PLAN/02-REQUIREMENTS.md) is weakened or relaxed.

## 07 — Quality targets and measurement

Applicable NFRs: `NFR-08` (private keys local), `NFR-10` (fail closed), `NFR-12` (no secrets in logs/errors/metrics/fixtures), `NFR-14` (local privilege isolation), `NFR-22` (pinned Go toolchain), `NFR-25` (cross-platform contract continuity; Linux in P1, Windows/macOS in P4), and `NFR-27` (secret-free operational diagnostics).

- **Performance targets (`PG-05`):** No numeric startup latency, key-generation speed, or memory-footprint threshold is approved or claimed here (`PG-05` OPEN). Per [Performance targets and method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md), `P1-02` introduces no unmeasured performance claims.
- **Explicit bounded constants (existing foundation code & baseline `initial value`s):**

| Parameter | Value and status | Source |
|---|---|---|
| Node-key default validity | `180 days` (`initial value`) | `ADR-006`, `C-09`, `03-KEY-MANAGEMENT.md` |
| Diagnostic scan cap (`internal/diag.maxDiagnosticBytes`) | `1 MiB` (`1 << 20` bytes — existing foundation bound in [internal/diag/redact.go](../../internal/diag/redact.go)) | Foundation `internal/diag` |
| Key-file parse cap | Must enforce an explicit small read limit (`<= 64 KiB` `initial value` per key file before allocation) to prevent unbounded local file reads | `C-28` / `Go standards` |
| Key sizes | Ed25519 machine key: 32-byte public / 64-byte private seed+pub; Curve25519 node & disco keys: 32-byte private / 32-byte public | `ADR-006` |

## 08 — Architecture and trust boundaries

```text
+-------------------------------------------------------------------------+
| Agent Host OS (Linux)                                                   |
|                                                                         |
|  [Unprivileged local user] --X (EACCES: 0700 dir / 0600 files)          |
|  [Host root] ----------------- (explicit host trust limit, ADR-038)     |
|                                                                         |
|  +-------------------------------------------------------------------+  |
|  | Persistent State Dir (0700, owned by zedhubd UID, no symlinks)    |  |
|  |   - machine.key (0600, Ed25519 private)                           |  |
|  |   - node.key    (0600, Curve25519 WireGuard private + validity)   |  |
|  |   - disco.key   (0600, Curve25519 disco private)                  |  |
|  +---------------------------------+---------------------------------+  |
|                                    | verified load (fail closed)        |
|                                    v                                    |
|  +-------------------------------------------------------------------+  |
|  | zedhubd (privileged agent process)                                |  |
|  |   - Keeps private keys in unexported structs with safe String()   |  |
|  |   - Signs control challenges in memory; configures local WG key   |  |
|  |   - Diagnostic boundary: structured safe fields + diag.Redact()   |  |
|  +-----+---------------------------+---------------------------+-----+  |
|        | public metadata only      |                           |        |
|        v (local socket P1-11)      | logs / errors / metrics   |        |
|  [zedhub CLI]                      v                           |        |
|                             [Telemetry sink]                   |        |
|                             (AB-21: zero private/secret bytes) |        |
+----------------------------------------------------------------+--------+
                                                                 |
                  Outbound TLS 1.3 / gRPC (public keys & sigs only)
                                                                 v
                                                   [zedhub-controller]
                                                   (stores public keys only)
```

- **Private-key location:** Private machine, WireGuard node, and disco keys exist **only** inside the generating host's protected key-storage files (`ADR-038`) and `zedhubd` process memory (plus kernel WireGuard netlink memory when kernel WireGuard is active in `P1-09`/`P1-10`).
- **Plaintext and secret boundaries:** `P1-02` handles no user traffic plaintext. Controller, relays, and Cloudflare Tunnel (`ADR-034`) receive only public keys and Ed25519 signatures.
- **Host trust limit:** Protection stops at host `root` compromise (`ADR-038`, `00-ASSETS-AND-TRUST-BOUNDARIES.md` §5).

## 09 — Control protocol contract

`P1-02` defines no protobuf wire schema of its own; it supplies the local cryptographic identities consumed by `P1-05` (enrollment), `P1-06` (control transport), and `P1-07` (machine-key challenge authentication):
- **Public-key-only wire exposure:** Only 32-byte Ed25519 machine public keys, 32-byte Curve25519 node public keys, and (when present in P2/optional slot) 32-byte Curve25519 disco public keys may cross the gRPC boundary. Exact protobuf fields and message definitions remain **OPEN in `PG-08`**.
- **In-process challenge signing:** `zedhubd` exposes an internal signing operation taking the canonical, domain-separated challenge transcript (`ADR-034`, `ADR-040`, `PG-08`) and returning the 64-byte Ed25519 signature without exposing the private key to callers.
- **Reconnect and error diagnostics:** TLS verification failures, challenge failures, malformed responses, and reconnect backoff errors (`P1-06`, `P1-07`, `P1-08`) must pass through the safe diagnostic policy (`internal/diag.Redact` and non-secret error construction) so neither private keys, pre-auth keys, nor session credentials appear in reconnect logs (`P1-02` DoD, `AB-21`).

## 10 — Data plane and WireGuard

- The locally generated Curve25519 WireGuard node keypair provides the node's data-plane identity for `wireguard-go` (default) and Linux kernel WireGuard (`ADR-002`, `P1-09`, `P1-10`).
- Clamping and key-derivation follow standard WireGuard / RFC 7748 Curve25519 semantics (`crypto/ecdh` X25519 or standard clamping before scalar base multiplication, rejecting all-zero public keys) without copying source code from any external VPN project (`ADR-020`, Hard rule 17).
- Private node keys are configured into the local WireGuard device only and are never included in netmaps, peer lists, or diagnostic dumps (`NFR-08`). Round 24 added `internal/agent/keys/handoff.go` (`Identity.WireGuardPrivateKey() (wg.PrivateKey, error)`), which copies the 32-byte node private key into `internal/agent/wg.PrivateKey` (a two-level-pointer redacting holder implementing `String()`, `GoString()`, `Format()`, `MarshalText()`, and `LogValue()` returning `diag.Redacted`, exposing no raw bytes to callers). Failure to load or verify the local node key fails closed with zero WireGuard interface or peer setup (`FR-22`, `AB-10`).

## 11 — Agent and local host integration

### Linux key storage contract (`ADR-038`)

Per `ADR-038` and `ADR-073`, on Linux `zedhubd` runs as root and stores its private keys in persistent owner-only files in `/var/lib/zedhub/agent` by default (directory mode `0700`). The path remains configurable by flag. Key files are root-owned with mode `0600`.

`ADR-141` bounds exclusive key-storage and protected-state `flock` acquisition to `5 s` (`initial value`) using non-blocking retries (`internal/agent/filelock.Acquire`). Exhausting the wait fails closed with the fixed helper error `file lock timed out`; key storage returns the fixed caller error `key storage: cannot serialize identity access`. Lock failure never permits unlocked access or identity regeneration.

1. **State directory and ownership:**
   - The key-storage directory and key files must be owned by `zedhubd`'s service UID (`stat.Uid == uint32(os.Geteuid())`) and created/verified with owner-only POSIX mode `0700` for the directory and `0600` for each key file (`mode.Perm() == 0o700` and `0o600`, zero group/other bits `mode & 0o077 == 0`).
   - `ADR-073` fixes the default filesystem path and P1 service identity. Tests may use a configured alternate path while preserving the same ownership and mode invariants; socket and packaging integration checks remain under `SG-06`.
2. **Restrictive creation mode (no TOCTOU window):**
   - Key files and temporary files must be created directly with mode `0600` using `O_RDWR|O_CREATE|O_EXCL|O_NOFOLLOW` (never created with a looser mode and narrowed later with `chmod`).
   - Because process `umask` could otherwise restrict or mask bits inconsistently, verify the resulting descriptor via `fstat` (`mode.Perm() == 0o600`, regular file, `uid == euid`) before writing any secret material; if `fstat` reveals group/other bits or unexpected ownership, close, unlink if newly created temp, and fail closed.
3. **Safe symlink and special-file handling:**
   - Use `Lstat` on the state directory (and parent checks as needed) plus `O_NOFOLLOW` when opening directories or files on Linux so symlinks cannot redirect key reads or atomic writes to another file (including `/etc/` or user-controlled paths).
   - Reject non-regular files (symlinks, FIFOs, sockets, device nodes) and regular files with hard-link count `nlink > 1`.
4. **Atomic replacement:**
   - Writing or replacing a key file uses a dedicated temporary file in the **same directory** (`0600`, `O_CREATE|O_EXCL|O_NOFOLLOW`), writes bounded versioned bytes, calls `file.Sync()`, closes the descriptor, calls `os.Rename(tmpPath, targetPath)`, calls `Sync()` on the parent directory descriptor, and re-verifies final `Lstat` permissions/ownership.
   - A crash before `rename` leaves the prior committed key file untouched.
5. **Fail-closed startup verification:**
   - Every startup verifies directory and existing key-file permissions, ownership, regular-file type, link count, and parse validity.
   - If permissions cannot be established (e.g., underlying filesystem ignores POSIX permissions) or verification fails, `zedhubd` must fail closed and exit non-zero without starting control sessions or WireGuard interfaces.
6. **File separation and metadata:**
   - Machine, WireGuard node, and disco keys are stored separately (separate files or clearly separated records) so future node-key rotation (`P3`) replaces only the node key atomically without modifying the machine identity. Non-secret enrollment identity state (`identity.json` per `ADR-101`, `internal/agent/identity`: strict JSON `<= 4 KiB` with `version`, `controller_id`, `network_id`, `node_id`, `client_op_id`, root-only mode `0600`, written atomically) and the agent CA PEM bundle (`caFile` per `ADR-102`, `internal/agent/cafile`: `<= 64 KiB`, root-owned, not writable by group/others, opened via descriptor-anchored `O_NOFOLLOW` walk) remain separate from private key files (`identity.json` has no integrity protection beyond ownership and permissions). Note: as of Round 24, `internal/agent/cafile` is not yet called by any binary (`internal/agent/config` checks `caFile` only by metadata), and the on-disk form of a pending enrollment before a `node_id` exists remains undecided.
   - Node-key storage records `created_at` and `expires_at` (`180 days` `initial value`) so validity metadata survives restarts even before P3 expiry enforcement is active.
   - Key files must use an explicit format version header and bounded read cap (`<= 64 KiB` `initial value`) so truncated, oversized, or incompatible files fail cleanly without panics.

### Safe diagnostic and redaction contract (`internal/diag` & `AB-21`)

1. **Defense in depth — structural prevention first:**
   - Go types holding machine, node, or disco private keys, pre-auth keys, tokens, cookies, passwords, or TOTP secrets must keep raw secret fields unexported and implement `fmt.Stringer` (`String() string`), `fmt.GoStringer` (`GoString() string`), `encoding.TextMarshaler`, and `slog.LogValuer` (where `log/slog` is used) returning `diag.Redacted` (`"[REDACTED]"`).
   - This ensures `%v`, `%+v`, `%#v`, JSON marshaling, or structured logging of a struct containing a key type cannot dump raw base64/hex/byte slices that a regex filter alone might miss.
2. **Error boundaries (`02-ERRORS-LOGGING-AND-CONTEXT.md`):**
   - Key-loading, signing, enrollment, and reconnect errors report only safe category, operation, and non-secret identifiers (e.g., key role `"machine"`/`"node"`, filesystem path sanitization if needed, `errno`/permission mismatch class) — never key material, raw key blobs, pre-auth keys, or token values.
   - Diagnostic outputs surfaced across agent boundary logs, CLI errors, and panic/recovery handlers pass through `internal/diag.Redact` as a secondary belt-and-suspenders guard, and automated `AB-21` tests run `internal/diag.ScanForSecretPatterns` over captured logs, errors, metrics, and test output using synthetic `SYNTHETIC_SECRET_*` sentinels and private-key shapes.
3. **Local socket and CLI boundary (`P1-11`, `P1-12`):**
   - The local socket (`SG-06`) never exposes any endpoint to read, export, or inject private key bytes. `zedhub status` reports public identity metadata only.
4. **Windows and macOS (`P4`):**
   - Per-platform protected storage for Windows (e.g., DPAPI/CNG or protected ACL storage) and macOS (e.g., Keychain or protected storage) belongs to `P4-06`/`P4-07` and remains **OPEN under `SG-10`** (with packaging in `PG-15`).

## 12 — NAT traversal, roaming and path selection

- `zedhubd` generates and stores the Curve25519 **disco keypair** locally under the same `ADR-038` file protections and never exports the disco private key (`FR-12`, `C-08`).
- Runtime NAT traversal, STUN, candidate exchange, encrypted/authenticated disco ping/pong probes, and path selection belong to **Phase 2** ([05-NAT-TRAVERSAL.md](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), [02-DISCO-MESSAGES.md](../../docs/PROTOCOL/02-DISCO-MESSAGES.md)).
- Disco-key rotation cadence and lifecycle rules remain **OPEN under `SG-10`**; wire format and freshness/replay rules remain **OPEN under `PG-10` and `SG-11`**.

## 13 — Relay behavior and resource limits

Not applicable to `P1-02` at runtime (`zedhub-relay` is Phase 2, `PG-11`). Boundary proof: `zedhub-relay` never receives node private keys (`NFR-08`) and shares no key-storage files with `zedhubd`. When relay tokens (`SG-04`) are introduced in P2, the same `internal/diag` redaction and `AB-21` rules forbid logging relay tokens.

## 14 — Keys, enrollment and lifecycle

| Key | Algorithm | Custody & P1-02 storage | P1-02 lifecycle obligations | Open gaps |
|---|---|---|---|---|
| **Machine key** | Ed25519 | Generated locally via CSPRNG; persisted in Linux owner-only file (`ADR-038`); private seed never leaves host. | Long-lived device identity; reused identically across restarts; signs controller challenges in-process (`P1-07`). | Machine-key recovery and rotation remain **OPEN (`SG-10`, `PG-18`)**. |
| **Node key** | Curve25519 (WireGuard) | Generated locally via CSPRNG (clamped, non-zero pubkey); persisted in Linux owner-only file with `created_at` and `expires_at` (`180 days` `initial value`, `ADR-006`). | Configured on local WireGuard interface (`P1-09`/`P1-10`); public key sent at enrollment (`P1-05`); validity fields preserved in P1 contract. | P3 rotation/re-authentication (`PG-18`); offline expiry & clock-skew enforcement (`SG-01`). |
| **Disco key** | Curve25519 | Generated locally via CSPRNG; persisted in Linux owner-only file (`ADR-038`); private key never leaves host. | Stored locally ready for P2 traversal (`FR-12`, `03-AGENT.md`). No P1 runtime probing or disco wire behavior. | Disco-key lifecycle/rotation cadence remains **OPEN (`SG-10`)**; wire protocol is `PG-10` / `SG-11`. |

- **Key separation (`ADR-006`, `03-KEY-MANAGEMENT.md`):** Node keys and disco keys can never substitute for the Ed25519 machine key during controller challenge authentication (`AB-02`).
- **No private-key escrow:** Neither controller backups nor admin CLI/API routes may store or recover node private keys (`NFR-08`, `AB-22`).

## 15 — Identity, admin authorization and network ACL

- Local possession of machine, node, or disco private keys never grants network membership, peer visibility, or packet authorization (`03-KEY-MANAGEMENT.md` §1).
- Access to the Linux key files is enforced by OS owner-only permissions (`0700`/`0600`) for the `zedhubd` service UID (`AB-20`). Operator-group access (`P1-11`, `SG-06`) grants scoped control-socket commands (`up`/`down`/`status`/`ping`), never direct filesystem read access to keys and never private-key export (`SC-14`).
- Receiving-agent packet ACLs (`P1-09`, `ADR-029`) and controller RBAC (`ADR-026`) enforce network isolation independently of local key custody.

## 16 — Data model, transactions and migration

`P1-02` introduces no controller database tables (`P1-01` owns SQLite WAL persistence). Its data-model boundary obligations are:
- **Controller database boundary (`P1-01`, `P1-05`):** The controller stores **only public keys** (`machine_pubkey`, `node_pubkey`, optional `disco_pubkey`) and `node_key_expires_at` (`PG-12`), never node private keys (`FR-10`, `NFR-08`).
- **Agent local file persistence:** Uses versioned, atomic file replacement on Linux (`ADR-038`) rather than SQLite, ensuring crash-safe updates without partial writes or permissive temporary files. Schema/format migration of local key files across future agent upgrades must fail closed on unrecognized versions (`Section 19`). Separate from private key files and from the `ADR-058`/`ADR-089` HMAC-protected installation record, `ADR-101` stores non-secret completed enrollment bindings in `stateDir/identity.json` (`version = 1`, `<= 4 KiB`, strict JSON rejecting unknown/null/repeated fields, root-only `0600`, no integrity protection beyond ownership and permissions).

## 17 — REST API, CLI and console

- **REST API & Web Console (`P4`):** Neither `/api/v1` nor the embedded console (`ADR-018`) ever receives, stores, displays, or exports node private keys (`03-KEY-MANAGEMENT.md` §3).
- **Agent CLI (`zedhub`, `P1-12`):** `zedhub status` and diagnostic error output display only safe non-secret public identity metadata (e.g., node ID, public key fingerprint/key if needed by operators, lifecycle/connection state) and never emit private keys, pre-auth keys, tokens, cookies, passwords, or TOTP secrets (`AB-21`). No `zedhub` CLI command exports private keys (`AB-20`).

## 18 — Addressing, routing and DNS

Not applicable to `P1-02`. IPAM allocation (`P1-04`), WireGuard `AllowedIPs` and packet admission (`P1-09`), P4 subnet/exit routing (`PG-16`), and P3 internal DNS (`PG-17`) consume only verified public identities and do not read or transmit local private key material.

## 19 — Failures, recovery and compatibility

| Failure class | Required `P1-02` behavior |
|---|---|
| **Controller loss or partition** | Local key files remain intact; `zedhubd` continues operating authorized tunnels on its last valid netmap subject to `SG-01` validity rules and retries control connections with backoff (`P1-08`). Reconnect failure logs and errors must pass `AB-21` secret redaction. |
| **Relay / direct-path loss** | No effect on local key storage; path/transport failure diagnostics must pass `AB-21` secret redaction without emitting key material or relay tokens. |
| **Host interruption** | Crash during atomic key write leaves either the prior intact key file or an unpromoted `0600` temp file; restart validates permissions/symlinks, ignores/cleans uncommitted temp files safely, and loads the valid key without silent regeneration. |
| **Clock skew** | Local storage persists `created_at` and `expires_at` (`180 days` `initial value`), but clock-skew tolerance and offline expiry enforcement remain **OPEN (`SG-01`, `PG-29`)**. Key-file parsing and permission checks do not depend on wall-clock accuracy. |
| **Mixed versions / format compatibility** | Local key files carry an explicit format version. Unknown future format versions or corrupted/truncated files fail closed rather than misparsing bytes or overwriting keys. Machine-key recovery when files are lost or corrupted remains **OPEN (`SG-10`, `PG-18`)**. |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| **AB-20** | Local key-storage & `zedhubd` authority; unprivileged local user reads key files, pre-populates permissive directory/file, plants symlink/hardlink, or abuses local socket to export private keys. | `SC-14`, `ADR-038`: Linux `0700` dir / `0600` files created with `O_CREATE|O_EXCL|O_NOFOLLOW`, `Lstat`/`fstat` verification, fail closed on group/other bits or wrong UID; no local export RPC (`P1-11`). | `DET-09`: denied local access and startup permission-check failures without secrets. | **P1 primary gate (`P1-02` + `P1-11`)** (`TestAB20_*` below). |
| **AB-21** | Machine/node/disco private keys, pre-auth keys, tokens, cookies, passwords, TOTP; caller/attacker triggers startup failure, malformed input, panic, or reconnect errors to leak secrets in logs, errors, metrics, or fixtures. | `SC-11`, `internal/diag`: unexported key fields + safe `String()`/`GoString()`/`MarshalText()`/`LogValue()` returning `[REDACTED]`; structured non-secret error contexts; `diag.Redact` + `diag.ScanForSecretPatterns` enforcement. | `DET-08`: synthetic canary sentinel checks across logs, errors, metrics, panic output, and test artifacts. | **P1 primary gate (`P1-02`)** (`TestAB21_*` below). |
| **AB-06** | Disco private key confidentiality & integrity; local exposure or key substitution enabling traversal probe spoofing. | `SC-04`, `SC-07`, `ADR-038`: disco key generated locally via CSPRNG and stored owner-only; private key never transmitted. | `DET-04`: invalid probe / key mismatch detection (P2). | Private-key custody/redaction tested in **P1 (`P1-02`)**; live disco probe tests (`AB-06`) in **P2 (`PG-10`, `SG-11`)**. |
| **AB-02** | Machine private key; key export or substitution of WireGuard/disco key for machine identity. | `SC-02`, `SC-04`: distinct Ed25519 key type and in-process challenge signing; controller receives pubkey + signature only. | `DET-01`: invalid machine-key proof rejections (`P1-07`). | **P1 (`P1-02` + `P1-07`)**. |
| **AB-13** | Node-key lifetime; tampering or clock skew bypassing `180 days` (`initial value`) validity. | `SC-04`: `created_at`/`expires_at` persisted locally and at controller (`P1-05`). | `DET-06`: expired-key rejection (P3). | Metadata preservation in **P1**; full offline expiry enforcement (`AB-13`) in **P3 (`SG-01`)**. |

### Mandatory abuse-case test list (`P1-02`)

All tests use generated synthetic keys and `SYNTHETIC_SECRET_*` sentinels only (never real keys or user credentials; `Hard rule 12`) and are required under `test/abuse/` (`scripts/test-abuse.sh` `TestABnn` mapping) and package tests before `P1-02` can enter `DONE`:

1. **`TestAB20_KeyStorage_UnprivilegedUserDenied`** — On Linux, initialize key storage as the agent UID (`0700` dir, `0600` files) and assert an unprivileged OS user/process cannot list the state directory or open/read any key file (`EACCES`).
2. **`TestAB20_KeyStorage_PermissiveOrWrongOwnerFailsClosed`** — Pre-create the state directory with `0755`/`0770`, or a key file with `0644`/`0640`/`0660`, or owned by a different UID; assert `zedhubd` key loading fails closed at startup without repairing/using the file or creating an alternate fallback identity.
3. **`TestAB20_KeyStorage_SymlinkAndHardlinkRejected`** — Replace the state directory or a key file with a symlink (pointing to a benign target or decoy file) or create a hard link (`nlink > 1`); assert `zedhubd` fails closed and never reads from or writes through the symlink target.
4. **`TestAB21_KeyDiagnostics_SuccessAndRestartNoSecretLeak`** — Run key generation, restart load, public-key export, and challenge signing with synthetic sentinel values in surrounding configuration/context; run `diag.ScanForSecretPatterns` and raw-byte/hex/base64 checks over all captured logs, stdout/stderr, metrics, and status structures to prove zero private keys or sentinels appear.
5. **`TestAB21_KeyDiagnostics_StartupAndPermissionFailureNoSecretLeak`** — Exercise startup failures (unwritable dir, `0644` permission error, wrong UID, symlink detection, missing/corrupt key files) and assert returned errors, logs, and `diag.ScanForSecretPatterns` contain zero private key bytes, zero pre-auth keys, and zero synthetic sentinels.
6. **`TestAB21_KeyDiagnostics_MalformedInputAndReconnectNoSecretLeak`** — Feed malformed/truncated/oversized key files and simulated control-session reconnect/authentication failures carrying synthetic sentinels (`SYNTHETIC_SECRET_*`, private-key PEM blocks, key assignment strings); assert bounded errors without panics and clean `diag.ScanForSecretPatterns` output across logs, errors, and panic recovery.

## 21 — Test plan, acceptance and evidence

Round 24 Lab VM verification (`MEMORY/records/2026-12-04-P1-round24-bootstrap-parts.md`, shared VM host, `Go 1.27.4`, no CI per `ADR-025`) observed `make check` and `make build-all` exiting `0`, `make test` (`-race`) exiting `0` (`1206` `--- PASS`, `26` skips), `sudo make test-abuse` exiting `0` (`206` `--- PASS`, `0` skips), `go test ./internal/agent/... ./internal/cli/...` as root exiting `0` (`742` `--- PASS`, `4` skips), `sudo make test-lab` exiting `0` (`42` `=passed` lines), and `27` fuzz targets (`60 s` each) exiting `0`. However, `zedhubd` still has no process bootstrap that loads config, identity, CA bundle, keys, and managers, `internal/agent/cafile` is not called by any binary, and `P1-13` overlay lab integration remains unfinished. Per [Test strategy](../../docs/TESTING/00-TEST-STRATEGY.md) and [Acceptance criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), full completion across the integrated agent requires:

| Test layer | Planned cases and assertions | Acceptance / AB mapping |
|---|---|---|
| **Unit / property** | Ed25519 keygen + sign/verify; Curve25519 node & disco keygen (clamping, non-zero pubkey, shared-secret sanity); key-file versioned codec round-trip; bounded read rejection (`> 64 KiB` `initial value`, truncated, bad magic/version); structural `String()` / `GoString()` / `MarshalText()` / `LogValue()` redaction on all secret-holding types; `internal/diag` tests. | `AC-05`, `AC-08`, `AB-21` |
| **Local boundary / component integration (Linux)** | Real Linux filesystem test: fresh startup generates keys (`0700` dir, `0600` files, zero temp leftovers); restart reuses identical machine/node/disco public keys and validity metadata; interrupted atomic write preserves prior key; permission tampering (`0644`, `0755`), wrong UID, symlink, and hardlink all fail closed; non-root unprivileged UID read attempt returns `EACCES`. | `AC-08`, `AB-20`, `NFR-14` |
| **Abuse suite (`make test-abuse`)** | Automated `TestAB20_*` and `TestAB21_*` tests under `test/abuse/` verified by `scripts/test-abuse.sh` (explicit `AB-20` and `AB-21` mappings, zero skips, `-race` clean on Linux host). | `AB-20`, `AB-21` |
| **Static & cross-build checks** | `make check` (`gofmt`, `golangci-lint`, `go vet`, `staticcheck`, `gosec`, `govulncheck`, `gitleaks`, protobuf checks) and `make build-all` (`ADR-033` matrix; remembering Windows/macOS key storage remains `SG-10` P4 and cross-compilation proves no runtime behavior). | `NFR-22`, `NFR-25` |
| **NAT lab (`make test-lab`, Linux VM)** | Required by `AGENTS.md` once `P1-02` integrates with `P1-05`/`P1-07`/`P1-10` (`P1-13` gate): verify enrolled Linux agents reuse protected keys across daemon restart without exposing private keys in lab artifacts. | `AC-05`, `AC-08`, `NFR-08` |
| **Performance** | No P1 performance target claimed (`PG-05` open). | N/A (`PG-05`) |

**Evidence to retain in `MEMORY/records/`:** Git commit hash, Linux host OS/kernel, Go toolchain version (`go1.27.4` pinned in `go.mod`), full outputs of `make check`, `make test` (`-race`), `make test-abuse` (`AB-20`, `AB-21`), and sanitized test output confirming zero synthetic sentinels or private keys leaked.

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| **Phase work** | Implement `P1-02` only after `P0-10` (Foundation exit) is accepted. `P1-02` unblocks `P1-05` (enrollment), `P1-06` (control transport), and `P1-10` (Linux agent lifecycle). Do not implement P2 disco probing (`PG-10`), P3 expiry/rotation (`PG-18`), or P4 Windows/macOS storage (`SG-10`) inside `P1-02`. |
| **Deployment / release** | Linux systemd/packaging (`P4`, `PG-15`) must align the agent service UID and state-directory ownership (`SG-06`) with `ADR-038` (`0700` dir, `0600` key files). |
| **Operation** | Emit `DET-08` (secret-exposure checks) and `DET-09` (local permission/startup failure) signals without secret values. Operational log retention follows `Q-10` (`30 days` `initial value`); log rotation and any future sensitive diagnostic mode remain `PG-29`. |
| **Documentation** | Record implementation, review, and local `make` evidence (`ADR-025`) in `MEMORY/records/` and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md` in the same commit when `P1-02` completes. Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect. |

### Open decisions constraining `P1-02` or subsequent key work

| Backlog / ADR ID | Exact unanswered question | Affected contract | Needed before |
|---|---|---|---|
| **[SG-10](../../TASKS/BACKLOG.md#security-gaps)** (`ADR-038`) | Machine-key recovery and rotation rules; disco-key lifecycle and rotation cadence; Windows and macOS protected private-key storage mechanisms; `AB-06` and `AB-20` runtime evidence across platforms. | Sections 05, 11, 12, 14, 19, 20 | Rotation/recovery (`P3`), disco lifecycle (`P2`/`P3`), Windows/macOS (`P4-06`/`P4-07`), and `P1-02` `AB-20` sign-off |
| **[PG-32](../../TASKS/BACKLOG.md#plan-gaps)** (`ADR-097`, `ADR-101`, `ADR-102`) | `ADR-101` (`identity.json`) and `ADR-102` (`caFile` PEM bundle) are accepted, and `internal/agent/identity` and `internal/agent/cafile` exist; however, `internal/agent/config` still checks `caFile` only by metadata, `zedhubd` has no process bootstrap, and the on-disk form of a pending enrollment before a `node_id` exists remains open. | Sections 11, 16, 21 | `zedhubd` bootstrap and `P1-10` / `P1-13` |
| **[SG-06](../../TASKS/BACKLOG.md#security-gaps)** | Exact Linux state-directory default path, service user/group naming, local control socket path/permissions, and operator-group configuration. | Sections 04, 11, 15, 22 | `P1-02` default deployment paths & `P1-11` (`AB-20`) |
| **[SG-01](../../TASKS/BACKLOG.md#security-gaps)** | Offline node-key expiry enforcement, cached-netmap validity, clock-skew tolerance, and revocation propagation bounds. | Sections 14, 19 | `P1-08` / `P1-10` cache validity and `P3` expiry (`AB-13`) |
| **[PG-08](../../TASKS/BACKLOG.md#plan-gaps)** | Exact protobuf RPC messages and field encodings for machine, node, and disco public keys and challenge signing (`ADR-034`, `ADR-040`). | Section 09 | `P1-05` / `P1-06` / `P1-07` enter WIP |
| **[PG-18](../../TASKS/BACKLOG.md#plan-gaps)** (`ADR-032`) | Full lifecycle transitions beyond P1, node-key rotation/re-authentication workflow, and lost/compromised device replacement flows. | Sections 05, 14, 19 | `P3` lifecycle/rotation |
| **[PG-29](../../TASKS/BACKLOG.md#plan-gaps)** | Operational log storage/rotation, disk-pressure behavior, clock-sync expectations, and rules for any future sensitive diagnostic mode. | Sections 11, 19, 22 | `P1` logging / `P4` operations |
