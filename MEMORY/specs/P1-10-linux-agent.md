# 10 — Linux Agent Lifecycle and Direct Connectivity

**Status:** Specified — needs owner decision (baseline dated 2026-12-02; blocking open items remain in `PG-14`, `SG-13`, `SG-01`, `PG-09`, `PG-08`, `SG-02`, `SG-03`, `SG-06`, `SG-16`, and `SG-17`).

This feature specification defines the Phase 1 (`P1-10`) target contract for the Linux `zedhubd` agent lifecycle and direct WireGuard connectivity. It connects [card P1-10](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-10--linux-agent-lifecycle-and-direct-connectivity), [Agent](../../docs/ARCHITECTURE/03-AGENT.md), [Data plane: WireGuard](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [Reliability and failure modes](../../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md), and [Enrollment and node lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) with [P1-02](P1-02-node-keys.md), [P1-05](P1-05-enrollment.md), [P1-07](P1-07-machine-key-challenge.md), [P1-08](P1-08-netmap-delivery.md), and [P1-09](P1-09-peer-admission.md), incorporating owner decisions `ADR-029`, `ADR-038`, `ADR-042`, `ADR-043`, `ADR-044`, `ADR-045`, and `ADR-046`. This document is design specification material only; no runtime Linux overlay daemon, WireGuard controller, packet filter, or lab overlay connectivity is implemented or tested.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P1-10 — Linux agent lifecycle and direct connectivity](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-10--linux-agent-lifecycle-and-direct-connectivity); Phase 1, Core Overlay; surfaces: `agent`, `lab`. Depends on `P1-02` (node keys), `P1-06` (control transport), `P1-08` (netmap delivery), `P1-09` (peer admission & narrow WireGuard config), and accepted Phase 0 Foundation exit (`P0-10`). |
| Baseline and authoring date | Zedhub baseline `2026-12-02`; authored `2026-12-02`. |
| Decision status | **Accepted ADRs:** `ADR-001` (Go module), `ADR-002` (L3 WireGuard, `wireguard-go` default / Linux kernel when available), `ADR-003` (single controller authority), `ADR-005` (outbound gRPC/TLS 1.3 port 443, machine-key challenge), `ADR-006` (key separation, `180 days` `initial value` node-key expiry, private keys local), `ADR-009` & `ADR-031` (per-network addressing, exact `AllowedIPs`, no P1 IP reuse), `ADR-010` (single network per node), `ADR-011` & `ADR-032` (pre-auth enrollment, identity-bound retry, P1 transitions), `ADR-013` (default deny, receiving-agent enforcement), `ADR-016` & `ADR-033` (Linux `amd64`/`arm64`/`armv7` agent targets), `ADR-020` (no copied VPN code), `ADR-021` & `ADR-034` (Cloudflare Tunnel trusted edge or direct public controller), `ADR-024` (single controller, no HA for 1.0), `ADR-025` (no CI for now), `ADR-027` & `ADR-047` (explicit `zhlab-` NAT lab profiles), `ADR-029` (P1 ping-only grants, minimal reciprocal view, deny barrier), `ADR-030` (snapshots/deltas, transactional outbox, history epoch), `ADR-038` (Linux keys in owner-only persistent files), `ADR-039` (controller URL only in agent config), `ADR-040` (volatile challenge ledger, agent retries on restart), `ADR-041` (Zedhub rename), `ADR-042` (agent-owned `inet` `nftables` table on tunnel input and forward paths), `ADR-043` (echo-request initiation only with matched replies, no ICMP errors in P1), `ADR-044` (Linux `/run/zedhub/agent.sock` local socket contract), `ADR-045` (24 h offline netmap lease and conservative `not_after - 5 min` key expiry under clock skew), `ADR-046` (initial control protocol numeric budgets). **Proposed (unresolved):** `ADR-019` (network lock deferred to P5; controller trusted for membership). **Open owner decisions:** `PG-14` (exact `nftables` rule layout, unavailable-`nftables` fail-closed details, MTU/queue bounds), `SG-13` (live-request reply-table bounds and timeout, fragment drop verification), `SG-01` (persisted-cache format and integrity protection, revocation-convergence evidence), `PG-09` (exact netmap/filter/revision wire fields), `PG-08` (protobuf services, transcript encoding, session handoff, version negotiation), `SG-02` (remaining transcript/CPU/source details), `SG-03` (CPU budgets for unauthenticated work; P2 candidate/probe/relay budgets), `SG-06` (stale-socket/symlink-safe creation, Linux service identity/state dir, crash/uninstall cleanup guarantees), `SG-10` (machine-key recovery/rotation, disco-key lifecycle), `SG-16` (wire revision fields and mid-barrier restart recovery), `SG-17` (origin authentication and tunnel tests), `PG-05` (performance targets), `PG-27`/`PG-29` (metrics and log/clock-sync operational details). |
| Traceability | **FR:** `FR-01`, `FR-02`, `FR-05`, `FR-06`, `FR-07`, `FR-08`, `FR-09`, `FR-10`, `FR-11`, `FR-12`, `FR-13`, `FR-14`, `FR-22`. **NFR:** `NFR-01` (target pending `PG-05`), `NFR-03` (pending `PG-05`), `NFR-04` (pending `PG-05`), `NFR-08`, `NFR-09`, `NFR-10`, `NFR-11`, `NFR-12`, `NFR-13`, `NFR-14`, `NFR-15`, `NFR-16`, `NFR-20`, `NFR-21`, `NFR-22`, `NFR-25`, `NFR-27`, `NFR-30`. **Constraints:** `C-01`..`C-09`, `C-14`..`C-16`, `C-18`, `C-21`, `C-22`, `C-24`..`C-34`, `C-37`, `C-40`. **Risks:** `R-01`, `R-05`, `R-06`, `R-08`..`R-12`, `R-15`, `R-16`, `R-17`, `R-20`. **Acceptance:** `AC-05`, `AC-06`, `AC-07`, `AC-08`. **Security controls:** `SC-01`, `SC-02`, `SC-03`, `SC-04`, `SC-05`, `SC-06`, `SC-08`, `SC-11`, `SC-14`, `SC-17`, `SC-18`, `SC-20`. **Abuse cases:** `AB-03`, `AB-04`, `AB-05`, `AB-21` (primary `P1-10` gates), `AB-10` (early secure-failure regression), plus integrated `AB-01`, `AB-02`, `AB-11`, `AB-12`, `AB-13`, `AB-20`, `AB-24` boundaries. |
| Review roles | Linux agent/systems implementation review, WireGuard/`nftables` data-plane review, security architecture review (`AB-03`, `AB-04`, `AB-05`, `AB-10`, `AB-20`, `AB-21`), and NAT-lab/operator review. No named assignees. |

## 02 — Problem and intended outcome

`P1-02`, `P1-06`, `P1-08`, and `P1-09` define individual parts of the agent's key custody, TLS control transport, netmap stream, and peer/packet admission rules. Phase 1 still requires an integrated Linux daemon lifecycle (`zedhubd`) that coordinates startup verification, local key loading, pre-auth enrollment, outbound control connection, atomic netmap installation behind the `ADR-029` deny barrier, WireGuard data-plane setup (`wireguard-go` or Linux kernel WireGuard), `nftables` receiving-agent packet filtering, offline continuity bounded by `ADR-045`, and clean teardown on shutdown or failure without leaving permissive state or disturbing unrelated host networking.

**Current repository state versus specified target:** As of `2026-12-02`, the repository contains only the P0 command skeleton ([cmd/zedhubd/main.go](../../cmd/zedhubd/main.go)), an empty package placeholder ([internal/agent/doc.go](../../internal/agent/doc.go)), diagnostic redaction helpers ([internal/diag/redact.go](../../internal/diag/redact.go)), a placeholder protobuf envelope ([proto/zedhub/control/v1/control.proto](../../proto/zedhub/control/v1/control.proto)), and the P0 raw-UDP NAT lab harness ([test/lab/run.sh](../../test/lab/run.sh)). No runtime daemon lifecycle, WireGuard interface management, `nftables` integration, offline-lease tracker, or overlay lab scenario exists.

When blocking gaps close and `P1-10` is implemented, the observable outcomes will be:
1. `zedhubd` starts up on Linux (`amd64`, `arm64`, `armv7`), verifies owner-only key storage (`ADR-038`, `P1-02`), clears or gates any stale agent-owned overlay state fail-closed, and exposes daemon operations strictly through the restricted local socket (`P1-11`, `ADR-044`).
2. When enrollment is triggered (`zedhub up` with pre-auth key), `zedhubd` performs `P1-07` machine-key authentication and `P1-05` pre-auth redemption (with `ADR-032` identity-bound retry) over outbound TLS 1.3 gRPC without logging credentials or leaking private keys (`AB-21`).
3. On receiving a validated `NetmapSnapshot` or consecutive `NetmapDelta` (`P1-08`, `ADR-030`), `zedhubd` executes the `ADR-029` deny barrier (`validate -> close gate -> clear disallowed flows -> install WireGuard/routes/nftables -> verify -> open gate`) using an agent-owned `inet` `nftables` table (`ADR-042`) that enforces echo-only grants with matched replies (`ADR-043`) and exact `/32`/`/128` `AllowedIPs` (`Hard rule 6`).
4. In the Linux NAT lab (`AC-06`, `AC-07`), a NATed Linux agent initiating outbound traffic and a directly reachable Linux agent exchange WireGuard-encrypted IPv4 and IPv6 echo traffic; controller restart does not drop established tunnels within the `24 h` (`initial value`) offline lease and `not_after - 5 min` (`initial value`) key-expiry boundary (`ADR-045`).
5. Shutdown (`zedhub down`, `SIGTERM`/`SIGINT`), failed startup, lease/key expiry, backward clock skew on restart, or barrier failure leaves the overlay packet gate closed or cleanly torn down without plaintext fallback (`AB-10`) and without touching unrelated host interfaces, routes, or `nftables` tables.

This task belongs in Phase 1 because `P1-11` (restricted local socket), `P1-12` (CLI commands), and `P1-13` (integrated P1 overlay and abuse evidence) require the integrated Linux `zedhubd` daemon lifecycle.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included in `P1-10`** | Linux `zedhubd` daemon lifecycle (`startup -> key verify -> enroll/auth -> netmap apply -> steady state -> shutdown/cleanup`); `P1-05`/`P1-07` enrollment and control session orchestration with `ADR-046` backoff (`1 s` to `60 s` full jitter `initial value`); `ADR-029` deny-barrier view installation (`SG-16`); `wireguard-go` (default) and Linux kernel WireGuard (when available) interface/peer/route setup with exact `/32` & `/128` `AllowedIPs` (`ADR-002`); agent-owned `inet` `nftables` table on managed tunnel `input`/`forward` hooks (`ADR-042`); echo-only grant enforcement and matched Echo Reply tracking (`ADR-043`); `24 h` offline lease from last authenticated full snapshot, `not_after - 5 min` expiry cutoff, monotonic in-process timer, and post-restart backward-clock fail-closed check (`ADR-045`); clean teardown and crash recovery leaving zero permissive state; Linux NAT-lab reachable-peer IPv4/IPv6 direct-connectivity & controller-restart tests (`AC-06`, `AC-07`); integrated `AB-03`, `AB-04`, `AB-05`, `AB-21`, and early `AB-10` abuse coverage. |
| **Excluded (later phases or out of scope)** | Relay forwarding, `zedhub-relay` connections, relay tokens, STUN reflexive discovery, encrypted disco probing, concurrent NAT hole punching, UPnP-IGD/NAT-PMP/PCP, roaming across network changes, and `zedhub netcheck` (`P2`, `PG-10`, `PG-11`, `PG-13`, `SG-04`, `SG-11`). Full JSON ACL compiler, user/group/tag selectors, TCP/UDP application traffic, interactive browser/OIDC enrollment, `pending` node approval, node-key rotation UI/API, and internal DNS (`zh.internal`, split DNS, host resolver changes) (`P3`, `PG-03`, `PG-17`, `PG-18`). Subnet routers, exit nodes (`0.0.0.0/0`, `::/0`), Windows (Wintun) and macOS (`utun`) agents (`P4`, `ADR-015`, `PG-15`, `PG-16`). Network lock offline signatures (`ADR-019` Proposed, `P5`, `SG-08`), signature-verifying binary updater (`P5`, `PG-06`, `AB-23`), L2 bridging, mobile clients, SaaS dependencies, Kubernetes operators, and copied third-party VPN code (`ADR-020`, Hard rule 17). Local socket transport/group rules (`P1-11`) and CLI command parsing/UX (`P1-12`) are specified in their dedicated specs; `P1-10` defines only the daemon lifecycle boundaries they invoke. |
| **Prerequisites** | `P0-10` (Phase 0 exit); `P1-02` (Ed25519/Curve25519 local key storage and `internal/diag` redaction); `P1-06` (TLS 1.3 gRPC transport, bounded parsers); `P1-08` (netmap snapshot/delta delivery and reconnect control); `P1-09` (P1 echo-grant semantics, minimal reciprocal visibility, exact `AllowedIPs` rules). |
| **Downstream consumers** | `P1-11` (exposes daemon lifecycle controls over `/run/zedhub/agent.sock`), `P1-12` (`zedhub up/down/status/ping`), `P1-13` (Phase 1 integrated test and lab suite). |
| **Open blocking gaps** | **`PG-14`** (exact `nftables` rule layout, fail-closed handling if `nftables` is unavailable, MTU/queue limits); **`SG-13`** (live Echo Request state table bounds/timeout, fragment drop details); **`SG-01`** (persisted offline-cache format and integrity check, revocation-convergence evidence); **`PG-09`** & **`PG-08`** (wire schemas, transcript bytes, session handoff); **`SG-03`** (CPU/reply-table budgets); **`SG-06`** (exact Linux service identity/state dir, stale-socket/symlink safety, crash/uninstall cleanup guarantees); **`SG-16`** (wire revision fields and mid-barrier restart recovery); **`SG-17`** (Cloudflare Tunnel origin auth and tests). |

## 04 — Actors, ownership and permissions

| Actor / Principal | Scope | Authority and boundaries |
|---|---|---|
| **`zedhubd` daemon** (Linux privileged service identity) | Local Linux endpoint host | Policy Enforcement Point (PEP). Owns local private keys (`0700`/`0600` per `ADR-038`), managed WireGuard interface, host overlay IPv4/IPv6 routes, agent-owned `inet` `nftables` table, live echo-reply tracker, and offline lease/clock state. Requires `root` or `CAP_NET_ADMIN` (for WireGuard netlink/TUN, routing, and `nftables` netlink); must never alter unrelated host interfaces, routes, or firewall tables. |
| **Host `root` / Administrator** | Local host OS | Explicit trust limit ([03-KEY-MANAGEMENT.md](../../docs/SECURITY/03-KEY-MANAGEMENT.md), `ADR-038`): `zedhubd` cannot protect node keys or endpoint plaintext against a compromised host `root` user. |
| **Configured operator group** (via `zedhub` CLI & `P1-11` socket) | Local host OS | May invoke scoped lifecycle/diagnostic operations (`up`, `down`, `status`, `ping`) over `/run/zedhub/agent.sock` (`ADR-044`). Cannot read key files, export private keys, widen `AllowedIPs`, or disable the `nftables` filter (`AB-20`). |
| **Unprivileged local OS user** | Local host OS | Denied key storage (`EACCES`, `P1-02`) and denied `/run/zedhub/agent.sock` (`EACCES` + peer-cred check, `P1-11`, `AB-20`). Cannot inject unauthenticated control state or manipulate the overlay interface. |
| **`zedhub-controller`** | Remote coordination service (`ADR-003`, `ADR-024`) | Policy Decision Point (PDP). Supplies netmap snapshots/deltas, `not_after` key expiry, and minimal reciprocal peer views (`ADR-029`). Trusted for membership until `P5` optional `ADR-019` (`AB-24`). Never receives node private keys or user traffic plaintext. |
| **Cloudflare Tunnel edge** (`ADR-021`, `ADR-034`) | Control-plane edge (tunnel deployments) | Accepted trusted edge terminating client TLS on control-plane TCP 443 (`ADR-034`). Never receives node private keys or WireGuard user traffic. |
| **Remote peer (`zedhubd`)** | Untrusted data-plane peer | WireGuard public key authenticates peer identity only. Never trusted to pick its own source IP (`AB-03`), initiate ungranted flows (`AB-11`), or transmit non-echo/fragmented P1 traffic (`ADR-043`). |

## 05 — User flows and state transitions

### Primary, denied, interrupted, and recovery flows

1. **Daemon startup (`zedhubd` boot):**
   - `zedhubd` checks local key storage (`P1-02`, `ADR-038`: `0700` dir, `0600` files, `uid == euid`, no symlinks, `nlink == 1`). Any violation fails closed immediately with zero network setup (`AB-20`).
   - `zedhubd` checks for leftover agent-owned overlay interface or agent-owned `inet` `nftables` table from a prior crash; if present, it places/keeps the overlay packet gate **closed** (or removes stale state cleanly) so no unverified traffic traverses (`SG-06`, `SG-16`).
   - If persisted offline cache exists (`SG-01` format open; permitted only when remaining lifetime and integrity can be checked safely per `ADR-045`), `zedhubd` compares current wall clock against `last_persisted_wall_clock` and `not_after - 5 min` (`initial value`): if wall clock moved backward by more than `5 minutes` (`initial value`) or key/lease expired, `zedhubd` keeps the gate **closed** until authenticated controller state arrives (`ADR-045`).
   - `zedhubd` binds `/run/zedhub/agent.sock` (`P1-11`, `ADR-044`, `SG-06`) and awaits/resumes lifecycle state.

2. **Enrollment and initial direct connectivity (`zedhub up`):**
   - When unenrolled, operator supplies controller URL (`ADR-039`: controller URL only, no static relay config) and pre-auth key via `zedhub up` (`P1-11`/`P1-12`). `zedhubd` never writes the pre-auth key to disk or logs (`AB-21`).
   - `zedhubd` opens outbound TLS 1.3 gRPC on TCP 443 (`P1-06`), obtains a fresh `P1-07` challenge (`ADR-040`), signs the canonical `ADR-034` transcript with its Ed25519 machine key, and submits `P1-05` enrollment with a persistent/stable `client_op_id`.
   - On ambiguous network/controller timeout, `zedhubd` retries with `1 s`–`60 s` full-jitter backoff (`ADR-046`), using a **fresh** challenge (`AB-02`) and the identical `ADR-032` tuple `(client_op_id, machine_pubkey, node_pubkey, network_id, credential_verifier)`.
   - Once `active`, `zedhubd` opens `SubscribeNetmap` (`P1-08`), receives `NetmapSnapshot`, executes the `ADR-029` deny barrier (`Section 10`), and opens the overlay packet gate.
   - If Peer `A` is behind NAT and Peer `B` is reachable (`AC-06`), `A` sends outbound WireGuard UDP packets to `B`'s advertised reachable endpoint; `B` authenticates `A`'s WireGuard key, verifies `AllowedIPs`, evaluates `B`'s `nftables` table (`A -> B` Echo Request allowed), and sends encrypted Echo Reply back through `A`'s NAT mapping.

3. **Denied flows (fail closed):**
   - **TLS failure / wrong host / TLS < 1.3:** Dial fails closed; no plaintext or unauthenticated fallback (`AB-10`, `Hard rule 3`).
   - **Disabled, removed, or expired node:** Controller denies stream or delivers removal delta (`ADR-032`); `zedhubd` removes peers/routes behind deny barrier or closes overlay gate; local cache is never used to revive known invalid/expired membership (`P1-10` DoD).
   - **Broad `AllowedIPs` or invalid netmap view:** Pre-barrier validation rejects `/24`, `0.0.0.0/0`, `::/0`, or > `49` peers (`ADR-046`); resubscribes for fresh snapshot without widening dataplane (`AB-03`, `AB-04`).
   - **Barrier install/verify failure or `nftables` unavailable:** Packet gate remains **closed** (`ADR-029`, `ADR-042`, `AB-10`).
   - **Reverse initiation (`B -> A` when only `A -> B` granted), non-echo TCP/UDP, ICMP errors, or IP fragments:** Dropped in agent-owned `inet` `nftables` table (`ADR-042`, `ADR-043`, `AB-11`).

4. **Controller outage, restart, and offline lease expiry (`ADR-045`):**
   - Control stream disconnects: `zedhubd` preserves the established WireGuard interface, peers, routes, and `nftables` filter on the last authenticated snapshot, starts/continues the `24 h` (`initial value`) monotonic lease countdown from when that snapshot was received, and reconnects with `1 s` to `60 s` full-jitter backoff (`ADR-046`).
   - If controller restarts (`new history_epoch` per `ADR-030`, volatile challenge ledger cleared per `ADR-040`), `zedhubd` completes fresh `P1-07` challenge authentication, receives a fresh `NetmapSnapshot`, resets the `24 h` monotonic lease, and reconciles data plane via the deny barrier.
   - If the `24 h` monotonic lease expires OR `now >= not_after - 5 min` (`initial value`) before a fresh authenticated snapshot is installed, `zedhubd` closes the overlay packet gate (fail closed) while continuing bounded reconnect attempts.

5. **Clean shutdown (`zedhub down` / `SIGTERM` / `SIGINT`):**
   - `zedhubd` cancels its control/netmap context, stops accepting new overlay requests, closes the overlay packet gate, clears tracked echo-reply state, deletes its managed WireGuard interface, owned routes, and **only** the agent-owned `inet` `nftables` table (`ADR-042`), and cleans up the local socket (`SG-06`). Unrelated host interfaces, routes, and host `nftables` tables remain untouched.

### Agent lifecycle state transitions

| Initiating actor | Prior state | Guard / check | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| OS / systemd | `Stopped` | Key-store check (`P1-02`/`ADR-038`) passes; stale agent-owned WG/`nftables` gated closed | Daemon starts | `Idle` (unattached, gate `closed`) | `/run/zedhub/agent.sock` listening (`P1-11`); zero overlay traffic |
| OS / systemd | `Stopped` | Key-dir/file mode `!= 0700`/`0600`, wrong UID, symlink, `nlink > 1`, or corrupt key | Daemon starts | `FailedClosed` (exits non-zero) | No interface/socket created; sanitized `DET-09` error (`AB-20`, `AB-21`) |
| Operator (`zedhub up`) | `Idle` (unenrolled) | Authorized local caller (`P1-11`); TLS 1.3 + `P1-07` challenge + valid `P1-05` pre-auth key | Enroll & connect | `Connecting` -> `ActiveOnline` | Identity persisted; snapshot applied via deny barrier; gate `open` |
| `zedhubd` restart | `Stopped` (valid cache, `SG-01` open) | Cache integrity valid; wall clock `>= last_wall - 5 min`; `now < not_after - 5 min`; remaining lease `> 0` | Restart during controller outage | `ActiveOfflineLease` (gate `open` after barrier verify) | Tunnels resume on cached snapshot within remaining `24 h` (`initial value`) bound while reconnecting |
| `zedhubd` restart | `Stopped` (backward clock / expired) | Wall clock `< last_wall - 5 min` OR `now >= not_after - 5 min` OR lease `<= 0` OR corrupt cache | Restart with unsafe clock or expired cache | `LeaseExpiredClosed` (gate `closed`) | Overlay traffic blocked; reconnects to obtain authenticated time/snapshot (`ADR-045`) |
| `zedhubd` netmap applier | `ActiveOnline` | Valid snapshot/delta; barrier `validate -> close -> clear -> install -> verify -> open` succeeds | Netmap update applied | `ActiveOnline` (updated revision, `24 h` lease refreshed) | WireGuard peers/routes/`nftables` reflect new view; zero permissive window |
| `zedhubd` netmap applier | `ActiveOnline` | Any failure in barrier `clear`/`install`/`verify`, or `nftables` unavailable (`PG-14`) | Barrier install/verify fails | `BarrierFailedClosed` (gate `closed`) | Zero overlay packets pass (`AB-10`); awaits higher-revision valid view (`SG-16`) |
| `zedhubd` control monitor | `ActiveOnline` | Stream drops (controller restart/outage); valid snapshot present within `ADR-045` bounds | Control disconnected | `ActiveOfflineLease` (gate `open` on last map) | Established WireGuard traffic continues (`AC-07`); reconnects with `1 s`–`60 s` full-jitter backoff |
| `zedhubd` lease/expiry timer | `ActiveOfflineLease` | Monotonic `24 h` elapsed OR `now >= not_after - 5 min` (`initial value`) | Offline lease or key expires | `LeaseExpiredClosed` (gate `closed`) | Overlay packet gate closes; `DET-06` event emitted without secrets |
| Controller / `zedhubd` | `ActiveOnline` | Node transitions to `disabled`, `expired`, or `removed` (`ADR-032`) | Lifecycle revocation received | `RevokedClosed` (gate `closed` / peers cleared) | Peers/filters cleared behind deny barrier; cache invalidated so restart cannot revive access |
| Operator (`zedhub down` / `SIGTERM`) | Any active/connecting state | Authorized local caller or daemon signal | Shutdown requested | `Stopped` | Control stopped; owned WG interface, routes, and agent-owned `nftables` table removed (`SG-06`) |

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| [FR-01](../../docs/PLAN/02-REQUIREMENTS.md), [FR-05](../../docs/PLAN/02-REQUIREMENTS.md) | Operate within the node's single enrolled network (`ADR-010`) and respect `active`/`disabled`/`expired`/`removed` states; never revive locally known invalid membership from cache. | Cross-network peer injection fails validation; disabled/removed/expired node closes overlay state. | Unit lifecycle/validation tests; `P1-10` integration tests (`AB-12`, `AB-13` boundary). |
| [FR-02](../../docs/PLAN/02-REQUIREMENTS.md) | Pass operator-provided pre-auth key during `zedhub up` enrollment (`P1-05`) with `ADR-032` identity-bound retry and zero credential persistence/logging. | Unattended pre-auth join succeeds; ambiguous timeout retry succeeds without double-consuming single-use key; zero secret logs. | Enrollment retry integration test; `AB-01`, `AB-21`. |
| [FR-06](../../docs/PLAN/02-REQUIREMENTS.md), [FR-13](../../docs/PLAN/02-REQUIREMENTS.md) | Configure node's assigned overlay IPv4/IPv6 addresses and exact peer `AllowedIPs` (`/32` IPv4, `/128` IPv6 ULA only) on the WireGuard device and host routes. | `AllowedIPs` and host routes contain exact host prefixes only; spoofed tunnel source IP packets fail cryptokey routing. | `AB-03` unit + Linux netns packet-injection tests. |
| [FR-07](../../docs/PLAN/02-REQUIREMENTS.md), [FR-08](../../docs/PLAN/02-REQUIREMENTS.md) | Connect outbound over TLS 1.3 on controller port 443, authenticate via `P1-07` Ed25519 machine-key signature, consume `P1-08` netmap snapshots/deltas, and reconnect with `1 s`–`60 s` full-jitter backoff (`ADR-046`). | Outbound-only NATed agent connects without port forwarding; disconnects trigger bounded jittered reconnect. | Control integration + Linux NAT-lab tests (`AC-05`, `AB-05`). |
| [FR-09](../../docs/PLAN/02-REQUIREMENTS.md) | Preserve established WireGuard tunnels across controller restart/outage on the last authenticated full snapshot for at most `24 h` (`initial value`) and never past `not_after - 5 min` (`initial value`), subject to `ADR-045` monotonic/restart clock rules. | Active lab ping continues uninterrupted across controller restart (`AC-07`), then closes gate if lease or key expires. | Linux NAT-lab controller-restart test (`AC-07`); lease/clock-skew unit & integration tests. |
| [FR-10](../../docs/PLAN/02-REQUIREMENTS.md), [FR-12](../../docs/PLAN/02-REQUIREMENTS.md) | Keep Ed25519 machine, Curve25519 node, and Curve25519 disco private keys strictly local in Linux owner-only files (`ADR-038`, `P1-02`); export public keys only. | Key files stay `0700`/`0600`; controller/netmap/logs contain public keys only. | `P1-02`/`P1-10` storage & sentinel scans (`AB-20`, `AB-21`). |
| [FR-11](../../docs/PLAN/02-REQUIREMENTS.md) | Configure L3 WireGuard tunnels per peer pair on Linux using `wireguard-go` by default and Linux kernel WireGuard when available (`ADR-002`). | Bidirectional WireGuard-encrypted IPv4 and IPv6 ICMP echo between NATed and reachable lab nodes (`AC-06`) on both backends. | Linux NAT-lab dual-backend (`wireguard-go` & kernel WG) tests (`AC-06`). |
| [FR-14](../../docs/PLAN/02-REQUIREMENTS.md) | Expose daemon lifecycle, status, and ping triggers through `P1-11` restricted local socket (`/run/zedhub/agent.sock`, `ADR-044`). | Authorized operator invokes `up`/`down`/`status`/`ping`; unprivileged local callers are rejected. | `P1-11`/`P1-12` integration tests (`AC-08`, `AB-20`). |
| [FR-22](../../docs/PLAN/02-REQUIREMENTS.md) | Fail closed on TLS, authentication, key-permission, `nftables`, deny-barrier, or clock-skew errors; enforce `ADR-042`/`ADR-043` echo-only + matched-reply filtering; leave no permissive state on crash or shutdown. | Blocked TLS/filter setup leaves gate closed with zero plaintext fallback; ungranted protocols/directions/fragments drop; clean teardown restores host networking. | `AB-10`, `AB-11`, `AB-04`, and teardown verification tests. |

No existing functional requirement in [02-REQUIREMENTS.md](../../docs/PLAN/02-REQUIREMENTS.md) is weakened or bypassed.

## 07 — Quality targets and measurement

Applicable quality requirements: `NFR-01` (direct-path setup), `NFR-03` (netmap fan-out/apply), `NFR-04` (agent memory), `NFR-08`..`NFR-16`, `NFR-20`..`NFR-22`, `NFR-25`, `NFR-27`, and `NFR-30`.

- **Scale context (`Q-02`):** `5` networks, `50` nodes per network, `20` concurrent relayed sessions (`initial targets`).
- **Pending performance targets (`PG-05`):** Exact numeric thresholds for `NFR-01` (direct-path setup time), `NFR-03` (netmap fan-out and local deny-barrier apply duration), and `NFR-04` (agent RSS/memory footprint in `wireguard-go` vs Linux kernel WireGuard modes) remain **target pending under `PG-05`** and are not invented here.
- **Approved / specified initial parameters (labelled `initial value`; not performance guarantees):**

| Parameter | Value and label | Basis |
|---|---|---|
| Offline netmap lease from last authenticated full snapshot | `24 hours` (`initial value`), bounded by key expiry | `ADR-045` (`SG-01`) |
| Node-key default lifetime | `180 days` (`initial value`) | `ADR-006`, `03-KEY-MANAGEMENT.md` |
| Node-key offline expiry cutoff & restart backward-clock margin | `not_after - 5 minutes` (`initial value`) | `ADR-045` (`SG-01`) |
| Max serialized control message | `1 MiB` (`initial value`) | `ADR-046` (`SG-03`) |
| Max peers in recipient view | `49 peers` (`initial value`) | `ADR-046` (`SG-03`) |
| Max serialized netmap delta | `256 KiB` (`initial value`; oversize triggers snapshot resubscribe) | `ADR-046` (`SG-03`) |
| Control RPC deadlines | `10 s` unary, `15 s` auth handshake (`initial value`) | `ADR-046` (`SG-03`) |
| Client reconnect backoff | `1 s` initial, `60 s` maximum, full jitter (`initial value`) | `ADR-046` (`SG-03`) |
| Live Echo Request reply-table bounds & timeout | **OPEN (`SG-13` / `SG-03`)** | `ADR-043` |
| Data-plane MTU & bounded packet queue sizes | **OPEN (`PG-14`)** | `04-DATA-PLANE-WIREGUARD.md` |

- **Measurement rules ([00-TARGETS-AND-METHOD.md](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md)):** Future `P1-13` / `P5` measurements must report commit hash, `go1.26.9`, Linux kernel version, `wireguard-go` vs kernel WireGuard backend, CPU/RAM, topology, monotonic setup/barrier/reconnect times, and IPv4 + IPv6 packet outcomes without fabricating thresholds.

## 08 — Architecture and trust boundaries

```text
+------------------------------------------------------------------------------+
| Linux Host (Endpoint A)                                                      |
|                                                                              |
|  [Unprivileged local user] --X (0700/0600 keys + 0660/0600 socket AB-20)     |
|  [zedhub CLI] <=== /run/zedhub/agent.sock (ADR-044, P1-11) ===> [zedhubd]    |
|                                                                     |        |
|  +------------------------------------------------------------------+-----+  |
|  | zedhubd (Service UID + CAP_NET_ADMIN / root)                           |  |
|  |  - Local Key Store (0700/0600, ADR-038): machine, node, disco privkeys |  |
|  |  - Offline Lease & Clock Guard (ADR-045): 24h mono / not_after - 5m    |  |
|  |  - Control Client (TLS 1.3, P1-06/P1-07/P1-08)                         |  |
|  |  - Deny-Barrier Applier (ADR-029): validate->close->clear->install->   |  |
|  |                                    verify->reopen                      |  |
|  |  - Echo-Reply State Tracker (ADR-043, SG-13)                           |  |
|  |  - WireGuard Device (wireguard-go TUN or kernel WG netlink, ADR-002)   |  |
|  |    AllowedIPs = peer /32 & /128 ONLY (Hard rule 6, AB-03)              |  |
|  |  - Agent-owned inet nftables table (ADR-042): iif/oif = managed WG if  |  |
|  |    (never touches other host tables; drop gate closed until verified)  |  |
|  +-------+------------------------------------------------------+---------+  |
|          | Decrypted L3 IPv4/IPv6 (Echo only, post-filter)      | Encrypted  |
|          v                                                      | WG UDP     |
|  [Host IP Stack / Local Apps]                                   | (direct P1)|
+-----------------------------------------------------------------+------------+
           |                                                      |
           | Outbound TLS 1.3 gRPC (TCP 443)                      v
           v                                      +---------------+------------+
+----------+------------------------------+       | Peer zedhubd (Reachable B) |
| zedhub-controller (ADR-003, ADR-024)    |       | (same WG + nftables PEP)   |
| (direct public IP or via Cloudflare     |       +----------------------------+
|  trusted edge ADR-021/ADR-034)          |
| - Holds NO private keys                 |
| - Sees NO user traffic plaintext        |
+-----------------------------------------+
```

**Trust boundaries ([00-ASSETS-AND-TRUST-BOUNDARIES.md](../../docs/SECURITY/00-ASSETS-AND-TRUST-BOUNDARIES.md)):**
1. **Plaintext boundary:** Application IP packets are plaintext only inside sending and receiving endpoint host stacks (`A` and `B`) after WireGuard decryption and `nftables` inbound admission. `zedhub-controller` (and P2 `zedhub-relay` / Cloudflare edge) never see user plaintext.
2. **Private-key boundary:** Machine, node, and disco private keys reside solely in owner-only files (`0700`/`0600`) and `zedhubd` memory (plus kernel WireGuard netlink when kernel backend is selected) (`ADR-038`, `Hard rule 1`). Protection ends at local host `root` compromise.
3. **Host isolation boundary:** `zedhubd` manages only its own WireGuard interface, overlay routes, and agent-owned `inet` `nftables` table (`ADR-042`); unrelated host networking and firewall tables remain untouched.
4. **Controller & edge trust boundary:** The controller is authoritative for membership and peer admission until optional P5 `ADR-019` (`AB-24`). In Cloudflare Tunnel deployments (`ADR-034`), Cloudflare is a trusted control-plane edge that terminates TLS and can observe/alter control messages (never node private keys or WireGuard payload).

## 09 — Control protocol contract

`zedhubd` consumes the control-plane contracts specified in `P1-06`, `P1-07`, and `P1-08` ([00-CONTROL-PROTOCOL.md](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [01-NETMAP.md](../../docs/PROTOCOL/01-NETMAP.md)):
- **Endpoint configuration (`ADR-039`):** Agents are configured only with the controller HTTPS URL (TCP 443); no static relay endpoints are configured.
- **TLS 1.3 & fail-closed dial (`Hard rule 3`, `P1-06`):** `zedhubd` requires TLS 1.3, validates the server certificate chain and configured controller hostname/identity, and never falls back to plaintext HTTP/gRPC or TLS <= 1.2.
- **Challenge authentication & enrollment (`P1-07`, `P1-05`):**
  - Obtains a fresh `ADR-040` challenge (`32`-byte nonce, `128`-bit attempt ID, `< 60 s` controller monotonic window) and signs the canonical `ADR-034` transcript with its Ed25519 machine key (never the Curve25519 WireGuard node key).
  - Never reuses a challenge or signature across retries or controller restarts (`boot_epoch` invalidation).
  - On `P1-05` enrollment retry after ambiguous failure, fetches a fresh challenge and submits the identical `ADR-032` tuple `(client_op_id, machine_pubkey, node_pubkey, network_id, preauth_verifier/id)`.
- **Netmap stream & reconnect (`P1-08`, `ADR-030`, `ADR-046`):**
  - Opens one long-lived server-streaming RPC (`SubscribeNetmap` draft in `P1-08`) after session authentication.
  - Enforces `ADR-046` bounds before full deserialization (`1 MiB` max message, `49` max peers per view, `256 KiB` max delta `initial values`), `10 s` unary deadline, `15 s` auth handshake deadline, and `1 s`–`60 s` full-jitter reconnect backoff (`initial values`).
  - Validates `network_id`, `recipient_node_id`, `protocol_major`, `history_epoch`, `seq`, `base_seq`, and `policy_revision` before touching the data plane. On any gap, conflicting duplicate, wrong `base_seq`, epoch change on delta, or > `256 KiB` delta, closes the stream and resubscribes for a full `NetmapSnapshot` (no resumable delta replay in P1 per `ADR-030`).
- **Open wire gaps:** Exact protobuf services/RPCs, transcript encoding, session representation, and version negotiation remain **OPEN in `PG-08`**; exact snapshot/delta/filter/revision protobuf fields remain **OPEN in `PG-09`** (current `proto/zedhub/control/v1/control.proto` holds only `ControlEnvelope`). Every added parser must enforce bounds and have a `go test -fuzz` target (`Hard rule 9`).

## 10 — Data plane and WireGuard

This section binds [04-DATA-PLANE-WIREGUARD.md](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [P1-09](P1-09-peer-admission.md), `ADR-002`, `ADR-029`, `ADR-042`, and `ADR-043`:

1. **WireGuard backends (`ADR-002`):**
   - `zedhubd` uses **`wireguard-go` userspace TUN by default**, and uses **Linux kernel WireGuard** (via netlink) when kernel support is available and configured/selected.
   - Both backends must expose the identical interface abstraction to `zedhubd` so peer configuration, exact `AllowedIPs`, deny-barrier state transitions, and `nftables` filtering enforce identical security properties (`04-DATA-PLANE-WIREGUARD.md`). Do not claim runtime backend parity without executing tests on both backends.

2. **Encrypted flow & `AllowedIPs` (`Hard rule 6`, `AB-03`):**
   - **Outbound:** Host routing sends overlay destination packets (`100.64.0.0/10` / configured IPv4 prefix or ULA `/48`) into the managed WireGuard interface -> `nftables` forward/output/gate check (per `PG-14` layout) + Echo Request state recording -> WireGuard matches destination IP against peer `AllowedIPs` -> WireGuard encrypts with peer Curve25519 session keys -> sends UDP ciphertext to peer's reachable endpoint.
   - **Inbound:** WireGuard receives UDP ciphertext -> decrypts and authenticates sender's Curve25519 node public key -> **WireGuard cryptokey routing verifies inner IP source address matches that peer's `AllowedIPs`** -> decrypted packet enters the managed tunnel interface -> **agent-owned `inet` `nftables` table inspects L3/L4 packet on `input` / `forward`** -> permitted packets deliver to host; all others drop silently (`DET-03`).
   - **Exactness invariant:** `AllowedIPs` for every peer MUST be strictly that peer's assigned `/32` IPv4 and `/128` IPv6 ULA addresses. Any broader prefix (`/24`, `/48`, `0.0.0.0/0`, `::/0`) fails pre-barrier validation (`AB-03`).

3. **Agent-owned `inet` `nftables` table (`ADR-042`):**
   - `zedhubd` creates and owns one dedicated `inet` family `nftables` table (scoped strictly by `iifname` / `oifname` matching the agent's managed WireGuard interface) hooking `input` and `forward` paths (`ADR-042`).
   - **Strict isolation:** `zedhubd` MUST NEVER execute `nft flush ruleset`, invoke `iptables`, or create/modify/delete rules in any other `nftables` table or for any non-owned interface.
   - **Atomic updates & fail closed:** Ruleset transitions apply atomically via netlink/`nft` transaction batches. The table enforces a **drop gate (`closed` by default)** at interface creation and whenever a deny barrier is in progress or failed.
   - **Unavailable `nftables` (`PG-14`):** If `nftables` kernel/netlink support is unavailable or table creation fails, `zedhubd` **fails closed** (does not open the overlay gate or permit un-firewalled WireGuard forwarding).
   - **Open (`PG-14`):** Exact `nftables` chain priorities, jump/verdict layout, `wireguard-go` vs kernel WireGuard MTU/queue sizing, and whether outbound Echo Request tracking uses `nftables` dynamic sets/conntrack or a bounded userspace/netlink helper remain **OPEN in `PG-14`**.

4. **Echo-only filtering with matched replies (`ADR-043`, `SG-13`):**
   - **Permitted initiations:** Only `ICMPv4` Echo Request (`type 8, code 0`) and `ICMPv6` Echo Request (`type 128, code 0`) whose authenticated source peer holds an explicit active `A -> B` grant targeting this node (`dst_ip` = local assigned address, `src_ip` = granted peer's assigned address).
   - **Permitted replies:** Only `ICMPv4` Echo Reply (`type 0, code 0`) and `ICMPv6` Echo Reply (`type 129, code 0`) that reverse a **live recorded Echo Request** initiated by this agent, matching **all** of:
     1. `network_id` and active `policy_revision`,
     2. initiator and responder `node_id`s,
     3. tunnel source IP and tunnel destination IP (reversed),
     4. address family (IPv4 or IPv6),
     5. ICMP identifier (`id`), and
     6. ICMP sequence number (`seq`).
   - **Forbidden classes in P1 (`ADR-043`):**
     - A reply never grants reverse-initiation permission (`B -> A` Echo Request remains dropped unless `B -> A` is separately granted).
     - **No ICMP error classes** (Destination Unreachable, Time Exceeded, Packet Too Big, Parameter Problem) pass in P1 (`ADR-043`).
     - All TCP, UDP, other IP protocols, and **all IP fragments** are dropped (`ADR-043`, `SG-13`).
   - **Open (`SG-13`):** Maximum live-request state entries, per-peer request bounds, and live-request expiry timeout remain **OPEN in `SG-13`**.

5. **Deny-barrier installation (`ADR-029`, `SG-16`):**
   - Executed on every accepted snapshot or delta:
     1. **Validate** complete candidate view (recipient/network binding, `history_epoch`/`seq`/`base_seq`, monotonic `policy_revision`, `AllowedIPs` `/32` & `/128` check, bounds). Abort without modifying dataplane if invalid.
     2. **Close** the overlay packet gate in the agent-owned `inet` `nftables` table (all inbound/outbound overlay packets dropped; control-plane TCP 443 outside the tunnel remains unaffected).
     3. **Clear** tracked echo-reply / flow entries that are no longer authorized by the candidate view (or flush on revision change).
     4. **Install** updated WireGuard peer configs (`PublicKey`, exact `AllowedIPs`, reachable P1 endpoints), host `/32` & `/128` interface routes, and `nftables` filter rules atomically.
     5. **Verify** that live WireGuard peer state, routes, and `nftables` rules match the candidate view.
     6. **Reopen** the overlay packet gate only if verification passes.
   - Any error in steps 3–5 leaves the gate **closed** (`fail closed`, `AB-10`). Rollback uses a new higher `policy_revision`, never a replayed older view (`ADR-029`). Exact restart recovery when dying mid-barrier remains **OPEN in `SG-16`**.

## 11 — Agent and local host integration

- **Process & goroutine ownership ([00-GO-STANDARDS.md](../../docs/ENGINEERING/00-GO-STANDARDS.md), [02-ERRORS-LOGGING-AND-CONTEXT.md](../../docs/ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md)):**
  - `zedhubd` derives all subsystem contexts from a single root daemon `context.Context` cancelled on `SIGTERM`/`SIGINT` or `zedhub down`.
  - Distinct owned supervisors: (1) Key Store (`P1-02`), (2) Local Socket Server (`P1-11`), (3) Control Session & Reconnect Loop (`P1-06`/`P1-07`/`P1-08`), (4) Offline Lease & Clock Watchdog (`ADR-045`), (5) Deny-Barrier & Data-Plane Manager (`P1-09`/`P1-10`). Every goroutine honors `ctx.Done()` and is awaited via `WaitGroup` on shutdown.
- **Interface, addresses, and routes:**
  - `zedhubd` creates one owned WireGuard interface (e.g., `zedhub0` or configured interface name; lab uses run-scoped interface inside `zhlab-` namespaces), brings it up only with the `nftables` drop gate already **closed** (or installed atomically before link-up), assigns only the node's controller-allocated IPv4 and IPv6 ULA addresses, and installs only exact `/32` and `/128` peer host routes.
  - Host default routes, unrelated interfaces, `ip_forward` global settings (unless explicitly required for P4 router mode, which is out of P1), and host `nftables`/`iptables` rules are **never** modified.
- **Local socket integration (`P1-11`, `ADR-044`):**
  - `zedhubd` serves `/run/zedhub/agent.sock` in a root-owned non-world/group-writable `/run/zedhub` directory (`root:<operator-group>` `0660` if configured, else `root:root` `0600`), enforcing Linux `SO_PEERCRED` UID/GID checks (`AB-20`). Exact stale-socket and symlink-safe creation details remain **OPEN in `SG-06`**.
  - Provides daemon lifecycle handlers for `up`, `down`, `status`, and `ping` (`P1-12`) without allowing private-key export or ACL bypass.
- **Shutdown and crash recovery:**
  - **Normal `zedhub down` / `SIGTERM`/`SIGINT`:** Close overlay gate -> flush live-reply tracker -> remove owned WireGuard peers & routes -> delete managed WireGuard interface -> delete agent-owned `inet` `nftables` table -> stop control session & close socket.
  - **Failed startup / `SIGKILL` crash recovery:** On next start, `zedhubd` inspects for any pre-existing agent-owned `nftables` table or managed WireGuard interface left by an ungraceful exit, immediately ensures the packet gate is **closed** (or deletes stale unverified interface/routes/table), and refuses to pass overlay traffic until key checks, clock/lease checks, and deny-barrier verification succeed (`SG-06`, `SG-16` open details).
- **DNS (`P3` boundary):** `zedhubd` does **not** touch host DNS configuration (`/etc/resolv.conf`, `systemd-resolved`) in P1 (`PG-17` belongs to P3).
- **Platform scope (`ADR-016`, `ADR-033`):** Runtime behavior in `P1-10` targets Linux (`amd64`, `arm64`, `armv7`) only. Windows (`Wintun`) and macOS (`utun`) arrive in `P4` (`PG-15`).

## 12 — NAT traversal, roaming and path selection

`P1-10` implements **direct reachable-peer connectivity only** (`TASKS/PHASE-1-CORE-OVERLAY.md`), excluding Phase 2 NAT traversal:
- **P1 topology supported (`AC-06`):** Node `A` (behind NAT in `zhlab-`, or any outbound-capable host without port forwarding) initiates outbound WireGuard UDP packets to Node `B`'s directly reachable endpoint advertised in `PeerView.endpoints`. `A`'s NAT state allows encrypted return UDP packets from `B`'s reachable endpoint back to `A`.
- **Excluded (Phase 2):** STUN reflexive address discovery (`FR-16`), encrypted/authenticated disco probing (`FR-17`, `PG-10`, `SG-11`), concurrent candidate-pair selection, UPnP-IGD/NAT-PMP/PCP port mapping (`FR-18`), network-change roaming recovery (`FR-20`), and birthday-paradox port spraying (permanently excluded per `ADR-007`).
- **Security boundary:** Updating or receiving a direct peer endpoint in `PeerView` never alters `AllowedIPs` (`/32` and `/128` only) and never bypasses `nftables` receiving-agent filtering (`04-DATA-PLANE-WIREGUARD.md`).

## 13 — Relay behavior and resource limits

Not applicable in Phase 1 (`P2` deliverables: `FR-23`..`FR-26`, `PG-11`, `SG-04`).
- **Boundary proof:** `zedhubd` opens zero connections to `zedhub-relay` in `P1-10` and consumes no relay map or relay tokens. If the direct UDP path between `A` and `B` is blocked or unreachable in P1, encrypted packets drop cleanly (fail closed) with zero plaintext fallback (`AB-10`). When `P2` adds relay forwarding, relayed WireGuard ciphertext enters the exact same `P1-10` WireGuard decryption -> `AllowedIPs` -> `nftables` receiving-filter pipeline (`ADR-042`).

## 14 — Keys, enrollment and lifecycle

Governing contracts: [03-KEY-MANAGEMENT.md](../../docs/SECURITY/03-KEY-MANAGEMENT.md), [09-ENROLLMENT-AND-NODE-LIFECYCLE.md](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), `P1-02`, `P1-05`, `P1-07`, `ADR-032`, `ADR-038`, `ADR-045`:

1. **Key custody (`P1-02`, `ADR-038`):**
   - `zedhubd` loads (or generates on first run) the Ed25519 machine key, Curve25519 WireGuard node key (`180 days` `initial value` expiry), and Curve25519 disco key (stored locally for P2; unused on wire in P1) in owner-only `0700`/`0600` Linux files with `O_NOFOLLOW` and atomic replacement.
   - Only public keys cross the network; private keys never enter logs, status output, or controller requests (`Hard rule 1`, `AB-21`).

2. **Enrollment & lifecycle enforcement (`ADR-032`):**
   - Pre-auth enrollment (`Absent -> active`) uses `P1-05`/`P1-07` with identity-bound retry (`client_op_id`). Networks requiring manual approval (`pending`) or tag requests fail closed in P1 (`ADR-032`).
   - Locally known `disabled`, `expired`, or `removed` state closes the overlay gate and invalidates any cached offline netmap so a local restart cannot resurrect revoked membership (`P1-10` DoD).

3. **Offline netmap lease & conservative key expiry under clock skew (`ADR-045`):**
   - **24-hour offline lease:** Every authenticated `NetmapSnapshot` grants at most **`24 hours` (`initial value`)** of offline operation while the controller is unreachable, further capped by node-key expiry.
   - **Conservative expiry cutoff:** Node-key expiry uses the controller-issued UTC `not_after` timestamp as authoritative and stops overlay use at **`not_after - 5 minutes` (`initial value`)**.
   - **In-process monotonic tracking:** Within one `zedhubd` process lifetime, elapsed lease duration and remaining key validity are measured using a **monotonic clock** (`time.Now()` monotonic reading in Go / `CLOCK_MONOTONIC`) so NTP step adjustments during uptime cannot extend an expired lease or expired key.
   - **Restart across controller outage & backward clock skew:** A cached netmap may be persisted for restart **only** when its remaining lifetime and integrity can be verified safely (`SG-01` format open). On restart, if the host wall clock is earlier than the last persisted wall-clock observation by more than the **`5 minutes` (`initial value`)** margin (`wall_now < last_persisted_wall - 5m`), `zedhubd` MUST stay **fail-closed** (overlay gate closed) until it reconnects to the controller and obtains authenticated time/state (`ADR-045`).
   - **Open (`SG-01`, `SG-10`):** Exact persisted-cache serialization format, integrity/authentication mechanism (e.g., HMAC/AEAD key custody or file protections), revocation-convergence evidence expectations, machine-key recovery/rotation, and disco-key rotation cadence remain **OPEN in `SG-01` / `SG-10`**.

## 15 — Identity, admin authorization and network ACL

- **Enforcement split (`ADR-013`, `Hard rule 5`):** `zedhub-controller` is the PDP; `zedhubd` is the local PEP and never relaxes controller decisions.
- **Data-plane enforcement (`ADR-029`, `ADR-042`, `ADR-043`):**
  - Default deny: with no active `A -> B` grant, `zedhubd` configures zero WireGuard peers and drops all overlay packets.
  - Receiving-agent enforcement on every decrypted packet: WireGuard cryptokey routing checks source IP against peer's exact `/32` & `/128` `AllowedIPs`; agent-owned `inet` `nftables` table checks directed Echo Request grant or live matched Echo Reply tuple (`ADR-043`) before delivery to the host IP stack.
- **Local control authorization (`P1-11`, `ADR-044`):**
  - Only `root` and members of an explicitly configured operator group may invoke `zedhub up`, `down`, `status`, or `ping` (`AB-20`).
  - `zedhub status` returns only the node's own identity/state and its `P1-09`-authorized visible peers (`SG-14`); no operator-group caller can inspect ungranted peers, alter `nftables` rules, widen `AllowedIPs`, or export private keys.

## 16 — Data model, transactions and migration

`P1-10` introduces no controller SQLite schema (`P1-01` and `P1-09` own controller tables and transactional audit/outbox). On the local Linux host, `zedhubd` manages:
- **Private key files (`P1-02`, `ADR-038`):** Versioned, bounded, `0600` owner-only files written via `O_CREATE|O_EXCL|O_NOFOLLOW` + `fsync` + atomic `rename`.
- **Non-secret enrollment identity state:** Stores `node_id`, `network_id`, `controller_url`, and `client_op_id` (`ADR-032`) atomically in the agent state directory so restarts and enrollment retries reuse the bound identity cleanly.
- **Persisted offline netmap & clock-observation cache (`ADR-045` — OPEN in `SG-01`):** Stores last authenticated `NetmapSnapshot`, snapshot receipt timestamp / remaining lease, authoritative `not_after`, and `last_persisted_wall_clock`. Per `ADR-045`, `zedhubd` may persist and reload this cache across restarts **only** once its format and integrity verification are specified and approved under **`SG-01`**. Until `SG-01` closes, the persisted-cache format and integrity mechanism remain open and no unverified/tamperable plaintext cache may be trusted across restarts.

## 17 — REST API, CLI and console

- **REST API & Web Console:** `P1-10` exposes no REST `/api/v1` endpoints and no web console UI (`P4` `ADR-018`).
- **Daemon hooks for `P1-11` (`/run/zedhub/agent.sock`) and `P1-12` (`zedhub` CLI):**
  - `zedhub up`: initiates pre-auth enrollment (passing pre-auth key in-memory over the local socket, never logged) and/or transitions daemon into active control & overlay attachment.
  - `zedhub down`: executes clean data-plane teardown (gate closed -> remove owned peers/routes/interface/agent-owned `nftables` table) while leaving controller node membership intact (`09-ENROLLMENT-AND-NODE-LIFECYCLE.md`).
  - `zedhub status`: reports sanitized daemon state (enrollment/lifecycle state, control stream status, remaining `24 h` offline lease if disconnected, active `wireguard-go`/kernel backend, `policy_revision`, and `P1-09` visible peers with direct endpoint status). Never includes private keys or pre-auth keys (`AB-21`).
  - `zedhub ping <peer>`: sends diagnostic ICMP/ICMPv6 Echo Requests toward an authorized visible peer over the managed overlay interface and reports latency/outcome; governed by the same `P1-09` grant and `ADR-043` matched-reply filter (never bypasses ACL).

## 18 — Addressing, routing and DNS

- **Overlay addressing (`ADR-009`, `ADR-031`, `P1-04`):** `zedhubd` assigns only its own controller-allocated IPv4 (from network's admin-chosen prefix, default `100.64.0.0/10`) and IPv6 ULA (`/48` per network) addresses onto the owned WireGuard interface.
- **Peer routing (`Hard rule 6`):** Installs only `/32` IPv4 and `/128` IPv6 host routes for admitted peers matching `AllowedIPs`. Any subnet CIDR (`!= /32`, `!= /128`) or default route (`0.0.0.0/0`, `::/0`) is rejected before installation (`P4` `ADR-015`, `PG-16`).
- **Host-prefix overlap (`PG-16`):** If a peer route or assigned prefix conflicts with local host routing, `zedhubd` must never silently widen routes or bypass `AllowedIPs`; exact overlap detection/rejection rules follow `P1-04` (`PG-16`).
- **DNS (`P3` boundary):** Local internal DNS (`zh.internal`, `ADR-014`) and split-DNS host resolver integration belong to `P3` (`PG-17`). `zedhubd` makes zero changes to host DNS settings in `P1-10`.

## 19 — Failures, recovery and compatibility

| Failure class | Specified behavior and open contracts |
|---|---|
| **Controller loss or partition** | Established WireGuard tunnels, `AllowedIPs`, and `nftables` rules continue operating on the last authenticated full `NetmapSnapshot` for at most `24 hours` (`initial value`) monotonic time, bounded by `not_after - 5 minutes` (`initial value`) (`ADR-045`). `zedhubd` reconnects with `1 s`–`60 s` full-jitter exponential backoff (`ADR-046`). Upon lease/key expiry or known revocation, the overlay gate closes. Persisted-cache format/integrity across restart remains **OPEN in `SG-01`**. |
| **Relay / direct-path loss** | No relay exists in `P1-10` (`P2` deliverable). If the direct UDP path to a reachable peer fails, encrypted packets drop cleanly (fail closed, `FR-22`, `AB-10`); never fall back to plaintext or unauthenticated forwarding. |
| **Host / daemon interruption** | Normal `zedhub down` / `SIGTERM`/`SIGINT` closes the packet gate and cleanly deletes the owned WireGuard interface, owned routes, and **only** the agent-owned `inet` `nftables` table (`ADR-042`). On restart after an ungraceful crash or mid-barrier failure, `zedhubd` detects leftover agent-owned state and keeps the packet gate **closed** until a valid snapshot passes full barrier verification (`SG-06`, `SG-16` open details). |
| **Clock skew** | Authoritative controller UTC `not_after` stops use at `not_after - 5 min` (`initial value`). In-process elapsed lease and expiry use a monotonic clock (`ADR-045`). After restart, if wall clock `< last_persisted_wall - 5 min`, `zedhubd` stays **fail-closed** until authenticated time/state arrives from controller (`ADR-045`). |
| **Mixed versions** | Speaks `zedhub.control.v1` (`NFR-21`, `buf breaking` clean). Unsupported `protocol_major`, unrecognized critical filter/netmap fields, or malformed envelopes fail validation and keep/set the gate closed rather than ignoring unknown policy constraints (`AB-04`, `AB-10`). Exact version negotiation remains **OPEN in `PG-08`**. |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| **`AB-03`** | Peer tunnel-IP ownership; compromised peer sends forged IPv4/IPv6 source IP inside WireGuard, or malformed netmap carries broad `AllowedIPs`. | Exact `/32` & `/128` `AllowedIPs` (`SC-06`, Hard rule 6); pre-barrier rejection of wider CIDRs; `nftables` source check (`SC-05`). | `DET-03`: source-validation/filter drops with peer ID & policy revision, zero payloads. | **P1 mandatory (`P1-10`):** Lab/netns packet injection with spoofed IPv4/IPv6 source IP from `Node A` fails at `Node B`; netmap with `/24` or `0.0.0.0/0` rejected before WireGuard apply. |
| **`AB-04`** | `zedhubd` availability & dataplane integrity; hostile/corrupted netmap stream sends oversized (`> 1 MiB`), > `49` peers, truncated, or malformed view. | `ADR-046` size/count bounds before allocation (`SC-08`); fuzzed parsers (`Hard rule 9`); complete view validation before barrier. | `DET-02`: parser rejection class and size-class counters without secrets. | **P1 mandatory (`P1-10`):** Fuzz agent netmap/filter decoder; send `> 1 MiB` envelope, `> 49` peers, and truncated payloads; assert safe rejection, no panic, no dataplane widening. |
| **`AB-05`** | Control stability & storm resilience; controller restart or stream flaps cause `zedhubd` to open competing streams or tight-loop reconnects. | Single active control stream per node; `1 s`–`60 s` full-jitter backoff (`ADR-046`, `SC-08`); data plane decoupled from control flaps (`FR-09`). | `DET-02`: reconnect rate and stream-state counters. | **P1 mandatory (`P1-10`):** Repeatedly drop/restart controller; verify agent maintains <= 1 active stream, honors jittered backoff bounds, and does not thrash WireGuard tunnels. |
| **`AB-10`** | User traffic confidentiality; TLS failure, `nftables` unavailable, or mid-barrier install error attempts to leave unencrypted or unfiltered interface active. | TLS 1.3 required (`SC-02`); WireGuard encryption (`SC-01`); `nftables` drop gate closed by default and kept closed on barrier failure (`ADR-029`, `ADR-042`). | `DET-03`, `DET-09`: transport/filter failure signals without secrets. | **P1 early regression (`P1-10`):** Deny TLS 1.3 (downgrade/bad cert), simulate missing `nftables` or barrier install/verify error; assert zero packets pass and no plaintext fallback occurs. |
| **`AB-11`** / **`AB-12`** | Peer access & topology isolation; `B -> A` reverse initiation, TCP/UDP, ICMP error, fragment, or ungranted peer `C` disclosure. | Minimal reciprocal view (`ADR-029`); agent-owned `inet` `nftables` echo-only + matched-reply rule (`ADR-042`, `ADR-043`); deny barrier (`SG-16`). | `DET-03`, `DET-06`: filter drops and policy revision changes. | **P1 early regression (`P1-10`):** Integrated agent lab test: only granted `A -> B` Echo Request + matched Echo Reply passes; `B -> A` Echo Request, TCP/UDP, ICMP error, and IP fragments drop; `C` sees zero peers. |
| **`AB-13`** | Offline authorization lifetime; expired key, `24 h` lease overrun, or backward clock skew after restart attempts to keep tunnels open. | `24 h` monotonic lease, `not_after - 5 min` cutoff, and backward wall-clock check on restart (`ADR-045`, `SC-04`). | `DET-06`: offline lease/key expiry and clock-skew gate closures. | **P1 boundary / P3 gate (`P1-10`):** Advance monotonic time past `24 h` or `not_after - 5 min`, and step wall clock backward `> 5 min` across restart; assert gate closes (`SG-01` cache format pending). |
| **`AB-20`** | Local privilege boundary; unprivileged user reads keys, hijacks `/run/zedhub/agent.sock`, or leaves permissive state. | `ADR-038` `0700`/`0600` key storage (`P1-02`); `ADR-044` restricted socket (`P1-11`, `SC-14`). | `DET-09`: local access/permission denials. | **P1 integrated (`P1-02` + `P1-11`):** Verify unprivileged UID cannot access keys or invoke `up`/`down` on running `zedhubd`. |
| **`AB-21`** | Private keys, pre-auth keys, tokens, or payloads leaked in `zedhubd` logs, errors, metrics, `status`, or lab captures. | Unexported secret types (`P1-02`); `internal/diag.Redact` (`SC-11`); never capture packet payloads in logs (`DET-03`). | `DET-08`: `diag.ScanForSecretPatterns` over logs/errors/output. | **P1 mandatory (`P1-10`):** Run enroll, netmap apply, barrier error, ping, and shutdown with `SYNTHETIC_SECRET_*` sentinels; scan all logs, errors, and lab outputs for zero leaks. |
| **`AB-24`** | Controller membership trust; compromised controller injects rogue peer into netmap. | Baseline controller trust documented (`SC-17`); optional P5 `ADR-019` network lock not claimed. | `DET-06`: netmap revision audit correlation. | **Documentation / P5 boundary:** Explicitly document controller trust until P5 `ADR-019` is approved/enabled. |

### Mandatory abuse-case test list (`P1-10`)

All tests use synthetic keys, `SYNTHETIC_SECRET_*` sentinels, and `zhlab-`-scoped Linux namespaces (`Hard rule 12`), and must pass under `scripts/test-abuse.sh` / `make test-lab` before `P1-10` enters `DONE`:

1. **`TestAB03_Agent_RejectsWideAllowedIPsAndSpoofedTunnelSource`** — Deliver a netmap containing `/24` or `0.0.0.0/0` `AllowedIPs` and verify `zedhubd` rejects it before updating WireGuard; in netns with valid `/32`+`/128` `AllowedIPs`, inject forged source IPv4/IPv6 WireGuard packets and assert drop.
2. **`TestAB04_Agent_RejectsOversizedOrMalformedNetmapEnvelope`** — Feed oversized (`> 1 MiB`), `> 49`-peer, `> 256 KiB` delta, truncated, and fuzzed netmap payloads to `zedhubd`; assert bounded rejection, no panic, and intact prior gate/filter state.
3. **`TestAB05_Agent_ReconnectBackoffAndSingleStreamUnderControllerChurn`** — Trigger controller restarts and stream disconnects; assert `zedhubd` honors `1 s`–`60 s` full-jitter backoff without opening parallel streams or tearing down valid tunnels.
4. **`TestAB10_Agent_FailsClosedOnTLSRejectNftablesMissingOrBarrierError`** — Inject TLS 1.2 downgrade / untrusted cert, unavailable `nftables`, and barrier install/verify errors; assert zero plaintext fallback and overlay packet gate remains closed (`0` packets pass).
5. **`TestAB11_Agent_NftablesEchoOnlyMatchedRepliesAndDropsFragments`** — With `A -> B` grant only, verify `A -> B` ICMP/ICMPv6 Echo Request and matched Echo Reply succeed, while `B -> A` Echo Request, unmatched Echo Reply (wrong id/seq/revision), TCP/UDP, ICMP error classes, and fragmented ICMP packets drop at the receiving agent's `inet` `nftables` table.
6. **`TestAB21_AgentLifecycle_NoSecretsInLogsErrorsStatusOrTeardown`** — Run startup, pre-auth enrollment, netmap apply, barrier failure, controller outage, and `down` teardown with `SYNTHETIC_SECRET_*` sentinels; scan all logs, errors, and `status` outputs with `internal/diag.ScanForSecretPatterns` for zero matches.

## 21 — Test plan, acceptance and evidence

No runtime test below has been executed at specification time (only P0 foundation tests exist in `cmd/`, `internal/diag/`, `internal/release/`, `test/lab/cmd/udpprobe/`, and `test/abuse/` harness tests). Because `P1-10` touches keys, control protocol, netmap, packet filter, and host lifecycle, `AGENTS.md` requires the **full suite plus Linux `make test-lab`** before completion:

| Test layer | Planned cases and assertions | Acceptance / AB mapping |
|---|---|---|
| **Unit / property** | (1) `ADR-045` offline lease & clock-skew state machine: `24 h` monotonic expiry, `not_after - 5 min` cutoff, backward wall clock `> 5 min` on restart fails closed, `not_after` never extended by wall-clock rewind. (2) `ADR-043` echo-reply matcher: exact tuple match (`network_id`, `policy_revision`, node IDs, src/dst IPs, family, id, seq) required; mismatched/expired entries rejected. (3) `ADR-046` backoff jitter bounds (`1 s`–`60 s`) and `AllowedIPs` `/32`+`/128` validator. | `AC-05`, `AC-07`, `AB-03`, `AB-05`, `AB-13` boundary |
| **Component integration (Linux netns)** | (1) `wireguard-go` and Linux kernel WireGuard device lifecycle: interface creation with closed gate, exact `/32` & `/128` `AllowedIPs` & host routes, agent-owned `inet` `nftables` table scoped to tunnel interface only. (2) Deny-barrier sequence & injected install/verify failure keeps gate closed (`AB-10`). (3) Crash recovery (pre-existing stale agent table/interface) keeps gate closed until verified snapshot. (4) Clean shutdown removes owned interface, routes, and agent-owned `nftables` table without modifying unrelated host tables/routes. | `AC-06`, `AC-08`, `AB-03`, `AB-10`, `AB-11` |
| **Protocol & fuzz** | Fuzz targets for agent netmap/control response decoders (`AB-04`, `Hard rule 9`); boundary tests at `1 MiB` / `49` peers / `256 KiB` delta (`ADR-046`); `buf breaking` clean against `main`. | `AB-04`, `NFR-13`, `NFR-21` |
| **Abuse suite (`make test-abuse`)** | Automated `TestAB03_*`, `TestAB04_*`, `TestAB05_*`, `TestAB10_*`, `TestAB11_*`, `TestAB21_*` (plus integrated `AB-20`) under `test/abuse/`, zero skips, `-race` clean on Linux VM. | `AB-03`, `AB-04`, `AB-05`, `AB-10`, `AB-11`, `AB-21` |
| **Linux NAT lab (`make test-lab`)** | Isolated `zhlab-` topology with one NATed Linux agent (`A`) initiating outbound traffic and one directly reachable Linux agent (`B`) plus ungranted node `C` and `zedhub-controller`: (1) Pre-auth enrollment & `P1-07` auth over TLS 1.3 (`AC-05`). (2) With `A -> B` grant, `A` pings `B` over IPv4 and IPv6 WireGuard (`AC-06`); underlay packet inspection confirms WireGuard ciphertext only (`AB-10`). (3) `B -> A` Echo Request, TCP/UDP, ICMP error, fragment, and spoofed source IP drop (`AB-03`, `AB-11`); `C` sees zero peers (`AB-12`). (4) Restart `zedhub-controller` during active `A -> B` ping: tunnel continues on last netmap, then reconnects with backoff and reconciles new `history_epoch` (`AC-07`). (5) Clean teardown leaves zero `zhlab-` namespaces/tables and unchanged root `ip route`/`ip -6 route`/host `nftables`. Repeat for `wireguard-go` and kernel WireGuard backends. | `AC-05`, `AC-06`, `AC-07`, `AC-08`, `AB-03`, `AB-05`, `AB-10`, `AB-11`, `AB-12`, `AB-21` |
| **Static & cross-build** | `make check` (`gofmt`, `golangci-lint`, `go vet`, `staticcheck`, `gosec`, `govulncheck`, `gitleaks`, protobuf checks) and `make build-all` (`ADR-033` matrix; noting Windows/macOS agents remain P4). | `NFR-22`, `NFR-25` |

Planned verification commands on the Linux VM (not executed at specification time):
- `make check`
- `make test`
- `make test-abuse`
- `make test-lab`
- `make build-all`

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| **Phase work** | `P1-10` belongs to Phase 1 (`Core Overlay`), depends on `P1-02`, `P1-06`, `P1-08`, `P1-09` (and `P0-10`), and unblocks `P1-11`, `P1-12`, and `P1-13`. Do not implement P2 traversal/relay (`PG-10`, `PG-11`, `PG-13`), P3 ACL/DNS/accounts (`PG-03`, `PG-17`), or P4 routing/Windows/macOS (`PG-15`, `PG-16`) inside `P1-10`. |
| **Deployment / release** | Linux targets `amd64`, `arm64`, `armv7` (`ADR-016`). `zedhubd` requires `CAP_NET_ADMIN` (or `root`), `nftables` kernel support, and `/dev/net/tun` (for `wireguard-go`) or kernel WireGuard module. Member hosts require zero inbound listening ports. Release signing/updater verification remains `P0-09`/`P5-08` (`ADR-028`, `PG-06`). |
| **Operation** | Emit secret-free structured events (`DET-02` reconnect/parser errors, `DET-03` filter/source drops with revision ID, `DET-06` offline lease/key-expiry/revocation changes, `DET-08` sentinel scans, `DET-09` startup/socket/filter failures). Metric catalogs (`PG-27`), alert thresholds (`PG-28`), log rotation/clock-sync operational rules (`PG-29`), and retention confirmation (`Q-10`) remain open. |
| **Documentation** | Implements [03-AGENT.md](../../docs/ARCHITECTURE/03-AGENT.md), [04-DATA-PLANE-WIREGUARD.md](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [10-RELIABILITY-AND-FAILURE-MODES.md](../../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md), `ADR-029`, `ADR-038`, `ADR-042`, `ADR-043`, `ADR-045`, and `ADR-046` without editing `docs/PLAN/` or `docs/SECURITY/`. |
| **Open decisions** | **Affected implementation surfaces remain blocked until the product owner resolves:**<br>- **`PG-14` (OPEN):** Exact `nftables` chain/rule layout in the agent-owned `inet` table, exact fail-closed behavior/diagnostics when `nftables` is unavailable, MTU/fragmentation behavior, and bounded packet queues.<br>- **`SG-13` (OPEN):** Live Echo Request tracking table bounds and expiry timeout for matched Echo Replies, plus fragment-drop rule specifics.<br>- **`SG-01` (OPEN):** Persisted offline-netmap cache format and integrity protection across agent restarts, plus revocation-convergence evidence requirements.<br>- **`PG-09` & `PG-08` (OPEN):** Finalized protobuf service/RPCs, canonical challenge transcript bytes, session handoff, version negotiation, and snapshot/delta/filter/revision wire fields.<br>- **`SG-03` & `SG-02` (OPEN):** Unauthenticated work CPU budgets, trusted source metadata behind Cloudflare (`SG-17`), and any remaining queue/rate limits.<br>- **`SG-06` (OPEN):** Exact Linux state directory/service identity, stale-socket/symlink-safe creation for `/run/zedhub/agent.sock`, and crash/uninstall host cleanup guarantees.<br>- **`SG-16` (OPEN):** Wire policy-revision fields (`PG-09`) and `zedhubd` recovery details when restarted after dying mid-barrier with the gate closed.<br>- **`SG-10` (OPEN):** Machine-key recovery/rotation and disco-key lifecycle beyond `P1-02`.<br>- **`SG-17` (OPEN):** `cloudflared`-to-controller origin authentication and Cloudflare Tunnel E2E tests.<br>- **`PG-05`, `PG-27`, `PG-29` (OPEN):** Labelled numeric performance targets, metric schemas, and log/clock-sync operational contracts.<br>- **`ADR-019` (Proposed, `P5`):** Network lock remains unapproved; baseline controller membership trust (`AB-24`) applies. |
| **Completion record** | After implementation passes local `make check`, `make test`, `make test-abuse`, `make build-all`, and Linux `make test-lab` (no CI per `ADR-025`), record commit hash, Linux host/kernel, `go1.26.9` toolchain, lab topology, and sanitized evidence in `MEMORY/records/`, and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md` in the same commit. |
