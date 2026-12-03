# 10 — Linux Agent Lifecycle and Direct Connectivity

**Status:** Specified — ADR-055/056/057 applied (fixed nftables layout, explicit outbound echo permission, bounded live sets, detach-on-failure and fresh-snapshot-only restart). Remaining decisions/integration and unrun evidence are listed in section 22; no P1 implementation or test success is claimed.

This feature specification defines the Phase 1 (`P1-10`) target contract for the Linux `zedhubd` agent lifecycle and direct WireGuard connectivity. It connects [card P1-10](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-10--linux-agent-lifecycle-and-direct-connectivity), [Agent](../../docs/ARCHITECTURE/03-AGENT.md), [Data plane: WireGuard](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [Reliability and failure modes](../../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md), and [Enrollment and node lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) with [P1-02](P1-02-node-keys.md), [P1-05](P1-05-enrollment.md), [P1-07](P1-07-machine-key-challenge.md), [P1-08](P1-08-netmap-delivery.md), and [P1-09](P1-09-peer-admission.md), incorporating owner decisions `ADR-029`, `ADR-038`, `ADR-042`, `ADR-043`, `ADR-044`, `ADR-045`, and `ADR-046`. This document is design specification material only; no runtime Linux overlay daemon, WireGuard controller, packet filter, or lab overlay connectivity is implemented or tested.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P1-10 — Linux agent lifecycle and direct connectivity](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-10--linux-agent-lifecycle-and-direct-connectivity); Phase 1, Core Overlay; surfaces: `agent`, `lab`. Depends on `P1-02` (node keys), `P1-06` (control transport), `P1-08` (netmap delivery), `P1-09` (peer admission & narrow WireGuard config), and accepted Phase 0 Foundation exit (`P0-10`). |
| Baseline and authoring date | Zedhub baseline `2026-12-02`; authored `2026-12-02`. |
| Decision status | **Accepted ADRs:** `ADR-001` (Go module), `ADR-002` (L3 WireGuard, `wireguard-go` default / Linux kernel when available), `ADR-003` (single controller authority), `ADR-005` (outbound gRPC/TLS 1.3 port 443, machine-key challenge), `ADR-006` (key separation, `180 days` `initial value` node-key expiry, private keys local), `ADR-009` & `ADR-031` (per-network addressing, exact `AllowedIPs`, no P1 IP reuse), `ADR-010` (single network per node), `ADR-011` & `ADR-032` (pre-auth enrollment, identity-bound retry, P1 transitions), `ADR-013` (default deny, receiving-agent enforcement), `ADR-016` & `ADR-033` (Linux `amd64`/`arm64`/`armv7` agent targets), `ADR-020` (no copied VPN code), `ADR-021` & `ADR-034` (Cloudflare Tunnel trusted edge or direct public controller), `ADR-024` (single controller, no HA for 1.0), `ADR-025` (no CI for now), `ADR-027` & `ADR-047` (explicit `zhlab-` NAT lab profiles), `ADR-029` (P1 ping-only grants, minimal reciprocal view, deny barrier), `ADR-030` (snapshots/deltas, transactional outbox, history epoch), `ADR-038` (Linux keys in owner-only persistent files), `ADR-039` (controller URL only in agent config), `ADR-040` (volatile challenge ledger, agent retries on restart), `ADR-041` (Zedhub rename), `ADR-042` (agent-owned `inet` `nftables` table on tunnel input and forward paths), `ADR-043` (echo-request initiation only with matched replies, no ICMP errors in P1), `ADR-044` (Linux `/run/zedhub/agent.sock` local socket contract), `ADR-045` (24 h offline netmap lease and conservative `not_after - 5 min` key expiry under clock skew), `ADR-046` (initial control protocol numeric budgets). **Additional accepted:** `ADR-055` (fixed filter and detach), `ADR-056` (bounded live echo state), `ADR-057` (fresh-snapshot-only restart), with `ADR-058` record integration delegated to P1-08. **Proposed (unresolved):** `ADR-019` (network lock deferred to P5; controller trusted for membership). **Remaining decisions/integration and evidence:** see section 22. |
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
| **Open blocking gaps** | See section 22. `PG-14` MTU and packet queues remain OPEN; `PG-09` protected install-metadata integration and `SG-01` revocation evidence remain unresolved. ADR-055/056/057 behavior is decided; Linux implementation/evidence remains required. |

## 04 — Actors, ownership and permissions

| Actor / Principal | Scope | Authority and boundaries |
|---|---|---|
| **`zedhubd` daemon** (Linux privileged service identity) | Local Linux endpoint host | Runs as root in P1; its default state directory is `/var/lib/zedhub/agent` (`0700`), root-owned, with root-owned `0600` key files (`ADR-038`, `ADR-073`). Owns the managed WireGuard interface, host overlay IPv4/IPv6 routes, agent-owned `inet` `nftables` table, live echo-reply tracker, and offline lease/clock state. The state path is configurable by flag. It must never alter unrelated host interfaces, routes, or firewall tables. |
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
   - On **every** restart acquire exclusive ownership, close/read back the gate (or isolate the link), clear both live sets, and await a newly authenticated full snapshot. Even a valid unexpired protected record cannot reopen traffic during a controller outage; it supplies the revision floor and diagnostics only. Preserve the ADR-045 backward-clock check as a conservative diagnostic/validation constraint (ADR-057/058).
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
   - **Barrier install/verify failure or nftables unavailable:** Close/verify the gate and detach: owned link down, peers/owned routes removed; `up` returns `filter_unavailable` (ADR-055, section 10).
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
| `zedhubd` restart | `Stopped` (any valid protected record) | Exclusive ownership; gate closure/readback; both live sets cleared | Restart during controller outage | `Idle` / reconnecting (gate `closed`) | ADR-057: no traffic from disk; wait for a new authenticated full snapshot and complete barrier verification against the durable revision floor |
| `zedhubd` restart | `Stopped` (backward clock / expired) | Wall clock `< last_wall - 5 min` OR `now >= not_after - 5 min` OR lease `<= 0` OR corrupt cache | Restart with unsafe clock or expired cache | `LeaseExpiredClosed` (gate `closed`) | Overlay traffic blocked on every restart; reconnects to obtain a new authenticated full snapshot (`ADR-045`, `ADR-057`) |
| `zedhubd` netmap applier | `ActiveOnline` | Valid snapshot/delta; barrier `validate -> close -> clear -> install -> verify -> open` succeeds | Netmap update applied | `ActiveOnline` (updated revision; only an authenticated full snapshot refreshes the lease) | WireGuard peers/routes/`nftables` reflect new view; zero permissive window (ADR-055); deltas do not extend the gate timeout |
| `zedhubd` netmap applier | `ActiveOnline` | Any failed or unknown-outcome filter/install/verification transaction | Apply fails | `BarrierFailedClosed` and detached | ADR-055: gate closed, owned link down, peers/owned routes removed, `up` returns `filter_unavailable`; authenticated full resync required before complete verified reattachment |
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
| Live Echo Request reply-table bounds & timeout | 2,048 entries per family, 4,096 combined; 5-second timeout from first insertion; 1-second garbage collection (all `initial value`); new requests that cannot fit drop | `ADR-056` |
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

- **Outbound authorization amendment (ADR-055):** Consume `PeerView` field `7: bool may_initiate_echo`, default false, when building `grant_out*`. A missing field/older sender never authorizes initiation merely because a peer is visible. P1-08 owns the protobuf addition and `buf breaking` review; section 10 specifies enforcement.

## 10 — Data plane and WireGuard

This section applies ADR-002/029/042/043/051/055/056/057 and [the WireGuard data-plane contract](../../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md). Linux uses `wireguard-go` by default and kernel WireGuard when available. Both require the identical filter, barrier and failure semantics below; parity is not established until both are tested.

Every P1 peer's `AllowedIPs` and owned peer routes are exactly its assigned IPv4 `/32` and IPv6 `/128` addresses (omit a family only if unallocated). Reject wider, overlapping or unassigned prefixes before installation; no network/subnet/default routes in P1 (Hard rule 6, ADR-031). WireGuard authenticates the peer key and binds the inner source address before the receiving filter. Locally originated traffic passes the output gate and request recorder before encryption; decrypted ingress passes the early fragment gate and input filter before host delivery. All overlay forwarding is denied in P1 (ADR-055).

### Fixed table, chains and sets (ADR-055)

The agent owns one `inet zedhub_filter` table per agent/network namespace, with one managed tunnel interface (ADR-010). `IF` below means the already validated, agent-owned tunnel interface name, not a wildcard, prefix, underlay interface, or arbitrary caller-supplied nft expression. All base chains use `type filter`, `policy accept`; rules jump into overlay handling only for the stated interface match. Every overlay path has an explicit terminal drop. Base-chain accept does not override a drop in another administrator-owned table.

| Chain | Hook | Priority | Scope and behavior |
|---|---|---|---|
| `pre_frag` | `prerouting` | `-450` | `iifname IF` only: reject inner fragments before the conventional defragmentation priority `-400`; apply the closed gate here as well. |
| `out_frag` | `output` | `-450` | `oifname IF` only: same early fragment and gate checks for locally generated traffic. |
| `in_filter` | `input` | `-10` | `iifname IF`: gate, source/destination binding, then `echo_in`; all other interfaces continue. |
| `fwd_filter` | `forward` | `-10` | Drop every packet with `iifname IF` OR `oifname IF` in P1. Subnet/exit/transit routing is out of P1. |
| `out_filter` | `output` | `-10` | `oifname IF`: gate, local source/known destination binding, then `echo_out`. |
| `gate` | regular chain | none | Return only when the matched managed ingress or egress interface is present in `gate_open`; otherwise drop. Callers scope the jump to `IF`. |
| `echo_in` | regular chain | none | Explicit inbound Echo Request grant OR exact live-request Echo Reply match; terminal drop. |
| `echo_out` | regular chain | none | Explicit outbound Echo Request permission plus successful live-state recording; Echo Reply only toward a current inbound-granted peer; terminal drop. |

Priority numbers are exact ordering choices (ADR-055), not latency targets. Pre-defragmentation ordering must be demonstrated on supported kernels for decrypted TUN and kernel-WireGuard reinjection; reject an unsupported host instead of assuming input-hook fragment checks suffice. Other tables may further deny traffic; the agent never adjusts their priorities or rules to make ping succeed.

| Named set | Key type / exact semantic key | Bound and source |
|---|---|---|
| `gate_open` | `ifname`, singleton value `IF`; timeout flag | Maximum 1 element (`initial value`); empty means closed. Check ingress or egress interface membership as appropriate. On reopening use a timeout no greater than remaining authenticated snapshot lease or earliest installed node-key expiry minus the accepted skew margin, rounded down to kernel timer precision. Zero/negative lifetime means remain closed. Never extend it from a delta or solely from a timer tick. |
| `self4`, `self6` | `ipv4_addr`, `ipv6_addr` | Maximum 1 each (`initial value`); assigned local address only. |
| `peer4`, `peer6` | `ipv4_addr`, `ipv6_addr` | Maximum 49 each (`initial value`, ADR-046); each address resolves uniquely to one active peer identity/key. |
| `grant_in4`, `grant_in6` | `ipv4_addr . ipv4_addr`, `ipv6_addr . ipv6_addr`; `(peer source, self destination)` | Maximum 49 each (`initial value`); deduplicated explicit inbound grants only. |
| `grant_out4`, `grant_out6` | same address-pair types; `(self source, peer destination)` | Maximum 49 each (`initial value`); explicit outbound permission only, never the reciprocal peer list. |
| `live4`, `live6` | `typeof ip saddr . ip daddr . icmp id . icmp sequence`; v6 uses `ip6` / `icmpv6` | Logical `(initiator address, responder address, identifier, sequence)`; address fields 32/128 bits and each echo field 16 bits. Separate families; timeout/dynamic sets; maximum 2,048 per family, 4,096 per agent, 5-second timeout from first insertion and 1-second garbage-collection interval (all `initial value`, ADR-056). Use nft `typeof` declarations to retain the actual echo-field datatype. |

Network ID, local node ID, active `policy_revision`, and the address-to-peer-ID/key mapping belong to the table's single verified installation context. They are **not read from unauthenticated packet bytes**. Clear both live sets whenever network, recipient, revision, peer identity/key, address ownership, or installation generation changes; flush them on every barrier for simplicity. This scopes each stored tuple to exactly one network/revision/identity mapping, including an equal-revision endpoint-only update. P1's exact, unique `/32` and `/128` AllowedIPs bind inbound source addresses to authenticated WireGuard peers; nft address sets alone cannot establish that identity (ADR-055/056).

### Explicit outbound permission (ADR-055)

`PeerView` gains `7: bool may_initiate_echo`, default false, as an ADR-055 amendment to the ADR-051 field table. True means the recipient node has an explicit current echo initiation grant to that peer; false still allows minimal reciprocal key/address disclosure and replying to inbound-granted requests. Full snapshots and peer upserts carry its complete value; revocation sends an upsert with false or removes the peer. Include the flag in effective-policy consistency checks and protected persisted state. `grant_out*` is built only from true flags. P1-08 must add the field to `proto/` and review schema/version capability checks with `buf breaking`; no schema is implemented by this specification. An older sender, missing field, or unsupported permission representation yields no outbound permission, never an inferred grant.

### Echo matching, exhaustion and fragments (ADR-055/056)

- Before recording an outbound request, require the open gate, correct local source, the peer destination in `grant_out*`, and exactly v4 type/code `8/0` or v6 `128/0`. Record its tuple using insertion that does not refresh an existing element's expiration; an inbound packet never inserts or extends a live-request entry.
- Acceptance of the outbound packet is a **separate positive membership check after insertion**, with a terminal drop if insertion failed or the key is absent. A full set must never fall through to an unconditional accept. Memory-allocation failure follows the same drop path. Existing live entries remain usable; no eviction of a live entry to admit a new request. Distinct families have separate fixed quotas; unused v4 quota is not silently borrowed by v6. No per-peer fairness guarantee is claimed.
- An inbound reply must be v4 `0/0` or v6 `129/0`, come from the uniquely bound peer address, target the local assigned address, and match `(reply destination, reply source, id, sequence)` in the current live set. Expiration is enforced by lookup even if garbage collection has not reclaimed storage. Duplicate matching replies are allowed only within that original live interval; replies do not refresh it. This does not claim one-time reply consumption, which ADR-043 does not require.
- Outbound Echo Replies may pass only from self to a current `grant_in*` source. Authorization at the remote initiating node still requires its own live tuple. Echo Reply permission does not create an outbound Echo Request grant.
- No `ct state established,related accept`, no ICMP errors (including quoted authorized packets), no TCP/UDP/non-echo protocols, no NS/NA/multicast exceptions, and no payload-based exception. Packet diagnostics expose bounded reason counters without packet contents.

At scoped `pre_frag`/`out_frag` priority `-450`, drop IPv4 whenever `(frag_off & 0x3fff) != 0`: MF or nonzero offset, including first fragments, tiny fragments, overlapping fragments and trailing fragments. DF alone is not a fragment. For P1 IPv6, require the base-header Next Header to be ICMPv6 (`58`); reject **all** extension-header chains, which includes Fragment Header (`44`), atomic fragments, and fragmentation hidden behind another extension header. Repeat basic family/type/code and complete echo-header availability checks at receiving/output filters. Drop malformed/truncated headers; never parse transport offsets before fragment/extension validation. Reject forwarded overlay packets even if previously defragmented. Do not modify host defragmentation/conntrack sysctls or flush shared conntrack state (ADR-055/056).

### Five-step deny barrier (ADR-055/057)

Before entering the barrier, validate the complete candidate view and identity mapping within ADR-046 bounds, including recipient/network, key validity, exact non-overlapping AllowedIPs, history/sequence and policy-revision checks (ADR-051). Reject malformed views before generating nft input. A policy integrity conflict closes the gate and requests resync; a mere stale/gapped delta does not speculatively alter installed policy. After this validation, serialize these five steps:

1. In a first acknowledged transaction, flush only `gate_open` in the owned table. Verify it is empty. Keep peers/routes unchanged until this succeeds. The early and input/output gates now deny both directions; P1 forward is always denied. Before modifying grants, peers or routes, durably raise the revision floor and mark the validated candidate pending as described below.
2. In **one** subsequent `nft -f` batch, flush/repopulate `self*`, `peer*`, `grant_in*`, and `grant_out*` from the complete replacement view (including empty grant lists), and flush `live4`/`live6`. Leave `gate_open` empty throughout. An error aborts this entire nft transaction; do not retry individual permissive lines. Never delete/recreate the table to replace a grant set on an active interface.
3. Install WireGuard exact peer configuration and owned host routes while the gate remains closed. There is no cross-subsystem kernel transaction spanning nftables, WireGuard, and routes: **barrier isolation plus verification**, not a claim of all-subsystem atomic commit, provides safety.
4. Read back and compare table structure/static sets, narrow AllowedIPs, peer identities, and routes with the candidate. Persist the nondecreasing revision floor and committed installation metadata and clear pending before opening (ADR-057).
5. Only after verification and durable commit, add the timed singleton `IF` to `gate_open` in a final acknowledged transaction. Serializing installs prevents an older completion from opening a newer candidate's gate.

Generate rules from typed, validated data; no shell interpolation or untrusted nft syntax. All transaction acknowledgements must be observed. Initial creation installs the full closed ruleset before link-up, peer installation, or overlay routes. Any installation/verification failure keeps the gate closed and detaches as below. Rollback requires a new higher revision, never an older view (ADR-029/051/055).

### Detach on filter failure (ADR-055)

Missing `nft`, unsupported kernel expressions/hooks, permission denial, or a failed or unknown-outcome transaction requires detachment: bring the **owned** interface down via netlink, clear its peers, remove its owned routes, and return `filter_unavailable` from `up`. This applies to initial creation and to grant replacement, peer/route install, readback verification, and final gate opening; an acknowledged closed gate does not permit retaining an attachment after failure. For an existing attachment first attempt to close/verify the gate; if that fails or its outcome is unknown, isolate the owned link immediately. Never reopen the previous wider view. Control/status may remain available for diagnosis and authenticated resync. This ADR-055 behavior supersedes the U51 pack's narrower `filter_apply_failed`/keep-attached behavior.

Successful `nft -c` syntax checking is not installation evidence; only acknowledged transactions and readback qualify. Detect failed/missing dynamic-set support in an isolated pre-link-up capability probe inside the agent's own table. If an nft subprocess times out, cancel and reap it, treat the outcome as unknown, and isolate the owned link before considering another transaction. Use a transaction deadline of 5 seconds (`initial value`) and measure it in P1-13; never overlap old and new writers. Do not use `iptables`, another backend's permissive mode, global route changes, or edits to someone else's firewall as recovery.

If even privileged netlink isolation fails, report `filter_isolation_failed` and stop attachment/reopening attempts. Do **not** claim containment was observed: this means loss of the required host control capability and needs host-administrator intervention. Arbitrary root deletion of the table or loss of all administrative capabilities is outside an unprivileged-peer threat guarantee. Preserve the closed table during partial teardown; delete it only after the owned interface and routes are proven absent (ADR-055).

### Restart, durable ordering and teardown (ADR-057)

On every daemon restart acquire exclusive agent ownership, close/read back the gate or isolate the owned link as above, clear both live sets, and reconstruct device/filter/routes only from a **newly authenticated full snapshot**. When the controller is unavailable stay closed. Never reopen from disk in P1, including after an orderly restart or with a valid HMAC-protected record. Uninterrupted daemon operation through controller restarts still uses the ADR-045 lease. An interrupted barrier is abandoned rather than resumed at its last step. The persisted record supplies the revision floor and diagnostics; it is not restart authorization (ADR-057/058).

Use the approved P1-08/P1-02 protected-state record, not a parallel cache format. The U51 logical installation metadata comprises `format_version`, `network_id`, `recipient_node_id`, `revision_floor` (`uint64`), optional `pending_policy_revision` (`uint64`), `pending` (bool), and committed installation identity (`history_epoch`, `seq`, effective-policy digest). Integration/encoding of that metadata and the effective-policy digest remains explicitly open under PG-09 where the P1-08 record does not yet define it; no hash encoding is selected here. The ADR-058 protected record and atomic writes belong to P1-08. This dependency must be resolved before the affected installer ships.

- With the gate closed, durably raise `revision_floor` to the greatest fully validated candidate revision seen and store `pending=true` with its revision **before modifying grants, peers or routes**. Atomic replacement must synchronize data and the parent directory under the approved protected-state contract. Persistence failure keeps the gate closed.
- After complete apply and verification, durably store committed installation identity, retain the nondecreasing floor, and clear pending **before** the final gate-open transaction. A crash after durable commit but before gate-open still requires a fresh authenticated snapshot and complete closed reinstall on restart.
- Do not trust an open singleton, existing route, rule comment, or interface existence as proof of policy correctness. Confirm table/interface ownership using protected enrollment/state association plus expected schema; a name collision with unknown ownership is an error, never permission to delete it. Interface aliases/table comments assist diagnostics but are not authentication.
- Any pending/committed revision below `revision_floor`, regression across histories, equal-revision policy conflict, corrupt protected install metadata, or mismatched network/recipient keeps attachment closed. A fresh controller snapshot at the same candidate revision with identical effective policy may complete a previously interrupted install; rollback requires a higher revision. Missing metadata on an already enrolled identity is a recovery error requiring authenticated reconciliation, never silent floor zeroing.
- Normal down/uninstall: close gate, clear live sets, remove owned peers/routes, delete owned link, then delete owned table. Preserve a closed table if link deletion fails. Crash during any step leaves either a closed filter or a down/absent interface; restart runs the ownership and fresh-snapshot checks. Never flush the host ruleset.

For a crash during a **closed** barrier, closure persists in the kernel until explicit verified reopening. A crash during steady open operation is different: the existing filter persists, its timed singleton cannot outlive the authenticated lease/key cutoff, and the service manager should promptly invoke owned-link isolation on abnormal exit. No instantaneous kill-detection guarantee is claimed. Restart always closes before inspection/reconfiguration. A live controller connection failure alone must not trigger crash cleanup or revoke still-valid offline operation (ADR-057).

MTU and packet-queue sizing remain **OPEN under PG-14**. SG-13/SG-16 behavior is decided by ADR-055/056/057; supported-kernel, fault-injection, capacity and crash evidence remains unrun. SG-01 revocation-convergence evidence remains open.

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
  - **Failed startup / crash recovery (ADR-055/057):** Acquire exclusive ownership; validate ownership before touching leftovers; close/read back the gate or isolate the owned link, clear live sets, abandon any interrupted barrier, and await a newly authenticated full snapshot. A valid persisted record never reopens P1 traffic; controller outage keeps the gate closed. Run the entire section 10 barrier before reattachment; unknown ownership collisions are errors.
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
   - **Restart across controller outage and clock skew (ADR-057):** Every restart stays closed until a new authenticated full snapshot passes the complete barrier, including after orderly stop and with an unexpired ADR-058 record. The record supplies only the revision floor and diagnostics. A wall clock earlier than the last persisted observation by more than 5 minutes (`initial value`) remains a fail-closed validation condition until authenticated state/time arrives (ADR-045); it never enables disk reopening.
   - **Remaining work (`SG-01`, `SG-10`, `PG-09`):** ADR-057/058 decide restart prohibition and protected persisted state; P1-08 owns record implementation. Revocation-convergence evidence (`SG-01`), protected installation-metadata integration where not encoded (`PG-09`), and machine/disco-key recovery/rotation (`SG-10`) remain OPEN.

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
- **Protected persisted netmap/installation state (ADR-057/058):** P1-08 defines the exact versioned record, HMAC-SHA-256 under a separate random 32-byte node-local key, root-owned `0700`/`0600` protection and atomic temporary-file/data-sync/rename/directory-sync write. Reject corrupt, foreign or future-version records and await fresh authenticated state. P1 uses this record for the revision floor and diagnostics only, never to reopen traffic. Section 10 preserves the `PG-09` dependency for any install metadata/digest encoding not covered by P1-08. `SG-01` revocation-convergence evidence remains OPEN.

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
| Controller loss or partition | With the daemon continuously running, retain the last authenticated full snapshot within the ADR-045/051 24 h lease and earliest key `not_after - 5 min` cutoff (both `initial value`), reconnecting with ADR-046 backoff. Lease/key expiry closes the timed gate. ADR-057: daemon restart during outage stays closed until a fresh authenticated full snapshot; the ADR-058 record supplies only the revision floor and diagnostics. SG-01 revocation-convergence evidence remains OPEN. |
| **Relay / direct-path loss** | No relay exists in `P1-10` (`P2` deliverable). If the direct UDP path to a reachable peer fails, encrypted packets drop cleanly (fail closed, `FR-22`, `AB-10`); never fall back to plaintext or unauthenticated forwarding. |
| Host / daemon interruption | ADR-057: every restart acquires exclusive ownership, closes/readbacks the gate (or isolates the link), clears both live sets, and waits for a new authenticated full snapshot; no disk reopening in P1. Abandon interrupted barriers and run the full five-step reinstall against the persisted revision floor. On normal down, close gate, clear live sets, remove owned peers/routes, delete owned link, then delete owned table; preserve the closed table if link deletion fails. ADR-055 filter failures detach with `filter_unavailable`; see section 10 for isolation failure limits. |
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

### ADR-055/056/057 abuse cases — required, not run

The following are planned additions to the P1 abuse suite; this specification does not claim executable tests exist or pass:

1. **`TestAB11_EchoInitiationRequiresMayInitiateEcho`** — With a reciprocally visible peer and `may_initiate_echo=false` (including a missing/default-false field from an older sender), locally send IPv4 and IPv6 Echo Requests; assert the output filter drops them, creates no live entry and never infers permission from visibility. With true permission, the request and only its matched reply may pass. An inbound Echo Request still requires its explicit `grant_in*` entry (ADR-055).
2. **`TestAB03_AB11_EchoReplyNeedsExactLiveTuple`** — Inject unsolicited replies and replies with wrong peer/IP, identifier, sequence, family, network or revision; assert drop. Verify no inbound reply inserts or refreshes state, outbound replies require a current inbound-granted peer, and replies never grant reverse initiation (ADR-043/056).
3. **`TestAB11_LiveSetCapacityFailsClosed`** — Fill each family with exactly 2,048 distinct authorized requests; assert membership and a combined ceiling of 4,096. One-over-bound and injected memory-allocation failure drop the new request; no unconditional accept, eviction or cross-family quota borrowing occurs. Existing matching entries remain usable. Assert no userspace packet queue or conntrack authorization (ADR-056).
4. **`TestAB11_LiveSetExpiryDoesNotRefresh`** — Test replies just before, at and after the 5-second insertion timeout, including expiry before the 1-second garbage collection reclaims storage. Duplicate requests/replies never extend the original deadline; matching duplicate replies are allowed only during that interval. Revision, identity/key/address or installation-generation change and every barrier flush both families (ADR-055/056).
5. **`TestAB03_AB11_FragmentsDropBeforeDefragmentation`** — With conntrack/defragmentation loaded, inject IPv4 first/MF, noninitial, tiny, overlapping and trailing fragments and IPv6 Fragment Header, atomic fragments and extension-hidden fragments. At priority -450 verify rejection counters before reassembly for both ingress and local output. DF-only unfragmented IPv4 is not rejected as a fragment. Truncated echo headers, all IPv6 extension chains, forwarded packets, ICMP errors, TCP/UDP and NS/NA/multicast exceptions drop. Unsupported reinjection/hook ordering refuses attachment (ADR-055/056).
6. **`TestAB10_FilterFailureDetachesOwnedInterface`** — Inject missing nft/module/capability, unsupported dynamic sets/hooks, invalid or failed `nft -f`, readback mismatch, failed peer/route apply and final gate-open failure. Assert gate closed, owned link down, peers/owned routes removed, and `up` returns `filter_unavailable`. `nft -c` success alone never authorizes attachment (ADR-055).
7. **`TestAB10_FilterUnknownOutcomeAndIsolationFailure`** — Timeout an nft subprocess at the 5-second `initial value` deadline: cancel/reap before another writer, treat commit as unknown and isolate the owned link. Fail gate closure and verify detachment; then fail privileged netlink isolation and assert `filter_isolation_failed`, no further attachment/reopening attempts and no false claim of containment. Preserve a closed table during partial teardown (ADR-055).
8. **`TestAB10_AB13_RestartDuringOutageStaysClosed`** — Restart orderly and by crash while the controller is down, including a valid HMAC record, unexpired lease, same host boot and an interrupted closed barrier. Assert exclusive ownership, closure/readback (or link isolation), empty live sets and zero overlay traffic. Reconnect with a new authenticated full snapshot, validate against the durable floor, then execute the complete barrier before reopening. A running daemon's controller-only outage still preserves its ADR-045 lease; a delta never extends the gate timer (ADR-057).
9. **`TestAB10_AB11_BarrierCrashOrderingAndRevisionFloor`** — Kill/restart before and after closure, pending write, live flush, nft commit, every peer/route update, readback, durable commit and gate-open. Inject failures before/after file sync, rename and directory sync. Assert no traffic during a closed barrier, no old/wider permission or stale replies after reopening, monotonic floor across epochs, and higher-revision-only rollback. Missing/corrupt/foreign metadata and equal-revision policy conflicts stay closed; a fresh same-revision identical-policy snapshot may reconcile a pending install (ADR-055/057).
10. **`TestAB10_AB11_FilterOwnershipAndHostIsolation`** — Unknown table/interface name collisions do not authorize deletion. Compare unrelated namespace-local tables and traffic before/after failure and teardown; root-namespace nftables, routes and sysctls stay unchanged. Cleanup deletes the owned table only after the owned link/routes are proven absent (ADR-055/057).
11. **`TestAB12_EchoPermissionDoesNotWidenDisclosure`** — With only A -> B granted, A sees B with true initiation permission; B sees A with false permission and the inbound grant; unrelated C sees neither. Snapshot/upsert revocation clears the flag or removes the peer. Include the flag in equal-revision policy-conflict checks and protected state; no identity/key/endpoint leakage via status or resync (ADR-055).

Run these cases for IPv4 and IPv6 on both wireguard-go and Linux kernel WireGuard before claiming parity. P1-13 must measure live-set occupancy, slab memory, request/reply loss (including legitimate delayed replies), CPU, barrier-flush duration and transaction deadline behavior, recording source revision, Go 1.27.4, kernel/nft versions, hardware and backend. Limits remain `initial value`, not measured capacity guarantees.

All lab namespaces, links and tables must start with `zhlab-`, including the namespace-local `zhlab-<run>-filter` override of production `zedhub_filter`. Firewall, route and sysctl mutations run only under `ip netns exec zhlab-...`; never mutate root-namespace firewall/routes/sysctls. Create/clean up only explicitly owned `zhlab-` namespace/link objects, with failure traps; never flush a host ruleset. Use synthetic keys/traffic and secret-free evidence. P2 relayed equivalents wait for P2. SG-01 still requires measured revocation convergence for a disconnected agent; these planned cases do not close it.

## 21 — Test plan, acceptance and evidence

**Additional evidence (ADR-055/056/057):** Unit/property tests cover exact bounds, non-refreshing timeout semantics and revision-floor crash ordering; Linux component/lab tests execute every case in section 20 on both backends. P1-13 records occupancy, slab memory, CPU, delayed-reply loss and barrier duration. All are planned, not run; the full local suite and `make test-lab` remain completion gates.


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
| **Open decisions** | **Decided behavior and remaining work:**<br>- **`PG-14`:** ADR-055 settles layout, outbound permission and detachment; MTU and packet-queue sizing remain OPEN. Pre-defragmentation ordering on supported kernels and AB-10/11/12 evidence remain unrun.<br>- **`SG-13`:** ADR-055/056 settle fragment rejection and the 2,048-per-family, 5-second live-set contract; capacity, expiry and both-backend packet evidence remain unrun. P3 non-echo/IPv6-control policy remains open.<br>- **`SG-16`:** ADR-057 settles fresh-snapshot-only restart and interrupted-barrier recovery; protected installation-metadata/effective-policy-digest integration remains open under PG-09 where not covered by P1-08, and crash evidence remains unrun.<br>- **`SG-01`:** ADR-057/058 settle no disk reopening in P1 and HMAC-protected persisted state; revocation-convergence evidence stays OPEN.<br>- **`PG-09`:** ADR-051 wire contract plus ADR-055 field `7: bool may_initiate_echo` must be implemented in P1-08 and reviewed with `buf breaking`; ADR-058 record integration belongs to P1-08/P1-02.<br>- **`PG-08`, `SG-02`, `SG-03`, `SG-17`:** ADR-054 transcript and ADR-060 admission budgets are accepted; hello fields, support windows, P3 rotation messages, Cloudflare connection-scoped session identity, origin E2E evidence and remaining P2 budgets stay open where applicable. No transport contract is invented here.<br>- **`SG-06`:** ADR-059 fixes socket creation; no-follow `fchmodat`, systemd `RuntimeDirectory` behavior, remaining service/state-directory and cleanup integration, and AB-20 evidence require implementation verification in P1-02/P1-11.<br>- **`PG-04`, `PG-01`:** Remaining grant/collection bounds and exact host-only admin CLI checks/exposure/failure contract stay OPEN where not settled by the accepted decisions.<br>- **`PG-12`, `SG-05`:** ADR-061 settles the P1 physical schema; P1-01 owns its DDL/integration tests, while pepper provisioning/backup/rotation stays OPEN under SG-05.<br>- **`SG-10`:** Machine-key recovery/rotation and disco-key lifecycle stay OPEN.<br>- **`PG-05`, `PG-27`, `PG-28`, `PG-29`, `Q-10`:** Performance targets and remaining metric/alert/log/clock-sync/retention contracts stay visibly OPEN.<br>- **`SG-14`:** P3 full compiler/visibility matrix remains OPEN.<br>- **`ADR-019`:** Proposed, P5; controller membership trust remains the baseline. |
| **Completion record** | After implementation passes local `make check`, `make test`, `make test-abuse`, `make build-all`, and Linux `make test-lab` (no CI per `ADR-025`), record commit hash, Linux host/kernel, `go1.26.9` toolchain, lab topology, and sanitized evidence in `MEMORY/records/`, and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md` in the same commit. |

**Decisions of 2026-12-03:** the agent supports an HTTP CONNECT proxy only from a root-owned configuration file, with no authentication or Basic credentials from a separate root-owned `0600` file, and never falls back to a direct connection (ADR-081). It offers a version range and the P1 controller accepts only 1.0 (ADR-083). The exact proxy file format remains under PG-11.
