# 07 — Machine-Key Challenge Authentication

**Status:** Specified — needs owner decision (blocked on `PG-08`, `SG-03`, and `SG-17` before implementation).

This feature specification defines the Phase 1 target contract for [P1-07 — Machine-key challenge authentication](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-07--machine-key-challenge-authentication). It specifies how `zedhub-controller` issues, bounds, tracks, and atomically consumes fresh challenges in a volatile in-memory attempt ledger (`ADR-040`), how `zedhubd` proves possession of its Ed25519 machine private key over a canonical domain-separated transcript (`ADR-034`), and how challenge verification binds to enrollment (`P1-05`), netmap delivery (`P1-08`), and lifecycle state without relying on TLS channel binding or disclosing credential secrets. This document is specification material only; no runtime challenge ledger, transcript verifier, or control RPC is implemented or tested.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P1-07 — Machine-key challenge authentication](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-07--machine-key-challenge-authentication); Phase 1, Core Overlay. Surfaces: `protocol`, `controller`, `agent`. Depends on `P1-05` (enrollment semantics), `P1-06` (bounded control protocol and TLS 1.3 transport), and accepted Phase 0 Foundation exit (`P0-10`). |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-02. |
| Decision status | **Accepted ADRs:** `ADR-001` (Go module), `ADR-003` (single controller coordination authority), `ADR-005` (gRPC over TLS 1.3, Ed25519 machine-key challenge), `ADR-006` (key separation), `ADR-010` (single-network tenancy), `ADR-011` (pre-auth enrollment), `ADR-021` (Cloudflare Tunnel reference + separate relay VPS), `ADR-024` (single controller, no HA for 1.0), `ADR-025` (no CI for now), `ADR-030` (netmap snapshots/deltas, history epoch), `ADR-032` (P1 enrollment & identity-bound retry), `ADR-034` (Cloudflare accepted as trusted control-plane edge; canonical domain-separated transcript bound to controller attempt/session ID), `ADR-038` (Linux node keys in owner-only files), `ADR-039` (shared controller HTTPS endpoint), `ADR-040` (volatile bounded challenge attempt ledger), `ADR-041` (Zedhub rename). **Proposed (unresolved):** `ADR-019` (network lock deferred to P5; controller remains trusted for membership). **Blocking open gaps:** `PG-08` (exact protobuf RPCs, transcript fields/canonical bytes, unknown-machine representation, session issuance/lifecycle, version negotiation), `SG-03` (CPU/timeout budgets, parser sizes, handshake/reconnect rate limits), `SG-17` (origin authentication between `cloudflared` and controller, trusted source-address metadata behind Cloudflare, tunnel tests). **Related open gaps:** `SG-01` (offline validity/expiry), `SG-10` (machine-key rotation/recovery beyond P1), `PG-18` (P3+ lifecycle/re-auth), `PG-19` (fuzzing evidence bar), `PG-05` (numeric performance targets). |
| Traceability | **FR:** `FR-01`, `FR-02`, `FR-05`, `FR-07`, `FR-08`, `FR-10`, `FR-12`, `FR-22`, `FR-36` (`FR-03`/`FR-04`/`FR-33` remain P3). **NFR:** `NFR-05`, `NFR-08`, `NFR-10`, `NFR-12`, `NFR-13`, `NFR-16`, `NFR-18`, `NFR-20`, `NFR-21`, `NFR-27`, `NFR-30`. **Constraints:** `C-01`, `C-04`..`C-09`, `C-15`, `C-16`, `C-25`, `C-27`, `C-28`, `C-30`..`C-34`, `C-37`, `C-40`. **Risks:** `R-01`, `R-03`, `R-05`, `R-11`, `R-12`, `R-16`, `R-17`. **Acceptance:** `AC-04`, `AC-05`, `AC-07`, `AC-08`, `AC-18` (`AC-16` P3; `AC-28` P5). **Security controls:** `SC-02`, `SC-03`, `SC-04`, `SC-08`, `SC-11`, `SC-12`, `SC-17`, `SC-18`, `SC-20`. **Abuse cases:** `AB-02`, `AB-05`, `AB-21` (primary `P1-07` gates); `AB-01`, `AB-04`, `AB-10` (regression), `AB-13` (lifecycle boundary), `AB-15` (tenant boundary), `AB-20` (key custody boundary), `AB-24` (trust limit). |
| Review roles | Controller/protocol implementation review, agent implementation review, security review (cryptographic transcript binding, concurrency/atomicity, replay/DoS bounds, redaction), and operator/lab review. No named assignees. |

Authoritative references: [Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [Key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md), [Controller](../../docs/ARCHITECTURE/02-CONTROLLER.md), [Agent](../../docs/ARCHITECTURE/03-AGENT.md), [Enrollment and node lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [Attack surface and scenarios](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [P1-05 enrollment specification](P1-05-enrollment.md), [P1-08 netmap delivery specification](P1-08-netmap-delivery.md), [Decisions](../DECISIONS.md), and [Backlog](../../TASKS/BACKLOG.md).

## 02 — Problem and intended outcome

Before an enrolled `zedhubd` agent can receive its authorized netmap (`P1-08`) or a joining agent can complete pre-auth enrollment (`P1-05`), `zedhub-controller` must verify that the caller possesses the Ed25519 machine private key corresponding to its claimed or registered machine identity. Transport TLS 1.3 authenticates the controller to the agent, not the agent to the controller (`00-CONTROL-PROTOCOL.md`). Furthermore, in the reference deployment (`ADR-021`, `ADR-034`), Cloudflare Tunnel terminates client TLS at the edge and establishes a separate connection from `cloudflared` to the controller origin, so TLS channel binding (such as TLS exporters) cannot bind a machine signature to the physical client TLS connection.

At the 2026-12-02 baseline, `proto/zedhub/control/v1/control.proto` contains only a placeholder `ControlEnvelope` (`protocol_major`, `protocol_minor`), and `internal/controller`, `internal/agent`, `cmd/zedhub-controller`, and `cmd/zedhubd` contain only P0 skeletons with no challenge issuance, attempt ledger, transcript signer/verifier, or control session logic.

When `PG-08`, `SG-03`, and `SG-17` close and `P1-07` is implemented, the observable outcomes will be:

1. `zedhub-controller` issues fresh, high-entropy challenges backed by a volatile, bounded in-memory attempt ledger (`ADR-040`) and rejects issuance at capacity without evicting live records or writing to SQLite.
2. `zedhubd` signs a canonical, domain-separated application transcript (`ADR-034`, `ADR-040`) with its locally retained Ed25519 machine private key (`P1-02`, `ADR-038`), never transmitting the private key and never substituting a Curve25519 WireGuard node key (`ADR-005`).
3. The first well-formed proof submission atomically claims and consumes the challenge attempt—even if signature verification fails—and every concurrent, replayed, expired, cross-context, or cross-restart proof fails closed (`AB-02`).
4. Valid proof authenticates the intended machine and network only and checks current membership lifecycle state (`active` vs `pending`/`expired`/`disabled`/`removed`) before granting an authenticated session or netmap subscription (`P1-08`); enrollment proof hands off atomically to `P1-05` pre-auth redemption and ADR-032 retry checks.
5. Challenge abuse attempts, invalid proofs, capacity exhaustion, and parser rejections emit secret-free diagnostics (`DET-01`, `DET-02`, `AB-21`).

This feature belongs in Phase 1 because `P1-05` (pre-auth enrollment), `P1-08` (netmap delivery), and `P1-10` (Linux agent lifecycle) require authenticated device identity before any netmap or peer state is disclosed.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included in P1-07** | Volatile bounded in-memory challenge attempt ledger on the single controller (`ADR-040`); CSPRNG `32-byte` nonce and independent `128-bit` attempt identifier (`initial value`); monotonic `< 60 s` controller acceptance window (`initial value`); `4` per machine / `32` per trustworthy source / `4096` global caps (`initial value`) with reject-at-capacity and no live eviction; atomic claim-and-consume on first well-formed submission; Ed25519 signature verification over the `ADR-034`/`ADR-040` context-bound transcript; controller `boot_epoch` invalidation on restart; rejection of WireGuard node keys as machine auth; membership lifecycle gate before issuing netmap authority; handoff contract to `P1-05` enrollment/retry and `P1-08` authenticated netmap streaming; automated `AB-02`, `AB-05` (challenge capacity), and `AB-21` tests plus `AB-04` fuzzing/bounds for challenge messages. |
| **Excluded (later phases or out of scope)** | Database-backed or HA-replicated challenge/session stores (`ADR-024`, `ADR-040`: single controller with volatile ledger); inner encrypted Noise/TLS channel inside Cloudflare Tunnel (`ADR-034`: explicitly rejected); TLS channel-binding / exporter proofs (`ADR-034`); P3 interactive browser login, `pending` node approval, node-key rotation, and expired-node re-authentication (`PG-18`, `FR-03`, `FR-04`, `FR-33`); P2 disco-key probe authentication (`PG-10`, `SG-11`) and relay-token signing/verification (`PG-11`, `SG-04`); P5 optional network lock signatures (`ADR-019` Proposed, `SG-08`); multi-network node membership (`Q-06` deferred); L2 bridging, mobile apps, third-party VPN protocols, SaaS dependencies, and Kubernetes operators (`01-PRODUCT-SCOPE.md`). |
| **Prerequisites** | `P0-10` (Phase 0 Foundation exit accepted); `P1-02` (agent-local Ed25519 machine key generation and Linux owner-only storage per `ADR-038`); `P1-05` (enrollment & membership model alignment); `P1-06` (TLS 1.3 gRPC transport, server verification, bounded parsers, and `zedhub.control.v1` contract tooling). |
| **Blocking open gaps** | **`PG-08`** (exact protobuf service/RPCs, canonical transcript fields and byte encoding, domain-separation string, unknown-machine enrollment representation, authenticated session lifecycle/revocation/handoff, version negotiation); **`SG-03`** (CPU and timeout budgets for issuance/Ed25519 verification, message size limits, handshake/reconnect rate limits, backoff/jitter); **`SG-17`** (cloudflared-to-controller origin authentication, trusted source-address metadata behind Cloudflare for the per-source `32` cap, tunnel integration tests). |

## 04 — Actors, ownership and permissions

| Actor / Principal | Scope & trust level | Permitted P1-07 actions | Prohibited actions & boundary |
|---|---|---|---|
| **Unauthenticated caller / joining `zedhubd`** | Untrusted external network caller (prior to Ed25519 verification) | Request a challenge for an intended operation (`enroll` or `authenticate`); submit one signed challenge response within the acceptance window. | Cannot bypass TLS 1.3 (`P1-06`), cannot skip challenge verification, cannot replay or reuse an attempt ID, cannot select an arbitrary network outside its enrolled membership or pre-auth key scope (`ADR-010`, `ADR-032`). |
| **Enrolled `active` `zedhubd`** | Authenticated device identity scoped to one `(network_id, node_id)` | Sign fresh challenges with its local Ed25519 machine private key (`ADR-038`); establish an authenticated control session (`PG-08`) to subscribe to its own netmap (`P1-08`). | Cannot authenticate using its Curve25519 WireGuard node key (`ADR-005`); cannot authenticate on behalf of another `machine_pubkey`, `node_id`, `network_id`, or `controller_id`; cannot export its private key (`C-08`). |
| **Non-active `zedhubd` (`disabled`, `expired`, `removed`, `pending`)** | Known or formerly known `machine_pubkey` with non-active lifecycle state | May submit a well-formed challenge response (which consumes the attempt), only to be denied membership/session authority according to lifecycle rules. | Valid Ed25519 proof **never** reactivates `disabled`, `expired`, `removed`, or `pending` nodes (`00-CONTROL-PROTOCOL.md`, `ADR-032`); no netmap stream is created. |
| **`zedhub-controller`** | Single coordination and membership authority (`ADR-003`, `ADR-024`) | Generates `boot_epoch`, CSPRNG nonces, and attempt IDs; owns the volatile attempt ledger; enforces capacity caps; verifies signatures; evaluates membership state; issues control session authority (`PG-08`). | Never holds, receives, logs, or recovers node private keys (`C-08`, `C-30`); never admits unauthenticated streams (`FR-22`); trusted for membership until Proposed `ADR-019` (`AB-24`). |
| **Cloudflare Tunnel edge** (`ADR-021`, `ADR-034`) | Trusted control-plane edge in tunnel deployments | Terminates client TLS on TCP 443 and forwards gRPC over an authenticated, encrypted origin hop (`SG-17`) to `zedhub-controller` (TCP 8443 `initial value`, `ADR-039`). | Can observe/alter control messages in transit (`ADR-034`), so challenge proofs do not protect against an actively malicious edge; never receives node private keys or user traffic plaintext. Direct public-IP controller deployments do not traverse Cloudflare. |
| **Host administrator (`P1-03` / future P3+ RBAC)** | Controller operator (`ADR-035`) | Disables, enables, or removes nodes (`P1-03`/`P1-05`), changing whether subsequent or active machine-key sessions are permitted. | Cannot extract node private keys or forge valid Ed25519 machine signatures (without controlling the endpoint host or modifying controller state per `AB-24`). |

## 05 — User flows and state transitions

### Volatile challenge attempt lifecycle (`ADR-040`)

Each challenge attempt in `zedhub-controller`'s volatile memory follows a strict one-way state machine:

| Prior attempt state | Initiating actor / event | Guard / authorization | Resulting attempt state | Observable output |
|---|---|---|---|---|
| `Absent` | Caller requests challenge (for `enroll` or `authenticate`) | Global count `< 4096`, per-machine count `< 4` (if machine identity known/present), per-trustworthy-source count `< 32` (`SG-17`), rate/CPU budget (`SG-03`) satisfied | `Pending` (deadline = `now_mono + lifetime`, `< 60 s` `initial value`) | Fresh `attempt_id` (128-bit), `nonce` (32-byte), `boot_epoch`, `controller_id`, expiry hint; no DB write. |
| `Absent` | Caller requests challenge when any cap (`4` / `32` / `4096`) is reached | Capacity check fails | `Absent` (no live record evicted) | Explicit capacity/throttling rejection (`ResourceExhausted`); `DET-02` counter incremented. |
| `Pending` | First well-formed proof submission arrives before `deadline_mono` | Lookup by `attempt_id` succeeds in `Pending` AND `now_mono < deadline_mono` | Atomically transitions `Pending -> Verifying` (immediately unavailable to any other caller) | Proceeding to signature & context verification; concurrent submissions see non-pending state. |
| `Verifying` | Ed25519 signature valid AND transcript matches bound context AND membership/enrollment valid | Signature check + context match + (`P1-05` redemption or `active` node check) all succeed | `Consumed` (retained in ledger until `deadline_mono`, then deleted) | Authenticated session/enrollment result issued (`PG-08`); zero secrets logged. |
| `Verifying` | Invalid signature, wrong transcript context, mismatched key, or non-active/unauthorized membership | Attempt was already claimed on first well-formed submission (`ADR-040`) | `Consumed` (retained until `deadline_mono`, **never** reverted to `Pending`) | Explicit `Unauthenticated` / `PermissionDenied` failure; `DET-01` signal; no session or stream created. |
| `Pending` | `now_mono >= deadline_mono` (expired before valid claim) | Controller monotonic clock reaches deadline | `Expired` -> deleted from ledger (counted until swept/deleted) | Any later submission fails as expired/unknown; never accepted. |
| `Consumed` or `Absent` | Replay, concurrent second submission, wrong `attempt_id`, or post-restart submission | Attempt is not `Pending` (or `boot_epoch` changed on restart) | Unchanged (no state transition; never returns to `Pending`) | Explicit failure (`Unauthenticated` / `FailedPrecondition`); `DET-01` replay signal; zero authority granted. |
| Any (`Pending`, `Verifying`, `Consumed`) | Controller process restarts | Process memory cleared; new `boot_epoch` generated | Cleared (`Absent`) | All pre-restart attempts invalidated; connected/reconnecting agents receive failure and retry with a fresh challenge. |

### Protocol interaction flows

1. **Normal existing-node authentication (`active` node -> `P1-08` netmap):**
   - `zedhubd` dials `zedhub-controller` over TLS 1.3 (port 443) and validates the server certificate and configured controller identity (`P1-06`).
   - `zedhubd` requests a challenge, identifying its `machine_pubkey` and intended operation (`authenticate`) (exact RPC/fields `PG-08`).
   - Controller checks ledger caps (`< 4` for `machine_pubkey`, `< 32` for trustworthy source IP per `SG-17`, `< 4096` global; `initial value`) and `SG-03` CPU/rate budgets, creates a `Pending` attempt bound to `(boot_epoch, attempt_id, nonce, machine_pubkey, operation, network_id)`, and returns the challenge.
   - `zedhubd` constructs the canonical domain-separated transcript (`PG-08`), verifies controller identity and operation match what it initiated, and signs the transcript using its local Ed25519 machine private key (`P1-02`, `ADR-038`).
   - `zedhubd` submits the proof. Controller parses within `SG-03` bounds, atomically claims the `Pending` attempt (`Pending -> Verifying -> Consumed`), verifies the Ed25519 signature and all bound transcript fields, checks `now_mono < deadline_mono`, and queries SQLite (`P1-01`) to verify the machine belongs to an `active` node (not `disabled`, `expired`, `removed`, or `pending`).
   - Controller issues the authenticated control session binding (`PG-08`) allowing `zedhubd` to open `SubscribeNetmap` (`P1-08`).

2. **Normal enrollment authentication (`Absent` -> `P1-05` active):**
   - Before an unknown machine is stored in SQLite, `zedhubd` requests a challenge with intended operation `enroll` (exact unknown-machine representation in `PG-08`, including how the `4`-per-machine cap applies to presented `machine_pubkey` vs pre-auth identity).
   - `zedhubd` signs the canonical transcript binding the enrollment operation and context (`PG-08`) with its local Ed25519 machine private key and submits the proof alongside the pre-auth key, `node_pubkey`, and `client_op_id` (`P1-05`).
   - Controller atomically consumes the challenge attempt, verifies the Ed25519 signature, and hands off to the `P1-05` single-transaction enrollment & `ADR-032` identity-bound retry logic. If challenge verification fails, `P1-05` is never entered (a single-use pre-auth key is not consumed).

3. **Denied and abuse flows (fail closed):**
   - **Replay / concurrent submission:** Two goroutines submit the same `(attempt_id, signature)` concurrently, or an attacker replays a captured proof after reconnect. The atomic ledger transition lets at most one submission claim `Pending`; the second sees `Consumed`/`Absent` and fails closed (`AB-02`).
   - **Failed signature burns attempt:** An attacker submits a well-formed request with a bad signature for a victim's `attempt_id`. Because the first well-formed submission atomically consumes the attempt even when signature verification fails (`ADR-040`), the attempt is marked `Consumed` and cannot be probed again; a legitimate client must request a fresh attempt (subject to per-machine/per-source caps).
   - **Context substitution:** A proof signed for `controller-A`, `boot_epoch-1`, `operation=enroll`, or `network-1` is submitted against `controller-B`, `boot_epoch-2`, `operation=authenticate`, or `network-2`. Transcript verification fails deterministically (`AB-02`).
   - **WireGuard node key substitution:** Agent or attacker signs the challenge with the Curve25519 WireGuard node key (or supplies it as machine identity). Ed25519 verification fails closed (`P1-07` DoD, `ADR-005`).
   - **Disabled / removed / expired node:** Signature succeeds for a registered `machine_pubkey`, but SQLite lookup shows `disabled`, `removed`, or `expired` state. Controller consumes the attempt, issues zero session authority, and closes/denies any netmap stream (`AB-13` boundary).
   - **Malformed / oversized input:** Truncated, oversized, or malformed challenge/proof messages fail parser bounds before ledger lookup/claim or cryptographic work (`AB-04`, `SG-03`).

4. **Interrupted / controller-restart flow:**
   - If the controller restarts after issuing a challenge (or while a session is active), the volatile ledger is empty and the controller starts with a new `boot_epoch`. Any in-flight proof signed under the prior `boot_epoch` fails; `zedhubd` backs off (`SG-03`), requests a fresh challenge under the new `boot_epoch`, re-authenticates, and receives a fresh `NetmapSnapshot` (`P1-08`, `ADR-030`). Established WireGuard tunnels remain operational on the last valid netmap within `SG-01` limits (`FR-09`).

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| [FR-01](../../docs/PLAN/02-REQUIREMENTS.md) | Bind machine-key authentication to the node's single network (`ADR-010`) or enrollment network context (`ADR-032`). | Proof bound to network A cannot authenticate or enroll into network B. | `P1-07` cross-network substitution tests (`AB-02`, `AB-15`). |
| [FR-02](../../docs/PLAN/02-REQUIREMENTS.md) | Require fresh Ed25519 machine-key challenge proof on pre-auth enrollment and `ADR-032` identity-bound retries without consuming the challenge twice or skipping proof on retry. | Enrollment and retry each use a fresh challenge; invalid proof leaves single-use pre-auth keys unconsumed. | `P1-05`/`P1-07` integration tests (`AB-01`, `AB-02`). |
| [FR-05](../../docs/PLAN/02-REQUIREMENTS.md) | Enforce lifecycle checks (`active` vs `pending`/`expired`/`disabled`/`removed`) after signature verification; never reactivate non-active nodes via machine proof alone. | Valid Ed25519 proof for a `disabled`, `expired`, or `removed` node yields denied session and zero netmap stream. | `P1-07` lifecycle-gate matrix tests (`AB-13` boundary). |
| [FR-07](../../docs/PLAN/02-REQUIREMENTS.md) | Authenticate outbound TLS 1.3 gRPC connections on controller port 443 using an Ed25519 signature over a fresh server challenge bound per `ADR-034` and `ADR-040`. | Only verified Ed25519 machine-key holders obtain authenticated control sessions; TLS alone never authorizes a node. | `P1-07` component integration tests (`AC-05`, `AB-02`). |
| [FR-08](../../docs/PLAN/02-REQUIREMENTS.md) | Gate `SubscribeNetmap` (`P1-08`) strictly behind completed `P1-07` authentication; reject unauthenticated stream requests and reconnect with fresh challenges. | Unauthenticated or failed-challenge callers never open a netmap stream; reconnect obtains a new challenge. | `P1-07`/`P1-08` stream-gate & reconnect tests (`AC-05`). |
| [FR-10](../../docs/PLAN/02-REQUIREMENTS.md), [FR-12](../../docs/PLAN/02-REQUIREMENTS.md) | Keep machine, node, and disco private keys on the generating node; transmit and verify Ed25519 public keys and signatures only. | Challenge RPCs, ledger records, and database rows contain no private key material. | `P1-07` schema/wire inspection & `AB-21` canary checks (`AC-04`, `AC-08`). |
| [FR-22](../../docs/PLAN/02-REQUIREMENTS.md) | Fail closed on expired, replayed, malformed, cross-context, capacity-exhausted, or TLS-invalid authentication attempts with zero plaintext or anonymous fallback. | Every failure mode terminates authentication without granting session or stream authority. | `P1-07` negative test suite (`AB-02`, `AB-10`). |
| [FR-36](../../docs/PLAN/02-REQUIREMENTS.md) | Do not write database audit events on volatile challenge issuance/failure alone (per `ADR-040` volatile ledger and `01-NETMAP.md` transient state), while ensuring `P1-05` enrollment commits resulting from verified proof commit their audit event atomically. | Challenge floods cannot bloat SQLite audit storage; committed enrollments record atomic audit events (`DET-01` tracks challenge failures in telemetry). | `P1-07` storage-isolation test & `P1-05` atomic audit test (`AC-18`). |

No existing functional requirement is weakened or relaxed by this specification.

## 07 — Quality targets and measurement

Applicable NFRs: `NFR-05` (nodes per controller), `NFR-08` (private keys local), `NFR-10` (no unauthenticated fallback), `NFR-12` (no secrets in telemetry/fixtures), `NFR-13` (bounded/fuzzed parsers), `NFR-16` (tunnels survive controller outage/restart), `NFR-18` (atomic admin audit), `NFR-20` (bounded reconnect/subscriptions), `NFR-21` (protocol compatibility), `NFR-27` (secret-free observability), and `NFR-30` (self-hosted, no SaaS dependency).

- **Scale context (`Q-02`):** Initial target deployment scale is up to `5` networks, `50` nodes per network, and `20` concurrent relayed sessions (`initial targets`).
- **Performance targets (`PG-05`):** No handshake latency, signature-verification throughput, or concurrent-reconnect capacity SLA is approved or claimed here (`PG-05` OPEN). Per [Performance targets and method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md), future measurements in `P1-13` / `P5` must separate challenge RPC round-trip time (including TLS/Cloudflare edge) from controller ledger/Ed25519 CPU time and SQLite membership lookup time, and record host hardware, Go toolchain, and concurrency.
- **Approved `ADR-040` numeric parameters (ALL labelled `initial value`):**

| Parameter | Approved direction value (`ADR-040`) | Label & status |
|---|---|---|
| Challenge nonce length | `32 bytes` (`256` bits CSPRNG) | `initial value` (accepted in `ADR-040`, reconcile with `SG-03`) |
| Attempt identifier length | `128 bits` (`16 bytes` independent CSPRNG) | `initial value` (accepted in `ADR-040`) |
| Challenge acceptance window | `< 60 seconds` controller monotonic time | `initial value` (accepted in `ADR-040`, reconcile with `SG-03`) |
| Per-machine outstanding cap | `4` attempts (pending + verifying + retained consumed) | `initial value` (accepted in `ADR-040`, reconcile with `SG-03`) |
| Per-source outstanding cap | `32` attempts (only when source metadata is trustworthy per `SG-17`) | `initial value` (accepted in `ADR-040`, blocked on `SG-17` metadata rule) |
| Global outstanding ledger cap | `4096` attempts (reject at capacity; no live eviction) | `initial value` (accepted in `ADR-040`, reconcile with `SG-03`) |
| CPU, RPC timeout, max message bytes, rate limits, backoff | **UNRESOLVED** | **OPEN in `SG-03`** — blocks `P1-07` implementation |

## 08 — Architecture and trust boundaries

```text
+-------------------------------------------------------------------------------+
| Agent host (zedhubd, privileged)                                              |
|  - Holds Ed25519 machine private key in owner-only state file (ADR-038, P1-02)|
|  - Never exports private key; never signs arbitrary unvalidated transcripts   |
|  - Signs canonical domain-separated transcript for (controller_id, boot_epoch,|
|    attempt_id, nonce, machine_pubkey, operation, enrollment/network context)  |
+---------------------------------------+---------------------------------------+
                                        | Outbound gRPC over TLS 1.3 (TCP 443)
                                        | [Reference ADR-021/034: Cloudflare Edge
                                        |  terminates client TLS -> cloudflared ->
                                        |  authenticated/encrypted origin TCP 8443
                                        |  (initial value, ADR-039; auth SG-17)]
                                        v
+-------------------------------------------------------------------------------+
| zedhub-controller (single instance, ADR-024)                                  |
|  - Bounded parser + SG-03 rate/CPU/timeout gate                               |
|  - Volatile Attempt Ledger (in-memory only, ADR-040):                         |
|      * fresh boot_epoch per process start                                     |
|      * caps: 4/machine, 32/trusted-source (SG-17), 4096 global (initial vals) |
|      * atomic claim-and-consume on first well-formed submission               |
|  - Ed25519 verifier (machine_pubkey only; rejects Curve25519 WG node keys)    |
|  - SQLite WAL lookup (P1-01): membership state check or P1-05 atomic enroll   |
|  - Issues control session authority (PG-08) ---> SubscribeNetmap (P1-08)      |
+-------------------------------------------------------------------------------+
```

- **No TLS channel binding (`ADR-034`):** Because Cloudflare Tunnel terminates client TLS at the edge and `cloudflared` initiates a separate origin connection, client-to-edge TLS exporters cannot reach the controller. Transcript binding to `(controller_id, boot_epoch, attempt_id, nonce, ...)` replaces TLS exporter binding.
- **Trusted edge boundary (`ADR-034`):** Anyone controlling the Cloudflare account or edge can observe or alter control messages (including challenge requests, public keys, pre-auth keys, and netmaps). Machine signatures prove key possession to the controller, not protection against an actively malicious trusted edge. Operators who cannot accept this boundary deploy `zedhub-controller` on its own public IP (`ADR-021`, `ADR-034`).
- **Untouched assets:** Neither `zedhub-controller` nor Cloudflare Tunnel ever receives node private keys (`C-08`) or WireGuard user plaintext (`C-25`).
- **Controller trust boundary:** Until Proposed `ADR-019` (network lock, P5) is approved and enabled, the controller remains fully trusted for membership (`AB-24`).

## 09 — Control protocol contract

Per [Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) and `ADR-034` / `ADR-040`:

- **Transport (`P1-06`):** Outbound `zedhubd` gRPC over TLS 1.3 on TCP port `443` (`initial value` on public endpoint; `8443` private origin behind `cloudflared` per `ADR-039`). Agent verifies server certificate and configured controller identity. No plaintext, anonymous, or TLS `< 1.3` fallback (`FR-22`).
- **Current `.proto` state:** Committed `proto/zedhub/control/v1/control.proto` contains only placeholder `ControlEnvelope` (`protocol_major`, `protocol_minor`). All new RPCs and messages belong in `zedhub.control.v1` and must pass `buf lint` and `buf breaking` (`FILE` mode against `main`, `C-34`).
- **Challenge issuance semantics (`ADR-040`):**
  - Controller generates a `32-byte` CSPRNG `nonce` and an independent `128-bit` (`16-byte`) CSPRNG `attempt_id` (`initial values`).
  - Attempt expires at `issued_mono + lifetime`, where `lifetime < 60 s` in controller monotonic time (`initial value`).
  - Controller tracks a fresh process-local `boot_epoch` (e.g., CSPRNG or monotonic boot nonce initialized at startup, exact wire type `PG-08`) so pre-restart attempts can never match post-restart verification.
- **Canonical signed transcript requirements (`ADR-034`, `ADR-040`):**
  - The Ed25519 signature MUST cover a canonical, domain-separated byte sequence binding all of:
    1. **Protocol / domain separation identifier** (distinguishing Zedhub control challenge proofs from any other signature context),
    2. **Controller identity** (configured controller identity/hostname so proofs cannot cross installations),
    3. **Boot epoch** (so proofs cannot cross controller restarts),
    4. **Attempt identifier** (`128-bit` independent ID),
    5. **Challenge nonce** (`32-byte` CSPRNG),
    6. **Machine public key** (exact 32-byte Ed25519 key),
    7. **Intended operation** (e.g., `enroll` vs `authenticate`, preventing cross-operation proof reuse), and
    8. **Enrollment / network context** as applicable (e.g., `network_id` for existing nodes, or enrollment context / `client_op_id` / credential binding for unknown-machine enrollment — exact representation **OPEN in `PG-08`**).
  - Exact byte encoding (e.g., deterministic canonical protobuf vs fixed binary framing), exact domain-separation string, and the unknown-machine enrollment transcript/request representation are **OPEN in `PG-08`**; no ad hoc encoding may be implemented before `PG-08` approval (`00-CONTROL-PROTOCOL.md`).
- **Atomic consumption & verification order (`ADR-040`):**
  1. Enforce `SG-03` message size, parser bounds, and CPU/rate limits before decoding collections or allocating unbounded memory (`AB-04`).
  2. Validate structural well-formedness of the proof submission (exact `16-byte` `attempt_id`, `32-byte` Ed25519 `machine_pubkey`, `64-byte` Ed25519 signature, bounded fields).
  3. Atomically look up `attempt_id` in the volatile ledger: require state `Pending` and `now_mono < deadline_mono`, and transition `Pending -> Verifying` under synchronization. If not `Pending` or already expired, fail closed without cryptographic verification or state mutation (`AB-02`).
  4. Verify bound context fields (`boot_epoch`, `controller_id`, `machine_pubkey`, `operation`, enrollment/network context) and verify the Ed25519 signature over the canonical transcript.
  5. Transition `Verifying -> Consumed` (retained until `deadline_mono`, then deleted). The attempt is **never** restored to `Pending` on signature or membership failure (`ADR-040`).
  6. Recheck `now_mono < deadline_mono` and check current SQLite membership/enrollment state (`P1-05` atomic redemption or `active` node verification). Issue zero session authority on any failure.
- **Session handoff & version negotiation (`PG-08` OPEN):**
  - How a verified challenge issues an authenticated control session credential/identifier, how subsequent RPCs (`SubscribeNetmap` in `P1-08`, future `PublishNodeState`) bind to that session, session lifetime/renewal/revocation on node disable/remove, and `protocol_major`/`protocol_minor` negotiation remain **OPEN in `PG-08`** (see `00-CONTROL-PROTOCOL.md` L157).
- **Parser fuzzing & size limits (`C-28`, `AB-04`):**
  - Every challenge request, challenge response, and proof parser introduced by `P1-07` MUST enforce explicit pre-allocation byte/field bounds (`SG-03`) and include Go fuzz targets (`go test -fuzz`) from introduction.

## 10 — Data plane and WireGuard

`P1-07` executes strictly on the control plane and carries no WireGuard user traffic. Its data-plane invariants are:

- **Key-type separation (`ADR-005`, `ADR-006`):** Curve25519 WireGuard node keys authenticate WireGuard tunnel packets (`P1-09`/`P1-10`); they NEVER satisfy Ed25519 machine-key challenge authentication (`P1-07` DoD).
- **Fail closed (`FR-22`, `SC-02`):** Failed machine-key authentication yields zero netmap subscription (`P1-08`) and therefore installs zero new WireGuard peers, zero `AllowedIPs`, and zero plaintext or unauthenticated tunnel paths (`AB-10`).
- **Controller-outage continuity (`FR-09`, `P1-08`):** While `zedhubd` reconnects and re-runs `P1-07` after a controller restart or transient disconnect, existing WireGuard tunnels continue using the last valid installed netmap only within `SG-01` validity bounds; expired, disabled, or removed membership discovered on reconnect triggers netmap/peer removal behind the `ADR-029` deny barrier (`P1-08`/`P1-09`).

## 11 — Agent and local host integration

- **Machine private key custody (`P1-02`, `ADR-038`, `SG-10`):**
  - `zedhubd` reads or generates its Ed25519 machine keypair in the Linux persistent agent state directory using owner-only directory/file permissions, restrictive creation mode, atomic replacement, and safe symlink checks, failing closed at startup if permissions cannot be verified (`ADR-038`).
  - Only `zedhubd` uses the machine private key to sign controller challenge transcripts; the private key is never exported over gRPC, the local socket (`P1-11`), or `zedhub` CLI output (`C-08`, `AB-20`, `AB-21`).
- **Control-client lifecycle ownership (`00-GO-STANDARDS.md`):**
  - The `zedhubd` control-session state machine runs under the daemon lifecycle `context.Context`. Pending challenge requests and signing operations carry request deadlines (`SG-03`) and abort cleanly on `zedhub down` or daemon shutdown, joining all goroutines before exit.
  - Challenge state is strictly ephemeral in-memory per connection attempt; `zedhubd` never persists controller challenge nonces or signatures to disk and never reuses an old challenge signature across reconnects or retries (`AB-02`).
- **Local socket & CLI surface (`P1-11`, `P1-12`, `AB-20`):**
  - `zedhub status` may surface sanitized control-authentication status (e.g., authenticating / authenticated / auth-denied / reconnecting) over the restricted local socket (`root` + explicit operator group only), never exposing the machine private key, raw challenge signatures, or session credentials (`AB-21`).

## 12 — NAT traversal, roaming and path selection

Not applicable to `P1-07`. Machine-key challenge authentication runs over the outbound TLS 1.3 gRPC control channel to the reachable controller (`C-05`, `ADR-021`) and does not perform STUN, disco candidate exchange, hole punching, or UPnP/NAT-PMP/PCP port mapping (`P2`, `PG-10`, `PG-13`, `SG-11`). Disco curve keys are separate from the Ed25519 machine key (`ADR-006`) and never authenticate control sessions.

## 13 — Relay behavior and resource limits

Not applicable to `P1-07`. `zedhub-relay` (`P2`, `PG-11`, `SG-04`) forwards WireGuard ciphertext only, never terminates control sessions, and never verifies Ed25519 machine-key challenges. Controller-signed relay tokens (`SG-04`) are separate P2 credentials issued only to already authenticated nodes.

## 14 — Keys, enrollment and lifecycle

| Key / credential | Role in P1-07 | Custody & rules | Open items |
|---|---|---|---|
| **Ed25519 Machine key** (`ADR-006`) | Sole device identity proof in `P1-07` | Private key remains on agent host (`ADR-038` on Linux). Controller stores only 32-byte public key on `Nodes`. | Machine-key recovery & rotation beyond P1 (`SG-10`, `PG-18`); Windows/macOS key storage (`P4`, `SG-10`). |
| **Curve25519 Node key** (`ADR-006`) | WireGuard data-plane key only; **rejected** as challenge signer | `180-day` default lifetime (`initial value`). Node-key expiry (`expired` state) blocks active netmap streaming even when the machine key signs validly (`00-DATA-MODEL.md`). | Offline expiry/clock-skew rules (`SG-01`); P3 node-key rotation & re-authentication (`PG-18`, `FR-33`). |
| **Curve25519 Disco key** (`ADR-006`) | Not used in `P1-07` | Generated locally (`P1-02`); P2 NAT traversal only. | Disco lifecycle (`SG-10`, `PG-10`). |
| **Pre-auth key** (`ADR-032`) | Enrollment credential passed in `P1-05` after/alongside `P1-07` proof | Never substitutes for a machine signature (`00-CONTROL-PROTOCOL.md`). | Numeric confirmation (`SG-15`). |
| **Challenge `nonce` & `attempt_id`** (`ADR-040`) | Ephemeral one-time proof context | `32-byte` nonce + `128-bit` `attempt_id` (`initial values`); `< 60 s` monotonic lifetime; consumed on first well-formed submission; cleared on restart. | Transcript bytes (`PG-08`); CPU/timeout budgets (`SG-03`). |
| **Control session credential** (`PG-08`) | Authenticated handle linking `P1-07` proof to `P1-08` stream | Must bind to verified `(network_id, node_id, boot_epoch, attempt_id)` and not grant authority from an unverified opaque ID alone. | **OPEN in `PG-08`** (token/stream representation, lifetime, renewal, revocation). |

**Lifecycle gating rules (`09-ENROLLMENT-AND-NODE-LIFECYCLE.md`, `ADR-032`):**
- `Absent` (enrollment): Valid machine-key proof gates entry into the `P1-05` atomic pre-auth redemption transaction (`Absent -> active` or identity-bound retry).
- `active`: Valid machine-key proof + current `active` DB check authorizes a control session for `SubscribeNetmap` (`P1-08`).
- `disabled`, `expired`, `removed`, `pending`: Even with a valid Ed25519 signature over a fresh challenge, controller denies active session / netmap admission (`AB-13` boundary; P1 rejects reactivation of `expired` and `removed` nodes).

## 15 — Identity, admin authorization and network ACL

- **Control-plane vs administrative boundary:** `P1-07` authenticates a **device** (`zedhubd`) using its Ed25519 machine key; per [Identity and Sessions](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), a machine key never grants human administrator roles (`owner`, `network-admin`, `network-auditor`), REST `/api/v1` authority, or `zedhub-controller admin ...` access.
- **Network scoping:** Every authenticated device session is immutably scoped to its single enrolled `network_id` (`ADR-010`, `Q-06`). A request payload naming another `network_id` or `node_id` grants zero authority (`00-CONTROL-PROTOCOL.md`) and is rejected (`AB-15` tenant isolation).
- **Packet ACL independence (`ADR-029`, `PG-04`):** Passing `P1-07` machine authentication grants **zero** overlay peer reachability; peer visibility and packet admission remain governed solely by `P1-08` and `P1-09` (`ADR-029` ping grants and receiving-agent filtering).

## 16 — Data model, transactions and migration

Per `ADR-040`:
- **Volatile ledger only (no SQLite challenge table):** Pending, verifying, and retained-consumed challenge attempts live strictly in bounded controller process memory (`<= 4096` entries `initial value`), **not** in SQLite. Challenge issuance and failed verification perform zero database writes, preventing unauthenticated challenge floods from exhausting SQLite write serialization or disk space.
- **Process boot epoch:** Generated fresh in memory on every controller process startup; not persisted across restarts so restarts immediately invalidate all pre-restart pending challenges and volatile sessions.
- **Database reads and `P1-05` handoff:**
  - For existing-node authentication (`authenticate`), after atomic ledger consumption and Ed25519 verification, the controller executes a read against the `P1-01` repository (`Nodes` and `Node public-key history`, `00-DATA-MODEL.md`) to look up `machine_pubkey`, `node_id`, `network_id`, `state`, and `node_key_expires_at`.
  - For enrollment (`enroll`), verified `(machine_pubkey, network/enrollment context)` enters the `P1-05` single SQLite WAL transaction (pre-auth check, `client_op_id` retry check, IPAM, node insert, audit event, netmap outbox).
- **Open schema items (`PG-12`):** Exact physical columns/indexes for `machine_pubkey` lookup on `Nodes` remain open in `PG-12` (see `P1-01` and `P1-05` specifications).

## 17 — REST API, CLI and console

Not applicable as an exposed REST endpoint or browser workflow: `P1-07` is strictly an agent-to-controller gRPC control-protocol mechanism (`00-CONTROL-PROTOCOL.md`), not a `/api/v1` administrative route or embedded console screen (`P4`).

- **Indirect CLI effects:**
  - `zedhub-controller admin ...` (`P1-03`) disables/enables/removes nodes in SQLite; `P1-07` observes those committed states on authentication and `P1-08` terminates affected active sessions.
  - `zedhub up` / `zedhub status` (`P1-12`) trigger control connection / display sanitized authentication status over the `P1-11` local socket without touching private keys or raw challenge material (`AB-21`).

## 18 — Addressing, routing and DNS

Not applicable to `P1-07`. Machine-key authentication occurs over the underlay TLS 1.3 connection prior to netmap delivery (`P1-08`) and does not allocate overlay IPs (`P1-04`), install WireGuard routes (`P1-09`/`P4`), or configure local DNS (`P3`, `PG-17`). Note for `ADR-040`'s per-source admission heuristic (`32` attempts `initial value`): source IP addresses are underlay transport metadata only—never node identities—and behind Cloudflare Tunnel their trustworthiness depends on `SG-17`.

## 19 — Failures, recovery and compatibility

| Failure class | Required behavior and open gaps |
|---|---|
| **Controller loss or partition** | Existing tunnels continue using the last valid installed netmap within `SG-01` validity bounds (`FR-09`, `NFR-16`). New challenges and re-authentications fail closed (`AB-10`). `zedhubd` reconnects using bounded jittered backoff (`SG-03`). |
| **Controller process restart** | Volatile attempt ledger and volatile session state are discarded; a fresh `boot_epoch` is generated (`ADR-040`). In-flight proofs from before the restart fail deterministically (`boot_epoch` mismatch / unknown `attempt_id`). Reconnecting agents obtain a new challenge and fresh `NetmapSnapshot` (`P1-08`, `ADR-030`). |
| **Relay / direct-path loss** | Not applicable to control challenge (uses outbound TLS 1.3 directly to controller, `ADR-021`). If TLS 1.3 to controller fails, authentication fails closed without plaintext fallback (`FR-22`, `AB-10`). |
| **Host interruption / agent crash** | Ephemeral challenge state on `zedhubd` is discarded; on restart `zedhubd` reloads its owner-only machine private key (`ADR-038`, `P1-02`), obtains a fresh challenge (never replaying an old signature), and performs `ADR-032` retry if enrollment was interrupted. |
| **Clock skew** | Challenge `< 60 s` acceptance window (`initial value`) is measured exclusively on the **controller's monotonic clock** (`ADR-040`); skewed agent wall clocks cannot extend challenge validity or forge replay. Wall-clock skew effects on node-key expiry remain **OPEN in `SG-01`** and operational time sync in `PG-29`. |
| **Mixed versions** | Schema remains inside `zedhub.control.v1` and passes `buf breaking` (`NFR-21`, `C-34`). Unsupported `protocol_major` or missing required transcript/auth fields fail closed explicitly; exact version negotiation rules remain **OPEN in `PG-08`**. |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| **AB-02** | Device identity & control session; attacker replays a captured Ed25519 signature across attempts, reconnects, concurrent requests, or controller restarts; substitutes `machine_pubkey`, `node_pubkey` (Curve25519), `network_id`, `controller_id`, or `operation`; or submits after expiry. | `SC-02`: TLS 1.3 + Ed25519 signature over canonical domain-separated transcript (`ADR-034`, `ADR-040`), `< 60 s` monotonic lifetime (`initial value`), atomic single-use claim-and-consume on first well-formed submission, fresh `boot_epoch` per restart, WireGuard node-key rejection. | `DET-01`: replay, expired, unknown-attempt, context-mismatch, and invalid-proof rejections (grouped by result/network/node ID, never secret/signature material). | **P1 primary gate** (`TestAB02_*` below). |
| **AB-05** | Controller availability; attacker or reconnect storm floods challenge issuance or holds pending attempts to exhaust memory/CPU or evict legitimate nodes. | `SC-08`, `NFR-20`: volatile bounded ledger (`4` per machine, `32` per trustworthy source via `SG-17`, `4096` global, `initial values`), reject-at-capacity without evicting live records (`ADR-040`), plus `SG-03` CPU/rate/timeout caps. | `DET-02`: active ledger occupancy, capacity rejections, and handshake/reconnect rates. | **P1 primary gate** (`TestAB05_*` below). |
| **AB-04** | Controller/agent availability; hostile input sends oversized, truncated, deeply nested, or malformed challenge requests/proofs or invalid key/signature lengths. | `SC-08`, `C-28`: pre-allocation byte/field limits (`SG-03`), strict length checks (32-byte key, 64-byte sig, 16-byte attempt ID), Go fuzz targets from introduction. | `DET-02`: parser rejection classes and size-limit counters. | **P1 parser gate** (`TestAB04_*` below; P5 broadens campaign per `PG-19`). |
| **AB-21** | Secrets in telemetry; challenge errors, panics, metrics, or debug traces leak machine private keys, pre-auth keys, raw signatures, or session credentials. | `SC-11`: private keys never leave node; redaction of credentials, signatures, and session tokens from logs, errors, metrics, and test fixtures. | `DET-08`: synthetic sentinel canary checks across captured telemetry and test output. | **P1 primary gate** (`TestAB21_*` below). |
| **AB-01** | Enrollment credential abuse; attacker pairs replayed/invalid challenge with pre-auth enrollment or omits fresh proof on `ADR-032` retry. | `SC-03`: `P1-07` verifies fresh proof before `P1-05` consumes single-use pre-auth key; `ADR-032` retry requires fresh proof. | `DET-01`: failed challenge/enrollment grouping. | **P1 (`P1-05`/`P1-07` integration)**. |
| **AB-10** | Downgrade/fallback; TLS 1.3 fails or challenge fails, attempting unauthenticated gRPC or plaintext stream. | `SC-01`, `SC-02`: fail closed with zero session or netmap stream; no plaintext or anonymous fallback. | `DET-01`, `DET-02`: TLS/auth failure signals. | **P1 regression** (supports P2 `AB-10` gate). |
| **AB-13** | Stale membership; `disabled`, `expired`, or `removed` node presents valid Ed25519 machine signature to regain stream/access. | `SC-04`: challenge verification checks SQLite membership state before issuing session authority (`00-CONTROL-PROTOCOL.md`). | `DET-06`: denied non-active node auth attempt. | **P1 lifecycle test** (full offline expiry in P3 `SG-01`). |
| **AB-15** | Tenant isolation; valid node from Network A attempts to bind challenge/session to Network B. | `SC-10`, `SC-12`: transcript & SQLite lookup enforce single-network membership (`ADR-010`). | `DET-07` / `DET-01`: cross-network denial. | **P1 tenant-boundary test**. |
| **AB-20** | Local key theft; unprivileged OS user reads machine private key on agent host to forge challenge proof. | `SC-14`: Linux owner-only key storage (`P1-02`, `ADR-038`) and restricted local socket (`P1-11`). | `DET-09`: denied local access. | **P1 (`P1-02`/`P1-11`)**. |
| **AB-24** | Edge / controller compromise; trusted Cloudflare edge (`ADR-034`) or compromised controller tampers with challenges or admits rogue nodes. | `SC-17`: explicit baseline trust disclosure in docs (`ADR-034` for Cloudflare edge, `AB-24` for controller until Proposed `ADR-019`). | `DET-06`, `DET-10`: independent audit/DB checks (untrusted on compromised host). | **P5 (`AB-24`)**; boundary documented in P1. |

### Mandatory abuse-case test list (`P1-07`)

All tests below use synthetic test keys and canary sentinels only (never real credentials or production data) and are required before `P1-07` can enter `DONE`:

1. **`TestAB02_Challenge_ReplayAfterSuccessRejected`** — Complete a valid challenge-response authentication, then replay the exact `attempt_id` and signature on the same connection, on a new connection, and after reconnect; assert every replay fails closed and grants no session or netmap stream.
2. **`TestAB02_Challenge_FailedAttemptConsumedOnce`** — Submit a well-formed challenge response with an invalid Ed25519 signature for a valid `Pending` `attempt_id`, then immediately submit the *valid* signature for that same `attempt_id`; assert the first submission atomically consumes the attempt (`Pending -> Verifying -> Consumed`) and the second submission fails closed (`ADR-040`).
3. **`TestAB02_Challenge_ConcurrentSubmissionRace`** — Launch `N` concurrent goroutines (`go test -race`) submitting valid proofs for the same `attempt_id`; assert **exactly one** succeeds and `N-1` fail closed with zero duplicate sessions.
4. **`TestAB02_Challenge_ExpiredRejectedAtBoundary`** — Advance/test the controller's monotonic clock at and past the `< 60 s` acceptance deadline (`initial value`), including while agent wall clock is skewed backward; assert expired attempts fail closed without ever returning to `Pending`.
5. **`TestAB02_Challenge_ContextSubstitutionRejected`** — Mutate or substitute each transcript-bound field independently (`domain_separator`, `controller_id`, `boot_epoch`, `attempt_id`, `nonce`, `machine_pubkey`, `operation` e.g. `enroll` vs `authenticate`, and `network_id`/enrollment context per `PG-08`); assert signature/context verification rejects every substitution.
6. **`TestAB02_Challenge_WireGuardNodeKeyRejected`** — Sign a challenge transcript with the node's Curve25519 WireGuard key (or present it as machine key); assert authentication fails closed (`ADR-005`).
7. **`TestAB02_Challenge_ControllerRestartInvalidatesPendingAndSessions`** — Issue a pending challenge (and an active session), restart the controller (clearing volatile ledger and rotating `boot_epoch`), and submit the pre-restart proof; assert rejection and verify agent recovers only by fetching a fresh challenge under the new `boot_epoch` (`ADR-040`).
8. **`TestAB02_Challenge_NonActiveMembershipDenied`** — For `disabled`, `expired`, and `removed` nodes (and `pending` once P3 exists), present a cryptographically valid Ed25519 signature over a fresh challenge; assert authentication denies session/netmap creation and leaves lifecycle state unchanged.
9. **`TestAB05_Challenge_LedgerCapacityAndNoLiveEviction`** — Fill the volatile ledger to `4` per-machine attempts, `32` per-trusted-source attempts (when `SG-17` applies), and `4096` global attempts (`initial values`); assert subsequent issuance requests fail closed (`ResourceExhausted`), **zero** live `Pending` attempts are evicted (legitimate pre-issued attempts still succeed before deadline), consumed entries do not exceed bounds, and expired entries free capacity after deadline (`ADR-040`).
10. **`TestAB05_Challenge_UntrustedSourceHeadersIgnored`** — Send spoofed `X-Forwarded-For` / arbitrary proxy headers when `SG-17` trusted source metadata is absent or unauthenticated; assert arbitrary headers cannot bypass limits or frame a victim's source-IP bucket (`ADR-040`).
11. **`TestAB04_Challenge_OversizedMalformedAndFuzzedInputs`** — Send oversized fields, wrong-length keys/nonces/attempt IDs/signatures, truncated frames, and Go fuzz-generated corpus inputs (`go test -fuzz`); assert bounded rejection before unbounded allocation, zero panics, and zero ledger mutation.
12. **`TestAB21_Challenge_NoSecretsInLogsErrorsOrMetrics`** — Exercise valid auth, invalid signature, replay, capacity exhaustion, and panic recovery with synthetic sentinel machine private keys, pre-auth keys, and session tokens; assert captured logs, gRPC status errors, metrics, and test output contain zero sentinels.

## 21 — Test plan, acceptance and evidence

No test below has been executed by authoring this specification. Per [Test Strategy](../../docs/TESTING/00-TEST-STRATEGY.md) and [Acceptance Criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), completion of `P1-07` requires passing evidence across:

| Test layer | Planned cases and assertions | Acceptance / AB mapping |
|---|---|---|
| **Unit / property** | CSPRNG `32-byte` nonce and `128-bit` `attempt_id` generation; canonical transcript serialization determinism (`PG-08`); Ed25519 verification and Curve25519 rejection; monotonic-clock `< 60 s` expiry boundary; ledger state machine (`Pending -> Verifying -> Consumed`) and capacity accounting (`4` / `32` / `4096` `initial values`) without live eviction. | `AC-05`, `AB-02`, `AB-05` |
| **Protocol / contract** | `buf lint` and `buf breaking` against `main` for challenge/auth protobuf additions (`PG-08`); parser size-limit tests and `go test -fuzz` targets for all challenge request/response decoders. | `AC-05`, `AB-04`, `NFR-13`, `NFR-21` |
| **Component integration (controller + agent, `-race`)** | TLS 1.3 gRPC handshake -> challenge -> Ed25519 proof -> `active` membership check -> `P1-08` netmap stream; `P1-05` enrollment + `ADR-032` fresh-challenge retry; concurrent replay race (`-race`); controller restart invalidating pre-restart challenges and triggering clean reconnect; `disabled`/`expired`/`removed` denial; TLS failure fail-closed (`AB-10`). | `AC-04`, `AC-05`, `AC-07`, `AB-01`, `AB-02`, `AB-10`, `AB-13` |
| **Cloudflare Tunnel integration (`SG-17`)** | Challenge, enrollment, replay rejection, origin auth, source-metadata enforcement, and secret redaction exercised through the `SG-17` tunnel configuration before exposing public tunnel endpoints. | `AC-05`, `SG-17`, `ADR-034` |
| **Abuse suite (`make test-abuse`)** | Automated `TestAB02_*`, `TestAB04_*`, `TestAB05_*`, `TestAB21_*` mapped per `scripts/test-abuse.sh`. | `AB-02`, `AB-04`, `AB-05`, `AB-21` |
| **NAT lab (`make test-lab`, Linux VM)** | Required because `P1-07` touches keys and control protocol (`AGENTS.md`): enroll and authenticate NATed and reachable Linux nodes in `zhlab-` namespaces, verify WireGuard traffic, restart controller, verify reconnect re-authenticates with fresh challenge while preserving established tunnel continuity (`P1-13`). | `AC-05`, `AC-06`, `AC-07` |
| **Performance** | No P1 latency or throughput target claimed (`PG-05` open). | N/A (`PG-05`) |

**Evidence to retain in `MEMORY/records/` (`ADR-025`):** Exact git commit, host OS/kernel, Go toolchain (`go1.26.9` or current pinned version), full local outputs of `make check`, `make test` (`-race`), `make test-abuse`, and Linux `make test-lab`, plus synthetic-only redacted logs and fuzz corpus summaries.

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| **Phase work** | Implement `P1-07` only after `P0-10` exit is accepted, `P1-05` and `P1-06` dependencies are ready, and blocking gaps `PG-08`, `SG-03`, and `SG-17` are closed. Do not implement P3 node-key rotation/re-auth (`FR-33`) or P5 network lock (`ADR-019`) early. |
| **Deployment / release** | Controller listens on private HTTPS origin TCP `8443` (`initial value`, `ADR-039`) behind `cloudflared` on Cloudflare TCP `443` (or direct public TCP `443`), with authenticated encrypted origin transport (`SG-17`). No changes to release signing (`ADR-028`) beyond `P0-09`/`P5`. |
| **Operation** | Emit `DET-01` (auth/replay/invalid-proof outcomes by network, result, and non-secret node/key ID) and `DET-02` (ledger occupancy, capacity rejections, parser failures). Follow `Q-10` operational log retention (`30 days` `initial value`) and `PG-27`/`PG-29` metric/clock-sync contracts. Never log private keys, signatures, or session tokens (`AB-21`). |
| **Documentation** | When `PG-08`/`SG-03`/`SG-17` are decided and `P1-07` is implemented, update `proto/zedhub/control/v1/control.proto` and `docs/PROTOCOL/00-CONTROL-PROTOCOL.md` / `docs/SECURITY/03-KEY-MANAGEMENT.md` deliberately; do not modify `docs/PLAN/` or `docs/SECURITY/` as an incidental side effect of coding. |
| **Completion record** | Record implementation, review, and local `make` evidence (`ADR-025`) in `MEMORY/records/` and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md` in the same commit. |

### Open decisions blocking or constraining `P1-07`

| Backlog / ADR ID | Exact unanswered question | Affected contract | Needed before |
|---|---|---|---|
| **[PG-08](../../TASKS/BACKLOG.md#plan-gaps)** | Exact protobuf RPCs/messages for challenge & auth; exact canonical transcript fields and byte encoding (deterministic protobuf vs fixed binary vs other) and domain-separation string; representation of unknown-machine enrollment in transcript/request; control session lifecycle (session credential issuance, lifetime, renewal, revocation on node disable/remove, controller-restart behavior); enrollment handoff; and protocol version negotiation. | Sections 05, 09, 14, 19, 21 | `P1-07` (and `P1-05`/`P1-06`) enter WIP |
| **[SG-03](../../TASKS/BACKLOG.md#security-gaps)** | Concrete CPU and timeout budgets for unauthenticated challenge issuance and Ed25519 verification; max challenge/proof protobuf message and field byte limits; connection/handshake rate limits; and agent reconnect backoff/jitter values (reconciling `ADR-040` record caps `4`/`32`/`4096` and `< 60 s` lifetime). | Sections 05, 07, 09, 19, 20 (`AB-04`, `AB-05`) | `P1-07` (and `P1-06`) enter WIP |
| **[SG-17](../../TASKS/BACKLOG.md#security-gaps)** (`ADR-034`) | Exact `cloudflared`-to-controller origin authentication method; which source-address metadata the controller may trust behind Cloudflare for `ADR-040`'s `32`-per-source admission heuristic; and required tunnel tests for enrollment, replay, redaction, and long-lived gRPC streams. | Sections 04, 07, 08, 18, 20, 21 | `P1-07` / `P1-06` / `P1-05` expose control/enrollment |
| **[SG-01](../../TASKS/BACKLOG.md#security-gaps)** | Cached-netmap validity duration, offline node-key expiry enforcement, clock-skew tolerance (`PG-29`), and revocation propagation delay during controller outages/restarts. | Sections 10, 14, 19 | `P1-08` / `P1-10` and P3 expiry (`AB-13`) |
| **[SG-10](../../TASKS/BACKLOG.md#security-gaps)** (`ADR-038`) | Machine-key recovery and rotation beyond P1, disco-key lifecycle, and Windows/macOS key storage (`P4`); Linux owner-only files settled by `ADR-038`. | Sections 11, 14 | `P1-02` (Linux `AB-20`) / P3–P4 recovery & platforms |
| **[PG-18](../../TASKS/BACKLOG.md#plan-gaps)** (`ADR-032`) | Full lifecycle transitions beyond P1 (`pending` approval, interactive enrollment, P3 node-key re-authentication and rotation, recovery). | Sections 03, 14 | P3 lifecycle/approval work |
| **[PG-19](../../TASKS/BACKLOG.md#plan-gaps)** | Phase-specific parser fuzzing evidence bar and critical/high finding severity classification. | Sections 20, 21 | `P1-06` / `P1-07` parser acceptance |
| **[PG-05](../../TASKS/BACKLOG.md#plan-gaps)**, **[PG-27](../../TASKS/BACKLOG.md#plan-gaps)**, **[PG-29](../../TASKS/BACKLOG.md#plan-gaps)** | Unmeasured latency/capacity targets (`PG-05`), metric names/label schemas for `DET-01`/`DET-02` (`PG-27`), and log storage/clock-sync operational contract (`PG-29`). | Sections 07, 19, 22 | P1 metrics/logging & performance-dependent gates |
