# 07 — Machine-Key Challenge Authentication

**Status:** Specified - ADR-054 fixes transcript bytes, operation values, direct Ed25519 and golden vectors; ADR-060 fixes initial admission budgets. PG-08 hello field validation (Connect service fixed by ADR-067), support windows and key-rotation messages, SG-03 measurement/evidence, and SG-17 stream-binding/deployment evidence (ADR-067) remain open. No runtime implementation is claimed.

This feature specification defines the Phase 1 target contract for [P1-07 — Machine-key challenge authentication](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-07--machine-key-challenge-authentication). It specifies how `zedhub-controller` issues, bounds, tracks, and atomically consumes fresh challenges in a volatile in-memory attempt ledger (`ADR-040`), how `zedhubd` proves possession of its Ed25519 machine private key over a canonical domain-separated transcript (`ADR-034`), and how challenge verification binds to enrollment (`P1-05`), netmap delivery (`P1-08`), and lifecycle state without relying on TLS channel binding or disclosing credential secrets. This document is specification material only; no runtime challenge ledger, transcript verifier, or control RPC is implemented or tested.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P1-07 — Machine-key challenge authentication](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-07--machine-key-challenge-authentication); Phase 1, Core Overlay. Surfaces: `protocol`, `controller`, `agent`. Depends on `P1-05` (enrollment semantics), `P1-06` (bounded control protocol and TLS 1.3 transport), and accepted Phase 0 Foundation exit (`P0-10`). |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-02. |
| Decision status | **Accepted ADRs:** ADR-001, ADR-003, ADR-005, ADR-006, ADR-010, ADR-011, ADR-021, ADR-024, ADR-025, ADR-030, ADR-032, ADR-034, ADR-038, ADR-039, ADR-040, ADR-041, ADR-046 (initial protocol budgets), ADR-048 (fixed binary transcript structure, ENROLL, stream-scoped sessions, explicit version hello), ADR-054 (exact bytes/enum/direct signature/golden vectors), ADR-060 (initial admission budgets), ADR-062 (canonical network/node identifier text). **Proposed (unresolved):** ADR-019 (network lock deferred to P5; controller remains trusted for membership). **Still open:** hello field validation (Connect service fixed by ADR-067), support windows and key-rotation messages (PG-08); admission measurement/evidence (SG-03); certificate rotation/header verification/deployment checks (SG-17). **Related open gaps:** SG-01, SG-10, PG-18, PG-19, PG-05. |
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
| **Blocking open gaps** | **`PG-08`** (remaining hello field validation (Connect service fixed by ADR-067), support windows and key-rotation messages); **`SG-03`** (P1-13 measurement and AB-04/AB-05 evidence for ADR-060 admission/worker limits). `ADR-048` settles fixed binary encoding, the domain prefix, `ENROLL`, stream-scoped sessions and version hello; `ADR-046` settles message sizes, deadlines and reconnect bounds. Remaining **`SG-17`** deployment and tunnel-test evidence is required before exposure. |

## 04 — Actors, ownership and permissions

| Actor / Principal | Scope & trust level | Permitted P1-07 actions | Prohibited actions & boundary |
|---|---|---|---|
| **Unauthenticated caller / joining `zedhubd`** | Untrusted external network caller (prior to Ed25519 verification) | Request a challenge for an intended operation (`enroll` or `authenticate`); submit one signed challenge response within the acceptance window. | Cannot bypass TLS 1.3 (`P1-06`), cannot skip challenge verification, cannot replay or reuse an attempt ID, cannot select an arbitrary network outside its enrolled membership or pre-auth key scope (`ADR-010`, `ADR-032`). |
| **Enrolled `active` `zedhubd`** | Authenticated device identity scoped to one `(network_id, node_id)` | Sign fresh challenges with its local Ed25519 machine private key (`ADR-038`); establish an authenticated stream-scoped session (`ADR-048`) to subscribe to its own netmap (`P1-08`). | Cannot authenticate using its Curve25519 WireGuard node key (`ADR-005`); cannot transfer session authority to another connection, identity or network; cannot export its private key (`C-08`). |
| **Non-active `zedhubd` (`disabled`, `expired`, `removed`, `pending`)** | Known or formerly known `machine_pubkey` with non-active lifecycle state | May submit a well-formed challenge response (which consumes the attempt), only to be denied membership/session authority according to lifecycle rules. | Valid Ed25519 proof **never** reactivates `disabled`, `expired`, `removed`, or `pending` nodes (`00-CONTROL-PROTOCOL.md`, `ADR-032`); no netmap stream is created. |
| **`zedhub-controller`** | Single coordination and membership authority (`ADR-003`, `ADR-024`) | Generates `boot_epoch`, CSPRNG nonces, and attempt IDs; owns the ledger; enforces caps/deadlines (`ADR-046`); verifies signatures and membership; binds stream-scoped session authority (`ADR-048`). | Never holds, receives, logs, or recovers node private keys (`C-08`, `C-30`); never admits unauthenticated streams (`FR-22`); trusted for membership until Proposed `ADR-019` (`AB-24`). |
| **Cloudflare Tunnel edge** (`ADR-021`, `ADR-034`) | Trusted control-plane edge in tunnel deployments | Terminates client TLS on TCP 443 and forwards gRPC over an authenticated, encrypted origin hop (`SG-17`) to `zedhub-controller` (TCP 8443 `initial value`, `ADR-039`). | Can observe/alter control messages in transit (`ADR-034`), so challenge proofs do not protect against an actively malicious edge; never receives node private keys or user traffic plaintext. Direct public-IP controller deployments do not traverse Cloudflare. |
| **Host administrator (`P1-03` / future P3+ RBAC)** | Controller operator (`ADR-035`) | Disables, enables, or removes nodes (`P1-03`/`P1-05`), changing whether subsequent or active machine-key sessions are permitted. | Cannot extract node private keys or forge valid Ed25519 machine signatures (without controlling the endpoint host or modifying controller state per `AB-24`). |

## 05 — User flows and state transitions

### Volatile challenge attempt lifecycle (`ADR-040`)

Each challenge attempt in `zedhub-controller`'s volatile memory follows a strict one-way state machine:

| Prior attempt state | Initiating actor / event | Guard / authorization | Resulting attempt state | Observable output |
|---|---|---|---|---|
| `Absent` | Caller requests challenge (for `enroll` or `authenticate`) | Global count `< 4096`, per-machine count `< 4` (if machine identity known/present), per-trustworthy-source count `< 32` (`SG-17`), ADR-060 rate/worker budgets satisfied | `Pending` (deadline = `now_mono + lifetime`, `< 60 s` `initial value`) | Fresh `attempt_id` (128-bit), `nonce` (32-byte), `boot_epoch`, `controller_id`, expiry hint; no DB write. |
| `Absent` | Caller requests challenge when any cap (`4` / `32` / `4096`) is reached | Capacity check fails | `Absent` (no live record evicted) | Explicit capacity/throttling rejection (`ResourceExhausted`); `DET-02` counter incremented. |
| `Pending` | First well-formed proof submission arrives before `deadline_mono` | Lookup by `attempt_id` succeeds in `Pending` AND `now_mono < deadline_mono` | Atomically transitions `Pending -> Verifying` (immediately unavailable to any other caller) | Proceeding to signature & context verification; concurrent submissions see non-pending state. |
| `Verifying` | Ed25519 signature valid AND transcript matches bound context AND membership/enrollment valid | Signature check + context match + (`P1-05` redemption or `active` node check) all succeed | `Consumed` (retained in ledger until `deadline_mono`, then deleted) | Stream-scoped session/enrollment result (`ADR-048`), bound to selected version; zero secrets logged. |
| `Verifying` | Invalid signature, wrong transcript context, mismatched key, or non-active/unauthorized membership | Attempt was already claimed on first well-formed submission (`ADR-040`) | `Consumed` (retained until `deadline_mono`, **never** reverted to `Pending`) | Explicit `Unauthenticated` / `PermissionDenied` failure; `DET-01` signal; no session or stream created. |
| `Pending` | `now_mono >= deadline_mono` (expired before valid claim) | Controller monotonic clock reaches deadline | `Expired` -> deleted from ledger (counted until swept/deleted) | Any later submission fails as expired/unknown; never accepted. |
| `Consumed` or `Absent` | Replay, concurrent second submission, wrong `attempt_id`, or post-restart submission | Attempt is not `Pending` (or `boot_epoch` changed on restart) | Unchanged (no state transition; never returns to `Pending`) | Explicit failure (`Unauthenticated` / `FailedPrecondition`); `DET-01` replay signal; zero authority granted. |
| Any (`Pending`, `Verifying`, `Consumed`) | Controller process restarts | Process memory cleared; new `boot_epoch` generated | Cleared (`Absent`) | All pre-restart attempts invalidated; connected/reconnecting agents receive failure and retry with a fresh challenge. |

### Protocol interaction flows

1. **Normal existing-node authentication (`active` node -> `P1-08` netmap):**
   - `zedhubd` dials `zedhub-controller` over TLS 1.3 (port 443) and validates the server certificate and configured controller identity (`P1-06`).
   - Before authentication, both sides exchange supported major/minor ranges in an explicit hello, select the highest common minor within a common major, and fail explicitly if no major matches (`ADR-048`).
   - `zedhubd` requests a challenge, identifying its `machine_pubkey` and intended authentication operation (AUTHENTICATE=1, ENROLL=2; ADR-054).
   - Controller checks ledger caps (`< 4` for `machine_pubkey`, `< 32` for trustworthy source IP per `SG-17`, `< 4096` global; `initial value`) and ADR-060 admission budgets, creates a `Pending` attempt bound to the transcript context including the selected version, and returns the challenge (`ADR-048`).
   - `zedhubd` constructs the versioned fixed binary transcript with prefix `zedhub.control.v1/machine-challenge/v1` (`ADR-048`; exact byte table/golden vectors below, ADR-054), checks controller identity, operation, network context and selected version, and signs with its local Ed25519 machine private key (`P1-02`, `ADR-038`).
   - Controller parses the proof within `ADR-046` bounds, atomically consumes the attempt, verifies its signature/context and monotonic expiry, and checks SQLite membership is `active`. The `15 s` total handshake and `10 s` unary deadlines (`initial value`) remain binding even if the attempt has not expired.
   - After proof and membership checks, the attempt identifier becomes the session identifier, bound server-side to this Connect stream, machine, node, network and selected version (`ADR-048`), allowing netmap delivery on this `Connect` stream (`P1-08`, `ADR-067`). It cannot authorize a different stream; stream loss (ADR-067) or disable/remove ends authority and reconnect requires a fresh challenge.

2. **Normal enrollment authentication (`Absent` -> `P1-05` active):**
   - After the explicit hello, `zedhubd` requests a challenge naming operation `ENROLL`, its machine public key and the requested network (`ADR-048`). The response does not disclose whether the machine is already known. The per-machine cap applies to the presented machine identity (`ADR-040`).
   - `zedhubd` signs the fixed binary transcript binding `ENROLL`, requested network and selected version with its local Ed25519 machine key (`ADR-048`; byte table/golden vectors and enum values below, ADR-054).
   - Controller consumes the attempt and verifies proof before the in-stream ENROLL submission redeems the pre-auth key, `node_pubkey` and `client_op_id` through the `P1-05` / `ADR-032` atomic identity-bound transaction. Invalid proof never enters redemption or consumes a single-use pre-auth key. Successful proof and membership checks establish only the stream-scoped session above.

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
| [FR-08](../../docs/PLAN/02-REQUIREMENTS.md) | Gate netmap delivery on `Connect` (`P1-08`, `ADR-067`) strictly behind completed `P1-07` authentication; reject unauthenticated stream requests and reconnect with fresh challenges. | Unauthenticated or failed-challenge callers never open a netmap stream; reconnect obtains a new challenge. | `P1-07`/`P1-08` stream-gate & reconnect tests (`AC-05`). |
| [FR-10](../../docs/PLAN/02-REQUIREMENTS.md), [FR-12](../../docs/PLAN/02-REQUIREMENTS.md) | Keep machine, node, and disco private keys on the generating node; transmit and verify Ed25519 public keys and signatures only. | Challenge messages, ledger records, and database rows contain no private key material. | `P1-07` schema/wire inspection & `AB-21` canary checks (`AC-04`, `AC-08`). |
| [FR-22](../../docs/PLAN/02-REQUIREMENTS.md) | Fail closed on expired, replayed, malformed, cross-context, capacity-exhausted, or TLS-invalid authentication attempts with zero plaintext or anonymous fallback. | Every failure mode terminates authentication without granting session or stream authority. | `P1-07` negative test suite (`AB-02`, `AB-10`). |
| [FR-36](../../docs/PLAN/02-REQUIREMENTS.md) | Do not write database audit events on volatile challenge issuance/failure alone (per `ADR-040` volatile ledger and `01-NETMAP.md` transient state), while ensuring `P1-05` enrollment commits resulting from verified proof commit their audit event atomically. | Challenge floods cannot bloat SQLite audit storage; committed enrollments record atomic audit events (`DET-01` tracks challenge failures in telemetry). | `P1-07` storage-isolation test & `P1-05` atomic audit test (`AC-18`). |

No existing functional requirement is weakened or relaxed by this specification.

## 07 — Quality targets and measurement

Applicable NFRs: `NFR-05` (nodes per controller), `NFR-08` (private keys local), `NFR-10` (no unauthenticated fallback), `NFR-12` (no secrets in telemetry/fixtures), `NFR-13` (bounded/fuzzed parsers), `NFR-16` (tunnels survive controller outage/restart), `NFR-18` (atomic admin audit), `NFR-20` (bounded reconnect/subscriptions), `NFR-21` (protocol compatibility), `NFR-27` (secret-free observability), and `NFR-30` (self-hosted, no SaaS dependency).

- **Scale context (`Q-02`):** Initial target deployment scale is up to `5` networks, `50` nodes per network, and `20` concurrent relayed sessions (`initial targets`).
- **Performance targets (`PG-05`):** No handshake latency, signature-verification throughput, or concurrent-reconnect capacity SLA is approved or claimed here (`PG-05` OPEN). Per [Performance targets and method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md), future measurements in `P1-13` / `P5` must separate challenge exchange round-trip time (including TLS/Cloudflare edge) from controller ledger/Ed25519 CPU time and SQLite membership lookup time, and record host hardware, Go toolchain, and concurrency.
- **Approved `ADR-040` / `ADR-046` numeric parameters (ALL labelled `initial value`):**

| Parameter | Approved direction value (`ADR-040`, `ADR-046`) | Label & status |
|---|---|---|
| Challenge nonce length | `32 bytes` (`256` bits CSPRNG) | `initial value` (accepted in `ADR-040`, reconcile with `SG-03`) |
| Attempt identifier length | `128 bits` (`16 bytes` independent CSPRNG) | `initial value` (accepted in `ADR-040`) |
| Challenge acceptance window | `< 60 seconds` controller monotonic time | `initial value` (accepted in `ADR-040`, reconcile with `SG-03`) |
| Per-machine outstanding cap | `4` attempts (pending + verifying + retained consumed) | `initial value` (accepted in `ADR-040`, reconcile with `SG-03`) |
| Per-source outstanding cap | `32` attempts (only when source metadata is trustworthy per `SG-17`) | `initial value` (accepted in `ADR-040`, blocked on `SG-17` metadata rule) |
| Global outstanding ledger cap | `4096` attempts (reject at capacity; no live eviction) | `initial value` (accepted in `ADR-040`, reconcile with `SG-03`) |
| Control message / handshake / unary RPC / stream write bounds | `1 MiB` message; `15 s` handshake; `10 s` unary deadline; `5 s` per stream write (`ADR-046`) | `initial value` |
| Reconnect backoff | `1 s` to `60 s`, full jitter (`ADR-046`) | `initial value` |
| Unauthenticated admission / verification | ADR-060 table in [Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md#pre-authentication-admission-budgets-adr-060), including 32 verifier workers | `initial value`; P1-13 measurement/evidence remains SG-03 |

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
|  - ADR-046 bounded parser/deadlines + ADR-060 admission gate                |
|  - Volatile Attempt Ledger (in-memory only, ADR-040):                         |
|      * fresh boot_epoch per process start                                     |
|      * caps: 4/machine, 32/trusted-source (SG-17), 4096 global (initial vals) |
|      * atomic claim-and-consume on first well-formed submission               |
|  - Ed25519 verifier (machine_pubkey only; rejects Curve25519 WG node keys)    |
|  - SQLite WAL lookup (P1-01): membership state check or P1-05 atomic enroll   |
|  - Binds stream-scoped session (ADR-048) -> Connect netmaps (ADR-067)       |
+-------------------------------------------------------------------------------+
```

- **No TLS channel binding (`ADR-034`):** Because Cloudflare Tunnel terminates client TLS at the edge and `cloudflared` initiates a separate origin connection, client-to-edge TLS exporters cannot reach the controller. Transcript binding to `(controller_id, boot_epoch, attempt_id, nonce, ...)` replaces TLS exporter binding.
- **Trusted edge boundary (`ADR-034`):** Anyone controlling the Cloudflare account or edge can observe or alter control messages (including challenge requests, public keys, pre-auth keys, and netmaps). Machine signatures prove key possession to the controller, not protection against an actively malicious trusted edge. Operators who cannot accept this boundary deploy `zedhub-controller` on its own public IP (`ADR-021`, `ADR-034`).
- **Untouched assets:** Neither `zedhub-controller` nor Cloudflare Tunnel ever receives node private keys (`C-08`) or WireGuard user plaintext (`C-25`).
- **Controller trust boundary:** Until Proposed `ADR-019` (network lock, P5) is approved and enabled, the controller remains fully trusted for membership (`AB-24`).

## 09 — Control protocol contract

### Single-stream ordering and authority (ADR-067)

ADR-067 supersedes earlier connection-scoped/session-handoff wording. ADR-068 fixes lifecycle enum numbers; neither changes the ADR-054 signed transcript bytes.

The sole P1 control RPC is `ControlService.Connect(stream AgentMessage) returns (stream ControllerMessage)`. The session is this individual RPC stream, not its underlying TLS or HTTP/2 connection: concurrent streams on a shared cloudflared origin connection share no authentication authority. No unary hello, challenge, proof, enrollment or separate netmap RPC exists in P1. No session identifier in metadata, a request body or another call is accepted as authority; `attempt_id` identifies only a pending proof on its issuing stream. No bearer session token is returned.

| Stream state | Accepted agent message | Controller action / next state |
|---|---|---|
| New | Exactly one `AgentMessage.hello` (`VersionHelloRequest`) | Send `ControllerMessage.hello`; bind selected version to this stream. |
| Hello accepted | Exactly one `AgentMessage.challenge_request` (`IssueMachineChallengeRequest`) | Admit under ADR-040/060, bind immutable attempt and operation to this stream, send `ControllerMessage.challenge`. |
| Challenge issued, AUTHENTICATE | Exactly one `AgentMessage.proof` (`ProveMachineChallengeRequest`) | Consume and verify the stream's attempt, selected version and identity; check active membership and key expiry; send empty `ControllerMessage.proof_result` only on success. |
| Challenge issued, ENROLL | Exactly one `AgentMessage.enroll` (`EnrollRequest` containing the ENROLL proof) | Verify and consume proof first; then perform ADR-032/061 atomic credential redemption or identical retry. Send `ControllerMessage.enroll_result` and grant stream authority only after commit. |
| Authorized | `AgentMessage.netmap_request` (`SubscribeNetmapRequest`, retained as an in-stream payload only) | Check current recipient/network authority; deliver `ControllerMessage.netmap` with a full snapshot, then consecutive deltas on this same stream. Last-seen counters are diagnostic, never a replay/session credential. |

Before accepted proof (and committed ENROLL redemption), only the next message in this sequence is allowed. An early netmap request, a second hello, a repeated challenge request, a proof/ENROLL operation mismatch, an empty or unknown-only wrapper, or any other out-of-order message closes the stream without netmap disclosure or enrollment mutation. A proof for an attempt issued on another stream is rejected even on the same HTTP/2 connection, with identical identity and valid signature; neither stream gains authority from that submission. Apply ADR-040's atomic consumption rules to an eligible same-stream well-formed proof; no failure restores a consumed attempt.

Measure the ADR-046 **15 s authentication deadline (`initial value`) from stream start to accepted proof**; hello, challenge, proof verification and any required enrollment commit must complete within that budget. Receiving another message never resets it. The separate `< 60 s` attempt TTL does not extend the handshake. The `10 s` unary limit remains an ADR-046 bound for any separately specified unary surface; it is not a per-message timer or a deadline for the long-lived `Connect` RPC. Apply the `1 MiB` serialized limit to the complete outer wrapper; netmap delta and queue accounting include wrapper overhead conservatively. Retain the `5 s` send deadline, stream/queue caps and `1?60 s` full-jitter reconnect backoff (all `initial values`).

Transport failure, cancellation, client stream closure, handshake deadline, malformed/out-of-order/failed proof, failed enrollment, membership disable/remove, queue overflow or send timeout closes the affected stream and ends its authority. A normal authenticated stream remains open for netmap delivery. Snapshot resynchronization/rotation closes the old stream and opens a new `Connect` with fresh hello, challenge and proof; it never transfers a session or authenticates a sibling stream. Established overlay traffic remains subject to the independent snapshot lease rules.

Errors terminate `Connect` with gRPC status codes under the existing failure/admission semantics (including resource-exhausted for exhausted admission); there is no typed rejection message because the documents do not fix a complete rejection payload/code table. Never put credentials, proofs or raw netmaps in status details. Exact hello range validation, multi-major selection and support windows remain PG-08; tunnel stability and deployment evidence remain SG-17/PG-07. This contract is specified behavior, not runtime evidence.

### Defined ENROLL payload and remaining bounds (ADR-032, ADR-054, ADR-061, ADR-067)

`EnrollRequest.proof` reuses `ProveMachineChallengeRequest` (operation ENROLL, requested network and empty node ID); `preauth_key` carries the opaque credential bytes outside the signature transcript; `node_public_key` is the 32-byte WireGuard public key; `disco_public_key` is the optional 32-byte P2 slot; `client_op_id` carries the stable opaque retry bytes (1?128 bytes in the ADR-061 P1-01 DDL). No tag, approval, rotation, private-key or session-token field is added. Tags remain forbidden in P1, not silently accepted by ignoring unrecognized fields. `EnrollResponse.self` reuses `SelfNode` for the committed node ID, network, assigned addresses, public key, active state and key validity; it returns no secret or session handle. The subsequent authenticated snapshot supplies netmap lease metadata separately.

Credential presentation/encoding and its exact byte cap, optional disco handling in P1, treatment of attempted tag extensions and other unknown fields, and remaining enrollment field validation stay PG-08/SG-03; the draft fields do not settle these gaps or authorize shipping an incomplete parser. Identical ADR-032 retry on a new stream still needs a fresh ENROLL challenge and returns the same committed non-secret identity/result only after tuple and current membership checks. ENROLL request/response field numbers are draft contract additions for review, not additional RPCs.


Per [Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) and `ADR-034` / `ADR-040`:

- **Transport (`P1-06`):** Outbound `zedhubd` gRPC over TLS 1.3 on TCP port `443` (`initial value` on public endpoint; `8443` private origin behind `cloudflared` per `ADR-039`). Agent verifies server certificate and configured controller identity. No plaintext, anonymous, or TLS `< 1.3` fallback (`FR-22`).
- **Current `.proto` state:** Committed `proto/zedhub/control/v1/control.proto` now contains the draft ADR-067 Connect stream, wrappers, hello/challenge/proof/ENROLL and netmap messages while preserving ControlEnvelope fields 1 and 2. All new RPCs and messages belong in `zedhub.control.v1` and must pass `buf lint` and `buf breaking` (`FILE` mode against `main`, `C-34`).
- **Challenge issuance semantics (`ADR-040`):**
  - Controller generates a `32-byte` CSPRNG `nonce` and an independent `128-bit` (`16-byte`) CSPRNG `attempt_id` (`initial values`).
  - Attempt expires at `issued_mono + lifetime`, where `lifetime < 60 s` in controller monotonic time (`initial value`).
  - Controller tracks a fresh process-local `boot_epoch` (exactly 16 fresh CSPRNG bytes at every process start, never persisted/reused, ADR-054) so pre-restart attempts can never match post-restart verification.
- **Enrollment and session contract (`ADR-048`):** The challenge request explicitly names `ENROLL` and the requested network, both bound into the transcript. Its challenge response does not disclose whether the machine is already known. After valid proof, the in-stream ENROLL submission redeems the pre-auth key using the `ADR-032` atomic identity-bound transaction. After proof and membership checks, the attempt identifier becomes a session identifier bound server-side to the Connect stream, machine, node, and network, valid only while that Connect stream lives (ADR-067); reconnect requires a fresh challenge, with no portable bearer session. Disabling/removing a node ends its streams immediately.
### Normative transcript bytes and validation (ADR-054)

Let `C` be controller-identity byte length and `K` be the complete context byte length. Offsets are zero-based. These widths are exact protocol constants (ADR-054); resource limits are labelled `initial value` below.

| Offset | Field | Bytes | Exact encoding |
|---|---|---:|---|
| 0 | domain | 38 | ASCII `zedhub.control.v1/machine-challenge/v1`, no NUL or prefix |
| 38 | nonce | 32 | Independent CSPRNG octets, ADR-040 (`initial value`) |
| 70 | attempt_id | 16 | Independent CSPRNG octets, ADR-040 (`initial value`); never interpreted as an integer |
| 86 | machine_pubkey | 32 | Raw Ed25519 public key |
| 118 | boot_epoch | 16 | Fresh CSPRNG octets at every controller process start; never persisted or reused |
| 134 | controller_id_length | 2 | `u16be(C)` |
| 136 | controller_id | C | Exact configured controller-identity UTF-8 bytes |
| 136+C | context_length | 2 | `u16be(K)` |
| 138+C | context | K | The nested table below, with no optional suffix |
| 138+C+K | operation | 4 | `u32be`, values in the operation table below |
| 142+C+K | selected_major | 4 | `u32be` of the explicit hello result |
| 146+C+K | selected_minor | 4 | `u32be` of the explicit hello result |

Total transcript length is exactly `150+C+K` bytes; reject any trailing bytes. The domain's `/v1` is the layout version; there is no extra layout-version field. P1 uses protocol major `1`, minor `0` as the **initial value**; encoders take the actually negotiated supported pair, never hard-code a default when hello is absent.

| Context offset | Field | Bytes | Exact rule |
|---|---|---:|---|
| 0 | network_id_length | 2 | `u16be(N)` |
| 2 | network_id | N | Lowercase hyphenated RFC 9562 UUID text, exactly 36 ASCII characters (ADR-062) |
| 2+N | node_id_length | 2 | `u16be(D)` |
| 4+N | node_id | D | Lowercase hyphenated RFC 9562 UUID text, exactly 36 ASCII characters (ADR-062), or empty for ENROLL |

`K = 4+N+D`. Bounds (ADR-054/ADR-062): `1 <= C <= 255`; network ID has exactly 36 ASCII bytes; AUTHENTICATE node ID has exactly 36 ASCII bytes and ENROLL node ID has zero bytes. Thus `K` is 76 bytes for AUTHENTICATE and 40 bytes for ENROLL; maximum complete transcript length is 481 bytes (derived from the fixed domain/key/nonce fields and controller ID maximum, not a performance claim). Do not accept a longer context merely because `u16` could represent it. ADR-046's `1 MiB` serialized-message bound and `15 s` total handshake / `10 s` unary deadlines (all **initial values**) still apply independently.

Identity and validation rules:

- Network and node IDs always use canonical lowercase hyphenated RFC 9562 UUID text of exactly 36 characters in the transcript, API, CLI and netmap (ADR-062). Reject uppercase, missing-hyphen, malformed, or whitespace-padded forms; do not normalize. AUTHENTICATE carries a node ID in this form; ENROLL carries an empty node ID. The transcript length prefixes count the 36 ASCII bytes.
- `controller_id` is the configured controller identity referenced by P1-07 section 09, encoded by the same UTF-8/control-character rule. Both sides must compare it byte-for-byte to their configured value; an arbitrary challenge-provided replacement must not be accepted. No new installation UUID, certificate hash, URL rewriting or inferred hostname normalization is introduced. Certificate/server-identity validation remains separately mandatory. Exact configuration provisioning remains outside U50; deployments must agree on these bytes before signing.
- For AUTHENTICATE, the agent supplies its already-known network and node IDs. The ledger binds the request bytes; after proof, repository lookup must match `(machine_pubkey, network_id, node_id)` and current active membership and unexpired node key. Claimed IDs convey no authority.
- For ENROLL, `network_id` is the explicitly requested network and `node_id` is **always empty**, even on identity-bound retry. Never resolve and insert a known node ID into the challenge response. This keeps the response shape independent of machine existence (ADR-048). The new or recovered node ID is bound server-side only after ADR-032 redemption/retry commits. An unknown enrollment cannot sign a controller-assigned node ID that does not yet exist.
- The context has no pre-auth secret, credential verifier, password, WireGuard private key, endpoint, timestamp, node public key or `client_op_id`. P1-05 already keeps the pre-auth credential outside the transcript. Node public key and `client_op_id` remain in-stream ENROLL inputs validated in the atomic ADR-032 identity/retry transaction; this challenge is not presented as a detached signature of the entire in-stream ENROLL submission. The accepted trusted-edge boundary remains in force.
- Explicit hello occurs before challenge issuance. The agent sends minimum and maximum major/minor values; the P1 controller supports exactly 1.0 (ADR-083). An empty, zero-major, inverted, or range not containing 1.0 is rejected before challenge issuance. Golden vectors cover selection. Sign the selected 1.0 pair, not raw protobuf hello bytes or offered ranges. A malicious trusted edge can still alter negotiation.
- **TLS binding contributes zero bytes.** No exporter, TLS session ID, certificate fingerprint, Cloudflare request ID or source IP enters this layout. Bind issuance, proof and subsequent message authority server-side to its issuing Connect stream (ADR-067) and the immutable attempt context. After valid proof and authorization/commit, the exact 16-byte attempt ID becomes the stream-scoped session ID. It is never a portable bearer token. Restart rotates `boot_epoch` and discards pending attempts/sessions. A changed context consumes a structurally valid pending submission and fails closed; it never restores that attempt to pending (ADR-040).
- Reconstruct the bytes from the immutable attempt ledger and validated request context; do not verify an arbitrary caller-supplied opaque transcript as authority. Agent and controller reject unknown operations, invalid fixed lengths, inconsistent nested lengths, missing hello, disallowed empty fields and trailing bytes. Decoder fuzzing begins with implementation. Cryptographic validation does not replace membership checks.


### Operation values (ADR-054)

The future proto enum name is `MachineChallengeOperation`: `MACHINE_CHALLENGE_OPERATION_UNSPECIFIED = 0`, `MACHINE_CHALLENGE_OPERATION_AUTHENTICATE = 1`, `MACHINE_CHALLENGE_OPERATION_ENROLL = 2`. Zero is an explicit proto3 sentinel and **always invalid on issuance and proof**; it is not an implicit authenticate default. Sign `00000001` or `00000002` as four big-endian bytes. Reject every other numeric value in P1, including unknown proto3 enum integers and negative values before unsigned conversion. Do not allocate future rotation, recovery, approval or re-authentication values now; additive future assignments require a reviewed contract and negotiation, and never reinterpret or reuse 0/1/2. AUTHENTICATE cannot mutate keys or reactivate membership.

| MachineChallengeOperation | Numeric value | Signed u32be bytes | P1 behavior |
|---|---:|---|---|
| MACHINE_CHALLENGE_OPERATION_UNSPECIFIED | 0 | 00000000 | Reject issuance and proof |
| MACHINE_CHALLENGE_OPERATION_AUTHENTICATE | 1 | 00000001 | Existing active membership only |
| MACHINE_CHALLENGE_OPERATION_ENROLL | 2 | 00000002 | P1-05 atomic enrollment/retry |

### Direct signature input (ADR-054)

Use ordinary RFC 8032 Ed25519 with the raw complete transcript `T` as the message: signature input is exactly `T`, signature is 64 raw bytes, verification uses the exact 32-byte machine Ed25519 public key. In Go terms this means the ordinary `crypto/ed25519` signing/verification semantics, with no external hash, no Ed25519ph, no Ed25519ctx, no extra context string and no protobuf/JSON serialization between encoder and signer. Ed25519's internal hashing remains part of Ed25519. Only the locally retained machine private key signs; WireGuard Curve25519 material cannot substitute. No fallback algorithm is tried on verification failure.

### Golden transcript vectors (ADR-054)

Both vectors use these public, synthetic inputs: controller ID `controller.test`, network ID `net-test`, selected version `1.0`; nonce octets `00..1f`; attempt octets `20..2f`; boot epoch octets `40..4f`. Public machine key is the public RFC 8032 Ed25519 test-vector key `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`, used only as a public synthetic fixture; no associated private seed is included or used here. Counters/patterned octets are fixtures only, never production randomness.

**ENROLL:** operation 2; empty node ID; `C=15`, `N=8`, `D=0`, `K=12`; total **177 bytes**. Concatenate the following hex lines with **no whitespace bytes**; line breaks are for review only. Each line corresponds to one outer field in the byte table (the context line includes its two nested prefixes).

```text
7a65646875622e636f6e74726f6c2e76312f6d616368696e652d6368616c6c656e67652f7631
000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
202122232425262728292a2b2c2d2e2f
d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
404142434445464748494a4b4c4d4e4f
000f
636f6e74726f6c6c65722e74657374
000c
00086e65742d746573740000
00000002
00000001
00000000
```

**AUTHENTICATE:** operation 1; node ID `node-test`; `C=15`, `N=8`, `D=9`, `K=21`; total **186 bytes**. Concatenation rule is identical.

```text
7a65646875622e636f6e74726f6c2e76312f6d616368696e652d6368616c6c656e67652f7631
000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
202122232425262728292a2b2c2d2e2f
d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
404142434445464748494a4b4c4d4e4f
000f
636f6e74726f6c6c65722e74657374
0015
00086e65742d7465737400096e6f64652d74657374
00000001
00000001
00000000
```


- **Atomic consumption & verification order (`ADR-040`):**
  1. Enforce `ADR-046`'s `1 MiB` serialized control-message maximum and `15 s` total handshake / `10 s` unary deadlines (`initial value`), parser bounds, and ADR-060 admission budgets before unbounded decoding/allocation (`AB-04`). The `< 60 s` ledger lifetime does not extend these RPC or handshake deadlines.
  2. Validate structural well-formedness of the proof submission (exact `16-byte` `attempt_id`, `32-byte` Ed25519 `machine_pubkey`, `64-byte` Ed25519 signature, bounded fields).
  3. Atomically look up `attempt_id` in the volatile ledger: require state `Pending` and `now_mono < deadline_mono`, and transition `Pending -> Verifying` under synchronization. If not `Pending` or already expired, fail closed without cryptographic verification or state mutation (`AB-02`).
  4. Verify bound context fields (`boot_epoch`, `controller_id`, `machine_pubkey`, `operation`, enrollment/network context, selected protocol version) and verify the Ed25519 signature over the fixed binary transcript (`ADR-048`).
  5. Transition `Verifying -> Consumed` (retained until `deadline_mono`, then deleted). The attempt is **never** restored to `Pending` on signature or membership failure (`ADR-040`).
  6. Recheck `now_mono < deadline_mono` and check current SQLite membership/enrollment state (`P1-05` atomic redemption or `active` node verification). Issue zero session authority on any failure.
- **Session handoff & version negotiation (`ADR-048`):**
  - `ADR-048` settles session handling: an explicit hello precedes authentication and exchanges supported major/minor ranges; select the highest common minor within a common major, failing explicitly if no major matches. Bind the selected version into transcript and session. After proof and membership checks, the attempt identifier becomes a session identifier bound server-side to the Connect stream, machine identity, node, and network, valid only while that Connect stream lives (ADR-067). Reconnect requires a fresh challenge; no portable bearer session exists. Disabling or removing a node ends its streams immediately.
- **Parser fuzzing & size limits (`C-28`, `AB-04`):**
  - Every hello, challenge request, challenge response, and proof parser introduced by `P1-07` MUST enforce `ADR-046`'s `1 MiB` control-message maximum (`initial value`), strict transcript lengths and known operations (`ADR-048`), explicit pre-allocation field bounds, and Go fuzz targets (`go test -fuzz`) from introduction. Exact widths/vectors follow ADR-054 above; hello field validation (Connect service fixed by ADR-067) stay PG-08.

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
  - The `zedhubd` control-session state machine runs under the daemon lifecycle `context.Context`. Requests carry the `ADR-046` `10 s` unary deadline within a `15 s` total authentication handshake (`initial value`) and abort cleanly on `zedhub down` or daemon shutdown, joining all goroutines before exit. Reconnect uses `1 s` initial / `60 s` maximum backoff with full jitter (`initial value`, `ADR-046`) and requires a new hello and challenge (`ADR-048`).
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
| **Curve25519 Node key** (`ADR-006`) | WireGuard data-plane key only; **rejected** as challenge signer | `180-day` default lifetime (`initial value`). Node-key expiry blocks active netmap streaming even when the machine key signs validly; offline use stops at controller-issued `not_after` minus `5 min` (`initial value`, `ADR-045`), further bounded by snapshot lease (`ADR-051`). | Persisted-cache format/integrity (`SG-01`/`PG-09`); P3 node-key rotation & re-authentication (`PG-18`, `FR-33`). |
| **Curve25519 Disco key** (`ADR-006`) | Not used in `P1-07` | Generated locally (`P1-02`); P2 NAT traversal only. | Disco lifecycle (`SG-10`, `PG-10`). |
| **Pre-auth key** (`ADR-032`, `ADR-048`) | Enrollment credential redeemed in `P1-05` after valid `ENROLL` proof | Never substitutes for a machine signature; redemption uses the atomic identity-bound transaction. | Numeric confirmation (`SG-15`). |
| **Challenge `nonce` & `attempt_id`** (`ADR-040`) | Ephemeral one-time proof context | `32-byte` nonce + `128-bit` `attempt_id` (`initial values`); `< 60 s` monotonic lifetime; consumed on first well-formed submission; cleared on restart. | ADR-054 fixes exact bytes, golden vectors, operations and direct signature input; ADR-060 fixes initial admission budgets. PG-08 hello field validation (Connect service fixed by ADR-067) and SG-03 measurement/evidence remain open. |
| **Control session** (`ADR-048`) | Stream-scoped authenticated state linking proof to messages on the same Connect stream (ADR-067) | Attempt identifier becomes session identifier, bound to verified machine/node/network, selected version and Connect stream; ends with its Connect stream and immediately (ADR-067) on disable/remove; reconnect requires fresh challenge. | Lifecycle decided by `ADR-048`; no portable bearer credential or persisted session. |

**Lifecycle gating rules (`09-ENROLLMENT-AND-NODE-LIFECYCLE.md`, `ADR-032`):**
- `Absent` (enrollment): Valid machine-key proof gates entry into the `P1-05` atomic pre-auth redemption transaction (`Absent -> active` or identity-bound retry).
- `active`: Valid machine-key proof + current `active` DB check authorizes a control session for in-stream netmap delivery (`P1-08`, `ADR-067`).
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
| **Controller loss or partition** | Existing tunnels continue only within the `ADR-045`/`ADR-051` snapshot lease and key-expiry bounds (`FR-09`, `NFR-16`). New challenges and re-authentications fail closed (`AB-10`). Reconnect uses `1 s` initial / `60 s` maximum backoff with full jitter (`initial value`, `ADR-046`). |
| **Controller process restart** | Volatile attempt ledger and volatile session state are discarded; a fresh `boot_epoch` is generated (`ADR-040`). In-flight proofs from before the restart fail deterministically (`boot_epoch` mismatch / unknown `attempt_id`). Reconnecting agents obtain a new challenge and fresh `NetmapSnapshot` (`P1-08`, `ADR-030`). |
| **Relay / direct-path loss** | Not applicable to control challenge (uses outbound TLS 1.3 directly to controller, `ADR-021`). If TLS 1.3 to controller fails, authentication fails closed without plaintext fallback (`FR-22`, `AB-10`). |
| **Host interruption / agent crash** | Ephemeral challenge state on `zedhubd` is discarded; on restart `zedhubd` reloads its owner-only machine private key (`ADR-038`, `P1-02`), obtains a fresh challenge (never replaying an old signature), and performs `ADR-032` retry if enrollment was interrupted. |
| **Clock skew** | Challenge `< 60 s` acceptance window (`initial value`) is measured exclusively on the **controller's monotonic clock** (`ADR-040`); skewed agent wall clocks cannot extend challenge validity. Offline use follows `ADR-045`/`ADR-051`: at most `24 h`, bounded by node-key `not_after - 5 min` (`initial values`); monotonic measurement within a process, and rollback beyond the persisted-observation margin after restart fails closed until authenticated time/state. Cache format/integrity remain `SG-01`/`PG-09`; operational time sync remains `PG-29`. |
| **Mixed versions** | Schema remains inside `zedhub.control.v1` and passes `buf breaking` (`NFR-21`, `C-34`). Unsupported `protocol_major` or missing required transcript/auth fields fail closed explicitly; version selection follows the explicit `ADR-048` hello; exact bytes/enums follow ADR-054; hello fields, support windows and key-rotation messages stay PG-08. |

## 20 — Threats, abuse cases, controls and detection

### Single-stream abuse acceptance cases (ADR-067)

These are required runtime tests to implement with the P1-06/07/08 handlers; no executable runtime test or passing evidence is asserted here.

- `TestAB10_ControlStream_PreProofOrdering`: on fresh streams inject a netmap request, enrollment/proof before challenge, challenge before hello, empty/unknown-only wrapper and repeated challenge; assert stream closure, no snapshot, no authority, no enrollment transaction.
- `TestAB10_ControlStream_SecondHello`: send hello twice before proof and again after authentication; each second hello closes its stream and cannot renegotiate version or reset its deadline.
- `TestAB02_ControlStream_ForeignAttempt`: open two streams on one HTTP/2 connection and two on different connections; submit a correctly signed A-attempt proof on B (including ENROLL); reject B without granting authority, leaking a netmap or redeeming a key. Also replay a consumed attempt after reconnect; require a fresh challenge.
- `TestAB10_ControlStream_HandshakeDeadline`: advance a controlled clock across 15 s from stream start while delaying hello/challenge/proof/ENROLL commit; assert closure at the boundary, no deadline reset and no late authority, even with an unexpired 60 s attempt TTL (initial values).
- `TestAB01_ControlStream_EnrollCommitGate`: invalid ENROLL proof never redeems a credential; transaction rollback yields no enroll result, authority or snapshot; an ambiguous committed response retries only with fresh stream/hello/challenge and the identical ADR-032 tuple.
- `TestAB13_ControlStream_AuthorityEnds`: close/cancel the stream, disable/remove its node or restart the controller; reject copied attempt/session metadata on siblings/new streams, and require fresh authentication and a full snapshot before new authority.
- `TestAB04_ControlStream_WrapperBounds`: fuzz both outer oneof wrappers and nested messages; bound the complete serialized wrapper at 1 MiB and enforce ADR-046 send/queue limits (initial values), rejecting oversized, truncated and unknown-only inputs without unbounded allocation or disclosure.


| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| **AB-02** | Device identity & control session; attacker replays a captured Ed25519 signature across attempts, reconnects, concurrent requests, or controller restarts; substitutes `machine_pubkey`, `node_pubkey` (Curve25519), `network_id`, `controller_id`, or `operation`; or submits after expiry. | `SC-02`: TLS 1.3 + Ed25519 signature over canonical domain-separated transcript (`ADR-034`, `ADR-040`), `< 60 s` monotonic lifetime (`initial value`), atomic single-use claim-and-consume on first well-formed submission, fresh `boot_epoch` per restart, WireGuard node-key rejection. | `DET-01`: replay, expired, unknown-attempt, context-mismatch, and invalid-proof rejections (grouped by result/network/node ID, never secret/signature material). | **P1 primary gate** (`TestAB02_*` below). |
| **AB-05** | Controller availability; attacker or reconnect storm exhausts memory/CPU or evicts legitimate nodes. | `SC-08`, `NFR-20`: ledger caps `4` per machine / `32` per trustworthy source / `4096` global (`initial values`), no live eviction (`ADR-040`); `ADR-046` message/deadline/backoff bounds. ADR-060 admission/worker bounds apply; SG-03 measurement/evidence stays open. | `DET-02`: ledger occupancy, capacity rejections and handshake/reconnect rates. | **P1 primary gate** (`TestAB05_*` below). |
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
5. **`TestAB02_Challenge_ContextSubstitutionRejected`** — Mutate each bound field independently (`domain_separator`, `controller_id`, `boot_epoch`, `attempt_id`, `nonce`, `machine_pubkey`, operation, requested network/enrollment context, selected major/minor); assert every substitution fails (`ADR-048`; exact byte table above, ADR-054).
6. **`TestAB02_Challenge_WireGuardNodeKeyRejected`** — Sign a challenge transcript with the node's Curve25519 WireGuard key (or present it as machine key); assert authentication fails closed (`ADR-005`).
7. **`TestAB02_Challenge_ControllerRestartInvalidatesPendingAndSessions`** — Issue a pending challenge (and an active session), restart the controller (clearing volatile ledger and rotating `boot_epoch`), and submit the pre-restart proof; assert rejection and verify agent recovers only by fetching a fresh challenge under the new `boot_epoch` (`ADR-040`).
8. **`TestAB02_Challenge_NonActiveMembershipDenied`** — For `disabled`, `expired`, and `removed` nodes (and `pending` once P3 exists), present a cryptographically valid Ed25519 signature over a fresh challenge; assert authentication denies session/netmap creation and leaves lifecycle state unchanged.
9. **`TestAB05_Challenge_LedgerCapacityAndNoLiveEviction`** — Fill the volatile ledger to `4` per-machine attempts, `32` per-trusted-source attempts (when `SG-17` applies), and `4096` global attempts (`initial values`); assert subsequent issuance requests fail closed (`ResourceExhausted`), **zero** live `Pending` attempts are evicted (legitimate pre-issued attempts still succeed before deadline), consumed entries do not exceed bounds, and expired entries free capacity after deadline (`ADR-040`).
10. **`TestAB05_Challenge_UntrustedSourceHeadersIgnored`** — Send spoofed `X-Forwarded-For` / arbitrary proxy headers when `SG-17` trusted source metadata is absent or unauthenticated; assert arbitrary headers cannot bypass limits or frame a victim's source-IP bucket (`ADR-040`).
11. **`TestAB04_Challenge_OversizedMalformedAndFuzzedInputs`** — Send oversized fields, wrong-length keys/nonces/attempt IDs/signatures, truncated frames, and Go fuzz-generated corpus inputs (`go test -fuzz`); assert bounded rejection before unbounded allocation, zero panics, and zero ledger mutation.
12. **`TestAB21_Challenge_NoSecretsInLogsErrorsOrMetrics`** — Exercise valid auth, invalid signature, replay, capacity exhaustion, and panic recovery with synthetic sentinel machine private keys, pre-auth keys, and session tokens; assert captured logs, gRPC status errors, metrics, and test output contain zero sentinels.
13. **`TestAB02_Challenge_FixedTranscriptGoldenVectors`** - Both agent/controller paths must match the literal ADR-054 ENROLL (177 B) and AUTHENTICATE (186 B) bytes in section 09. Planned single file: `internal/control/machine_challenge_transcript_test.go` (not created here). Keep expected hex independent of the encoder; assert each field/offset/length separately and round-trip decode. Cover maximum-length UTF-8 IDs, supported nonzero minor when available, empty-node ENROLL retry and equal known/unknown response shape. Never use production-encoder output as the expected oracle.
14. **`TestAB01_Challenge_EnrollDoesNotDiscloseMembership`** — Request explicit `ENROLL` challenges for synthetic known and unknown machines in the requested network; assert the response does not disclose known-machine status. Invalid proof never redeems a pre-auth key; valid proof enters the `ADR-032` atomic identity-bound transaction. Substituting operation or requested network invalidates proof (`ADR-048`, `AB-02`).
15. **`TestAB02_Challenge_StreamScopedSession`** — Reject reuse of an authenticated session identifier from another connection, machine, node or network; closing the connection ends its authority. Reconnect requires fresh proof; disabling/removing the node immediately ends its streams (`ADR-048`, `AB-13`).
16. **`TestAB10_Challenge_HelloVersionBinding`** — Require hello before authentication; choose the highest common minor within a common major, reject no-common-major explicitly, and reject proof/session reuse after changing the selected version (`ADR-048`, `AB-02`). No unauthenticated fallback occurs.
17. **`TestAB05_Challenge_DeadlineAndReconnectBounds`** — Exercise `ADR-046`'s `15 s` total handshake, `10 s` unary deadline and `1–60 s` full-jitter backoff (`initial values`); the ledger's longer lifetime must not keep timed-out work alive. Verify the `1 MiB` message boundary and oversize rejection before allocation (`AB-04`).

18. **`TestAB04_Challenge_TranscriptNegativeBoundaries`** - Reject every truncation boundary, wrong domain, trailing bytes, wrong-endian prefixes, nested-length mismatch, oversized/invalid UTF-8 IDs, NUL/C0/DEL, inappropriate empty IDs, wrong fixed widths, zero/unknown/negative operation before unsigned conversion, and missing/inconsistent hello (ADR-054). Enforce bounds before allocation and fuzz each decoder.
19. **`TestAB02_Challenge_DirectSignatureAndMutation`** - Generate synthetic signing keys only in memory on the simulated agent. Verify ordinary Ed25519 over raw T; reject external hashing, Ed25519ph, Ed25519ctx and fallback interpretations. Mutate every bound field separately, including node ID and selected major/minor; reject and consume a structurally valid pending submission (ADR-040/054). Never print/persist private bytes, signatures or session tokens.
20. **`TestAB05_Challenge_AdmissionBudgetBoundaries`** - Test each ADR-060 bucket at burst, burst+1 and refill, concurrency limits 64 handlers/32 verifiers, and recovery, with/without source attribution and spoofed headers. Rejected work is not queued, creates no challenge/session and evicts no ledger entries. A first well-formed pending proof consumes its attempt before verification even if verifier admission is exhausted (ADR-040/060).

## 21 — Test plan, acceptance and evidence

### Golden-vector and admission evidence plan (ADR-054, ADR-060)

Reviewers independently derive each field from section 09 and check literal hex, offsets and lengths by hand and with an independent decoder. Compare both future call paths against those literals; encoder/decoder agreement alone is insufficient. Retain synthetic-only mutation, parser-boundary, first-failed-proof consumption, concurrent at-most-one (`-race`), monotonic expiry, restart, node/network/version substitution, cross-connection, identity-bound retry and inactive-membership evidence (AB-01/02/04/05/10/21). Keep the existing two ADR-054 golden vectors unchanged as synthetic encoding tests; plan a third vector using canonical lowercase hyphenated 36-character network and node UUIDs (ADR-062), without computing its expected bytes here. Add rejection tests for an uppercase UUID, a UUID without hyphens, and a UUID with surrounding whitespace.

Follow the ADR-060 table and P1-13 measurement plan in [Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md#pre-authentication-admission-budgets-adr-060): CPU-seconds, peak goroutines, allocations, queue depth, accepted/rejected counts and latency, with/without source attribution, separate TLS/hello/challenge/valid-invalid proof loads, at most 32 workers, no unbounded queue and recovery. Record host/Go version, rate/concurrency and duration. Capacity targets require owner approval after measurement.



No test below has been executed by authoring this specification. Per [Test Strategy](../../docs/TESTING/00-TEST-STRATEGY.md) and [Acceptance Criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), completion of `P1-07` requires passing evidence across:

| Test layer | Planned cases and assertions | Acceptance / AB mapping |
|---|---|---|
| **Unit / property** | CSPRNG `32-byte` nonce and `128-bit` `attempt_id` generation; fixed binary serialization against both literal ADR-054 golden vectors plus the planned canonical-UUID vector (ADR-062); reject uppercase, unhyphenated and whitespace-padded UUID text; invalid lengths/unknown operations; selected-version binding (`ADR-048`); Ed25519 verification and Curve25519 rejection; monotonic expiry; ledger state machine/caps; `ADR-046` deadline and backoff boundaries. | `AC-05`, `AB-02`, `AB-04`, `AB-05`, `AB-10` |
| **Protocol / contract** | `buf lint` and `buf breaking` against `main` for challenge/auth protobuf additions (`PG-08`); parser size-limit tests and `go test -fuzz` targets for all challenge request/response decoders. | `AC-05`, `AB-04`, `NFR-13`, `NFR-21` |
| **Component integration (controller + agent, `-race`)** | TLS 1.3 gRPC handshake -> challenge -> Ed25519 proof -> `active` membership check -> `P1-08` netmap stream; `P1-05` enrollment + `ADR-032` fresh-challenge retry; concurrent replay race (`-race`); controller restart invalidating pre-restart challenges and triggering clean reconnect; `disabled`/`expired`/`removed` denial; TLS failure fail-closed (`AB-10`). | `AC-04`, `AC-05`, `AC-07`, `AB-01`, `AB-02`, `AB-10`, `AB-13` |
| **Cloudflare Tunnel integration (`SG-17`)** | Challenge, enrollment, replay rejection, origin auth, source-metadata enforcement, and secret redaction exercised through the `SG-17` tunnel configuration before exposing public tunnel endpoints. | `AC-05`, `SG-17`, `ADR-034` |
| **Abuse suite (`make test-abuse`)** | All mandatory cases above, including non-disclosing `ENROLL`, connection-bound sessions, immediate disable/remove termination, no-common-major failure, version substitution and deadline boundaries (`ADR-046`, `ADR-048`), mapped per `scripts/test-abuse.sh`. | `AB-01`, `AB-02`, `AB-04`, `AB-05`, `AB-10`, `AB-13`, `AB-21` |
| **NAT lab (`make test-lab`, Linux VM)** | Required because `P1-07` touches keys and control protocol (`AGENTS.md`): enroll and authenticate NATed and reachable Linux nodes in `zhlab-` namespaces, verify WireGuard traffic, restart controller, verify reconnect re-authenticates with fresh challenge while preserving established tunnel continuity (`P1-13`). | `AC-05`, `AC-06`, `AC-07` |
| **Performance** | No P1 latency or throughput target claimed (`PG-05` open). | N/A (`PG-05`) |

**Evidence to retain in `MEMORY/records/` (`ADR-025`):** Exact git commit, host OS/kernel, Go toolchain (`go1.27.4` (ADR-053)), full local outputs of `make check`, `make test` (`-race`), `make test-abuse`, and Linux `make test-lab`, plus synthetic-only redacted logs and fuzz corpus summaries.

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| **Phase work** | Implement `P1-07` only after `P0-10` exit is accepted, `P1-05` and `P1-06` dependencies are ready, and blocking gaps `PG-08`, `SG-03`, and `SG-17` are closed. Do not implement P3 node-key rotation/re-auth (`FR-33`) or P5 network lock (`ADR-019`) early. |
| **Deployment / release** | Controller listens on private HTTPS origin TCP `8443` (`initial value`, `ADR-039`) behind `cloudflared` on Cloudflare TCP `443` (or direct public TCP `443`), with authenticated encrypted origin transport (`SG-17`). No changes to release signing (`ADR-028`) beyond `P0-09`/`P5`. |
| **Operation** | Emit `DET-01` (auth/replay/invalid-proof outcomes by network, result, and non-secret node/key ID) and `DET-02` (ledger occupancy, capacity rejections, parser failures). Follow `Q-10` operational log retention (`30 days` `initial value`) and `PG-27`/`PG-29` metric/clock-sync contracts. Never log private keys, signatures, or session tokens (`AB-21`). |
| **Documentation** | Implement the accepted ADR-046/048/054/060 contract only after remaining PG-08 hello/service details, SG-03 measurement/evidence and SG-17 logical connection/deployment questions are resolved. Write generated protocol contracts through `proto/` and review `buf breaking --against '.git#branch=main,subdir=proto'`. Coordinate deliberate protocol/key-management documentation updates; do not modify `docs/PLAN/` or `docs/SECURITY/` incidentally. |
| **Completion record** | Record implementation, review, and local `make` evidence (`ADR-025`) in `MEMORY/records/` and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md` in the same commit. |

### Open decisions blocking or constraining `P1-07`

| Backlog / ADR ID | Exact unanswered question | Affected contract | Needed before |
|---|---|---|---|
| **[PG-08](../../TASKS/BACKLOG.md#plan-gaps)** | ADR-054 settles bytes, operations, direct signing and vectors; hello field validation (Connect service fixed by ADR-067), support windows and P3 key-rotation messages stay open. ADR-083 now fixes hello range validation and the 1.0-only support window, superseding those items. | Sections 05, 09, 14, 19, 21 | Before P1-07 protocol implementation/review |
| **[SG-03](../../TASKS/BACKLOG.md#security-gaps)** | ADR-060 settles initial admission; P1-13 measurement/evidence and P2 candidate/probe/relay budgets stay open. `ADR-046` sets P1 control message, peer, delta, queue, subscription, stream, deadline, and reconnect bounds as `initial value`. | Sections 05, 07, 09, 19, 20 (`AB-04`, `AB-05`) | Before implementation of remaining bounded unauthenticated work; P2 before disco/relay |
| **[SG-17](../../TASKS/BACKLOG.md#security-gaps)** (`ADR-034`, `ADR-049`) | Origin mTLS and conditional trust of overwritten Cloudflare source metadata are decided by `ADR-049`. Remaining: ADR-067 stream-binding implementation/evidence through Cloudflare (a shared origin HTTP/2 socket conveys no authority), certificate issuance/rotation, exact header name and verification test, mandatory-tunnel deployment checks, and enrollment/replay/redaction/stream test evidence. | Sections 04, 07, 08, 18, 20, 21 | Before control/enrollment exposure |
| **[SG-01](../../TASKS/BACKLOG.md#security-gaps)** / **PG-09** | Persisted-cache format and integrity protection; revocation-convergence evidence. Offline lease and expiry rules are decided by `ADR-045`; lease fields and persisted metadata by `ADR-051`. | Sections 10, 14, 19 | `P1-08` / `P1-10` cache implementation and P3 expiry evidence (`AB-13`) |
| **[SG-10](../../TASKS/BACKLOG.md#security-gaps)** (`ADR-038`) | Machine-key recovery and rotation beyond P1, disco-key lifecycle, and Windows/macOS key storage (`P4`); Linux owner-only files settled by `ADR-038`. | Sections 11, 14 | `P1-02` (Linux `AB-20`) / P3–P4 recovery & platforms |
| **[PG-18](../../TASKS/BACKLOG.md#plan-gaps)** (`ADR-032`) | Full lifecycle transitions beyond P1 (`pending` approval, interactive enrollment, P3 node-key re-authentication and rotation, recovery). | Sections 03, 14 | P3 lifecycle/approval work |
| **[PG-19](../../TASKS/BACKLOG.md#plan-gaps)** (ADR-082) | P1 fuzzing is committed-corpus replay plus 60 seconds per parser target. P5 duration, coverage criteria and critical/high finding severity classification remain open. | Sections 20, 21 | P5 fuzz expansion/severity |
| **[PG-05](../../TASKS/BACKLOG.md#plan-gaps)**, **[PG-27](../../TASKS/BACKLOG.md#plan-gaps)**, **[PG-29](../../TASKS/BACKLOG.md#plan-gaps)** | Unmeasured latency/capacity targets (`PG-05`), metric names/label schemas for `DET-01`/`DET-02` (`PG-27`), and log storage/clock-sync operational contract (`PG-29`). | Sections 07, 19, 22 | P1 metrics/logging & performance-dependent gates |
