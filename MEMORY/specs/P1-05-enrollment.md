# 05 — Pre-auth keys and enrollment

**Status:** Specified — needs owner decision

This feature specification defines the target contract for Phase 1 pre-auth key administration and node enrollment (`P1-05`). It connects [card P1-05](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-05--pre-auth-keys-and-enrollment), [Enrollment and node lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [Identity and sessions](../../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), [Key management](../../docs/SECURITY/03-KEY-MANAGEMENT.md), [Data model](../../docs/DATABASE/00-DATA-MODEL.md), and [Management API](../../docs/API/01-MANAGEMENT-API.md) with accepted ADRs ([ADR-026](../DECISIONS.md#adr-026--rbac-default-grants-and-rest-conventions-accepted), [ADR-031](../DECISIONS.md#adr-031--p1-address-allocation-without-reuse), [ADR-032](../DECISIONS.md#adr-032--enrollment-identity-bound-retry-and-opaque-scoped-pre-auth-keys), [ADR-034](../DECISIONS.md#adr-034--cloudflare-accepted-as-a-trusted-edge-for-the-control-plane-and-console)). It is specification material only and does not claim that any runtime enrollment, storage, or protocol behavior is implemented or tested.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P1-05 — Pre-auth keys and enrollment](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-05--pre-auth-keys-and-enrollment); Phase 1, Core Overlay; surfaces: `controller`, `agent`, `db` (plus REST `/api/v1` pre-auth key routes and control-protocol enrollment RPCs). Depends on `P1-02`, `P1-03`, `P1-04`, and the accepted Phase 0 Foundation exit gate. |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-02. |
| Decision status | **Accepted (specification/owner):** ADR-001, ADR-003, ADR-004 (SQLite WAL), ADR-005, ADR-006, ADR-010, ADR-011, ADR-012, ADR-018, ADR-021, ADR-024 (single controller, no HA for 1.0), ADR-025 (no CI for now), ADR-026, ADR-029, ADR-030, ADR-031, ADR-032, ADR-034. **Proposed (unresolved):** ADR-019 (network lock deferred to P5; controller remains fully trusted for membership). **Open blocking gaps:** `PG-01`, `PG-08`, `PG-12`, `SG-02`, `SG-03`, `SG-17` (origin authentication and tunnel tests), plus initial-value confirmation under `SG-15`/`ADR-032`. **Related open gaps:** `PG-18` (P3+ transitions), `SG-01` (offline validity), `SG-05` (DB encryption at rest), `SG-10` (platform key storage). |
| Traceability | **FR:** FR-01, FR-02, FR-05, FR-06, FR-07, FR-10, FR-12, FR-14, FR-22, FR-36, FR-37 (FR-03/FR-04 remain P3 and fail closed in P1). **NFR:** NFR-08, NFR-10, NFR-12, NFR-13, NFR-18, NFR-21, NFR-28, NFR-30. **Constraints:** C-04, C-05, C-06, C-07, C-08, C-09, C-14, C-15, C-16, C-25, C-27, C-28, C-30, C-31, C-32, C-33, C-34, C-37, C-38 (SQLite accepted), C-40. **Acceptance:** AC-04, AC-05, AC-08, AC-18 (P3 extends to AC-16). **Abuse cases:** AB-01, AB-02, AB-04, AB-21 (primary P1 gates); AB-13, AB-15, AB-20, AB-24 (boundaries and regressions). |
| Review roles | Controller/database implementation reviewer, agent/protocol implementation reviewer, security reviewer (credential custody, transactional redemption, replay, redaction), and operator reviewer. No named assignees. |

## 02 — Problem and intended outcome

Phase 1 devices behind NAT need an unattended, outbound-only mechanism to enroll into an operator-created Zedhub network without interactive browser login (scheduled for Phase 3), without uploading node private keys to the controller, and without permitting leaked, expired, revoked, cross-network, or concurrently reused credentials to create unauthorized memberships. At the same time, network interruptions during enrollment must not burn single-use credentials or strand half-created nodes without addresses or audit records.

When implemented after its blocking gaps close, the observable outcomes for `P1-05` will be:
1. Authorized administrators can issue opaque, network-scoped pre-auth keys (single-use by default, or explicitly reusable), inspect non-secret key metadata, and revoke keys with every state-changing admin action and audit event committed atomically.
2. Raw pre-auth key secrets are returned once at issuance and never persisted in plaintext, re-displayed on read/list/idempotent replay, or written to logs, errors, metrics, or test artifacts.
3. A joining `zedhubd` agent generates its keys locally, proves possession of its Ed25519 machine private key over TLS 1.3 gRPC, and redeems a valid pre-auth key in one atomic controller transaction that binds machine public key, WireGuard node public key, and network, allocates stable IPv4/IPv6 addresses (`P1-04`), consumes the key per its mode, and activates the node (`Absent -> active`).
4. Ambiguous network failures during enrollment are safely retried using ADR-032 identity-bound retry without double-consuming single-use keys or creating duplicate nodes; any conflicting identity or tuple is rejected.
5. Expired, revoked, exhausted, wrong-network, tag-requesting, or manual-approval-requiring enrollments fail closed without creating membership or consuming resources.

**Current repository state versus specified target:** As of 2026-12-02, only Phase 0 skeletons, build/check tooling, and placeholder `proto/zedhub/control/v1/control.proto` (`ControlEnvelope`) exist; no runtime controller, SQLite repository, REST handler, or agent enrollment code exists. This specification describes target P1 behavior and belongs in Phase 1 because P1-07 (machine-key auth), P1-10 (Linux agent lifecycle), and P1-12 (`zedhub up`) depend on pre-auth enrollment.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included in P1-05** | Pre-auth key generation (opaque CSPRNG, `>= 256` random bits `initial value`), verifier-only persistence, mandatory expiry (proposed max `24 hours` `initial value`), single-use default and explicit reusable mode, network scoping, revocation, non-secret metadata listing, and `Idempotency-Key` behavior; atomic enrollment transaction binding `(machine_pubkey, node_pubkey, network_id)` with P1-04 IPAM and transactional audit; ADR-032 identity-bound retry; P1 lifecycle transition enforcement (`Absent -> active`, `active -> disabled`, `active/disabled/expired -> removed`, `disabled -> active`, `active -> expired`); explicit rejection of tag requests and manual-approval networks in P1; AB-01 and AB-21 automated abuse tests plus P1-05 contributions to AB-02/AB-04/AB-15/AB-20. |
| **Excluded (later phases or out of scope)** | Interactive browser/OIDC enrollment (`FR-03`, P3); manual approval `pending` state, `POST .../approve`, and `POST .../expire` (`FR-04`, P3); node tags and pre-auth key tag attachment (`P3`); expired node re-authentication and node-key rotation (`PG-18`, P3); local accounts, TOTP, cookies, and general RBAC enforcement (`P3`); API tokens (`P4`); embedded web console UI (`P4`); multi-network node membership (`Q-06`, post-1.0); L2 bridging, mobile clients, third-party VPN compatibility, hosted SaaS dependencies, and Kubernetes operators (`01-PRODUCT-SCOPE.md`). |
| **Prerequisites** | P0 Foundation exit evidence accepted; `P1-01` (SQLite WAL repository and atomic audit); `P1-02` (node-local Ed25519/Curve25519 key generation and private-key protection); `P1-03` (controller bootstrap administration and network creation, subject to `PG-01`); `P1-04` (transactional lowest-free IPAM without reuse under ADR-031). |
| **Blocking open gaps** | `PG-08` (control `.proto` contract and challenge transcript), `SG-02` (challenge nonce lifetime, one-time use, replay cache), `PG-12` (physical SQLite schema, verifier storage format, retry record retention, isolation), `PG-01` (P1 early admin CLI / REST auth contract), `SG-17` (origin authentication between `cloudflared` and controller), `SG-03` (numeric parser/rate/timeout bounds), and confirmation of `ADR-032`/`SG-15` `initial value` numbers. |

## 04 — Actors, ownership and permissions

Authorization follows [Admin RBAC](../../docs/AUTHORIZATION/01-ADMIN-RBAC.md) (accepted by ADR-026). UI hiding is never a control; authorization is enforced on the controller against the resource's real network on every request.

| Actor | Scope | Permitted P1-05 actions | Denied actions and boundaries |
|---|---|---|---|
| **Global `owner`** (including controller-host `zedhub-controller admin ...` bootstrap/break-glass) | Global (all networks) | `preauthkey:create`, `preauthkey:read` (metadata only), `preauthkey:revoke`, `node:read`, `node:update` (disable/enable/rename), `node:delete` (remove). | Cannot export or recover node private keys; cannot retrieve an issued pre-auth key secret after issuance; cannot approve `pending` nodes or apply tags in P1; pre-P3 authentication boundary for CLI/REST remains `PG-01`. |
| **`network-admin`** (P3+ role contract) | One assigned network | `preauthkey:create`, `preauthkey:read` (metadata only), `preauthkey:revoke`, `node:read`, `node:update`, `node:delete` for resources belonging to their network. | Rejected on any other network (`AB-15` cross-network isolation); cannot create networks, grant `network-admin`/`owner`, or mint tags in P1. |
| **`network-auditor`** (P3+ role contract) | One assigned network | `preauthkey:read` (metadata only), `node:read`, `audit:read` within their network. | Denied all mutations (`create`, `revoke`, `disable`, `enable`, `delete`); never sees raw pre-auth secrets. |
| **`member`** (P3+ role contract) | Own nodes in one network | `node:read`, `node:update` (rename/disable own), `node:delete` (own). | Denied all `preauthkey:*` operations (`ADR-026`: members enroll via P3 interactive login, never create pre-auth keys); cannot view or mutate other members' nodes. |
| **Joining / enrolled node (`zedhubd`)** | Self device (untrusted network caller until TLS + Ed25519 challenge verified) | Request challenge, submit signed challenge + pre-auth key + public keys + operation ID to enroll, retry with identical tuple. | Cannot issue, list, or revoke pre-auth keys; cannot choose its own IP addresses or override key's network; cannot self-reactivate `disabled`, `expired`, or `removed` state; cannot set tags. |
| **Local host operator (`zedhub` CLI)** | Agent host | Trigger `zedhub up` enrollment over local socket (`P1-11`), restricted to root/Administrators and explicitly configured operator group (`AB-20`). | Unprivileged local users cannot read machine private keys or invoke enrollment/status (`AB-20`). |
| **Cloudflare Tunnel edge** (ADR-021 / ADR-034) | Control-plane transit | Accepted trusted edge and origin terminator for HTTPS/gRPC on 443. | Can observe/alter pre-auth keys and netmaps in transit in tunnel deployments; does not receive node private keys or user traffic plaintext. Direct public-IP controller remains supported without Cloudflare. |
| **Controller (`zedhub-controller`)** | Installation-wide | Coordination, key verification, IPAM, and membership authority. | Fully trusted for membership until Proposed `ADR-019` network lock (`AB-24` residual risk). |

## 05 — User flows and state transitions

### Primary, denied, interrupted, and retry flows

1. **Normal pre-auth key issuance and single-use enrollment:**
   - Authorized admin requests key creation for network `N` (default `reusable=false`, explicit `expiresAt` within `<= 24h` `initial value`, no tags).
   - Controller validates network `N` exists and does not require unsupported manual approval (or checks at issuance/redemption as specified), generates `>= 256` random bits (`initial value`), stores only the verifier + metadata + audit event in one SQLite WAL transaction, and returns the raw secret once.
   - Operator delivers the secret out-of-band to the host. `zedhub up` passes it to `zedhubd` over the protected local socket (`P1-11`).
   - `zedhubd` ensures local Ed25519 machine key and Curve25519 node key exist (`P1-02`), opens TLS 1.3 gRPC to controller port 443, obtains a fresh challenge, signs the canonical transcript (`ADR-034`, `PG-08`/`SG-02`), and sends the enrollment request with `(preauth_key, machine_pubkey, node_pubkey, optional_disco_pubkey, client_op_id)`.
   - Controller executes one atomic transaction: verifies pre-auth key (exists, matches network `N` or derives `N` from key scope, unexpired, unrevoked, unused), checks network `N` does not require manual approval, verifies `machine_pubkey` is not already bound to another/removed node, allocates lowest-free IPv4/IPv6 (`P1-04`), marks single-use key consumed, creates node in `active` state, stores retry binding, and writes the enrollment audit event. Controller returns assigned addresses, node ID, and node-key validity (`180 days` `initial value`).

2. **Denied flows (fail closed, no partial state, no secret leakage):**
   - **Expired / revoked / consumed / unknown key:** Rejected before allocation; no node row created, no IP allocated, `DET-01` signal emitted with credential identifier hash only.
   - **Concurrent single-use race:** Two agents submit the same single-use key simultaneously with distinct `(machine_pubkey, node_pubkey)` or `client_op_id`. SQLite write serialization (`PG-12`) allows at most one transaction to consume the key; the second observes the key already consumed and fails closed (`AB-01`).
   - **Manual-approval network in P1:** If target network has `require_approval = true` (P3 feature), P1 fails closed without activating the node, creating a `pending` P3 workflow, or consuming a single-use key (`ADR-032`, `09-ENROLLMENT-AND-NODE-LIFECYCLE.md`).
   - **Tag request in P1:** Any tag field on key issuance or node enrollment is rejected (`400`/`422` or gRPC invalid argument) because tag policy belongs to P3 (`ADR-032`).
   - **IPAM address exhaustion (`P1-04`):** Transaction rolls back completely; node is not created and single-use pre-auth key remains unconsumed.
   - **Audit write failure:** Transaction rolls back completely (`NFR-18`); no key issuance, revocation, or enrollment commits without its audit record.
   - **Key revocation after enrollment:** Revoking a pre-auth key blocks all future enrollments using that key, while nodes already enrolled remain `active` until explicitly disabled or removed (`ADR-032`).

3. **Interrupted flow and ADR-032 identity-bound retry:**
   - If the network connection drops or times out after the controller commits the enrollment transaction but before `zedhubd` persists/receives the response, `zedhubd` reconnects with backoff (`SG-03`), obtains a **fresh** machine-key challenge (never replaying the prior challenge, `AB-02`), signs it with the same Ed25519 machine private key, and resubmits the **exact same** `client_op_id` and enrollment tuple `(machine_pubkey, node_pubkey, network_id, credential_id/verifier)`.
   - Controller verifies the fresh machine-key challenge and current membership state:
     - If the node is still `active` and the `(client_op_id, machine_pubkey, node_pubkey, network_id, credential_id)` tuple matches the committed redemption record, controller returns the same non-secret enrollment result (node ID, assigned addresses, validity) without consuming the pre-auth key again or allocating new addresses.
     - If the node was subsequently `disabled`, `expired`, or `removed`, controller rejects activation (`00-IDENTITY-AND-SESSIONS.md`: fresh machine proof does not reactivate non-active membership).
     - If any element of the tuple differs (different `machine_pubkey`, different `node_pubkey`, different `network_id`, or different `client_op_id` against an already-consumed single-use key), controller rejects the request (`AB-01`).

### P1 lifecycle state transitions

Per [Enrollment and node lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md#transition-boundaries) (accepted `PG-18` option A / `ADR-032`), `P1-05` enforces exact lifecycle transitions using the canonical states `pending`, `active`, `expired`, `disabled`, `removed`:

| Initiating actor | Prior state | Authorization | Event | Resulting state | Observable output |
|---|---|---|---|---|---|
| Joining `zedhubd` | `Absent` | Valid unrevoked/unexpired pre-auth key + fresh Ed25519 machine-key challenge + network has manual approval disabled | Atomic redemption + IPAM (`P1-04`) + audit | `active` | Non-secret enrollment result (node ID, assigned IPv4/IPv6, key expiry); audit event recorded |
| Joining `zedhubd` | `Absent` | Network requires manual approval OR key expired/revoked/consumed/invalid OR tags requested | Denied at validation/transaction | `Absent` (no row) | Explicit failure; no IP allocated; single-use key unconsumed (if pre-check/rollback); `DET-01` signal |
| Joining `zedhubd` (retry) | `active` | Same `client_op_id` + identical bound tuple + fresh machine-key proof | Identity-bound retry lookup (`ADR-032`) | `active` (unchanged) | Same non-secret enrollment result; key not re-consumed |
| Admin (`owner`/`network-admin` or host CLI) | `active` | Authorized for node's real network | Disable node + audit + outbox | `disabled` | Node excluded from active netmaps/new subscriptions; existing tunnels fail closed per `SG-01` |
| Admin (`owner`/`network-admin` or host CLI) | `disabled` | Authorized for node's real network + node key unexpired + no approval bypass | Enable node + audit + outbox | `active` | Node eligible for netmap subscription; audit event recorded |
| Admin (`owner`/`network-admin` or host CLI) | `active`, `disabled`, or `expired` | Authorized for node's real network | Remove node + audit + outbox | `removed` (terminal tombstone) | Node removed from active netmaps; IP addresses retained un-reused in P1 (`ADR-031`); audit recorded |
| System / Agent & Controller | `active` | Node-key validity (`180 days` `initial value`) elapsed (`SG-01` clock/offline rules) | Node-key expiry | `expired` | Node denied active netmap/tunnel admission; P1 rejects reactivation until P3 re-authentication |
| Any caller | Any | Any unlisted transition (e.g., `Absent -> pending`, `expired -> active`, `removed -> *`, `disabled -> active` with expired key) | Unlisted in P1 table (`ADR-032`) | Unchanged (denied) | Rejected fail closed; no state mutation |

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| [FR-01](../../docs/PLAN/02-REQUIREMENTS.md) | Bind every pre-auth key and enrolled node to exactly one network (`ADR-010`, `Q-06`). | Key redemption into another network or second-network enrollment for an existing machine identity is rejected. | `P1-05` wrong-network and duplicate-machine unit/repo tests; `AB-01`, `AB-15`. |
| [FR-02](../../docs/PLAN/02-REQUIREMENTS.md) | Issue opaque single-use (default) or explicitly reusable pre-auth keys with mandatory expiry; enforce scope, expiry, use count, and revocation atomically; reject tags in P1 (`ADR-032`). | Issued secret shown once; verifier-only stored; single-use key succeeds at most once under concurrency; tag requests fail in P1. | `P1-05` key-lifecycle, concurrency, and tag-rejection tests; `AB-01`, `AC-04`. |
| [FR-03](../../docs/PLAN/02-REQUIREMENTS.md), [FR-04](../../docs/PLAN/02-REQUIREMENTS.md) | Preserve P3 scope boundary without weakening requirements: interactive login and manual approval (`pending`) are P3 deliverables and must fail closed if configured/requested in P1. | Networks with manual approval enabled cannot activate nodes in P1; no `pending` bypass exists. | `P1-05` approval-enabled network rejection test; `AB-01`. |
| [FR-05](../../docs/PLAN/02-REQUIREMENTS.md) | Enforce the accepted P1 lifecycle states (`active`, `disabled`, `expired`, `removed`) and deny unlisted transitions (`ADR-032`). | Disabled, expired, or removed nodes are denied netmap admission; removed nodes act as terminal tombstones. | `P1-05` lifecycle transition matrix tests; `AB-01`, `AB-13` prep. |
| [FR-06](../../docs/PLAN/02-REQUIREMENTS.md) | Allocate stable IPv4/IPv6 addresses (`P1-04`) atomically inside the enrollment transaction without reuse (`ADR-031`). | Enrolled node has unique stable addresses; IPAM failure rolls back enrollment and leaves single-use key unconsumed. | `P1-05`/`P1-04` IPAM-exhaustion rollback integration test; `AC-04`. |
| [FR-07](../../docs/PLAN/02-REQUIREMENTS.md) | Require outbound TLS 1.3 gRPC on port 443 and Ed25519 machine-key challenge authentication bound to controller attempt/session ID (`ADR-005`, `ADR-034`). | Enrollment without valid TLS and fresh machine-key challenge proof fails closed; replayed proof fails. | `P1-05`/`P1-07` challenge & replay tests (`PG-08`/`SG-02`); `AB-02`, `AC-05`. |
| [FR-10](../../docs/PLAN/02-REQUIREMENTS.md), [FR-12](../../docs/PLAN/02-REQUIREMENTS.md) | Never accept, store, transmit, or return node machine/WireGuard/disco private keys; store only public keys and pre-auth verifiers. | Database inspection, API responses, and gRPC messages contain public keys and verifiers only. | `P1-05` schema/API negative tests and `AB-21` sentinel scans; `AC-04`. |
| [FR-14](../../docs/PLAN/02-REQUIREMENTS.md) | Keep local enrollment triggers (`zedhub up`) behind the protected local socket (`P1-11`). | Unprivileged local users cannot trigger enrollment or read secrets. | `P1-11`/`P1-12` integration tests; `AB-20`, `AC-08`. |
| [FR-22](../../docs/PLAN/02-REQUIREMENTS.md) | Fail closed on invalid credentials, unsupported P1 modes, TLS failure, or incomplete transactions; never fall back to unauthenticated enrollment. | Every error path yields rejected enrollment with zero partial state or plaintext fallback. | Negative suite for `AB-01`, `AB-02`, `AB-04`. |
| [FR-36](../../docs/PLAN/02-REQUIREMENTS.md) | Commit an audit event atomically in the same SQLite transaction as key issuance, key revocation, enrollment, and node lifecycle mutations. | Forced audit-write failure rolls back key/node mutation; no unaudited state change commits. | `P1-05` repository fault-injection tests; `AC-18`, `NFR-18`. |
| [FR-37](../../docs/PLAN/02-REQUIREMENTS.md) | Expose `/api/v1/networks/{net}/preauth-keys` (`GET`, `POST`, `DELETE`) and P1 node lifecycle routes per [Management API](../../docs/API/01-MANAGEMENT-API.md) and [API standards](../../docs/API/00-API-STANDARDS.md). | Routes return RFC 9457 errors, enforce `Idempotency-Key` without replaying one-time secrets, and authorize per-request (`PG-01`). | `P1-05` REST API & `AB-15` cross-network tests; `AB-21`. |

No existing functional requirement is weakened or relaxed by this specification.

## 07 — Quality targets and measurement

Applicable NFRs: `NFR-08` (private keys local), `NFR-10` (no unauthenticated fallback), `NFR-12` (no secrets in telemetry/fixtures), `NFR-13` (bounded/fuzzed parsers), `NFR-18` (atomic audit), `NFR-21` (protocol compatibility), `NFR-28` (API parity and clear pending/denied/failed states), and `NFR-30` (self-hosted, no SaaS dependency).

- **Scale context (`Q-02`):** Small initial target: up to `5` networks, `50` nodes per network, `20` concurrent relayed sessions (`initial targets`).
- **Performance targets (`PG-05`):** No enrollment latency, issuance throughput, or concurrent-join target is approved or claimed here (`PG-05` OPEN). Per [Performance targets and method](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md), future measurements must separate enrollment transaction time from TLS handshake, challenge verification, and netmap delivery, and record hardware, SQLite WAL configuration, and concurrency.
- **Numeric parameters requiring confirmation (`ADR-032`, `SG-15`, `ADR-006`, `API-00`):** Every numeric constant below is an **`initial value`** awaiting owner confirmation in `P1-05` review and `SG-03`/`PG-08`/`SG-02` resolution, not a measured guarantee:

| Parameter | Value and status | Source |
|---|---|---|
| Pre-auth key entropy | At least `256` random bits (`initial value` — to confirm) | `ADR-032`, `SG-15` |
| Pre-auth key maximum validity | `24 hours` (`initial value` — to confirm; applies to single-use and reusable keys) | `ADR-032`, `SG-15` |
| Pre-auth key default reuse mode | Single-use by default; reusable requires explicit admin selection | `ADR-032`, `SG-15` |
| Node-key default lifetime | `180 days` (`initial value`) | `ADR-006` |
| `Idempotency-Key` length / retention | `1` to `128` printable ASCII chars; retained `24 hours` (`initial value`) | `00-API-STANDARDS.md` (`ADR-026`) |
| Pagination `limit` | Default `50`, maximum `200` (`initial values`) | `00-API-STANDARDS.md` (`ADR-026`) |
| Challenge lifetime, parser max bytes, rate limits | **UNRESOLVED** (`SG-02`, `SG-03`) — must be approved before implementation | `TASKS/BACKLOG.md` |

## 08 — Architecture and trust boundaries

```text
+-----------------------------------------------------------------------------+
| Controller administration boundary (PG-01 for P1 bootstrap / P3+ RBAC)      |
|   zedhub-controller admin CLI (root) OR /api/v1/.../preauth-keys (HTTPS)   |
|     -> authorizes caller + real network                                     |
|     -> TX: generate CSPRNG key -> store verifier + audit -> return once     |
+-----------------------------------------------------------------------------+
                     | (out-of-band operator delivery; never logged)
                     v
+-----------------------------------------------------------------------------+
| Agent host (zedhubd, privileged) <--- local socket (P1-11) --- zedhub up  |
|   - Holds Ed25519 machine private key, Curve25519 node/disco private keys   |
|   - Never exports private keys                                              |
+-----------------------------------------------------------------------------+
                     |
                     | Outbound gRPC over TLS 1.3 (port 443)
                     | [Reference ADR-021/034: via Cloudflare edge (trusted    |
                     |  control-plane edge; origin auth OPEN in SG-17)]       |
                     v
+-----------------------------------------------------------------------------+
| zedhub-controller                                                          |
|   1. Issue fresh challenge + attempt/session ID (PG-08 / SG-02)             |
|   2. Verify Ed25519 signature over canonical transcript (ADR-034)           |
|   3. Single SQLite WAL transaction:                                         |
|        - verify pre-auth verifier, network scope, expiry, revocation, uses  |
|        - verify no manual-approval requirement & no tags (P1 fail-closed)    |
|        - bind (machine_pubkey, node_pubkey, network_id) + retry check       |
|        - allocate IPv4/IPv6 (P1-04 / ADR-031)                               |
|        - consume key + create active node + write audit + outbox (ADR-030)  |
+-----------------------------------------------------------------------------+
```

- **Private-key boundary:** Machine, node, and disco private keys remain solely on the generating agent host (`00-ASSETS-AND-TRUST-BOUNDARIES.md`). The controller receives and persists only public keys and pre-auth verifiers.
- **Pre-auth secret boundary:** Raw pre-auth keys exist transiently at issuance (returned once), in out-of-band operator transport, on the joining agent during enrollment, and in transit over TLS 1.3 (including the Cloudflare Tunnel edge in ADR-021 deployments per ADR-034). Neither the controller database nor telemetry stores plaintext pre-auth keys.
- **Plaintext user traffic:** Enrollment carries no user traffic; controller and relays never see plaintext user traffic (`C-25`).
- **Controller trust limit:** Until Proposed `ADR-019` (network lock, P5) is approved and enabled, the controller is fully trusted for membership (`AB-24`).

## 09 — Control protocol contract

Agent enrollment uses outbound gRPC over TLS 1.3 on controller port `443` ([Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md)).

- **Current schema state:** `proto/zedhub/control/v1/control.proto` currently defines only placeholder `ControlEnvelope` (`protocol_major`, `protocol_minor`). No enrollment RPC, challenge message, or session token message is defined yet.
- **Required contract properties (from `00-CONTROL-PROTOCOL.md`, `ADR-032`, `ADR-034`):**
  1. **TLS 1.3 server verification:** Agent verifies the controller's TLS 1.3 certificate and configured hostname; untrusted, expired, wrong-host, or older-TLS attempts fail closed without plaintext fallback (`P1-06`).
  2. **Machine-key challenge binding (`ADR-034`):** Because Cloudflare Tunnel terminates TLS in the reference deployment, the challenge MUST NOT rely on TLS channel binding (e.g., TLS exporters). Instead, the agent signs with its Ed25519 machine private key a canonical, domain-separated application transcript bound to a controller-created authentication-attempt/session identifier (`ADR-034`).
  3. **Enrollment request payload (semantic requirements):** Proven machine public key (authenticated via challenge signature), Curve25519 WireGuard node public key (and optional disco public key slot if included in P1 schema), opaque pre-auth key secret, client operation identifier (`client_op_id`) for ADR-032 identity-bound retry, and explicit empty/absent tags in P1 (any requested tags rejected).
  4. **Server-derived tenancy:** Controller determines the target network from the pre-auth key's immutable scope (or rejects if a caller-supplied network ID mismatches). A caller-supplied network ID never overrides credential scope.
  5. **Parser bounds and compatibility:** Every message and string/bytes field (pre-auth key length, public key exact byte lengths: 32 bytes Ed25519 / 32 bytes X25519, `client_op_id` bound, collection counts) MUST have explicit pre-allocation size limits and a Go fuzz target when introduced (`C-28`, `AB-04`). Schema changes in `zedhub.control.v1` MUST pass `buf lint` and `buf breaking` (`C-34`).
- **Explicitly OPEN blocking wire items (must be closed before P1-05/P1-06/P1-07 implementation):**
  - `PG-08`: Exact protobuf service/RPC names, message fields, canonical challenge transcript fields/encoding and domain separator, enrollment-to-session handoff, and protocol version negotiation.
  - `SG-02`: Challenge nonce construction, lifetime, one-time atomic consumption, concurrent verification rules, outstanding-attempt caps, restart invalidation, and replay-cache retention.
  - `SG-03`: Concrete byte limits, timeouts, retry backoff/jitter, and rate limits for unauthenticated/enrollment RPCs.
  - `SG-17`: Origin authentication method between `cloudflared` and `zedhub-controller`, and integration tests through Cloudflare Tunnel for enrollment, replay, and redaction.

## 10 — Data plane and WireGuard

Enrollment itself carries no WireGuard user traffic. Its data-plane obligations are indirect and strict:
- Enrollment registers the node's Curve25519 WireGuard public key and binds its assigned IPv4/IPv6 addresses (`P1-04`, `ADR-031`) into persistent controller state.
- Netmap compilation (`P1-08`) and peer admission (`P1-09`) MUST admit only nodes in lifecycle state `active` with unexpired node keys; `pending`, `expired`, `disabled`, and `removed` nodes receive no WireGuard peer visibility or tunnel `AllowedIPs`.
- Per `C-26` and `ADR-029`, peer `AllowedIPs` equal only that peer's assigned addresses (no broad prefixes), and receiving-agent packet filtering enforces default deny (`PG-04` P1 ICMP/ICMPv6 echo grants only).
- Failure to enroll or authenticate control fails closed with zero WireGuard peers installed and no plaintext or unauthenticated fallback (`FR-22`).

## 11 — Agent and local host integration

- **`zedhubd` key custody (`P1-02`):** `zedhubd` generates and retains the Ed25519 machine key, Curve25519 WireGuard node key, and Curve25519 disco key locally before attempting enrollment. Private keys never leave the host. Local storage protection details across platforms remain `SG-10` (`P1` Linux; `P4` Windows/macOS).
- **Local control boundary (`P1-11`, `P1-12`):** Enrollment is initiated via `zedhub up` communicating over the Linux local control socket restricted to `root` and an explicitly configured operator group (`C-29`, `AB-20`). Unprivileged local users cannot read private keys, supply or inspect pre-auth keys, or trigger enrollment. Exact Linux socket path, ownership, and permissions remain open under `SG-06`.
- **Credential hygiene during enrollment (`AB-21`):** Pre-auth keys passed to `zedhub up` / `zedhubd` MUST NOT be written to daemon logs, error messages, `zedhub status` output, crash dumps, or persistent plaintext agent config files after redemption. `zedhub up` should accept the key via a mechanism that avoids exposing it in process lists or shell history where specified by `P1-12` (e.g., file/stdin/env contract to be finalized in `P1-12`), and clear in-memory buffers when done.
- **Client retry state:** To perform `ADR-032` identity-bound retry across timeouts or daemon restarts during an ambiguous enrollment attempt, `zedhubd` preserves its generated machine/node keys and uses a stable `client_op_id` per enrollment attempt until enrollment succeeds or fails terminally (e.g., rejected/expired/revoked key).

## 12 — NAT traversal, roaming and path selection

Not applicable to `P1-05`. Enrollment uses outbound gRPC over TLS 1.3 to the reachable controller (`C-05`, `ADR-021`) and requires no STUN, ICE/disco probing, endpoint candidates, or router port mapping. NAT traversal, disco keys on the wire, and path selection belong to Phase 2 ([NAT traversal](../../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), `PG-10`, `PG-13`, `SG-11`).

## 13 — Relay behavior and resource limits

Not applicable to `P1-05`. `zedhub-relay` forwards WireGuard ciphertext only (`ADR-008`) and is introduced in Phase 2 (`PG-11`, `SG-04`). Relays never process pre-auth keys, never authenticate enrollment, and never store or distribute membership state.

## 14 — Keys, enrollment and lifecycle

| Key / credential | Algorithm / form | Custody & storage | P1-05 lifecycle rules |
|---|---|---|---|
| **Pre-auth key** | Opaque CSPRNG token, `>= 256` random bits (`initial value`) | Returned once at creation; controller stores cryptographic verifier only (exact verifier algorithm/column format: `PG-12`). Never logged or persisted in plaintext. | Immutable network scope (`ADR-010`, `ADR-032`); mandatory `expires_at` (`<= 24 hours` proposed max `initial value`); `single-use` default or explicit `reusable`; revocable by admin (`preauthkey:revoke`). P1 rejects tag requests (`ADR-032`). Renewal issues a new key. Revocation blocks future enrollments only; already-enrolled nodes require disable/remove. |
| **Machine key** | Ed25519 keypair (`ADR-006`) | Private key stays on generating node (`SG-10`); controller stores public key only. | Long-lived device identity bound to one network at enrollment. Proves identity by signing controller challenge (`ADR-034`, `PG-08`, `SG-02`). Machine key rotation/recovery beyond P1 remains `PG-18` / `SG-10`. |
| **Node key** | Curve25519 WireGuard keypair (`ADR-006`) | Private key stays on generating node (`SG-10`); controller stores public key + expiry. | Bound at enrollment with default `180 days` lifetime (`initial value`). Expiry transitions `active -> expired` and forces P3 re-authentication (`PG-18`); P1 rejects reactivation of `expired` nodes. Offline expiry enforcement remains `SG-01`. |
| **Disco key** | Curve25519 keypair (`ADR-006`) | Private key stays on generating node; public key optional/stored for P2 if generated in P1-02. | Not used in P1 overlay or enrollment authorization; P2 traversal probing only (`PG-10`, `SG-11`). |

**Key lifecycle guarantees:**
- Possession of a WireGuard node key never satisfies machine-key challenge authentication (`ADR-005`).
- Possession of a valid pre-auth key never permits uploading a private key, bypassing manual-approval failure in P1, or bypassing `disabled`/`expired`/`removed` state.
- Removed machine/node identities remain terminal tombstones in P1 (`09-ENROLLMENT-AND-NODE-LIFECYCLE.md`); re-enrolling a replacement or wiped host uses fresh locally generated keys and a new authorized pre-auth key (`PG-18` governs future recovery).

## 15 — Identity, admin authorization and network ACL

- **Management authorization (`ADR-026`):**
  - Pre-auth key routes check `preauthkey:read`, `preauthkey:create`, `preauthkey:revoke` against the target network's real ownership.
  - Node lifecycle routes check `node:read`, `node:update`, `node:delete` against the node's real network.
  - Pre-P3 bootstrap admin boundary: `PG-01` MUST define how `zedhub-controller admin ...` and any P1-exposed `/api/v1` management routes authenticate and authorize callers before P3 local accounts/TOTP/sessions exist. No unauthenticated `/api/v1` management fallback is permitted (`P1-03`, `00-IDENTITY-AND-SESSIONS.md`).
- **Packet ACL separation (`ADR-029`, `PG-04`):**
  - Successful enrollment (`Absent -> active`) grants **zero** packet reachability to other peers by itself.
  - Under `ADR-029`, until the P3 ACL compiler exists, traffic between two active nodes requires an explicit, audited admin grant between those two named nodes for ICMP/ICMPv6 echo, enforced inbound by the receiving agent.
  - Pre-auth keys never confer admin roles (`ADR-026`) and never carry ACL tags in P1 (`ADR-032`).

## 16 — Data model, transactions and migration

Logical entities from [Data Model](../../docs/DATABASE/00-DATA-MODEL.md) affected by `P1-05` (using SQLite WAL per accepted `ADR-004`/`ADR-024`; physical DDL, column types, verifier hash format, tombstone retention, and migration tooling remain **OPEN under `PG-12`**):

| Logical entity | Required facts for P1-05 | Key invariants & constraints |
|---|---|---|
| **Networks** | Network ID, name, IPv4/IPv6 prefixes (`P1-04`), `require_approval` flag, key-expiry setting. | Parent tenancy boundary (`ADR-010`). P1 enrollment fails closed if `require_approval` is enabled. |
| **Pre-auth credentials** | Credential ID, `network_id`, cryptographic verifier (never raw secret), `reusable` boolean (default false), `use_count` / `consumed_at`, `created_at`, `expires_at` (mandatory), `revoked_at`, `created_by` actor metadata. No tags persisted/accepted in P1. | Foreign key to `Networks`; verifier lookup indexed; single-use consumption atomic under concurrent transactions (`AB-01`). |
| **Nodes** | Node ID, `network_id`, `machine_pubkey` (Ed25519), `state` (`active`/`disabled`/`expired`/`removed` in P1), metadata (name, timestamps). | Foreign key to `Networks`; unique `machine_pubkey` binding across baseline (`Q-06` one network per node; removed tombstone prevents silent reuse). |
| **Node public-key history** | Node ID, `node_pubkey` (Curve25519), optional `disco_pubkey`, `created_at`, `expires_at` (`180 days` `initial value`). | Foreign key to `Nodes`; public keys only, never private keys (`NFR-08`). |
| **Address allocations** | `network_id`, `node_id`, assigned IPv4 and IPv6 (`P1-04`). | Unique per `(network_id, ip)` for all non-released allocations; P1 retains removed nodes' allocations (`ADR-031`). |
| **Enrollment retry bindings** (`ADR-032`) | `client_op_id`, `credential_id`, `network_id`, `machine_pubkey`, `node_pubkey`, resulting `node_id`, committed timestamp. | Unique binding per `(client_op_id, machine_pubkey)` / redemption record so retries return the exact non-secret result only for identical tuple + active state; retention/cleanup policy is `PG-12`. |
| **REST idempotency records** (`ADR-026`) | `idempotency_key`, caller identity, route, SHA-256 request body hash, status/sanitized response (without one-time secret), `expires_at` (`24h` `initial value`). | Scoped to caller + route; body mismatch returns `422`; replay of `POST .../preauth-keys` omits the raw secret (`00-API-STANDARDS.md`). |
| **Audit events** | Event ID, actor, action (`preauthkey.create`, `preauthkey.revoke`, `node.enroll`, `node.disable`, `node.enable`, `node.remove`), `network_id`, target ID, outcome, timestamp. | Committed in the exact same SQLite WAL transaction as the mutation (`NFR-18`); never contains raw pre-auth keys or private keys. |
| **Netmap outbox** (`ADR-030`) | Monotonic outbox record / revision trigger for committed node activations, disables, and removals. | Written in the same transaction as enrollment/lifecycle mutation + audit event so uncommitted changes never publish (`PG-09`). |

**Required atomic transactions:**
1. **Create pre-auth key:** Validate authz + inputs -> insert verifier + metadata -> insert audit event -> (optional) store idempotency record -> commit -> return raw secret once.
2. **Revoke pre-auth key:** Validate authz + network ownership -> set `revoked_at` -> insert audit event -> commit.
3. **Enroll node (`ADR-032`):** Begin write transaction -> check `client_op_id` retry binding (if hit: verify exact tuple & current `active` state, commit/return without re-consuming) -> else verify key (network match, `expires_at > now`, `revoked_at IS NULL`, `NOT consumed` if single-use) -> verify network does not require manual approval -> verify `machine_pubkey` not bound to any existing/removed node -> allocate IPv4/IPv6 (`P1-04`) -> mark single-use key consumed (or increment `use_count`) -> insert node (`active`) + public key (`expires_at`) + retry binding + audit event + outbox entry -> commit. Any error rolls back the entire transaction.

## 17 — REST API, CLI and console

### REST API (`/api/v1`)

All endpoints follow [API standards](../../docs/API/00-API-STANDARDS.md) (RFC 9457 Problem Details errors, `camelCase` JSON, UTC RFC 3339 timestamps, `Cache-Control: no-store`, cursor pagination `limit` default 50 / max 200 `initial values`, per-request authorization against real resource network):

| Method & path | Permission | P1-05 contract & errors |
|---|---|---|
| `GET /api/v1/networks/{net}/preauth-keys` | `preauthkey:read` | Lists non-secret key metadata (`id`, `networkId`, `reusable`, `useCount`, `consumedAt`, `createdAt`, `expiresAt`, `revokedAt`). Never returns raw secret or verifier. |
| `POST /api/v1/networks/{net}/preauth-keys` | `preauthkey:create` | Creates key with mandatory `expiresAt` (`<= 24h` from creation, `initial value`) and optional `reusable` (default `false`). Rejects any `tags` field in P1 (`400`/`422`). Returns raw key once in `201 Created`. Supports `Idempotency-Key` (1–128 printable ASCII, `24h` `initial value`); replay with same key+body returns non-secret metadata + Problem Detail stating secret was already delivered; different body returns `422`. |
| `DELETE /api/v1/networks/{net}/preauth-keys/{key}` | `preauthkey:revoke` | Revokes key for target network `{net}` (`200`/`204`), preventing future enrollment. Cross-network `{key}` IDs fail closed (`403`/`404` per `API-00`/`RBAC-01` isolation rules). |
| `GET /api/v1/networks/{net}/nodes`, `GET .../nodes/{node}` | `node:read` | Inspects enrolled nodes, lifecycle `state`, assigned addresses, public keys only, and `expiresAt`. |
| `POST /api/v1/networks/{net}/nodes/{node}/disable`, `.../enable` | `node:update` | Transitions `active <-> disabled` (enforcing unexpired node key on enable). |
| `DELETE /api/v1/networks/{net}/nodes/{node}` | `node:delete` | Transitions node to terminal `removed` tombstone (`ADR-031` preserves IP allocations in P1). |

Routes `POST .../approve`, `POST .../expire`, and tag updates via `PATCH .../nodes/{node}` remain **P3** (`01-MANAGEMENT-API.md`). Exposure of `/api/v1` in P1 requires resolving `PG-01` authentication first; until then, controller-host `zedhub-controller admin ...` (`P1-03`) performs bootstrap/break-glass key issuance and node administration with atomic audit (`ADR-026`).

### CLI and console

- **Controller CLI (`P1-03`):** `zedhub-controller admin ...` acts as host-root `owner` (`ADR-026`) for P1 pre-auth key creation, listing, revocation, and node disable/enable/remove, writing audit events with the host command as actor (`PG-01`).
- **Agent CLI (`P1-12`):** `zedhub up` triggers local daemon enrollment via the restricted local socket (`P1-11`). CLI output and logs never echo the pre-auth key or private keys (`AB-21`).
- **Embedded console (`P4`):** Deferred to Phase 4 (`00-CONSOLE.md`, `ADR-018`). Every P1-05 console action maps 1:1 to the REST routes above, displaying one-time secrets at issuance only and exposing explicit loading/empty/denied/failed states.

## 18 — Addressing, routing and DNS

- **Addressing (`P1-04`, `ADR-031`):** Enrollment triggers transactional lowest-free IPv4 allocation from the network's admin-selected prefix (default carved from `100.64.0.0/10`) and IPv6 allocation from the network's random `/48` ULA prefix. If either pool is exhausted, enrollment fails and rolls back without consuming a single-use pre-auth key. Removed nodes' addresses remain reserved (no reuse in P1). Eligible prefix lengths and host-overlap detection remain `PG-16` in the `P1-04` spec.
- **Routing and DNS:** Subnet/exit routing (`P4`, `PG-16`) and internal DNS (`P3`, `PG-17`) are out of scope for `P1-05`.

## 19 — Failures, recovery and compatibility

| Failure class | Required behavior |
|---|---|
| **Controller loss or partition** | New pre-auth key issuance, revocation, and new enrollments fail closed (no offline enrollment). Already-enrolled `active` nodes continue using their last authorized netmap subject to `SG-01` validity rules. |
| **Relay / direct-path loss** | Enrollment requires outbound TLS 1.3 reachability to the controller (`ADR-021`); relays are not part of enrollment. Unreachable controller fails closed without plaintext fallback. |
| **Host interruption** | **Agent crash/timeout mid-enrollment:** `zedhubd` retains its locally generated keys and `client_op_id`, reconnects with backoff (`SG-03`), obtains a fresh challenge (`AB-02`), and performs ADR-032 identity-bound retry. **Controller crash mid-transaction:** SQLite WAL rolls back uncommitted changes so no partial node, orphaned IP, consumed key, or unaudited mutation exists. |
| **Clock skew** | Pre-auth key `expires_at` is enforced exclusively against the controller's clock at redemption; an agent's skewed clock cannot extend an expired key. Controller/agent skew handling for node-key expiry and challenge validity remains open under `SG-01`, `SG-02`, and `PG-29`. |
| **Mixed versions** | Protocol `zedhub.control.v1` checks `buf breaking` compatibility within `v1`; incompatible major versions or missing required fields fail closed (`PG-08` owns version negotiation). Pre-P3 REST/gRPC callers attempting P3 features (tags, approval) fail explicitly rather than being silently ignored. |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| **AB-01** | Network membership & pre-auth keys; attacker submits leaked, expired, revoked, wrong-network, or consumed key, races concurrent single-use joins, requests tags, or joins an approval-required network. | `SC-03`, `SC-10`: `>= 256`-bit opaque key (`initial value`), verifier-only storage, mandatory `<= 24h` expiry (`initial value`), immutable network scope, atomic SQLite transaction, identity-bound retry (`ADR-032`), fail-closed P1 rejection of tags/approval. | `DET-01`: failed/repeated enrollment and unexpected admissions grouped by network, result, and credential identifier hash (never raw key). | **P1 primary gate** (`TestAB01_*` below). |
| **AB-02** | Device identity & control session; attacker replays captured Ed25519 challenge proof, substitutes another machine/node/session context, or signs with WireGuard node key instead of machine key. | `SC-02`: TLS 1.3 + Ed25519 machine-key signature over canonical transcript bound to controller attempt/session ID (`ADR-034`), single-use challenge consumption (`PG-08`/`SG-02`). | `DET-01`: replay, unknown-key, and invalid-proof rejections. | **P1 (`P1-07` & `P1-05` integration)** (`TestAB02_*` below). |
| **AB-04** | Controller/agent availability; hostile caller sends oversized pre-auth key strings, malformed keys, truncated protobufs, or invalid REST JSON. | `SC-08`: explicit pre-allocation size limits on all enrollment/control parsers, bounded REST bodies, Go fuzz targets from introduction (`SG-03`). | `DET-02`: rejected sizes and parsing failures. | **P1 (`P1-06` & `P1-05`)** (`TestAB04_*` below). |
| **AB-21** | Secrets in telemetry; caller triggers issuance, replay, invalid-key errors, panic/debug paths, or `Idempotency-Key` replay to leak raw pre-auth key, verifier, or private keys. | `SC-11`: raw key returned once at creation only; never stored in plaintext, never replayed on `Idempotency-Key` (`API-00`), excluded from structured logs, errors, metrics, audit payloads, and fixtures. | `DET-08`: synthetic canary sentinel scans across logs, errors, metrics, DB dumps, and test output. | **P1 primary gate** (`TestAB21_*` below). |
| **AB-15** | Tenant isolation; caller substitutes another network's `{net}` or `{key}`/`{node}` ID in REST/admin calls or attempts cross-network enrollment. | `SC-10`, `SC-12`: per-request authorization against real resource network; key scope immutable. | `DET-07`: denied cross-scope requests. | **P1 early regression** for any exposed routes (`P3` full RBAC matrix). |
| **AB-20** | Agent host privilege boundary; unprivileged local user invokes `zedhub up` enrollment or reads machine private keys. | `SC-14`: local socket restricted to root/Administrators + configured operator group (`P1-11`); private-key file permissions (`P1-02`, `SG-10`). | `DET-09`: denied local access. | **P1 (`P1-11`/`P1-02`)**. |
| **AB-13** | Membership lifetime; `disabled`, `expired`, or `removed` node attempts enrollment retry or challenge reconnect to regain `active` state. | `SC-04`: challenge auth never overrides lifecycle state; P1 denies `expired -> active` and `removed -> *`. | `DET-06`: expired/disabled/removed rejection. | **P1 lifecycle test**; full offline expiry test in **P3 (`SG-01`)**. |
| **AB-24** | Compromised controller or trusted Cloudflare edge (`ADR-034`) alters/reads pre-auth key or admits rogue node. | `SC-17`: explicitly documented baseline trust limit (`ADR-034` for edge, `AB-24` for controller until Proposed `ADR-019`). | `DET-06`, `DET-10`: audit & DB integrity checks (controller logs untrusted if controller compromised). | **P5 (`AB-24`)**; trust boundary documented in P1. |

### Mandatory abuse-case test list (`P1-05`)

All tests below use synthetic test keys/sentinels only (never real credentials) and are required before `P1-05` can enter `DONE`:

1. **`TestAB01_PreAuthKey_ExpiredRejected`** — Expired single-use and reusable keys are rejected at enrollment; no node row, IP allocation, or key consumption occurs; `DET-01` metric/log records failure with credential hash only.
2. **`TestAB01_PreAuthKey_RevokedRejected`** — Revoking a valid key immediately prevents new enrollments; already-enrolled nodes from an earlier reusable use remain `active` until separately disabled/removed.
3. **`TestAB01_PreAuthKey_WrongNetworkRejected`** — Key scoped to Network A cannot enroll into Network B, even if caller supplies Network B's ID; key remains unconsumed/scoped to A.
4. **`TestAB01_PreAuthKey_SingleUseConcurrentRace`** — Spawn concurrent goroutines (`go test -race`) submitting the same single-use key with distinct machine identities/tuples against real SQLite WAL; assert **exactly one** succeeds and all others fail closed with zero duplicate nodes or IPs.
5. **`TestAB01_PreAuthKey_ReusableRespectsExpiryAndRevocation`** — Explicitly reusable key permits multiple distinct nodes up to expiry/revocation, then fails closed thereafter.
6. **`TestAB01_PreAuthKey_IdentityBoundRetryIdempotent`** — After simulated post-commit response loss, resubmitting the same `client_op_id`, exact `(machine_pubkey, node_pubkey, network_id, credential_id)`, and a **fresh** machine-key signature returns the identical non-secret node/IP result without re-consuming a single-use key.
7. **`TestAB01_PreAuthKey_RetryTupleMismatchRejected`** — Retrying with the same single-use key/operation ID but an altered `node_pubkey`, altered `machine_pubkey`, altered `network_id`, or after the node has been `disabled`/`removed`, fails closed.
8. **`TestAB01_PreAuthKey_ManualApprovalAndTagsFailClosedInP1`** — Attempting enrollment into a network with manual approval enabled fails closed without creating a `pending` or `active` node and without consuming a single-use key; requesting tags at key issuance or enrollment fails closed.
9. **`TestAB01_PreAuthKey_IPAMExhaustionRollsBackAtomically`** — When the network's IPv4 prefix is full (`P1-04`), enrollment rolls back completely: no node row exists and the single-use pre-auth key remains unconsumed.
10. **`TestAB01_AuditFailureRollsBackMutation`** — Inject SQLite audit-write failure during key creation, key revocation, enrollment, and node disable/remove; assert the entire mutation rolls back.
11. **`TestAB02_Enrollment_ChallengeReplayAndKeySubstitutionRejected`** — Replaying a challenge proof on retry or reconnect, submitting a modified challenge or wrong/substituted machine key, concurrent replay of one nonce, or signing with the WireGuard node key instead of the Ed25519 machine key fails closed with zero stream or membership mutation (`PG-08`/`SG-02`).
12. **`TestAB04_Enrollment_OversizedAndMalformedInputsBounded`** — Oversized pre-auth keys, malformed key lengths, invalid UTF-8/JSON, and fuzzed protobuf enrollment inputs fail before unbounded allocation and mutate no state.
13. **`TestAB21_Enrollment_NoSecretsInStorageOrTelemetry`** — Using synthetic sentinel pre-auth keys and private keys: assert SQLite DB dump/queries contain no plaintext pre-auth key or private key; assert REST `GET`/`Idempotency-Key` replay never returns the secret; assert captured logs, errors, metrics, and audit records across success, failure, and panic recovery contain zero sentinels.
14. **`TestAB15_PreAuthKey_CrossNetworkAPIIsolation`** — For any REST `/api/v1/networks/{net}/preauth-keys` route exposed in P1, verify callers authorized only for Network A cannot list, create, or revoke keys in Network B (`PG-01`).

## 21 — Test plan, acceptance and evidence

No test below has been executed by authoring this specification. Per [Test Strategy](../../docs/TESTING/00-TEST-STRATEGY.md) and [Acceptance Criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), completion of `P1-05` requires passing evidence across:

| Test layer | Planned cases and assertions | Acceptance / AB mapping |
|---|---|---|
| **Unit / property** | CSPRNG key entropy (`>= 256` bits `initial value`), mandatory expiry validation (`<= 24h` `initial value`), verifier hashing/constant-time verification, P1 lifecycle transition guard matrix, tuple-equality checks for retry. | `AC-04`, `AB-01` |
| **Storage integration (real SQLite WAL)** | Key creation/revocation/expiry persistence across restart; concurrent single-use redemption (`-race`); IPAM exhaustion rollback; audit-write failure rollback; identity-bound retry lookup; DB inspection confirming zero plaintext secrets or node private keys. | `AC-04`, `AC-18`, `AB-01`, `AB-21`, `NFR-18` |
| **Protocol / contract** | `buf lint` and `buf breaking` on enrollment `.proto` (`PG-08`); bounded parser tests and Go fuzz targets (`go test -fuzz`) for enrollment messages. | `AC-05`, `AB-04`, `NFR-13`, `NFR-21` |
| **Component integration** | End-to-end controller + agent enrollment over TLS 1.3 gRPC with fresh Ed25519 challenge (`PG-08`/`SG-02`); simulated disconnect + identity-bound retry; REST `/api/v1/networks/{net}/preauth-keys` `Idempotency-Key` secret-omission replay & RFC 9457 error formatting; cross-network isolation (`PG-01`). | `AC-04`, `AC-05`, `AB-01`, `AB-02`, `AB-15`, `AB-21` |
| **Abuse suite (`make test-abuse`)** | Automated `TestAB01*`, `TestAB02*`, `TestAB04*`, `TestAB21*` tests mapped per `scripts/test-abuse.sh`. | `AB-01`, `AB-02`, `AB-04`, `AB-21` |
| **NAT lab (`make test-lab`, Linux VM)** | Required because `P1-05` touches keys, enrollment, and control protocol (`AGENTS.md`): enroll NATed and reachable Linux agents via pre-auth key in `zhlab-` namespaces, verify `active` overlay connectivity (`P1-13`). | `AC-04`, `AC-06` |
| **Performance** | No P1 performance target claimed (`PG-05` open). | N/A (`PG-05`) |

**Evidence to retain in `MEMORY/records/`:** Exact git commit, host OS/kernel, Go toolchain version, full outputs of `make check`, `make test`, `make test-abuse`, and Linux `make test-lab` (ADR-025), plus synthetic-only redacted logs confirming zero secret leakage.

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| **Phase work** | Implement `P1-05` only after P0 exit gate is accepted, `P1-02`, `P1-03`, and `P1-04` are `DONE`, and all blocking open gaps below are resolved. Do not implement P3 interactive login, manual approval, or tags early. |
| **Deployment / release** | Reference deployment places controller behind Cloudflare Tunnel (`ADR-021`, `ADR-034`) with gRPC enabled on port 443; direct public-IP controller remains supported. Origin auth between `cloudflared` and controller must be configured per `SG-17`. |
| **Operation** | Emit `DET-01` signals (network, result, credential identifier hash, never raw key). Audit retention (`1 year` `initial value`) and operational log retention (`30 days` `initial value`) follow `Q-10`. Backups include verifier and membership tables (`PG-21`/`PG-22`), never node private keys (`AB-22`). |
| **Documentation** | Update OpenAPI specs (`01-MANAGEMENT-API.md` L13) for P1 pre-auth key routes when implemented; record completion in `MEMORY/records/`. Do not edit `docs/PLAN/` or `docs/SECURITY/` as a side effect of implementation. |
| **Completion record** | Record implementation, review, and local `make` evidence (`ADR-025`) in `MEMORY/records/` and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md` in the same commit. |

### Open decisions blocking or constraining P1-05

| Backlog / ADR ID | Exact unanswered question | Affected contract | Needed before |
|---|---|---|---|
| **[PG-08](../../TASKS/BACKLOG.md#plan-gaps)** | Exact protobuf RPCs/messages for challenge and enrollment, canonical domain-separated transcript fields/encoding (`ADR-034`), challenge-to-session handoff, and protocol version negotiation. | Section 09, 19, 21 | `P1-05` / `P1-06` / `P1-07` enter WIP |
| **[SG-02](../../TASKS/BACKLOG.md#security-gaps)** | Challenge nonce construction, lifetime, one-time atomic verification, concurrency/outstanding-attempt caps, restart invalidation, and replay-cache retention. | Section 09, 20 (`AB-02`) | `P1-05` / `P1-07` enter WIP |
| **[PG-12](../../TASKS/BACKLOG.md#plan-gaps)** | Physical SQLite schema: primary-key types, pre-auth verifier hash/KDF format, enrollment retry-tuple table and retention, removed-node tombstone retention, migration tooling, and write-transaction isolation. | Section 14, 16, 21 | `P1-01` / `P1-05` enter WIP |
| **[PG-01](../../TASKS/BACKLOG.md#plan-gaps)** | Interim authentication/authorization contract for `zedhub-controller admin ...` and any P1-exposed `/api/v1` management routes prior to P3 local accounts and RBAC. | Section 04, 15, 17 | `P1-03` / `P1-05` enter WIP |
| **[SG-17](../../TASKS/BACKLOG.md#security-gaps)** (`ADR-034`) | Exact origin authentication method between `cloudflared` and `zedhub-controller`, and required Cloudflare Tunnel tests for enrollment, replay, redaction, and long-lived streams. | Section 08, 09, 21 | `P1-05` / `P1-06` / `P1-07` expose enrollment/control |
| **[SG-15](../../TASKS/BACKLOG.md#security-gaps)** (`ADR-032`) | Owner confirmation of `initial value` numbers (`>= 256` random bits, `24 hours` proposed max validity, single-use default); interactive enrollment binding (`P3`) and API tokens (`P4`) stay deferred. | Section 07, 14, 17 | `P1-05` readiness sign-off |
| **[SG-03](../../TASKS/BACKLOG.md#security-gaps)** | Concrete numeric bounds for enrollment/control parser max sizes, string/byte limits, request timeouts, retry backoff/jitter, and enrollment rate limits. | Section 07, 09, 20 (`AB-04`) | `P1-05` / `P1-06` enter WIP |
| **[PG-18](../../TASKS/BACKLOG.md#plan-gaps)** (`ADR-032`) | Complete lifecycle matrix beyond P1, pending approval/rejection, interactive login callback, node-key re-authentication and rotation (`P3`), recovery, and revocation distribution timing. | Section 05, 14 | P3 lifecycle/approval work (`P1` subset settled by `ADR-032`) |
| **[SG-01](../../TASKS/BACKLOG.md#security-gaps)** | Offline node-key expiry enforcement, cached-netmap validity, clock-skew tolerance (`PG-29`), and revocation convergence bounds. | Section 14, 19 | `P1-08` / `P1-10` and P3 expiry (`AB-13`) |
| **[SG-05](../../TASKS/BACKLOG.md#security-gaps)** & **[SG-10](../../TASKS/BACKLOG.md#security-gaps)** | Database encryption-at-rest (`SG-05`) and platform-specific local private-key storage (`SG-10`, Linux in P1). | Section 11, 16 | `P1-01` (`SG-05` scope) / `P1-02` (`SG-10` Linux) |
| **[PG-19](../../TASKS/BACKLOG.md#plan-gaps)** | Phase-specific parser fuzzing evidence bar and severity classification. | Section 20, 21 | `P1-06` / `P1-05` parser acceptance |
