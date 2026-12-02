# 06 — Bounded Control Protocol and TLS Transport

**Status:** Specified — needs owner decision (blocked on `PG-08`, `SG-17`, `PG-07` remaining tunnel verification, `PG-11`, and remaining `SG-03` unauthenticated CPU budgets before implementation).

This feature specification defines the Phase 1 target contract for [P1-06 — Bounded control protocol and TLS transport](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-06--bounded-control-protocol-and-tls-transport). It specifies the outbound TLS 1.3 transport, the single shared controller HTTPS/HTTP/2 endpoint (`ADR-039`), the enforcement points for all `ADR-046` numeric bounds, deadlines, and reconnect backoff rules, parser size limits and fuzzing obligations (`Hard rule 9`, `AB-04`), fail-closed transport behavior (`Hard rule 3`, `AB-10`), and protobuf compatibility rules (`Hard rule 16`). This document describes target behavior only; no runtime TLS listener, gRPC control service, or bounded parser is implemented or tested as of the 2026-12-02 baseline.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P1-06 — Bounded control protocol and TLS transport](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-06--bounded-control-protocol-and-tls-transport); Phase 1, Core Overlay. Surfaces: `protocol`, `controller`, `agent`. Depends on `P0-10` (Phase 0 Foundation exit, including `P0-04` protobuf tooling) and `P1-02` (safe diagnostics in `internal/diag` and local identity custody). Downstream consumers: `P1-07` (machine-key challenge), `P1-05` (pre-auth enrollment), `P1-08` (netmap delivery), `P1-10` (Linux agent lifecycle). |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-02. |
| Decision status | **Accepted ADRs:** `ADR-001` (one Go module, pinned toolchain `go 1.26.9` in `go.mod`), `ADR-003` (single controller coordination authority), `ADR-005` (outbound gRPC over TLS 1.3 on port 443, Ed25519 machine-key challenge auth), `ADR-006` (key separation), `ADR-010` (single-network tenancy), `ADR-017` (static binaries/containers, operator-provisioned/ACME TLS), `ADR-018` (embedded static SvelteKit SPA sharing controller endpoint), `ADR-021` (controller behind Cloudflare Tunnel on 443, relay on its own public VPS; direct public-IP controller also supported), `ADR-024` (single controller, no HA for 1.0), `ADR-025` (no CI for now; local evidence records), `ADR-026` (REST `/api/v1` conventions and unauthenticated `/healthz` liveness only), `ADR-029` (P1 ping-only grants, minimal reciprocal view, deny barrier), `ADR-030` (netmap snapshots + deltas, 64-bit per-view sequence, history epoch), `ADR-034` (Cloudflare accepted as trusted control-plane edge; no inner encrypted channel; canonical transcript bound to controller attempt/session ID; authenticated encrypted origin hop), `ADR-039` (one controller hostname and HTTPS endpoint routing gRPC by service and REST/console by HTTP/2 path; agents configured with controller URL only; public TCP `443` / private origin TCP `8443` `initial values`), `ADR-040` (volatile bounded challenge ledger), `ADR-041` (Zedhub rename, `zedhub.control.v1`, `github.com/zed378/zedhub`), `ADR-046` (initial numeric budgets for control protocol). **Proposed (unresolved):** `ADR-019` (network lock deferred to P5; controller trusted for membership until enabled). **Blocking open gaps:** `PG-08` (protobuf services/RPCs, canonical challenge transcript fields/bytes, unknown-machine representation, session issuance/lifecycle, version negotiation), `SG-17` (origin authentication between `cloudflared` and controller, trustworthy source-address metadata behind Cloudflare, tunnel verification tests), `PG-07` remaining items (verifying gRPC streaming through Cloudflare Tunnel, firewall and certificate tables), `PG-11` (explicit HTTP proxy and TLS-inspection support), `SG-03` remaining P1 item (CPU budgets for unauthenticated work; P2 candidate/probe/relay budgets belong to P2), `PG-19` (parser fuzzing evidence bar and finding severity scale). **Related open gaps:** `PG-09` (exact netmap field layout), `SG-01` (offline validity/clock skew), `SG-02` (AB-02 challenge evidence), `PG-05` (numeric latency/capacity targets), `PG-27`/`PG-28`/`PG-29` (metrics/alerts/logs). |
| Traceability | **FR:** `FR-07`, `FR-08`, `FR-09`, `FR-10`, `FR-12`, `FR-22`, `FR-37` (shared HTTPS endpoint for `/api/v1`), `FR-38` (shared HTTPS endpoint for P4 embedded console). **NFR:** `NFR-05`, `NFR-08`, `NFR-10`, `NFR-12`, `NFR-13`, `NFR-16`, `NFR-20`, `NFR-21`, `NFR-22`, `NFR-27`, `NFR-30`. **Constraints:** `C-01`, `C-04`..`C-08`, `C-15`, `C-22`, `C-23`, `C-25`, `C-28`, `C-30`..`C-34`, `C-37`, `C-40`. **Risks:** `R-01`, `R-03`, `R-05`, `R-08`, `R-16`, `R-17`. **Acceptance:** `AC-03` (proto lint/breaking continuity), `AC-05`, `AC-07`, `AC-28` (P5 fuzzing continuity). **Security controls:** `SC-01`, `SC-02`, `SC-08`, `SC-11`, `SC-17`, `SC-18`, `SC-20`. **Abuse cases:** `AB-04`, `AB-21` (primary `P1-06` gates); `AB-05` (stream/queue/reconnect bounds shared with `P1-07`/`P1-08`); `AB-10` (TLS/version fail-closed regression before P2 gate); `AB-02` (transport-to-challenge boundary); `AB-15` (surface/tenant isolation); `AB-24` (controller/edge trust boundary). |
| Review roles | Protocol and protobuf contract review, controller TLS/HTTP/2/gRPC implementation review, agent transport/reconnect implementation review, security review (`AB-04`, `AB-05`, `AB-10`, `AB-21`, `SG-17`), and operator/deployment review. No named assignees. |

Authoritative references: [Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [Netmap](../../docs/PROTOCOL/01-NETMAP.md), [Controller](../../docs/ARCHITECTURE/02-CONTROLLER.md), [Deployment topologies](../../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md), [Go standards](../../docs/ENGINEERING/00-GO-STANDARDS.md), [Errors, logging, and context](../../docs/ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md), [Security controls baseline](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), [Attack surface and scenarios](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [P1-07 machine-key challenge specification](P1-07-machine-key-challenge.md), [P1-08 netmap delivery specification](P1-08-netmap-delivery.md), [Decisions](../DECISIONS.md), and [Backlog](../../TASKS/BACKLOG.md).

## 02 — Problem and intended outcome

Member nodes running `zedhubd` operate behind NAT without public IP addresses and must coordinate with `zedhub-controller` over outbound connections on port 443 (`C-05`, `ADR-005`). In the reference deployment (`ADR-021`, `ADR-039`), `zedhub-controller` sits behind Cloudflare Tunnel and serves gRPC control traffic, the `/api/v1` REST API, `/healthz`, and the future embedded console (`P4`) on a single HTTPS hostname over HTTP/2, listening on an encrypted private origin port (`TCP 8443` `initial value`). Without strict TLS 1.3 enforcement, pre-allocation parser size/collection limits, explicit RPC and stream deadlines, bounded subscriber queues, and jittered reconnect backoff, transport failures could downgrade to plaintext or unauthenticated paths, or malformed messages and reconnect storms could exhaust controller or agent memory and CPU.

**Current repository state versus specified target:** As of 2026-12-02, [proto/zedhub/control/v1/control.proto](../../proto/zedhub/control/v1/control.proto) defines only the foundation placeholder `ControlEnvelope` (`uint32 protocol_major = 1`, `uint32 protocol_minor = 2`), [proto/buf.yaml](../../proto/buf.yaml) configures `STANDARD` lint and `FILE` breaking checks, and `cmd/zedhub-controller`, `cmd/zedhubd`, `internal/controller`, `internal/agent`, and `internal/diag` contain Phase 0 command skeletons and redaction helpers only. No runtime TLS 1.3 listener, HTTP/2 router, gRPC server/client, protobuf RPCs, bounded parsers, or fuzz targets exist yet.

When blocking gaps close and `P1-06` is implemented, the observable outcomes will be:

1. `zedhub-controller` listens over TLS 1.3 / HTTP/2 on one configured HTTPS endpoint (`TCP 8443` private HTTPS origin behind `cloudflared` on public `TCP 443` `initial value`, or direct public `TCP 443` `initial value`), dispatching `zedhub.control.v1` gRPC services by service route and REST/console paths separately (`ADR-039`), with zero plaintext listeners.
2. `zedhubd` dials outbound using only the configured controller URL (`ADR-039`), enforces TLS 1.3 (`MinVersion: TLS 1.3`), validates the server certificate chain and configured hostname/identity, and fails closed without plaintext, anonymous, or TLS `< 1.3` fallback (`Hard rule 3`, `FR-22`, `AB-10`).
3. Every `ADR-046` numeric bound and deadline (`1 MiB` message, `49` peers/view, `256 KiB` delta, `8` entries / `512 KiB` queue, `1` subscription/node, `250` controller streams, `10 s` unary deadline, `15 s` auth handshake deadline, `5 s` stream write deadline, `1 s`–`60 s` full-jitter backoff; all `initial values`) is enforced at explicit server and client boundaries before unbounded allocation or blocking (`AB-04`, `AB-05`).
4. Every network-facing parser introduced with the control protocol enforces pre-allocation size and collection bounds and has a Go `Fuzz*` target (`Hard rule 9`, `AB-04`).
5. Protobuf contract evolution in `zedhub.control.v1` passes `buf lint`, `buf breaking` against `main`, and generation drift checks (`Hard rule 16`), and transport/parser failures emit secret-free diagnostics (`AB-21`).

This feature belongs in Phase 1 because `P1-07` (machine-key challenge), `P1-05` (enrollment), `P1-08` (netmap streaming), and `P1-10` (Linux agent lifecycle) all require the bounded TLS 1.3 gRPC transport before any device can enroll or coordinate.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included in `P1-06`** | Outbound `zedhubd` TLS 1.3 gRPC client and certificate/hostname verification; `zedhub-controller` TLS 1.3 + HTTP/2 server listener on the single controller HTTPS endpoint (`ADR-039`: `TCP 8443` private origin `initial value` behind Cloudflare `TCP 443`, or direct public `TCP 443` `initial value`); HTTP/2 dispatch between `zedhub.control.v1` gRPC service routes, `/api/v1/*`, `/healthz`, and reserved P4 console paths; enforcement points for all `ADR-046` message, collection, queue, stream, deadline, and full-jitter backoff limits; pre-allocation parser size/field bounds and Go fuzz targets (`go test -fuzz`) for every introduced parser; fail-closed behavior on TLS/version/framing errors; `buf lint`, `buf breaking` (`FILE`), and reproducible proto generation compliance; `AB-04`, `AB-21`, `AB-05` (transport/stream/queue limits), and `AB-10` (TLS/version regression) tests. |
| **Excluded (later phases or out of scope)** | Challenge ledger, transcript signing, and Ed25519 proof verification logic (`P1-07`); pre-auth key issuance and atomic redemption (`P1-05`); outbox publication, snapshot cutover, and deny-barrier application (`P1-08`, `P1-09`); inner encrypted Noise/TLS channel inside Cloudflare Tunnel (`ADR-034` explicitly rejected); explicit HTTP CONNECT proxy and TLS-inspection support (`PG-11` open); `zedhub-relay` (`TCP 443`, `UDP 3478`/`3479`) listeners, relay framing, and relay tokens (`P2`, `PG-11`, `SG-04`); disco protocol (`P2`, `PG-10`); P3 user accounts/TOTP/OIDC/RBAC handlers (`P3`); P4 SvelteKit SPA assets (`P4`, `ADR-018`); HA multi-controller stream routing (`ADR-024`, `PG-20` closed); multi-network nodes (`Q-06`); L2 bridging, mobile clients, Kubernetes operators, third-party VPN protocols, and SaaS dependencies (`01-PRODUCT-SCOPE.md`). |
| **Prerequisites** | `P0-10` (Phase 0 Foundation exit, including `P0-04` `buf` / proto generation tooling); `P1-02` (`internal/diag` redaction/canary helpers and local identity boundary). |
| **Blocking open gaps** | **`PG-08`** (protobuf service/RPC definitions, canonical challenge transcript, session issuance/binding/lifecycle, version negotiation); **`SG-17`** (`cloudflared`-to-controller origin authentication method, trusted source-address metadata, tunnel integration tests); **`PG-07` remaining items** (gRPC streaming verification through Cloudflare Tunnel, firewall and certificate tables); **`PG-11`** (HTTP proxy and TLS-inspection support); **`SG-03` remaining P1 item** (CPU budgets for unauthenticated TLS/pre-auth work, confirmation of `ADR-046` `initial values`); **`PG-19`** (phase fuzzing evidence bar and severity classification). |

## 04 — Actors, ownership and permissions

| Actor / Principal | Scope & trust level | Permitted `P1-06` actions | Prohibited actions & boundary |
|---|---|---|---|
| **`zedhub-controller`** | Single coordination authority (`ADR-003`, `ADR-024`) on Linux amd64/arm64 | Terminates HTTPS/HTTP/2 over TLS 1.3 on the configured origin/public port; routes gRPC service paths and `/api/v1` + `/healthz` + P4 console paths; enforces `ADR-046` message, stream, queue, and deadline caps; validates `protocol_major`/`protocol_minor`. | Never serves plaintext HTTP/h2c externally; never accepts TLS `< 1.3`; never grants network membership from TLS connection alone without `P1-07` proof; never receives or logs private keys or user WireGuard plaintext. |
| **`zedhubd` agent** | Outbound gRPC client on member host (Linux in P1; Windows/macOS in P4) | Dials configured controller URL over TLS 1.3; validates controller X.509 certificate and hostname; enforces client-side `1 MiB`/`256 KiB`/`49`-peer bounds and `10 s`/`15 s` deadlines; reconnects with `1 s`–`60 s` full-jitter backoff. | Never falls back to plaintext, TLS `< 1.3`, or `InsecureSkipVerify`; never opens multiple competing netmap streams; never overrides configured server identity from untrusted redirects. |
| **Cloudflare Tunnel edge (`cloudflared` + edge)** | Accepted trusted control-plane edge in `ADR-021`/`ADR-034` tunnel topology | Terminates client TLS on public `TCP 443` (`initial value`) and forwards HTTP/2/gRPC over an authenticated, encrypted origin connection (`SG-17`) to controller `TCP 8443` (`initial value`, `ADR-039`). | May observe/alter control-plane traffic in tunnel mode (`ADR-034`), so operators who cannot accept this boundary deploy controller on a public IP; never receives node private keys or user WireGuard traffic; unauthenticated `cloudflared` socket IP is never trusted for `ADR-040` source caps without `SG-17`. |
| **Unauthenticated / hostile internet caller** | Untrusted external principal | May initiate TLS 1.3 handshake toward public port 443 (subject to TLS, `15 s` handshake deadline, `SG-03` unauthenticated CPU/rate limits, and `P1-07` auth). | Cannot negotiate TLS `< 1.3`, inject oversized (`> 1 MiB`) or malformed frames, hold slow/hung streams past deadlines, or access `/api/v1` or netmap streams without authorization. |
| **REST / Console client (`P1-03`/`P3`/`P4`)** | Administrative HTTPS caller on shared endpoint | Uses `/api/v1/*`, `/healthz` (liveness only per `ADR-026`), and P4 console routes over TLS 1.3 / HTTP/2. | Cannot invoke `zedhub.control.v1` gRPC control RPCs using cookies/API tokens, and gRPC machine sessions cannot invoke `/api/v1` admin routes (`AB-15`). |

## 05 — User flows and state transitions

### Agent transport and reconnect state machine (`zedhubd`)

| Prior state | Initiating actor / event | Guard / check | Resulting state | Observable output |
|---|---|---|---|---|
| `Disconnected` | `zedhubd` startup or `zedhub up` | Daemon `context.Context` active; controller URL valid (`https://` host, port `443` default) | `DialingTLS13` | Outbound TCP + TLS 1.3 handshake started with ALPN `h2`. |
| `DialingTLS13` | TLS 1.3 handshake succeeds | Protocol `== TLS 1.3`, cert chain trusted, hostname SAN matches configured controller URL, ALPN `h2` | `ConnectedTLS` | Transport ready for `P1-07` authentication within `15 s` total handshake deadline (`initial value`). |
| `DialingTLS13` | TLS `< 1.3`, wrong host, expired/untrusted cert, plaintext/HTTP error, or dial timeout | Any TLS or verification failure | `BackoffWait` | Connection closed immediately; zero plaintext fallback (`AB-10`); sanitized `DET-02` error logged without secrets (`AB-21`); full-jitter backoff timer started (`1 s`..`60 s`). |
| `ConnectedTLS` | `P1-07` challenge-response starts | Overall auth handshake elapsed `< 15 s` (`initial value`); unary calls `< 10 s` | `Authenticating` | Challenge requested and signed (`P1-07`); no netmap stream opened yet. |
| `Authenticating` | `P1-07` succeeds (`active` node) | Valid Ed25519 proof + `active` membership (`P1-07`); `protocol_major` supported (`PG-08`) | `AuthenticatedSession` -> `StreamingNetmap` | `SubscribeNetmap` opened (`P1-08`); backoff attempt counter resets after healthy stream establishment. |
| `Authenticating` | `15 s` handshake deadline expires, server returns `Unauthenticated`/`PermissionDenied`/`ResourceExhausted`, or malformed/oversized message | Fail-closed rule (`FR-22`) | `BackoffWait` | Stream/connection closed cleanly; no peer updates applied; full-jitter backoff scheduled. |
| `StreamingNetmap` | Stream EOF, `> 1 MiB` frame, `> 256 KiB` delta, `> 49` peers, sequence mismatch (`P1-08`), or server reset | Active stream error | `BackoffWait` | Stale stream resources released; existing valid WireGuard tunnels remain up only within `SG-01` limits (`FR-09`); reconnect scheduled with jitter. |
| `BackoffWait` | Backoff timer fires | Daemon `context.Context` still active | `DialingTLS13` | Single reconnect attempt begins (no concurrent competing loops). |
| Any active/waiting state | `zedhub down` or daemon SIGTERM/SIGINT | Daemon `context.Context` cancelled | `Stopped` | Active dial/RPC/stream cancelled; timers stopped; all transport goroutines joined before exit (`00-GO-STANDARDS.md`). |

### Controller endpoint admission and HTTP/2 dispatch (`zedhub-controller`)

1. **TLS 1.3 origin acceptance:** `zedhub-controller` accepts TCP on the configured HTTPS listener (`TCP 8443` `initial value` behind `cloudflared`, or public `TCP 443` `initial value`), enforces `MinVersion: TLS 1.3` and ALPN `h2`, and (when behind `cloudflared`) enforces `SG-17` origin authentication before dispatching application handlers. Non-TLS or TLS `< 1.3` connections fail during handshake without fallback.
2. **HTTP/2 route separation (`ADR-039`):**
   - Requests with `Content-Type: application/grpc*` matching registered `zedhub.control.v1.*` paths dispatch to the gRPC server (enforcing `1 MiB` max message size, `10 s` unary deadline, `15 s` auth deadline, `1` active stream/node, `250` total streams, `5 s` stream write deadline).
   - Requests to `/api/v1/*` dispatch to the REST router (`P1-03`/`P3`/`P4` authorization, `http.MaxBytesReader` body bounds, RFC 9457 errors).
   - Requests to `/healthz` dispatch to the unauthenticated liveness handler (`ADR-026`, no secrets, no membership data).
   - Requests to future P4 console paths (`ADR-018`) serve embedded static SPA assets (when implemented in P4).
   - Any unmatched path, disallowed method, or mismatched `Content-Type` fails closed (`404`/`405`/`415` or gRPC `Unimplemented`/`InvalidArgument`).

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| [FR-07](../../docs/PLAN/02-REQUIREMENTS.md) | Establish outbound `zedhubd` gRPC connections over TLS 1.3 to the configured controller HTTPS endpoint (port `443` public / `8443` private origin `initial values`) and verify server identity prior to `P1-07` machine-key authentication. | Agents connect outbound over TLS 1.3 + HTTP/2; untrusted, expired, or wrong-host certificates and TLS `< 1.3` servers are rejected before sending auth proofs. | `P1-06` TLS 1.3 dialer/listener integration & negative certificate tests (`AC-05`, `AB-10`). |
| [FR-08](../../docs/PLAN/02-REQUIREMENTS.md) | Support bounded long-lived server-streaming RPCs for netmap updates (`P1-08`) and single-owner client reconnect with `1 s`–`60 s` full-jitter backoff (`ADR-046`). | Stream disconnects trigger one jittered reconnect sequence rather than concurrent stream floods; slow or over-cap streams terminate cleanly. | `P1-06` reconnect backoff & stream-cap/slow-reader tests (`AC-05`, `AB-05`). |
| [FR-09](../../docs/PLAN/02-REQUIREMENTS.md) | Decouple control transport failure/reconnect from established WireGuard tunnel teardown (`NFR-16`), subject to `SG-01` validity rules. | Transport drops or controller restarts enter `BackoffWait` without dropping already-installed valid WireGuard tunnels within `SG-01` limits. | `P1-06`/`P1-08`/`P1-10` controller-restart transport tests (`AC-07`). |
| [FR-10](../../docs/PLAN/02-REQUIREMENTS.md), [FR-12](../../docs/PLAN/02-REQUIREMENTS.md) | Ensure control transport schemas and error/diagnostic paths carry public keys and coordination metadata only—never node private keys or user traffic payloads. | `proto/` schemas contain zero private-key fields; transport errors and logs contain zero secrets or private keys. | `P1-06` proto review & `AB-21` canary redaction tests (`AC-08`). |
| [FR-22](../../docs/PLAN/02-REQUIREMENTS.md) | Fail closed on TLS, certificate, protocol version, framing, size-limit, or deadline failures with zero plaintext, h2c, or anonymous fallback. | Every insecure or malformed transport condition terminates the attempt without falling back to plaintext or unauthenticated access. | `P1-06` negative transport/version tests (`AB-04`, `AB-10`). |
| [FR-37](../../docs/PLAN/02-REQUIREMENTS.md), [FR-38](../../docs/PLAN/02-REQUIREMENTS.md) | Host gRPC service routes, `/api/v1/*`, `/healthz`, and future P4 embedded console paths on one controller HTTPS/HTTP/2 endpoint (`ADR-039`) without cross-surface auth bypass. | Distinct HTTP/2 paths route cleanly on one TLS listener; gRPC cannot reach REST routes and REST cannot bypass gRPC machine auth. | `P1-06` HTTP/2 shared-endpoint dispatch & isolation tests (`AB-15`). |

No existing functional requirement in [02-REQUIREMENTS.md](../../docs/PLAN/02-REQUIREMENTS.md) is weakened or relaxed.

## 07 — Quality targets and measurement

Applicable NFRs: `NFR-05` (nodes per controller), `NFR-08` (private keys local), `NFR-10` (no unauthenticated fallback), `NFR-12` (no secrets in telemetry/fixtures), `NFR-13` (bounded/fuzzed parsers), `NFR-16` (tunnels survive controller outage/restart), `NFR-20` (bounded reconnect/subscriptions), `NFR-21` (major-version compatibility), `NFR-22` (pinned Go toolchain `go 1.26.9`), `NFR-27` (secret-free observability), and `NFR-30` (self-hosted, no SaaS dependency).

- **Scale context (`Q-02`):** Initial target deployment scale is up to `5` networks, `50` nodes per network (`250` nodes total), and `20` concurrent relayed sessions (`initial targets`).
- **Performance targets (`PG-05`):** Concrete latency, handshake-rate, and throughput SLAs remain **OPEN in `PG-05`**. No unmeasured performance claim is made here. Future measurements in `P1-13` / `P5` per [00-TARGETS-AND-METHOD.md](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md) must separate direct TLS 1.3 vs Cloudflare Tunnel round-trip overhead and report hardware, Go toolchain, concurrency, distributions, and failure counts.

### Approved `ADR-039` and `ADR-046` initial numeric parameters

All numeric values below are explicitly labelled **`initial value`** (sized for the `Q-02` profile, not measured guarantees) and remain subject to `SG-03` reconciliation where noted:

| Parameter | Value (`initial value`) | Authority | Enforcement boundary |
|---|---|---|---|
| Public controller HTTPS/gRPC port | `TCP 443` | `ADR-039` | Public endpoint (`cloudflared` edge or direct public controller). |
| Private controller HTTPS origin port | `TCP 8443` | `ADR-039` | Origin listener behind `cloudflared` (`SG-17` origin auth required). |
| Max serialized control message | `1 MiB` (`1,048,576 bytes`) | `ADR-046` | Controller gRPC `MaxRecvMsgSize`/`MaxSendMsgSize`; agent client receive/send max; HTTP body caps. |
| Max peers in one recipient view | `49` peers | `ADR-046` | Controller netmap view serializer and agent `NetmapSnapshot`/`NetmapDelta` pre-allocation validator. |
| Max serialized netmap delta | `256 KiB` (`262,144 bytes`) | `ADR-046` | Controller delta encoder (oversize triggers snapshot resync) and agent delta receiver. |
| Per-subscriber pending delta queue | `8` entries OR `512 KiB` (`524,288 bytes`), whichever comes first | `ADR-046` | Controller netmap subscriber send queue; overflow closes the slow stream (`AB-05`). |
| Max active subscriptions per node | `1` subscription per authenticated node | `ADR-046` | Controller subscription registry (`P1-08` replacement/rejection rule). |
| Max total controller netmap streams | `250` streams | `ADR-046` | Controller stream admission gate (`ResourceExhausted` at cap). |
| Unary RPC deadline | `10 s` | `ADR-046` | Agent client per-call context deadline and controller unary server interceptor/timeout. |
| Authentication handshake total deadline | `15 s` | `ADR-046` | Agent auth state machine and controller pre-auth handshake timeout (alongside `ADR-040` `< 60 s` challenge TTL). |
| Stream write deadline | `5 s` per send | `ADR-046` | Controller stream writer per `Send()` call; timeout cancels stalled stream. |
| Agent reconnect backoff | `1 s` initial, `60 s` maximum, full jitter | `ADR-046` | `zedhubd` control-client reconnect loop: `sleep = rand[0, min(60s, 1s * 2^attempt)]`. |
| Unauthenticated CPU / admission rate budgets | **UNRESOLVED** | `SG-03` | **OPEN in `SG-03`** — must bound pre-auth TLS/parse CPU before production exposure. |

## 08 — Architecture and trust boundaries

### Supported deployment topologies (`ADR-021`, `ADR-034`, `ADR-039`)

```text
Reference Tunnel Deployment (ADR-021 / ADR-034 / ADR-039):
+---------------------------+
| zedhubd (member host)     |  Outbound TLS 1.3 (ALPN h2)
| - verifies controller URL |--------------------------------------+
|   & public TLS cert       |                                      | TCP 443 (initial value)
+---------------------------+                                      v
                                                    +------------------------------+
                                                    | Cloudflare Edge              |
                                                    | - terminates public TLS 1.3  |
                                                    | - trusted edge (ADR-034)     |
                                                    +--------------+---------------+
                                                                   | Tunnel
                                                                   v
+------------------------------------------------------------------+---------------+
| Controller host (no public inbound port)                                         |
|  cloudflared ---> authenticated/encrypted HTTPS origin (TCP 8443, initial value; |
|                   origin auth OPEN in SG-17; never plaintext)                    |
|                        |                                                         |
|                        v                                                         |
|  +----------------------------------------------------------------------------+  |
|  | zedhub-controller (single instance, ADR-024, TLS 1.3 + HTTP/2 listener)    |  |
|  |  - HTTP/2 path/content-type demux:                                         |  |
|  |      * /zedhub.control.v1.* (application/grpc) -> bounded gRPC server      |  |
|  |      * /api/v1/*            -> REST API handler (P1-03/P3/P4 auth)         |  |
|  |      * /healthz             -> liveness only (ADR-026)                     |  |
|  |      * /* (P4 console)      -> embedded SvelteKit static SPA (ADR-018)     |  |
|  +----------------------------------------------------------------------------+  |
+----------------------------------------------------------------------------------+

Direct Public-IP Deployment (supported alternative, ADR-021 / ADR-034):
+---------------------------+    Outbound TLS 1.3 (TCP 443, initial value)
| zedhubd (member host)     |-------------------------------------> zedhub-controller
+---------------------------+                                       (same HTTP/2 demux)
```

**Trust boundary invariants:**
1. **End-to-end user traffic & private keys (`Hard rules 1 & 2`):** Neither `zedhub-controller` nor Cloudflare Tunnel ever holds node private keys or receives WireGuard plaintext user traffic (`C-08`, `C-25`).
2. **Cloudflare edge trust (`ADR-034`):** In tunnel deployments, Cloudflare terminates public TLS and can inspect or alter control-plane messages, public keys, netmaps, pre-auth keys, and web credentials. There is no inner encrypted channel (`ADR-034`). Operators requiring an untrusted transit edge deploy `zedhub-controller` on its own public IP.
3. **Origin hop security (`ADR-034`, `SG-17`):** The origin connection from `cloudflared` to `zedhub-controller` (`TCP 8443` `initial value`) MUST be authenticated and encrypted (`TLS 1.3`), never plaintext; the exact origin authentication mechanism remains **OPEN in `SG-17`**.
4. **TLS != device authorization:** Valid TLS 1.3 termination proves server identity (and origin identity when `SG-17` applies), never agent identity or membership; device authorization always requires `P1-07` Ed25519 challenge verification over the `ADR-034`/`ADR-040` transcript.
5. **Controller trust limit (`AB-24`):** Until Proposed `ADR-019` (network lock, P5) is approved and enabled, `zedhub-controller` remains fully trusted for membership.

## 09 — Control protocol contract

Per [Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), `ADR-039`, and `ADR-046`:

### 9.1 TLS 1.3 transport and server verification

- **Minimum TLS version:** Both `zedhubd` (`tls.Config.MinVersion`) and `zedhub-controller` (`tls.Config.MinVersion`) MUST require `tls.VersionTLS13` (`C-07`, `SC-02`). TLS 1.2, TLS 1.1, TLS 1.0, SSLv3, and plaintext `h2c` MUST be rejected at handshake/listener setup.
- **ALPN & HTTP/2:** Both sides negotiate `h2` over TLS 1.3 to support gRPC control streams and HTTP/2 REST/console multiplexing (`ADR-039`).
- **Server identity verification (`zedhubd`):**
  - `zedhubd` is configured only with the controller URL (`ADR-039`, e.g., `https://<controller-host>[:port]`, default port `443` `initial value`) and optional operator-supplied trusted CA root pool.
  - `zedhubd` validates the X.509 certificate chain against the configured/system trust roots, enforces certificate validity times (`NotBefore`/`NotAfter`), and verifies `ServerName` / SAN against the configured controller hostname.
  - `InsecureSkipVerify` MUST NOT be enabled in production builds or used as a fallback on certificate error (`Hard rule 3`, `AB-10`).
- **Controller certificates (`ADR-039`):** Certificates for the controller origin (`TCP 8443` `initial value`) and direct-public controller (`TCP 443` `initial value`) are operator-provisioned (externally managed ACME DNS-01 or operator-supplied). Exact firewall/certificate operational tables remain open under `PG-07`.
- **Cloudflare Tunnel gRPC & origin authentication (`PG-07`, `SG-17` OPEN):**
  - How `zedhub-controller` authenticates `cloudflared` on the origin hop (e.g., mTLS client certificate / Cloudflare Tunnel origin cert vs local loopback/unix binding vs signed origin token) and which source metadata header (`CF-Connecting-IP` etc.) is trustworthy for `ADR-040`'s `32`-per-source cap remain **OPEN in `SG-17`**.
  - End-to-end gRPC server-streaming stability (keepalives, idle timeouts, HTTP/2 window/frame behavior) through Cloudflare Tunnel remains **OPEN in `PG-07` / `SG-17`**.
- **Explicit proxy and TLS inspection (`PG-11` OPEN):** Compatibility with corporate HTTP `CONNECT` proxies, authenticated proxies, or TLS-inspecting proxies is **OPEN in `PG-11`**. `P1-06` makes no proxy-traversal guarantee until `PG-11` is resolved.

### 9.2 Shared controller HTTPS endpoint dispatch (`ADR-039`)

`zedhub-controller` runs one TLS 1.3 + HTTP/2 server (`net/http` + `grpc.Server` or `ServeHTTP` router) enforcing surface isolation:
- `r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc")` for `/zedhub.control.v1.*` -> gRPC server (with `1 MiB` message limits, deadlines, and `P1-07`/`P1-08` handlers).
- `/api/v1/*` -> REST handler (`P1-03`/`P3`/`P4` authorization; `http.MaxBytesReader` body bound; `Cache-Control: no-store`; RFC 9457 errors per `ADR-026`).
- `/healthz` -> unauthenticated liveness probe only (`ADR-026`, returns `200 OK` / `503` without membership or secret info).
- Reserved P4 console static paths (`ADR-018`) -> returns `404` in P1 until P4 delivers the embedded SvelteKit SPA.
- Any request outside these routes or attempting gRPC on non-control paths fails closed (`404`/`405`/`415`).

### 9.3 Bounded parameters, deadlines, and enforcement points (`ADR-046`)

Every `ADR-046` bound (`initial value`) MUST be enforced directly at the transport and codec boundary before unbounded allocation, collection growth, or goroutine blocking:

1. **Serialized message ceiling (`1 MiB`):**
   - Server: `grpc.MaxRecvMsgSize(1 << 20)` and `grpc.MaxSendMsgSize(1 << 20)`.
   - Client: `grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(1 << 20), grpc.MaxCallSendMsgSize(1 << 20))`.
   - Any non-gRPC/raw framing decoder MUST enforce `<= 1 MiB` (`io.LimitReader` / `http.MaxBytesReader`) prior to reading into memory (`Hard rule 9`).
2. **Recipient view peer cap (`49` peers):**
   - Controller compiler/serializer rejects/caps views above `49` peers (`Q-02` 50-node network minus self).
   - Agent `NetmapSnapshot` / `NetmapDelta` validator checks `len(peers) <= 49` (and total installed peer table `<= 49` after delta merge) before allocating internal peer structs or entering the `ADR-029` deny barrier.
3. **Serialized delta ceiling (`256 KiB`):**
   - Controller delta builder measures serialized `NetmapDelta` envelope size; if `> 256 KiB` (`262,144 bytes`), it does not emit an oversize delta and instead resets/closes the subscriber stream so the agent resubscribes for a fresh `NetmapSnapshot` (`ADR-030`, `ADR-046`).
   - Agent rejects any received `NetmapDelta` exceeding `256 KiB`, closes the stream without partial apply, and resubscribes with backoff.
4. **Per-subscriber pending delta queue (`8` entries or `512 KiB`, whichever comes first):**
   - Controller outbox/hub maintains a bounded per-subscriber queue tracking both entry count (`<= 8`) and cumulative serialized byte size (`<= 524,288 bytes`).
   - On overflow, the controller stops enqueueing for that slow subscriber and closes its stream (`ResourceExhausted`/`Aborted`), freeing queued references immediately without blocking healthy subscribers (`AB-05`).
5. **Subscription concurrency (`1` per node, `250` total controller streams):**
   - Controller stream registry enforces at most `1` active netmap stream per authenticated `node_id` (policy for duplicate stream—reject new vs supersede old—aligned with `P1-08`/`PG-08`) and a hard global cap of `250` active streams (`ResourceExhausted` at capacity, no live eviction of healthy streams).
6. **Unary RPC deadline (`10 s`):**
   - Agent wraps every unary control RPC (`GetChallenge`, `SubmitProof`/`Enroll`, etc.) in `context.WithTimeout(ctx, 10*time.Second)` (clamped by parent shutdown context).
   - Controller unary interceptor enforces a maximum `<= 10 s` context deadline on every unary RPC handler.
7. **Authentication handshake total deadline (`15 s`):**
   - Agent wraps the entire authentication sequence (from challenge request through proof verification response) in a `15 s` deadline.
   - Controller bounds total pre-auth connection/handshake work to `15 s` (distinct from `ADR-040`'s `< 60 s` volatile challenge attempt TTL).
8. **Stream write deadline (`5 s` per send):**
   - Controller stream sender applies a `5 s` per-message send timeout (e.g., goroutine/timer around `stream.Send` cancelling the stream context on expiry) so a half-open or stalled TCP receiver cannot wedge the hub or hold subscriber buffers past `5 s`.
9. **Client reconnect backoff (`1 s` initial, `60 s` maximum, full jitter):**
   - On any disconnect, stream error, or failed handshake, `zedhubd` computes `cap = min(60s, 1s * 2^attempt)` and sleeps `rand[0, cap]` using a `crypto/rand`-seeded or safe PRNG source, stopping immediately when daemon `context.Context` cancels.
10. **Unauthenticated CPU / rate budgets (`SG-03` OPEN):** Concrete CPU and per-IP/connection rate-limiting budgets for unauthenticated TLS handshakes and pre-auth requests remain **OPEN in `SG-03`** and block production exposure.

### 9.4 Protobuf versioning, compatibility, and parser fuzzing (`Hard rules 9 & 16`)

- **Package & compatibility:** All control RPCs and messages reside in `zedhub.control.v1` ([proto/zedhub/control/v1/control.proto](../../proto/zedhub/control/v1/control.proto)), preserving `ControlEnvelope` (`uint32 protocol_major = 1`, `uint32 protocol_minor = 2`). Removed field numbers and field names MUST never be reused (`C-34`). Every schema change MUST pass `buf lint` (`STANDARD`) and `buf breaking --against '.git#branch=main,subdir=proto'` (`FILE` mode in `proto/buf.yaml`), plus reproducible generation checks (`scripts/proto-check.sh`).
- **Open wire contract (`PG-08`):** Exact gRPC service/method names, canonical challenge transcript fields and byte encoding, unknown-machine enrollment representation, proof-to-session credential issuance/binding/renewal/revocation, and `protocol_major`/`protocol_minor` version negotiation remain **OPEN in `PG-08`** (consistent with `P1-07` and `P1-08`). Unsupported `protocol_major` values MUST fail closed explicitly (`FR-22`, `AB-10`).
- **Parser bounds & fuzzing (`Hard rule 9`, `C-28`, `AB-04`):** Every parser/validator introduced by `P1-06`..`P1-08` (protobuf message/collection validators, CIDR/IP string validators, key-length validators, HTTP/2 metadata extractors, canonical transcript decoders) MUST enforce explicit byte and element count limits before slice/map allocation and MUST ship with a Go `Fuzz*` test target (`go test -fuzz`) from the commit that introduces the parser. Remaining phase-wide fuzzing evidence criteria are tracked in `PG-19`.

## 10 — Data plane and WireGuard

`P1-06` operates strictly on the underlay control plane and handles zero WireGuard user packets (`Hard rule 2`). Its data-plane boundaries are:

- **No plaintext or unauthenticated fallback (`Hard rule 3`, `FR-22`, `AB-10`):** Failure of TLS 1.3 handshake, certificate validation, HTTP/2 framing, version check, or gRPC stream admission yields zero netmap updates and therefore installs zero WireGuard peers, zero `AllowedIPs`, and zero plaintext or unauthenticated tunnel paths.
- **Control-plane / data-plane separation (`FR-09`, `NFR-16`):** An interruption on the `P1-06` TLS/gRPC transport triggers `BackoffWait` on the control client without tearing down already-configured WireGuard peers (`P1-10`) operating on a previously validated netmap within `SG-01` (`ADR-045`) validity bounds.
- **No user-traffic path (`C-25`):** `zedhub-controller` never forwards or receives WireGuard user traffic; peer-to-peer traffic flows only over WireGuard (`P1-09`/`P1-10`) or P2 `zedhub-relay`.

## 11 — Agent and local host integration

- **Goroutine & context ownership (`00-GO-STANDARDS.md`):** `zedhubd` owns a single control-transport coordinator rooted in the daemon lifecycle `context.Context`. Dialers, unary RPCs, stream readers, and reconnect backoff timers select on `ctx.Done()`, stop unused timers immediately, and join all child goroutines cleanly on `zedhub down` or process signal before interface teardown (`P1-10`).
- **Configuration & key isolation (`P1-02`, `ADR-038`, `ADR-039`):** `zedhubd` reads only the configured controller URL (and optional trusted CA file) for transport setup. TLS dialers never access or transmit WireGuard node private keys, disco private keys, or raw Ed25519 machine private keys; only `P1-07` challenge signing accesses the machine key in memory.
- **Local socket & CLI visibility (`P1-11`, `P1-12`, `AB-20`, `AB-21`):** `zedhub status` may inspect sanitized transport health (e.g., `connected` / `reconnecting` / `tls-error` / `backoff-remaining`) over the restricted Linux local socket (`/run/zedhub/agent.sock`, `root` + explicit operator group only per `ADR-044`), never exposing private keys, session credentials, or raw error dumps containing secrets.

## 12 — NAT traversal, roaming and path selection

Not applicable to `P1-06` (`P2` scope). `P1-06` establishes outbound TCP/TLS 1.3 control connections from `zedhubd` to the reachable controller endpoint (`C-05`, `C-06`) without requiring inbound ports on member nodes. It performs no STUN binding (`UDP 3478`), disco probing (`PG-10`), candidate pair selection (`PG-13`), or router port mapping (`UPnP-IGD`/`NAT-PMP`/`PCP`). Future P2 candidate-publication RPCs will inherit `P1-06`'s `1 MiB` message limit, `10 s` unary deadline, and bounded collection rules (`PG-10`/`PG-13`/`SG-03`).

## 13 — Relay behavior and resource limits

Not applicable to `P1-06` (`P2` scope). `zedhub-relay` (`P2`, `PG-11`, `SG-04`) is a separate service running on its own public VPS (`ADR-021`) that forwards WireGuard ciphertext on `TCP 443`, `UDP 3478` (STUN), and `UDP 3479` (authenticated relay, all `initial values` per `ADR-039`). `P1-06` neither terminates relay ciphertext nor verifies relay tokens. Per `ADR-039`, if an operator co-hosts `zedhub-controller` and `zedhub-relay` on one host without Cloudflare, controller `TCP 443` and relay `TCP 443` MUST bind to separate IP addresses so transport duties remain isolated.

## 14 — Keys, enrollment and lifecycle

`P1-06` distinguishes infrastructure transport keys from device/tunnel identities (`03-KEY-MANAGEMENT.md`, `ADR-006`):

| Credential / key | Role in `P1-06` | Custody & rules |
|---|---|---|
| **Controller TLS certificate & private key** (`ADR-039`) | Authenticates controller HTTPS endpoint (direct `443`) or origin (`8443`) to `cloudflared` / agents | Operator-provisioned server secret (`03-KEY-MANAGEMENT.md`); never part of netmaps or client config; never logged. |
| **Origin authentication credential (`SG-17`)** | Authenticates `cloudflared` to controller origin `TCP 8443` (`ADR-034`) | **OPEN in `SG-17`** (no plaintext origin hop allowed). |
| **Ed25519 Machine key** (`P1-02`, `P1-07`) | Device identity authenticated *inside* TLS 1.3 via `P1-07` challenge | Private key stays on generating node (`ADR-038`); never transmitted over `P1-06`. |
| **Curve25519 Node & Disco keys** (`ADR-006`) | Data-plane WG / P2 disco keys only | Private keys stay on node; public keys carried only in authorized `P1-05`/`P1-08` payloads. |
| **Pre-auth keys & control sessions** (`P1-05`, `PG-08`) | Enrollment and authenticated stream credentials | Transmitted only over validated TLS 1.3; never logged or exposed in transport errors (`AB-21`); Cloudflare sees transit payloads in tunnel mode (`ADR-034`). |

`P1-06` enforces no lifecycle transitions itself; `P1-07`/`P1-05`/`P1-08` enforce `pending`, `active`, `expired`, `disabled`, and `removed` rules on authenticated RPCs/streams over the `P1-06` channel.

## 15 — Identity, admin authorization and network ACL

- **Surface isolation on the shared HTTPS endpoint (`ADR-039`):**
  - `/zedhub.control.v1.*` gRPC routes authenticate devices via `P1-07` Ed25519 challenges and bind sessions strictly to the node's single enrolled `network_id` (`ADR-010`).
  - `/api/v1/*` REST routes enforce `P1-03`/`P3`/`P4` admin/session/API-token RBAC (`ADR-026`, `AB-15`). A device TLS connection or machine session grants zero REST/admin authority, and an admin cookie/token grants zero gRPC node-stream authority.
  - `/healthz` provides unauthenticated liveness only (`ADR-026`), exposing zero membership, peer, or credential data.
- **No ACL relaxation (`ADR-029`):** Transport reachability to the controller provides zero peer-to-peer overlay reachability; peer visibility and packet admission remain governed solely by `P1-08` and `P1-09`.

## 16 — Data model, transactions and migration

`P1-06` introduces **no** database tables, SQLite columns, or Goose migrations (`ADR-036`) and requires zero database writes during TLS handshakes, HTTP/2 path routing, message framing/parsing, or backoff scheduling. All transport runtime structures—active TLS listeners, HTTP/2 connections, the `<= 250` active stream table (`1` per node), and per-subscriber bounded outbound queues (`<= 8` entries / `<= 512 KiB`)—are volatile in-memory state discarded cleanly on controller or agent restart (`00-DATA-MODEL.md`). Unauthenticated transport or parser rejections must never write to SQLite, protecting SQLite WAL write serialization from unauthenticated DoS (`AB-04`, `AB-05`).

## 17 — REST API, CLI and console

- **Shared controller endpoint (`ADR-039`, `C-23`):** `P1-06` defines the HTTP/2 listener and path router that hosts gRPC (`zedhub.control.v1`), `/api/v1/*` (`00-API-STANDARDS.md`, `P1-03` onward), `/healthz` (`ADR-026`), and future P4 embedded SvelteKit SPA routes (`ADR-018`) on one hostname. `P1-06` adds no new `/api/v1` endpoints or console views itself.
- **CLI (`P1-12`):** `zedhub status` reports sanitized control transport connectivity and backoff/error classification over the `P1-11` local socket without revealing credentials or raw wire payloads (`AB-21`).

## 18 — Addressing, routing and DNS

Not applicable to overlay addressing, routing, or internal DNS (`P1-04`, `P4`, `P3`). `P1-06` resolves the configured controller hostname via the host's underlay resolver and connects over underlay TCP (`443` `initial value`) without allocating overlay IPs, installing WireGuard routes, or altering host DNS (`PG-17`). Note for `ADR-040` per-source challenge admission (`32` `initial value`): TCP peer IP seen by `zedhub-controller` behind `cloudflared` is the tunnel client address, not the remote agent's IP; trustworthy source metadata behind Cloudflare depends on `SG-17`.

## 19 — Failures, recovery and compatibility

| Failure class | Required behavior and open gaps |
|---|---|
| **Controller loss or partition** | `zedhubd` enters `BackoffWait` (`1 s` initial, `60 s` max, full jitter `initial values` per `ADR-046`). Existing WireGuard tunnels stay operational on the last valid netmap within `SG-01` (`ADR-045`) limits (`FR-09`, `NFR-16`). New connections, enrollments, and updates fail closed. |
| **Controller process restart** | Volatile HTTP/2 connections and gRPC streams terminate; `boot_epoch` (`P1-07`) and `history_epoch` (`P1-08`) advance. `zedhubd` detects EOF/reset, backs off with full jitter, dials a fresh TLS 1.3 connection, re-authenticates (`P1-07`), and receives a fresh `NetmapSnapshot` (`P1-08`, `ADR-030`). |
| **Relay / direct-path loss (TLS/transport failure)** | Untrusted CA, expired certificate, wrong hostname SAN, TLS `< 1.3` server, HTTP/1.1 or h2c plaintext endpoint, or `cloudflared` origin failure causes immediate fail-closed termination with zero plaintext or unauthenticated fallback (`FR-22`, `AB-10`), followed by jittered retry or operator error reporting. |
| **Host interruption / agent shutdown** | `zedhub down` or SIGTERM/SIGINT cancels the daemon `context.Context`, closes active gRPC streams and TCP sockets, stops backoff timers, and joins all transport goroutines before exiting (`00-GO-STANDARDS.md`). On restart after crash, `zedhubd` dials fresh TLS 1.3 without replaying stale session or challenge state. |
| **Clock skew** | TLS 1.3 X.509 certificate validity (`NotBefore`/`NotAfter`) depends on host UTC wall clock (`PG-29` operational clock-sync expectations). By contrast, Go client reconnect backoff, `10 s` unary deadlines, `15 s` handshake deadlines, and `5 s` stream write deadlines MUST use monotonic elapsed time (`time.Now()` / `time.NewTimer`) so backward or forward wall-clock jumps cannot freeze deadlines or skip limits. Offline netmap lease/key expiry clock-skew handling remains governed by `ADR-045` (`SG-01`). |
| **Mixed versions** | Protocol evolution remains inside `zedhub.control.v1`, never reuses removed field numbers/names, and passes `buf lint` + `buf breaking` (`FILE` mode against `main`, `Hard rule 16`). Unsupported `protocol_major` or missing required fields fail closed explicitly (`AB-10`). Exact version-negotiation rules remain **OPEN in `PG-08`**. |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| **AB-04** | Controller/agent availability; attacker or compromised peer sends `> 1 MiB` frames, `> 256 KiB` deltas, `> 49` peer lists, truncated frames, malformed protobufs, or deeply nested payloads. | `SC-08`, `C-28`: `ADR-046` pre-allocation byte and collection caps (`1 MiB`, `256 KiB`, `49` peers `initial values`) enforced at gRPC/HTTP/decoder boundaries, plus Go fuzz targets from introduction. | `DET-02`: parser rejection classes, rejected message-size buckets, stream reset counts (no raw payloads). | **P1 primary gate** (`TestAB04_*` + `go test -fuzz`); P5 broadens campaign (`PG-19`). |
| **AB-05** | Controller availability; reconnect storm, slow-reading subscriber stalling sends, or subscription flood (`> 250` streams or duplicate node streams). | `SC-08`, `NFR-20`: `ADR-046` caps (`1` stream/node, `250` global streams, `8` entries / `512 KiB` queue, `5 s` write deadline, `10 s` unary / `15 s` handshake deadlines, `1 s`–`60 s` full-jitter backoff `initial values`) + pending `SG-03` unauthenticated CPU limits. | `DET-02`: active streams gauge, reconnect rate, queue-overflow eviction counter, deadline timeout counter. | **P1 primary gate** (`TestAB05_*`; also tested with `P1-07`/`P1-08`). |
| **AB-10** | Transport confidentiality & server authenticity; on-path attacker downgrades to TLS 1.2/plaintext/h2c, presents expired/wrong-host/untrusted cert, or alters version negotiation. | `SC-01`, `SC-02`: strict `MinVersion: TLS 1.3`, X.509 chain + hostname verification, no `InsecureSkipVerify`, no plaintext fallback, explicit version rejection. | `DET-01`, `DET-02`: TLS handshake failure and unsupported-version failure categories (no secrets). | **P1 regression** (`TestAB10_*`; full multi-path gate in P2). |
| **AB-21** | Credential & key confidentiality; TLS errors, parser errors, stream resets, or panic handlers leak private keys, pre-auth keys, session tokens, or raw netmaps. | `SC-11`, `SC-20`: `internal/diag` redaction, typed sanitized errors (`02-ERRORS-LOGGING-AND-CONTEXT.md`), zero secret fields in logs/metrics/status. | `DET-08`: synthetic sentinel canary scans across captured transport logs, gRPC status errors, metrics, and test output. | **P1 primary gate** (`TestAB21_*`). |
| **AB-02** | Device authentication boundary; attacker attempts to substitute TLS connection or `cloudflared` tunnel hop for `P1-07` Ed25519 challenge proof. | `SC-02`: TLS 1.3 + HTTP/2 never authorize a node; `P1-07` `ADR-034` transcript signature required before netmap access. | `DET-01`: unauthenticated stream attempt rejections. | **P1 (`P1-07` integration)**. |
| **AB-15** | Surface/tenant isolation on shared endpoint; caller uses REST/gRPC confusion or cross-surface credentials on `/api/v1` vs `/zedhub.control.v1.*`. | `SC-10`: strict HTTP/2 path + content-type dispatch (`ADR-039`) and per-surface authorization. | `DET-07`: denied cross-surface/cross-scope requests. | **P1 isolation test** (`TestAB15_*`; full API matrix P3). |
| **AB-24** | Trusted edge / controller authority; Cloudflare edge (`ADR-034`) or compromised controller inspects/alters control messages. | `SC-17`: explicit trust boundary documentation; direct public-IP deployment option; `SG-17` authenticated encrypted origin hop. | `DET-06`, `DET-10`: origin/audit monitoring (untrusted on compromised host). | **P5 (`AB-24`)**; boundary documented in P1. |

### Mandatory abuse-case test list (`P1-06`)

All tests use synthetic keys, self-signed/ephemeral test CAs, and canary sentinels only (`C-30`), and are required before `P1-06` can enter `DONE`:

1. **`TestAB04_ControlTransport_OversizedMessageRejected`** — Send unary and streaming payloads exceeding `1 MiB` (`1,048,577` bytes) and `NetmapDelta` payloads exceeding `256 KiB` (`262,145` bytes) (`initial values`) in both client->server and server->client directions; assert immediate rejection before unbounded buffer allocation, zero panics, and clean stream recovery (snapshot resync for oversize delta).
2. **`TestAB04_ControlTransport_CollectionLimitsEnforced`** — Present `NetmapSnapshot`/`NetmapDelta` inputs containing `50` peers (`> 49` `initial value`) or oversized string/byte/slice fields; assert pre-allocation rejection on both controller serializer and agent decoder with zero state mutation.
3. **`TestAB04_ControlTransport_MalformedTruncatedAndFuzzed`** — Feed truncated gRPC/HTTP/2 frames, invalid protobuf wire types, deeply nested messages, invalid UTF-8 strings, and Go fuzz targets (`FuzzControl*` via `go test -fuzz`) into every `P1-06` parser; assert bounded failure, zero panics, and zero goroutine/memory leaks.
4. **`TestAB05_ControlTransport_StreamAndQueueLimits`** — Open `251` concurrent streams (`> 250` `initial value`), attempt duplicate concurrent streams for one `node_id` (`> 1`), and stall a subscriber reader past both the `5 s` write deadline and the `8`-entry / `512 KiB` outbound queue cap (`initial values`); assert excess/slow streams are rejected or evicted without blocking healthy subscribers (`go test -race`).
5. **`TestAB05_ControlTransport_HandshakeAndUnaryDeadlines`** — Hold a TCP/TLS client silent during auth past the `15 s` handshake deadline, stall a unary RPC past the `10 s` deadline (`initial values`), and verify client reconnect backoff delays stay within `[0, min(60s, 1s * 2^attempt)]` full jitter and cancel immediately on context shutdown.
6. **`TestAB10_ControlTransport_NoTLS12OrPlaintextFallback`** — Point `zedhubd` at test listeners offering: (a) plaintext HTTP/1.1 or `h2c`, (b) TLS 1.2 max version, (c) expired X.509 certificate, (d) wrong-hostname SAN certificate, and (e) untrusted CA; assert `zedhubd` fails closed on every case, transmits zero plaintext control RPCs or auth proofs, and never enables `InsecureSkipVerify`.
7. **`TestAB10_ControlTransport_UnsupportedMajorVersionRejected`** — Send `ControlEnvelope` / request headers carrying an unsupported `protocol_major` (`PG-08`); assert explicit protocol error and immediate fail-closed disconnect without fallback.
8. **`TestAB21_ControlTransport_NoSecretsInTransportDiagnostics`** — Inject synthetic sentinel private keys, pre-auth keys, and session tokens across TLS failures, deadline expiries, parser rejections, stream evictions, and panic recovery; assert captured logs, gRPC status errors, metrics, and test output contain zero sentinels.
9. **`TestAB15_ControlTransport_SharedEndpointSurfaceIsolation`** — Exercise `/zedhub.control.v1.*`, `/api/v1/*`, `/healthz`, and unmatched paths on the single HTTP/2 listener (`ADR-039`); verify invalid content-types/paths fail closed (`404`/`405`/`415`), `/healthz` leaks no node/membership data, and REST/gRPC auth boundaries do not cross.

## 21 — Test plan, acceptance and evidence

No test below has been executed by authoring this specification. Per [Test strategy](../../docs/TESTING/00-TEST-STRATEGY.md) and [Acceptance criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), completion of `P1-06` requires passing evidence across:

| Test layer | Planned cases and assertions | AC / AB mapping | Evidence to retain |
|---|---|---|---|
| **Contract & fuzz** | `buf lint` (`STANDARD`), `buf breaking --against '.git#branch=main,subdir=proto'` (`FILE`), `scripts/proto-check.sh` drift/negative checks; Go `Fuzz*` targets (`go test -fuzz`) for every introduced decoder/validator. | `AC-03`, `AB-04`, `NFR-13`, `NFR-21` | `buf` version output, commit hash, `proto-check.sh` log, fuzz run summaries and crash-free corpus record. |
| **Unit / property** | TLS 1.3 config enforcement (`MinVersion == TLS 1.3`); HTTP/2 route classifier; full-jitter backoff math (`1 s`..`60 s`); monotonic deadline wrappers (`10 s`, `15 s`, `5 s`); bounded queue (`8` entries / `512 KiB`) eviction logic; `49`-peer / `256 KiB` / `1 MiB` validators. | `AC-05`, `AB-04`, `AB-05`, `AB-10` | `go test -race` output, boundary test matrix. |
| **Component integration (`-race` on Linux)** | Real TLS 1.3 + HTTP/2 controller listener and `zedhubd` client: valid handshake & multiplexing (`gRPC` + `/api/v1` + `/healthz`), TLS negative matrix (`AB-10`), stream cap `250` & slow-consumer eviction (`AB-05`), deadline cancellations, graceful shutdown goroutine join, canary redaction (`AB-21`). | `AC-05`, `AC-07`, `AB-04`, `AB-05`, `AB-10`, `AB-15`, `AB-21` | `make test` (`-race`) output on Linux host, sanitized test logs. |
| **Cloudflare Tunnel integration (`SG-17`, `PG-07`)** | Origin authentication (`cloudflared` -> `TCP 8443` `initial value`), gRPC unary + long-lived `SubscribeNetmap` stream stability through Cloudflare Tunnel, enrollment/replay/redaction end-to-end checks. | `AC-05`, `PG-07`, `SG-17`, `ADR-034` | Sanitized tunnel test log, origin auth verification output, stream longevity observation. |
| **Abuse suite (`make test-abuse`)** | Automated `TestAB04_*`, `TestAB05_*`, `TestAB10_*`, `TestAB15_*`, `TestAB21_*` mapped per `scripts/test-abuse.sh`. | `AB-04`, `AB-05`, `AB-10`, `AB-15`, `AB-21` | `make test-abuse` output on Linux VM. |
| **NAT lab (`make test-lab`, Linux VM)** | Required because `P1-06` touches the control protocol (`AGENTS.md`): exercise NATed agent -> reachable controller control path (`zhlab-` namespaces), controller restart recovery (`P1-10`/`P1-13`), and secure-path failure without plaintext fallback. | `AC-05`, `AC-06`, `AC-07`, `AB-10` | Lab host/kernel record, `make test-lab` output, synthetic-only diagnostic summary. |
| **Performance** | No P1 latency or throughput target claimed (`PG-05` open). | N/A (`PG-05`) | Deferred to `PG-05` resolution (`P1-13`/`P5`). |

**Evidence to retain in `MEMORY/records/` (`ADR-025`):** Exact git commit, host OS/kernel, Go toolchain (`go1.26.9` or current pinned version), full local outputs of `make check`, `make test` (`-race`), `make test-abuse`, and Linux `make test-lab` (no CI claims per `ADR-025`).

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| **Phase work** | `P1-06` belongs to Phase 1 (Core Overlay), depending on `P0-10` and `P1-02`. Do not begin `P1-06` implementation until blocking gaps `PG-08`, `SG-17`, `PG-07` (tunnel gRPC verification), `PG-11` (proxy scope decision), `SG-03` (unauthenticated CPU budget), and `PG-19` (fuzz bar) are resolved. Do not start P2 relay/disco work before `P1-14` exit review passes (`Hard rule 13`). |
| **Deployment / release** | Controller ships as static Linux amd64/arm64 binary/container (`ADR-017`, `ADR-016`) listening on private HTTPS origin `TCP 8443` (`initial value`) behind `cloudflared` (`TCP 443` `initial value`), or direct public `TCP 443` (`initial value`, separate IP if co-hosted with relay per `ADR-039`). Origin/controller TLS certificates are operator-provisioned (`ADR-039`). Release signing/SBOM follow `P0-09`/`ADR-028`. |
| **Operation** | Emit bounded, secret-free structured logs and metrics (`DET-02`, `DET-08`) for TLS/version rejections, parser rejections, active stream count (`<= 250`), queue-overflow evictions, handshake/write deadline timeouts, and reconnect rates. Exact metric schemas (`PG-27`), alert thresholds (`PG-28`), and log retention/clock-sync rules (`PG-29`, `Q-10`) remain open. |
| **Documentation** | When `PG-08` closes and `P1-06` is implemented, update [proto/zedhub/control/v1/control.proto](../../proto/zedhub/control/v1/control.proto) and [Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) / [Deployment topologies](../../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md) deliberately; never edit `docs/PLAN/` or `docs/SECURITY/` as a side effect of coding (`C-33`). |
| **Completion record** | Record implementation, review, `buf breaking` checks, fuzzing evidence, and local `make` outputs (`ADR-025`) in `MEMORY/records/`, and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md` in the same commit. |

### Open decisions blocking or constraining `P1-06`

| Backlog / ADR ID | Exact unanswered question | Affected contract | Needed before |
|---|---|---|---|
| **[PG-08](../../TASKS/BACKLOG.md#plan-gaps)** | Exact protobuf service/RPC definitions in `zedhub.control.v1`, canonical challenge transcript fields/bytes and domain separator (`ADR-034`/`ADR-040`), unknown-machine enrollment representation, proof-to-session issuance/binding/renewal/revocation, key-rotation messages, and `protocol_major`/`protocol_minor` negotiation rules. | Sections 03, 05, 09, 14, 19, 20, 21 | `P1-06` (and `P1-07`/`P1-05`) enter WIP |
| **[SG-17](../../TASKS/BACKLOG.md#security-gaps)** (`ADR-034`) | Exact `cloudflared`-to-controller origin authentication mechanism on `TCP 8443` (`initial value`), trustworthy source-address metadata rule behind Cloudflare for `ADR-040` admission caps, and required tunnel integration tests for enrollment, replay, redaction, and long-lived gRPC streams. | Sections 04, 08, 09, 14, 18, 20, 21 | `P1-06` / `P1-05` / `P1-07` expose control/enrollment |
| **[PG-07](../../TASKS/BACKLOG.md#plan-gaps)** (`ADR-039`) | Verification of long-lived HTTP/2 gRPC streaming through Cloudflare Tunnel and complete deployment firewall and certificate tables (listener port plan `443`/`8443`/`3478`/`3479` settled as `initial values` by `ADR-039`). | Sections 03, 08, 09, 21, 22 | `P1-06` controller listener acceptance |
| **[PG-11](../../TASKS/BACKLOG.md#plan-gaps)** (`PG-07` / `ADR-039`) | Explicit HTTP proxy (`CONNECT`/authenticated proxy) and enterprise TLS-inspection compatibility contract and supported restrictive-egress failure/pass criteria. | Sections 03, 09, 19 | `P1-06` (proxy scope) and `P2` relay |
| **[SG-03](../../TASKS/BACKLOG.md#security-gaps)** (`ADR-046`) | Concrete CPU and rate budgets for unauthenticated TLS handshakes and pre-auth parsing work, plus confirmation of `ADR-046` `initial values` (P2 candidate/probe/relay budgets remain P2). | Sections 05, 07, 09, 20 (`AB-04`, `AB-05`) | `P1-06` / `P1-07` enter WIP |
| **[PG-19](../../TASKS/BACKLOG.md#plan-gaps)** | Phase-specific parser fuzzing duration/coverage bar and critical/high finding severity classification. | Sections 09, 20, 21 | `P1-06` parser acceptance |
| **[PG-05](../../TASKS/BACKLOG.md#plan-gaps)**, **[PG-27](../../TASKS/BACKLOG.md#plan-gaps)**, **[PG-28](../../TASKS/BACKLOG.md#plan-gaps)**, **[PG-29](../../TASKS/BACKLOG.md#plan-gaps)** | Unmeasured latency/capacity targets (`PG-05`), metric names/label schemas (`PG-27`), alert thresholds (`PG-28`), and log rotation/clock-sync operational contract (`PG-29`). | Sections 07, 19, 22 | Performance/observability gates |
