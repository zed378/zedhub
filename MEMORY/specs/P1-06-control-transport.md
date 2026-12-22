# 06 — Bounded Control Protocol and TLS Transport

**Status:** `REVIEW`. The controller and agent implement bounded TLS 1.3 gRPC transport for protocol 1.0. See `9d8a211` for Linux race and overlay evidence. Review tracks PG-07, PG-08, PG-11, PG-19, PG-36 and SG-03. The tunnel stream run passed on `be62601` (2026-12-22, ADR-156). ADR-147 defers SG-17 to P5.

This feature specification defines the Phase 1 contract for [P1-06 bounded control protocol and TLS transport](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-06--bounded-control-protocol-and-tls-transport). It specifies the outbound TLS 1.3 transport, the single shared controller HTTPS/HTTP/2 endpoint (`ADR-039`), the enforcement points for all `ADR-046` numeric bounds, deadlines, and reconnect backoff rules, parser size limits and fuzzing obligations (`Hard rule 9`, `AB-04`), fail-closed transport behavior (`Hard rule 3`, `AB-10`), and protobuf compatibility rules (`Hard rule 16`).

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P1-06 — Bounded control protocol and TLS transport](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-06--bounded-control-protocol-and-tls-transport); Phase 1, Core Overlay. Surfaces: `protocol`, `controller`, `agent`. Depends on `P0-10` (Phase 0 Foundation exit, including `P0-04` protobuf tooling) and `P1-02` (safe diagnostics in `internal/diag` and local identity custody). Downstream consumers: `P1-07` (machine-key challenge), `P1-05` (pre-auth enrollment), `P1-08` (netmap delivery), `P1-10` (Linux agent lifecycle). |
| Baseline and authoring date | Zedhub baseline 2026-12-02; authored 2026-12-02. |
| Decision status | Accepted decisions include `ADR-001` and `ADR-149` (one module, Go 1.27.5), `ADR-003` (single controller), `ADR-005` (outbound TLS 1.3 gRPC and Ed25519 challenge), `ADR-006` (key separation), `ADR-010` (single-network tenancy), `ADR-017/018/021/024` (deployment), `ADR-025` (local evidence), `ADR-026` (REST conventions), `ADR-029/030` (policy and netmap delivery), `ADR-034/039/049/084` (edge, endpoints and origin), `ADR-040` (attempt ledger), `ADR-041` (naming), `ADR-046/060` (bounds), `ADR-048/054/067/083` (transcript, stream and hello), `ADR-050/081/093` (direct TLS and explicit HTTP CONNECT) and `ADR-097/101/102/105` (configuration and identity). `ADR-019` remains Proposed. Section 22 tracks the outstanding operator run and separate P5 origin checks under ADR-147. |
| Traceability | **FR:** `FR-07`, `FR-08`, `FR-09`, `FR-10`, `FR-12`, `FR-22`, `FR-37` (shared HTTPS endpoint for `/api/v1`), `FR-38` (shared HTTPS endpoint for P4 embedded console). **NFR:** `NFR-05`, `NFR-08`, `NFR-10`, `NFR-12`, `NFR-13`, `NFR-16`, `NFR-20`, `NFR-21`, `NFR-22`, `NFR-27`, `NFR-30`. **Constraints:** `C-01`, `C-04`..`C-08`, `C-15`, `C-22`, `C-23`, `C-25`, `C-28`, `C-30`..`C-34`, `C-37`, `C-40`. **Risks:** `R-01`, `R-03`, `R-05`, `R-08`, `R-16`, `R-17`. **Acceptance:** `AC-03` (proto lint/breaking continuity), `AC-05`, `AC-07`, `AC-28` (P5 fuzzing continuity). **Security controls:** `SC-01`, `SC-02`, `SC-08`, `SC-11`, `SC-17`, `SC-18`, `SC-20`. **Abuse cases:** `AB-04`, `AB-21` (primary `P1-06` gates); `AB-05` (stream/queue/reconnect bounds shared with `P1-07`/`P1-08`); `AB-10` (TLS/version fail-closed regression before P2 gate); `AB-02` (transport-to-challenge boundary); `AB-15` (surface/tenant isolation); `AB-24` (controller/edge trust boundary). |
| Review roles | Protocol and protobuf contract review, controller TLS/HTTP/2/gRPC implementation review, agent transport/reconnect implementation review, security review (`AB-04`, `AB-05`, `AB-10`, `AB-21`, `SG-17`), and operator/deployment review. No named assignees. |

Authoritative references: [Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [Netmap](../../docs/PROTOCOL/01-NETMAP.md), [Controller](../../docs/ARCHITECTURE/02-CONTROLLER.md), [Deployment topologies](../../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md), [Go standards](../../docs/ENGINEERING/00-GO-STANDARDS.md), [Errors, logging, and context](../../docs/ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md), [Security controls baseline](../../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), [Attack surface and scenarios](../../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [P1-07 machine-key challenge specification](P1-07-machine-key-challenge.md), [P1-08 netmap delivery specification](P1-08-netmap-delivery.md), [Decisions](../DECISIONS.md), and [Backlog](../../TASKS/BACKLOG.md).

## 02 — Problem and intended outcome

Member nodes running `zedhubd` operate behind NAT without public IP addresses and must coordinate with `zedhub-controller` over outbound connections on port 443 (`C-05`, `ADR-005`). In the reference deployment (`ADR-021`, `ADR-039`), `zedhub-controller` sits behind Cloudflare Tunnel and serves gRPC control traffic, the `/api/v1` REST API, `/healthz`, and the future embedded console (`P4`) on a single HTTPS hostname over HTTP/2, listening on an encrypted private origin port (`TCP 8443` `initial value`). Without strict TLS 1.3 enforcement, pre-allocation parser size/collection limits, explicit RPC and stream deadlines, bounded subscriber queues, and jittered reconnect backoff, transport failures could downgrade to plaintext or unauthenticated paths, or malformed messages and reconnect storms could exhaust controller or agent memory and CPU.

**Current repository state:** [control.proto](../../proto/zedhub/control/v1/control.proto) defines the bidirectional `Connect` RPC. `internal/controller/serve` starts the controller, `internal/controller/transport` handles admission and streams, and `internal/agent/control` implements the agent side. Generated Go bindings are committed under ADR-086.

The following outcomes guide transport review.

1. `zedhub-controller` listens over TLS 1.3 / HTTP/2 on one configured HTTPS endpoint (`TCP 8443` private mTLS origin behind `cloudflared` on public `TCP 443` `initial value` and restricted to the tunnel host or network per `ADR-049`, or direct public `TCP 443` `initial value`), dispatching `zedhub.control.v1` gRPC services by service route and REST/console paths separately (`ADR-039`), with zero plaintext listeners.
2. `zedhubd` dials outbound using only the configured controller URL (`ADR-039`), directly over TLS 1.3 or through an explicitly configured HTTP CONNECT proxy (`ADR-050`), enforces TLS 1.3 (`MinVersion: TLS 1.3`), validates the server certificate chain and configured hostname/identity end-to-end without trusting TLS-inspection certificates (`ADR-050`), negotiates an explicit version hello before authentication (`ADR-048`), binds authenticated sessions strictly to the live connection (`ADR-048`), and fails closed without plaintext, anonymous, direct-bypass, or TLS `< 1.3` fallback (`Hard rule 3`, `FR-22`, `AB-10`).
3. Every `ADR-046` numeric bound and deadline (`1 MiB` message, `49` peers/view, `256 KiB` delta, `8` entries / `512 KiB` queue, `1` subscription/node, `250` controller streams, `10 s` unary deadline, `15 s` auth handshake deadline, `5 s` stream write deadline, `1 s`–`60 s` full-jitter backoff; all `initial values`) is enforced at explicit server and client boundaries before unbounded allocation or blocking (`AB-04`, `AB-05`).
4. Every network-facing parser introduced with the control protocol enforces pre-allocation size and collection bounds and has a Go `Fuzz*` target (`Hard rule 9`, `AB-04`).
5. Protobuf contract evolution in `zedhub.control.v1` passes `buf lint`, `buf breaking` against `main`, and generation drift checks (`Hard rule 16`), and transport/parser failures emit secret-free diagnostics (`AB-21`).

This feature belongs in Phase 1 because `P1-07` (machine-key challenge), `P1-05` (enrollment), `P1-08` (netmap streaming), and `P1-10` (Linux agent lifecycle) all require the bounded TLS 1.3 gRPC transport before any device can enroll or coordinate.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included in `P1-06`** | Outbound `zedhubd` direct TLS 1.3 and explicitly configured HTTP CONNECT proxy gRPC client with end-to-end certificate/hostname verification and zero TLS-inspection trust (`ADR-050`); `zedhub-controller` TLS 1.3 + HTTP/2 server listener on the single controller HTTPS endpoint (`ADR-039`: `TCP 8443` private mTLS origin `initial value` behind `cloudflared` on `TCP 443` and restricted to tunnel host/network per `ADR-049`, or direct public `TCP 443` `initial value`); guarded Cloudflare client-address header trust rule (`ADR-049`); HTTP/2 dispatch between `zedhub.control.v1` gRPC service routes, `/api/v1/*`, `/healthz`, and reserved P4 console paths; explicit version hello negotiation and stream-scoped session binding/teardown (`ADR-048`); enforcement points for all `ADR-046` message, collection, queue, stream, deadline, and full-jitter backoff limits; pre-allocation parser size/field bounds and Go fuzz targets (`go test -fuzz`) for every introduced parser; fail-closed behavior on TLS/proxy/version/framing errors; `buf lint`, `buf breaking` (`FILE`), and reproducible proto generation compliance; `AB-04`, `AB-21`, `AB-05` (transport/stream/queue limits), and `AB-10` (TLS/proxy/version regression) tests. |
| **Excluded (later phases or out of scope)** | Challenge ledger, transcript signing, and Ed25519 proof verification logic (`P1-07`); pre-auth key issuance and atomic redemption (`P1-05`); outbox publication, snapshot cutover, and deny-barrier application (`P1-08`, `P1-09`); inner encrypted Noise/TLS channel inside Cloudflare Tunnel (`ADR-034` explicitly rejected); trusting TLS-inspection CAs/certificates (`ADR-050` explicitly rejected for 1.0); P2 relay items in `PG-11` (P1 proxy configuration format and none/Basic auth are settled by `ADR-081`/`ADR-093`); `zedhub-relay` (`TCP 443`, `UDP 3478`/`3479`) listeners, relay framing, UDP security, keepalive/queue limits, failover, and relay tokens (`P2`, `PG-11`, `SG-04`); disco protocol (`P2`, `PG-10`); P3 user accounts/TOTP/OIDC/RBAC handlers (`P3`); P4 SvelteKit SPA assets (`P4`, `ADR-018`); HA multi-controller stream routing (`ADR-024`, `PG-20` closed); multi-network nodes (`Q-06`); L2 bridging, mobile clients, Kubernetes operators, third-party VPN protocols, and SaaS dependencies (`01-PRODUCT-SCOPE.md`). |
| **Prerequisites** | `P0-10` (Phase 0 Foundation exit, including `P0-04` `buf` / proto generation tooling); `P1-02` (`internal/diag` redaction/canary helpers and local identity boundary). |
| **Review items** | Section 22 distinguishes P1 enrollment field review, deployment checks and admission evidence from later relay, rotation and fuzzing work. ADR-083 fixes P1 hello validation and support for 1.0 only. ADR-147 defers SG-17 to P5. |

## 04 — Actors, ownership and permissions

| Actor / Principal | Scope & trust level | Permitted `P1-06` actions | Prohibited actions & boundary |
|---|---|---|---|
| **`zedhub-controller`** | Single coordination authority (`ADR-003`, `ADR-024`) on Linux amd64/arm64 | Terminates HTTPS/HTTP/2 over TLS 1.3 on the configured origin/public port (`TCP 8443` restricted to tunnel host/network with `cloudflared` mTLS client-cert requirement per `ADR-049`, or public `TCP 443`); routes gRPC service paths and `/api/v1` + `/healthz` + P4 console paths; negotiates explicit version hello and binds stream-scoped sessions (`ADR-048`); enforces `ADR-046` message, stream, queue, and deadline caps; trusts Cloudflare client-address header only under `ADR-049` mandatory-tunnel + overwrite rules. | Never serves plaintext HTTP/h2c externally; never accepts TLS `< 1.3`; never grants network membership from TLS connection alone without `P1-07` proof; never carries sessions across connections (`ADR-048`); never receives or logs private keys or user WireGuard plaintext. |
| **`zedhubd` agent** | Outbound gRPC client on member host (Linux in P1; Windows/macOS in P4) | Dials configured controller URL directly over TLS 1.3 or via an explicitly configured HTTP CONNECT proxy (`ADR-050`); validates controller X.509 certificate and hostname end-to-end; runs explicit version hello before auth (`ADR-048`); enforces client-side `1 MiB`/`256 KiB`/`49`-peer bounds and `10 s`/`15 s` deadlines; reconnects with `1 s`–`60 s` full-jitter backoff and fresh challenge (`ADR-048`). | Never falls back to plaintext, TLS `< 1.3`, direct path after proxy failure, or `InsecureSkipVerify`; never trusts TLS-inspection certificates (`ADR-050`); never opens multiple competing netmap streams; never overrides configured server identity from untrusted redirects. |
| **Cloudflare Tunnel edge (`cloudflared` + edge)** | Accepted trusted control-plane edge in `ADR-021`/`ADR-034` tunnel topology | Terminates client TLS on public `TCP 443` (`initial value`) and forwards HTTP/2/gRPC over mutual TLS (`ADR-049`: `cloudflared` validates controller origin cert and presents dedicated `cloudflared` client cert) to controller `TCP 8443` (`initial value`, `ADR-039`). | May observe/alter control-plane traffic in tunnel mode (`ADR-034`), so operators who cannot accept this boundary deploy controller on a public IP; never receives node private keys or user WireGuard traffic; Cloudflare client-address header is trusted for `ADR-040` source caps only when the tunnel path is mandatory and Cloudflare overwrites client-supplied copies (`ADR-049`), otherwise only machine-identity and global caps apply. |
| **Unauthenticated / hostile internet caller** | Untrusted external principal | May initiate TLS 1.3 handshake toward public port 443 (subject to TLS, `15 s` handshake deadline, `SG-03` unauthenticated CPU/rate limits, and `P1-07` auth). | Cannot negotiate TLS `< 1.3`, inject oversized (`> 1 MiB`) or malformed frames, hold slow/hung streams past deadlines, or access `/api/v1` or netmap streams without authorization. |
| **REST / Console client (`P1-03`/`P3`/`P4`)** | Administrative HTTPS caller on shared endpoint | Uses `/api/v1/*`, `/healthz` (liveness only per `ADR-026`), and P4 console routes over TLS 1.3 / HTTP/2. | Cannot invoke `zedhub.control.v1` gRPC control RPCs using cookies/API tokens, and gRPC machine sessions cannot invoke `/api/v1` admin routes (`AB-15`). |

## 05 — User flows and state transitions

### Agent transport and reconnect state machine (`zedhubd`)

| Prior state | Initiating actor / event | Guard / check | Resulting state | Observable output |
|---|---|---|---|---|
| `Disconnected` | `zedhubd` startup or `zedhub up` | Daemon `context.Context` active; controller URL valid (`https://` host, port `443` default) and optional explicit HTTP CONNECT proxy config valid (`ADR-050`) | `DialingTLS13` | If HTTP CONNECT proxy configured, TCP `CONNECT` tunnel established first (`ADR-050`); outbound TLS 1.3 handshake started with ALPN `h2` end-to-end to controller. |
| `DialingTLS13` | TLS 1.3 handshake succeeds | Protocol `== TLS 1.3`, end-to-end cert chain trusted (no TLS-inspection cert, `ADR-050`), hostname SAN matches configured controller URL, ALPN `h2` | `VersionHello` -> `ConnectedTLS` | Transport ready for explicit version hello and `P1-07` authentication within `15 s` total handshake deadline (`initial value`). |
| `DialingTLS13` | HTTP CONNECT proxy failure, TLS `< 1.3`, TLS-inspection cert, wrong host, expired/untrusted cert, plaintext/HTTP error, or dial timeout | Any proxy, TLS, or verification failure | `BackoffWait` | Connection closed immediately; zero plaintext, direct-bypass, or TLS-inspection fallback (`ADR-050`, `AB-10`); sanitized `DET-02` error logged without secrets (`AB-21`); full-jitter backoff timer started (`1 s`..`60 s`). The reported state is `tls-error` for a TLS refusal and `dial-failed` otherwise (ADR-157). |
| `ConnectedTLS` | Explicit version hello followed by `P1-07` challenge-response | Supported major/minor ranges exchanged; common major exists (highest common minor selected, `ADR-048`); overall auth handshake elapsed `< 15 s` (`initial value`); no separate unary control RPC (ADR-067) | `Authenticating` | Negotiated version bound into challenge transcript and session (`ADR-048`); challenge requested and signed (`P1-07`); Connect is open, but no netmap may be disclosed before accepted proof (ADR-067). |
| `Authenticating` | `P1-07` succeeds (`active` node) | Valid Ed25519 proof + `active` membership (`P1-07`) + `ADR-048` negotiated version match | `AuthenticatedSession` -> `StreamingNetmap` | Attempt ID promoted to stream-scoped session ID bound to this Connect stream (`ADR-048`); netmap delivery begins on the existing `Connect` stream (`P1-08`, `ADR-067`); backoff attempt counter resets after healthy stream establishment. |
| `Authenticating` | No common major in version hello, `15 s` handshake deadline expires, server returns `Unauthenticated`/`PermissionDenied`/`ResourceExhausted`, or malformed/oversized message | Fail-closed rule (`FR-22`, `ADR-048`) | `BackoffWait` | Stream/connection closed cleanly; no peer updates applied; full-jitter backoff scheduled. |
| `StreamingNetmap` | Stream EOF, `> 1 MiB` frame, `> 256 KiB` delta, `> 49` peers, sequence mismatch (`P1-08`), node disable/remove (`ADR-048`), or server reset | Active stream error or session invalidation | `BackoffWait` | Stream-scoped session ends immediately (`ADR-048`); stale stream resources released; existing valid WireGuard tunnels remain up only within `SG-01` limits (`FR-09`); reconnect scheduled with jitter (fresh hello + fresh challenge on new connection). |
| `BackoffWait` | Backoff timer fires | Daemon `context.Context` still active | `DialingTLS13` | Single reconnect attempt begins (no concurrent competing loops). |
| Any active/waiting state | `zedhub down` or daemon SIGTERM/SIGINT | Daemon `context.Context` cancelled | `Stopped` | Active dial/RPC/stream cancelled; timers stopped; all transport goroutines joined before exit (`00-GO-STANDARDS.md`). |

### Controller endpoint admission and HTTP/2 dispatch (`zedhub-controller`)

1. **TLS 1.3 origin acceptance:** `zedhub-controller` accepts TCP on the configured HTTPS listener (`TCP 8443` `initial value` behind `cloudflared`, or public `TCP 443` `initial value`), enforces `MinVersion: TLS 1.3` and ALPN `h2`, and (when behind `cloudflared`) restricts the origin listener to the tunnel host or network and enforces mTLS requiring a dedicated `cloudflared` client certificate while `cloudflared` validates the controller's origin certificate (`ADR-049`) before dispatching application handlers. Cloudflare's client-address header is trusted for `ADR-040` per-source admission limits only when the tunnel path is mandatory and Cloudflare overwrites any client-supplied copy; otherwise only machine-identity and global limits apply (`ADR-049`). Non-TLS, TLS `< 1.3`, or unauthorized origin connections fail during handshake without fallback.
2. **HTTP/2 route separation (`ADR-039`):**
   - Requests with `Content-Type: application/grpc*` matching registered `zedhub.control.v1.*` paths dispatch to the gRPC server (enforcing `1 MiB` max message size, `10 s` unary deadline, `15 s` auth deadline, `1` active stream/node, `250` total streams, `5 s` stream write deadline).
   - Requests to `/api/v1/*` dispatch to the REST router (`P1-03`/`P3`/`P4` authorization, `http.MaxBytesReader` body bounds, RFC 9457 errors).
   - Requests to `/healthz` dispatch to the unauthenticated liveness handler (`ADR-026`, no secrets, no membership data).
   - Requests to future P4 console paths (`ADR-018`) serve embedded static SPA assets (when implemented in P4).
   - Any unmatched path, disallowed method, or mismatched `Content-Type` fails closed (`404`/`405`/`415` or gRPC `Unimplemented`/`InvalidArgument`).

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| [FR-07](../../docs/PLAN/02-REQUIREMENTS.md) | Establish outbound `zedhubd` gRPC connections over direct TLS 1.3 or explicit HTTP CONNECT proxy (`ADR-050`) to the configured controller HTTPS endpoint (port `443` public / `8443` mTLS origin `initial values`, `ADR-039`, `ADR-049`), verify server identity end-to-end without TLS-inspection trust, run explicit version hello, and bind stream-scoped sessions (`ADR-048`) prior to `P1-07` netmap streaming. | Agents connect outbound over TLS 1.3 + HTTP/2 (direct or via CONNECT); untrusted, inspection, expired, or wrong-host certificates, TLS `< 1.3` servers, and disjoint protocol majors are rejected before sending auth proofs; sessions stay bound to one connection. | `P1-06` TLS 1.3 dialer/listener, proxy/origin-mTLS, & version-hello tests (`AC-05`, `AB-02`, `AB-10`). |
| [FR-08](../../docs/PLAN/02-REQUIREMENTS.md) | Support bounded long-lived bidirectional-streaming RPCs for netmap updates (`P1-08`) and single-owner client reconnect with `1 s`–`60 s` full-jitter backoff (`ADR-046`). | Stream disconnects trigger one jittered reconnect sequence rather than concurrent stream floods; slow or over-cap streams terminate cleanly. | `P1-06` reconnect backoff & stream-cap/slow-reader tests (`AC-05`, `AB-05`). |
| [FR-09](../../docs/PLAN/02-REQUIREMENTS.md) | Decouple control transport failure/reconnect from established WireGuard tunnel teardown (`NFR-16`), subject to `SG-01` validity rules. | Transport drops or controller restarts enter `BackoffWait` without dropping already-installed valid WireGuard tunnels within `SG-01` limits. | `P1-06`/`P1-08`/`P1-10` controller-restart transport tests (`AC-07`). |
| [FR-10](../../docs/PLAN/02-REQUIREMENTS.md), [FR-12](../../docs/PLAN/02-REQUIREMENTS.md) | Ensure control transport schemas and error/diagnostic paths carry public keys and coordination metadata only—never node private keys or user traffic payloads. | `proto/` schemas contain zero private-key fields; transport errors and logs contain zero secrets or private keys. | `P1-06` proto review & `AB-21` canary redaction tests (`AC-08`). |
| [FR-22](../../docs/PLAN/02-REQUIREMENTS.md) | Fail closed on TLS, certificate, TLS-inspection proxy, proxy failure (`ADR-050`), origin mTLS (`ADR-049`), protocol version hello (`ADR-048`), framing, size-limit, or deadline failures with zero plaintext, h2c, direct-bypass, or anonymous fallback. | Every insecure, unverified-proxy, or malformed transport condition terminates the attempt without falling back to plaintext, direct unvalidated transport, or unauthenticated access. | `P1-06` negative transport/proxy/version tests (`AB-04`, `AB-10`). |
| [FR-37](../../docs/PLAN/02-REQUIREMENTS.md), [FR-38](../../docs/PLAN/02-REQUIREMENTS.md) | Host gRPC service routes, `/api/v1/*`, `/healthz`, and future P4 embedded console paths on one controller HTTPS/HTTP/2 endpoint (`ADR-039`) without cross-surface auth bypass. | Distinct HTTP/2 paths route cleanly on one TLS listener; gRPC cannot reach REST routes and REST cannot bypass gRPC machine auth. | `P1-06` HTTP/2 shared-endpoint dispatch & isolation tests (`AB-15`). |

No existing functional requirement in [02-REQUIREMENTS.md](../../docs/PLAN/02-REQUIREMENTS.md) is weakened or relaxed.

## 07 — Quality targets and measurement

Applicable requirements include `NFR-05` (nodes per controller), `NFR-08` (private keys local), `NFR-10` (no unauthenticated fallback), `NFR-12` (no secrets in telemetry/fixtures), `NFR-13` (bounded/fuzzed parsers), `NFR-16` (tunnels survive controller outage/restart), `NFR-20` (bounded reconnect/subscriptions), `NFR-21` (major-version compatibility), `NFR-22` (Go `1.27.5`, ADR-149), `NFR-27` (secret-free observability), and `NFR-30` (self-hosted, no SaaS dependency).

- **Scale context (`Q-02`):** Initial target deployment scale is up to `5` networks, `50` nodes per network (`250` nodes total), and `20` concurrent relayed sessions (`initial targets`).
- **Performance targets (`PG-05`):** Concrete latency, handshake-rate, and throughput SLAs remain **OPEN in `PG-05`**. No unmeasured performance claim is made here. Future measurements in `P1-13` / `P5` per [00-TARGETS-AND-METHOD.md](../../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md) must separate direct TLS 1.3 vs Cloudflare Tunnel round-trip overhead and report hardware, Go toolchain, concurrency, distributions, and failure counts.

### Approved `ADR-039`, `ADR-046` and `ADR-060` initial numeric parameters

All numeric values below are explicitly labelled **`initial value`** (sized for the `Q-02` profile, not measured guarantees). `ADR-060` settles controller pre-auth admission limits; `SG-03` measurement and abuse evidence remain outstanding:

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
| Unary RPC deadline | `10 s` | `ADR-046`, `ADR-067` | Retained for separately specified unary surfaces; never a Connect lifetime/per-message deadline. |
| Authentication handshake total deadline | `15 s` | `ADR-046` | Agent auth state machine and controller pre-auth handshake timeout (alongside `ADR-040` `< 60 s` challenge TTL). |
| Stream write deadline | `5 s` per send | `ADR-046` | Controller stream writer per `Send()` call; timeout cancels stalled stream. |
| Agent reconnect backoff | `1 s` initial, `60 s` maximum, full jitter | `ADR-046` | `zedhubd` control-client reconnect loop: `sleep = rand[0, min(60s, 1s * 2^attempt)]`. |
| Unauthenticated CPU / admission rate budgets | Exact table in §9.3.1 (`initial values`) | `ADR-060` | Before TLS handshake work, hello/challenge parsing and Ed25519 verification; no queueing on exhaustion. |

### P1-13 admission measurement plan (`ADR-060`, `SG-03`)

Use synthetic clients/keys only. Benchmark TLS handshakes at configured concurrency and rates; measure CPU-seconds, peak goroutines, allocations, queue depth, response/rejection latency and accepted/rejected counts by budget. Repeat source-attributed and source-unavailable cases; drive hello/challenge traffic and valid/invalid Ed25519 proofs separately. Verify workers never exceed 32, rejected submissions never enter an unbounded queue, and steady-state CPU remains bounded during sustained over-budget input. Include burst-boundary and refill tests, recovery immediately after traffic falls below the limit, and forwarded-source spoofing attempts. Capture host/Go version, load-generator rate/concurrency, duration and observed metrics in the P1-13 local evidence record (`ADR-025`). No acceptance CPU threshold is specified; `PG-05`/`SG-03` require an owner-approved target after measurement before claiming capacity. These ceilings are not measured capacity promises.

## 08 — Architecture and trust boundaries

### Supported deployment topologies (`ADR-021`, `ADR-034`, `ADR-039`)

```text
Reference Tunnel Deployment (ADR-021 / ADR-034 / ADR-039):
+---------------------------+
| zedhubd (member host)     |  Outbound TLS 1.3 (ALPN h2; direct or explicit HTTP CONNECT,
| - verifies controller URL |  no TLS-inspection trust per ADR-050)
|   & public TLS cert       |--------------------------------------+
+---------------------------+                                      | TCP 443 (initial value)
                                                                   v
                                                    +------------------------------+
                                                    | Cloudflare Edge              |
                                                    | - terminates public TLS 1.3  |
                                                    | - trusted edge (ADR-034)     |
                                                    +--------------+---------------+
                                                                   | Tunnel
                                                                   v
+------------------------------------------------------------------+---------------+
| Controller host (no public inbound port)                                         |
|  cloudflared ---> mTLS HTTPS origin (TCP 8443 initial value, ADR-039/ADR-049;    |
|                   controller origin cert + dedicated cloudflared client cert;    |
|                   listener restricted to tunnel host/network; never plaintext)   |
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
3. **Origin hop security (`ADR-049`, `ADR-084`).** The deployment contract requires a private origin listener, operator CA and mutual TLS. Trust `CF-Connecting-IP` only over the mandatory tunnel with authenticated `cloudflared` and an overwritten header. The ADR-119 stream experiment verifies the origin server and ignores that header. ADR-147 defers client-certificate and source verification to P5.
4. **TLS != device authorization (`ADR-048`):** Valid TLS 1.3 termination proves server identity (and origin mTLS identity per `ADR-049`), never agent identity or membership; device authorization always requires `P1-07` Ed25519 challenge verification over the `ADR-034`/`ADR-040`/`ADR-048` transcript, establishing a stream-scoped session (the `128-bit` attempt ID promoted after proof and membership checks, bound server-side to that Connect stream, machine identity, node, and network, with zero portable bearer tokens).
5. **Controller trust limit (`AB-24`):** Until Proposed `ADR-019` (network lock, P5) is approved and enabled, `zedhub-controller` remains fully trusted for membership.
6. **No TLS-inspection proxy trust (`ADR-050`):** When an explicit HTTP CONNECT proxy is configured, `zedhubd` validates the controller's configured identity and TLS 1.3 end-to-end inside the tunnel; TLS-inspection certificates are never accepted, and proxy failure closes the connection without fallback.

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

`ADR-144` retains both revoke scopes: revoking a node closes every stream of that node (currently at most one bound netmap stream under `ADR-046`); `RevokeStream(nodeID, streamID)` closes only the named stream. Stale work for a replaced stream must not close its replacement.

`ADR-144` requires bounded joining of receive and send workers on stream termination. The implemented join budget is `5 s` (`initial value`, `streamJoinTimeout`); unjoined receive/send work increments `AdmissionSnapshot.StreamJoinTimeout` (returned by `AdmissionController.Snapshot()`) and emits the fixed failure line `controller event component=zedhub-controller event=transport_error outcome=failure reason=failure`, with no raw error or secret (`ADR-146`, `AB-21`). The join never waits indefinitely. Per `ADR-148` (amending `ADR-144`), the bounded joiner starts as `Connect` returns: gRPC releases blocked `Send`/`Recv` by cancelling the RPC context only after return, and cancelling the parent HTTP request inside the handler would lose the handler's status code. A client that stops reading blocks the status write that ends the RPC context, so after `Connect` returns the controller gives the remaining response the shorter of the write deadline and `2 s` (`initial value`, `finalWriteTimeout`, ADR-158) and then resets the stream. A connection that accepts no bytes for the write deadline is closed (`TestAB05_ControlTransport_StalledSend`, `TestAB05_ControlTransport_StalledSocketIsClosed`).

Errors terminate `Connect` with gRPC status codes, including `ResourceExhausted` for exhausted admission and `Canceled` for handshake half-close (ADR-150). Never put credentials, proofs or raw netmaps in status details. ADR-083 fixes P1 hello validation and support for 1.0 only. ADR-147 separates the P1 operator run from P5 origin verification.

### Defined ENROLL payload and remaining bounds (ADR-032, ADR-054, ADR-061, ADR-067, ADR-072)

`EnrollRequest.proof` reuses `ProveMachineChallengeRequest` (operation ENROLL, requested network and empty node ID); `preauth_key` carries the ASCII string `zhpa_` plus unpadded base64url of 32 random bytes (48 bytes total) outside the signature transcript (`ADR-072`). Reject values over 128 bytes before verifier work and accept only the exact canonical form without normalization. `node_public_key` is the 32-byte WireGuard public key; `disco_public_key` is the optional 32-byte P2 slot; `client_op_id` carries the stable opaque retry bytes (1–128 bytes in the ADR-061 P1-01 DDL). No tag, approval, rotation, private-key or session-token field is added. Tags remain forbidden in P1, not silently accepted by ignoring unrecognized fields. `EnrollResponse.self` reuses `SelfNode` for the committed node ID, network, assigned addresses, public key, active state and key validity; it returns no secret or session handle. The subsequent authenticated snapshot supplies netmap lease metadata separately.

ADR-072 settles pre-auth credential presentation/encoding and its byte cap. Optional disco handling in P1, treatment of attempted tag extensions and other unknown fields, and remaining enrollment field validation stay PG-08/SG-03; the draft fields do not settle these gaps or authorize shipping an incomplete parser. Identical ADR-032 retry on a new stream still needs a fresh ENROLL challenge and returns the same committed non-secret identity/result only after tuple and current membership checks. ENROLL request/response field numbers are draft contract additions for review, not additional RPCs.


Per [Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), `ADR-039`, and `ADR-046`:

### 9.1 TLS 1.3 transport and server verification

- **Minimum TLS version:** Both `zedhubd` (`tls.Config.MinVersion`) and `zedhub-controller` (`tls.Config.MinVersion`) MUST require `tls.VersionTLS13` (`C-07`, `SC-02`). TLS 1.2, TLS 1.1, TLS 1.0, SSLv3, and plaintext `h2c` MUST be rejected at handshake/listener setup.
- **ALPN & HTTP/2:** Both sides negotiate `h2` over TLS 1.3 to support gRPC control streams and HTTP/2 REST/console multiplexing (`ADR-039`).
- **Server identity verification (`zedhubd`):**
  - `zedhubd` reads `controllerURL`, `controllerID`, `caFile`, and optional `proxyFile` from the strict JSON (`<= 4 KiB`) agent configuration (`ADR-097`; `controllerURL` uses `https://<controller-host>[:port]`, default port `443` `initial value`; CA file form remains `PG-32`), with optional explicit HTTP CONNECT proxy configuration (`ADR-050`, `ADR-081`, `ADR-093`).
  - `zedhubd` validates the X.509 certificate chain against the configured/system trust roots, enforces certificate validity times (`NotBefore`/`NotAfter`), and verifies `ServerName` / SAN against the configured controller hostname—both on direct TLS 1.3 connections and end-to-end inside an explicit HTTP CONNECT tunnel (`ADR-050`).
  - `InsecureSkipVerify` MUST NOT be enabled in production builds or used as a fallback on certificate error (`Hard rule 3`, `AB-10`), and TLS-inspection certificates MUST NOT be accepted as controller (or relay) identities (`ADR-050`).
- **Controller certificates (`ADR-039`, `ADR-049`):** Certificates for the controller origin (`TCP 8443` `initial value`), dedicated `cloudflared` mTLS client identity (`ADR-049`), and direct-public controller (`TCP 443` `initial value`) are operator-provisioned (externally managed ACME DNS-01 or operator-supplied). Exact firewall/certificate operational tables (`PG-07`) and origin cert issuance/rotation procedures (`SG-17`) remain open.
  - `serve.ReadTLSFile` bounds each regular certificate, CA or companion key file to `64 KiB` (`initial value`, `ADR-121`) and reads it in a goroutine with a `10 s` deadline (`initial value`, `ADR-141`). A read failure, oversize input or timeout fails closed at startup with `store.ErrInvalidInput`; timeout closes the file and returns no content.
- **Cloudflare Tunnel gRPC, origin mTLS, and source metadata (`PG-07`, `SG-17`, `ADR-049`):**
  - Per `ADR-049`, `cloudflared` validates the controller's origin certificate and `zedhub-controller` requires a dedicated `cloudflared` client certificate (mTLS) on the origin listener (`TCP 8443` `initial value`), which MUST be restricted to accept connections only from the tunnel host or network.
  - Per `ADR-049`, `zedhub-controller` trusts Cloudflare's client-address header for `ADR-040`'s `32`-per-source admission limit **only when** the tunnel path is mandatory and Cloudflare overwrites any client-supplied copy of that header; otherwise the controller omits the per-source cap and enforces machine-identity (`4`) and global (`4096`) limits only (`ADR-040`, `ADR-049`).
  - ADR-084 fixes the operator private CA, origin and dedicated cloudflared client certificates, rotation procedure, and CF-Connecting-IP condition. Remaining open in SG-17/PG-07: verify mandatory tunnel/header overwrite, end-to-end bidirectional-stream behavior and tunnel integration. ADR-085 requires the real long-lived stream test before P1 exit (P1-14); it is not a P1-06 requirement.
- **Direct TLS and explicit HTTP CONNECT egress (`ADR-050`, `PG-11`):**
  - `zedhubd` supports direct outbound TLS 1.3 and an explicitly configured HTTP CONNECT proxy for control TCP connections (`ADR-050`; also relay TCP in P2).
  - Through the proxy, `zedhubd` validates the configured server identity and TLS 1.3 end-to-end; TLS-inspection certificates are never accepted as controller or relay identities (`ADR-050`).
  - Proxy authentication, if used, MUST be explicit and securely supplied; any proxy failure closes the connection immediately with zero fallback to a direct path, plaintext, or weaker validation (`Hard rule 3`, `ADR-050`).
  - ADR-081 fixes a root-owned agent configuration file for the proxy URL and a separate root-owned 0600 file for optional Basic credentials; other authentication schemes are rejected, and configured-proxy failure never falls back to direct. Per `ADR-093`, the proxy configuration file is strict JSON with `url` and `credentialsFile` (at most 4 KiB; unknown or repeated fields rejected; parsed only with the standard library with an explicit repeated-key check), and the credentials file holds one `user:password` line (at most 1 KiB); these bounds are `initial values`. Only P2 relay framing, UDP transport security, destination binding, cross-relay paths, keepalive/queue limits, and failover remain open in `PG-11`.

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
   - ADR-067 defines no unary control RPC: hello, challenge, proof and ENROLL are Connect messages. Retain the ADR-046 10 s bound only for a separately specified unary surface; do not expire Connect after 10 s.
   - Any separately specified unary handler retains its <= 10 s bound; the Connect pre-proof state machine instead has the non-resetting 15 s total deadline from stream start (ADR-067).
7. **Authentication handshake total deadline (`15 s`):**
   - Agent wraps the entire authentication sequence (from Connect stream start through accepted proof, including ENROLL commit when required (ADR-067)) in a `15 s` deadline.
   - Controller bounds work from Connect stream start to accepted proof to `15 s` (ADR-067) (distinct from `ADR-040`'s `< 60 s` volatile challenge attempt TTL).
8. **Stream write deadline (`5 s` per send):**
   - Controller stream sender applies a `5 s` per-message send timeout (e.g., goroutine/timer around `stream.Send` cancelling the stream context on expiry) so a half-open or stalled TCP receiver cannot wedge the hub or hold subscriber buffers past `5 s`.
9. **Client reconnect backoff (`1 s` initial, `60 s` maximum, full jitter):**
   - On any disconnect, stream error, or failed handshake, `zedhubd` computes `cap = min(60s, 1s * 2^attempt)` and sleeps `rand[0, cap]` using a `crypto/rand`-seeded or safe PRNG source, stopping immediately when daemon `context.Context` cancels.
10. **Unauthenticated CPU / rate budgets (`ADR-060`):** Apply §9.3.1 at every enforcement boundary; `SG-03` remains open for measurement and abuse evidence, not for choosing these numeric limits.

### 9.3.1 Controller pre-auth admission contract (`ADR-060`)

The exact R10/U53 SG-03 option A budgets below are normative **`initial values`** under `ADR-060`:

| Budget | Per source | Global | Per machine identity | Enforcement point |
|---|---|---|---|---|
| Concurrent TLS handshakes | `20` | `200` | none | Acquire handshake slot before starting TLS work; release on completion, error or cancellation. |
| TLS handshake rate | `10/s`, burst `20` | `100/s`, burst `200` | none | Token-bucket admission before starting each handshake. |
| Hello and challenge requests, checked before parsing | `20/s`, burst `40` | `200/s`, burst `400` | `5/s`, burst `10` | Before version-hello parsing or challenge issuance; identity bucket applies when identity is known. |
| Hello and challenge handlers in flight | none | `64` | none | Acquire handler slot before parsing/dispatch; release on every completion, error or cancellation. |
| Ed25519 proof verifications | none | `100/s`, burst `200`, on `32` workers | `5/s`, burst `10` | Check buckets and worker availability before signature verification; no waiting-work queue. |

All applicable gates must pass. Per-source buckets apply only when the trusted client-address condition of `ADR-049` is verified: mandatory tunnel path and overwritten client-address header. Caller-forwarded addresses and the `cloudflared` socket address are not agent identities. Otherwise apply only global and known-machine-identity buckets; no source attribution is invented. How that condition is verified, including header details and connection identity, remains `SG-17`.

Keep `ADR-040` outstanding-attempt caps (`4` per identity, `32` per trusted source, `4096` global, `initial values`). Atomically consume an attempt on its first well-formed proof before verification, including invalid signatures; admission rejection never restores a consumed attempt. At an exhausted slot, bucket or worker pool, reject newest work with `ResourceExhausted` and bounded retry metadata or close the connection. Issue no challenge for rejected issuance and accept no proof as authenticated. Do not queue work or evict active ledger entries. The `ADR-046` total `15 s` authentication-handshake deadline remains an outer deadline; budget checks do not reset it (`ADR-060`).

**Counters and gauges (`ADR-060`, `DET-02`):** Retain accepted/rejected counts by budget/stage (TLS concurrency/rate, hello/challenge rate/concurrency, verification rate/worker availability), source-attribution availability, deadline expiries and ledger-capacity rejections. Measure current/peak TLS handshakes, handlers and verifier workers; report response/rejection latency and queue-depth evidence. Signals must be bounded and secret-free: never label by raw address, machine/node ID, attempt/session ID or credential. Exact metric names/label schemas remain `PG-27`, alerts remain `PG-28`; required measurements do not silently decide those schemas.

### 9.4 Protobuf versioning, compatibility, and parser fuzzing (`Hard rules 9 & 16`)

- **Package & compatibility:** All control RPCs and messages reside in `zedhub.control.v1` ([proto/zedhub/control/v1/control.proto](../../proto/zedhub/control/v1/control.proto)), preserving `ControlEnvelope` (`uint32 protocol_major = 1`, `uint32 protocol_minor = 2`). Removed field numbers and field names MUST never be reused (`C-34`). Every schema change MUST pass `buf lint` (`STANDARD`) and `buf breaking --against '.git#branch=main,subdir=proto'` (`FILE` mode in `proto/buf.yaml`), plus reproducible generation checks (`scripts/proto-check.sh`).
- **Version negotiation and stream-scoped sessions (`ADR-048`):**
  - **Explicit version hello:** Prior to challenge issuance, `zedhubd` and `zedhub-controller` exchange an explicit hello carrying supported major and minor version ranges; the highest mutually supported minor within a common major is selected, and no common major fails closed explicitly. The selected version is bound into the signed challenge transcript and the stream-scoped session. Within a major, only additive compatible changes are permitted (`Hard rule 16`).
  - **Stream-scoped sessions:** After `P1-07` proof and membership checks succeed (and post-commit for `P1-05` `ENROLL`), the `128-bit` `attempt_id` becomes the authenticated session identifier bound server-side to that Connect stream, machine identity, node, and network, valid only while that Connect stream lives (ADR-067). Reconnect requires a fresh version hello and fresh challenge (no portable bearer session), and disabling or removing the node ends its active streams immediately (`ADR-048`).
- **Wire review (`PG-08`).** ADR-054 fixes transcript bytes, golden vectors and operation values. ADR-067 fixes `Connect` and stream authority. ADR-083 fixes hello range validation and the 1.0-only support window. Unsupported major versions fail closed (`AB-10`). Enrollment field handling remains under review and key rotation belongs to P3.
- **Parser bounds & fuzzing (`Hard rule 9`, `C-28`, `AB-04`):** Every parser/validator introduced by `P1-06`..`P1-08` (protobuf message/collection validators, CIDR/IP string validators, key-length validators, HTTP/2 metadata extractors, canonical transcript decoders) MUST enforce explicit byte and element count limits before slice/map allocation and MUST ship with a Go `Fuzz*` test target (`go test -fuzz`) from the commit that introduces the parser. Remaining phase-wide fuzzing evidence criteria are tracked in `PG-19`.

## 10 — Data plane and WireGuard

`P1-06` operates strictly on the underlay control plane and handles zero WireGuard user packets (`Hard rule 2`). Its data-plane boundaries are:

- **No plaintext or unauthenticated fallback (`Hard rule 3`, `FR-22`, `AB-10`):** Failure of TLS 1.3 handshake, certificate validation, HTTP/2 framing, version check, or gRPC stream admission yields zero netmap updates and therefore installs zero WireGuard peers, zero `AllowedIPs`, and zero plaintext or unauthenticated tunnel paths.
- **Control-plane / data-plane separation (`FR-09`, `NFR-16`):** An interruption on the `P1-06` TLS/gRPC transport triggers `BackoffWait` on the control client without tearing down already-configured WireGuard peers (`P1-10`) operating on a previously validated netmap within `SG-01` (`ADR-045`) validity bounds.
- **No user-traffic path (`C-25`):** `zedhub-controller` never forwards or receives WireGuard user traffic; peer-to-peer traffic flows only over WireGuard (`P1-09`/`P1-10`) or P2 `zedhub-relay`.

## 11 — Agent and local host integration

- **Goroutine & context ownership (`00-GO-STANDARDS.md`):** `zedhubd` owns a single control-transport coordinator rooted in the daemon lifecycle `context.Context`. Dialers, Connect stream readers/writers (ADR-067), and reconnect backoff timers select on `ctx.Done()`, stop unused timers immediately, and join all child goroutines cleanly on `zedhub down` or process signal before interface teardown (`P1-10`).
- **Configuration & key isolation (`P1-02`, `ADR-038`, `ADR-039`, `ADR-097`):** `zedhubd` reads `controllerURL`, `controllerID`, `caFile`, and optional `proxyFile` from its strict JSON (`<= 4 KiB`) configuration (`ADR-097`), plus optional proxy JSON/credentials (`ADR-093`), for transport setup. TLS dialers never access or transmit WireGuard node private keys, disco private keys, or raw Ed25519 machine private keys; only `P1-07` challenge signing accesses the machine key in memory.
- **Local socket & CLI visibility (`P1-11`, `P1-12`, `AB-20`, `AB-21`):** `zedhub status` may inspect sanitized transport health (e.g., `connected` / `dial-failed` / `tls-error` / `backoff-remaining`) over the restricted Linux local socket (`/run/zedhub/agent.sock`, `root` + explicit operator group only per `ADR-044`), never exposing private keys, session credentials, or raw error dumps containing secrets.

## 12 — NAT traversal, roaming and path selection

Not applicable to `P1-06` (`P2` scope). `P1-06` establishes outbound TCP/TLS 1.3 control connections from `zedhubd` to the reachable controller endpoint (`C-05`, `C-06`) without requiring inbound ports on member nodes. It performs no STUN binding (`UDP 3478`), disco probing (`PG-10`), candidate pair selection (`PG-13`), or router port mapping (`UPnP-IGD`/`NAT-PMP`/`PCP`). Future P2 candidate-publication RPCs will inherit `P1-06`'s `1 MiB` message limit, `10 s` unary deadline, and bounded collection rules (`PG-10`/`PG-13`/`SG-03`).

## 13 — Relay behavior and resource limits

Not applicable to `P1-06` (`P2` scope). `zedhub-relay` (`P2`, `PG-11`, `SG-04`) is a separate service running on its own public VPS (`ADR-021`) that forwards WireGuard ciphertext on `TCP 443`, `UDP 3478` (STUN), and `UDP 3479` (authenticated relay, all `initial values` per `ADR-039`). `P1-06` neither terminates relay ciphertext nor verifies relay tokens. Per `ADR-039`, if an operator co-hosts `zedhub-controller` and `zedhub-relay` on one host without Cloudflare, controller `TCP 443` and relay `TCP 443` MUST bind to separate IP addresses so transport duties remain isolated.

## 14 — Keys, enrollment and lifecycle

`P1-06` distinguishes infrastructure transport keys from device/tunnel identities (`03-KEY-MANAGEMENT.md`, `ADR-006`):

| Credential / key | Role in `P1-06` | Custody & rules |
|---|---|---|
| **Controller TLS certificate & private key** (`ADR-039`) | Authenticates controller HTTPS endpoint (direct `443`) or origin (`8443`) to `cloudflared` / agents | Operator-provisioned server secret (`03-KEY-MANAGEMENT.md`); never part of netmaps or client config; never logged. |
| **Origin mTLS credentials (`ADR-049`, `SG-17`)** | Mutually authenticates `cloudflared` and controller origin `TCP 8443` (`ADR-034`, `ADR-049`) | Dedicated `cloudflared` client certificate verified by controller + controller origin certificate validated by `cloudflared` (`ADR-049`); issuance/rotation procedure remains open under `SG-17` (no plaintext origin hop allowed). |
| **Ed25519 Machine key** (`P1-02`, `P1-07`) | Device identity authenticated *inside* TLS 1.3 via `P1-07` challenge | Private key stays on generating node (`ADR-038`); never transmitted over `P1-06`. |
| **Curve25519 Node & Disco keys** (`ADR-006`) | Data-plane WG / P2 disco keys only | Private keys stay on node; public keys carried only in authorized `P1-05`/`P1-08` payloads. |
| **Pre-auth keys, stream-scoped sessions, & proxy auth** (`P1-05`, `ADR-048`, `ADR-050`) | Enrollment credentials, stream-scoped sessions, and explicit HTTP CONNECT proxy auth | Transmitted only over validated TLS 1.3 (or explicit proxy auth per `ADR-050`); never logged or exposed in transport errors (`AB-21`); sessions are stream-scoped attempt IDs bound server-side with zero portable bearer tokens (`ADR-048`); Cloudflare sees transit payloads in tunnel mode (`ADR-034`). |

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

Not applicable to overlay addressing, routing, or internal DNS (`P1-04`, `P4`, `P3`). `P1-06` resolves the configured controller hostname (or configured HTTP CONNECT proxy host per `ADR-050`) via the host's underlay resolver and connects over underlay TCP (`443` `initial value`) without allocating overlay IPs, installing WireGuard routes, or altering host DNS (`PG-17`). Note for `ADR-040` per-source challenge admission (`32` `initial value`): TCP peer IP seen by `zedhub-controller` behind `cloudflared` is the tunnel client address, not the remote agent's IP; per `ADR-049`, the controller trusts Cloudflare's client-address header only when the tunnel path is mandatory and Cloudflare overwrites any client-supplied copy, and otherwise enforces only machine-identity and global limits (exact header name and verification test remain open under `SG-17`).

## 19 — Failures, recovery and compatibility

| Failure class | Required behavior and open gaps |
|---|---|
| **Controller loss or partition** | `zedhubd` enters `BackoffWait` (`1 s` initial, `60 s` max, full jitter `initial values` per `ADR-046`). Existing WireGuard tunnels stay operational on the last valid netmap within `SG-01` (`ADR-045`) limits (`FR-09`, `NFR-16`). New connections, enrollments, and updates fail closed. |
| **Controller process restart** | Volatile HTTP/2 connections, stream-scoped sessions (`ADR-048`), and gRPC streams terminate; `boot_epoch` (`P1-07`) and `history_epoch` (`P1-08`) advance. `zedhubd` detects EOF/reset, backs off with full jitter, dials a fresh TLS 1.3 connection, performs a fresh version hello (`ADR-048`), re-authenticates (`P1-07`), and receives a fresh `NetmapSnapshot` (`P1-08`, `ADR-030`). |
| **Relay / direct-path loss (TLS/proxy/origin failure)** | Untrusted CA, TLS-inspection proxy certificate (`ADR-050`), HTTP CONNECT proxy error (`ADR-050`), expired certificate, wrong hostname SAN, TLS `< 1.3` server, HTTP/1.1 or h2c plaintext endpoint, or `cloudflared` origin mTLS failure (`ADR-049`) causes immediate fail-closed termination with zero plaintext, direct-bypass, or unvalidated fallback (`FR-22`, `AB-10`), followed by jittered retry or operator error reporting. |
| **Host interruption / agent shutdown** | `zedhub down` or SIGTERM/SIGINT cancels the daemon `context.Context`, closes active gRPC streams and TCP sockets, stops backoff timers, and joins all transport goroutines before exiting (`00-GO-STANDARDS.md`). On restart after crash, `zedhubd` dials fresh TLS 1.3, executes a fresh version hello, and requests a fresh challenge (`ADR-048`) without replaying stale session or challenge state. |
| **Clock skew** | TLS 1.3 X.509 certificate validity (`NotBefore`/`NotAfter`) depends on host UTC wall clock (`PG-29` operational clock-sync expectations). By contrast, Go client reconnect backoff, `10 s` unary deadlines, `15 s` handshake deadlines, and `5 s` stream write deadlines MUST use monotonic elapsed time (`time.Now()` / `time.NewTimer`) so backward or forward wall-clock jumps cannot freeze deadlines or skip limits. Offline netmap lease/key expiry clock-skew handling remains governed by `ADR-045` (`SG-01`). |
| **Mixed versions** | Protocol evolution remains inside `zedhub.control.v1`, never reuses removed field numbers/names, permits only additive compatible changes within a major, and passes `buf lint` + `buf breaking` (`FILE` mode against `main`, `Hard rule 16`). Per `ADR-048`, an explicit version hello before authentication exchanges supported major/minor ranges, selects the highest common minor within a shared major, binds the selected version into the transcript and session, and fails closed explicitly when no common major exists (`AB-10`). |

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
| **AB-04** | Controller/agent availability; attacker or compromised peer sends `> 1 MiB` frames, `> 256 KiB` deltas, `> 49` peer lists, truncated frames, malformed protobufs, or deeply nested payloads. | `SC-08`, `C-28`: `ADR-046` pre-allocation byte and collection caps (`1 MiB`, `256 KiB`, `49` peers `initial values`) enforced at gRPC/HTTP/decoder boundaries, plus Go fuzz targets from introduction. | `DET-02`: parser rejection classes, rejected message-size buckets, stream reset counts (no raw payloads). | **P1 primary gate** (`TestAB04_*` + `go test -fuzz`); P5 broadens campaign (`PG-19`). |
| **AB-05** | Controller availability; reconnect storm, slow-reading subscriber stalling sends, spoofed forwarded-IP headers targeting `ADR-040` source buckets, or subscription flood (`> 250` streams or duplicate node streams). | `SC-08`, `NFR-20`: `ADR-046` caps (`1` stream/node, `250` global streams, `8` entries / `512 KiB` queue, `5 s` write deadline, `10 s` unary / `15 s` handshake deadlines, `1 s`–`60 s` full-jitter backoff `initial values`) + `ADR-049` guarded client-address header rule + `ADR-060` pre-auth admission buckets, `64` handler slots and `32` verifier workers (`initial values`; §9.3.1). | `DET-02`: active streams gauge, reconnect rate, queue-overflow eviction counter, deadline timeout counter. | **P1 primary gate** (`TestAB05_*`; also tested with `P1-07`/`P1-08`). |
| **AB-10** | Transport confidentiality & server authenticity; on-path attacker downgrades to TLS 1.2/plaintext/h2c, presents expired/wrong-host/untrusted/TLS-inspection proxy cert, fails proxy without fallback check, accesses origin without `cloudflared` mTLS, or alters version hello negotiation. | `SC-01`, `SC-02`: strict `MinVersion: TLS 1.3`, end-to-end X.509 chain + hostname verification, no `InsecureSkipVerify`, no TLS-inspection trust or proxy fallback (`ADR-050`), origin mTLS + tunnel-host restriction (`ADR-049`), explicit version hello rejection (`ADR-048`). | `DET-01`, `DET-02`: TLS handshake failure, proxy/origin-mTLS failure, and unsupported-version failure categories (no secrets). | **P1 regression** (`TestAB10_*`; full multi-path gate in P2). |
| **AB-21** | Credential & key confidentiality; TLS errors, proxy errors, parser errors, stream resets, or panic handlers leak private keys, pre-auth keys, proxy auth credentials, session IDs, or raw netmaps. | `SC-11`, `SC-20`: `internal/diag` redaction, typed sanitized errors (`02-ERRORS-LOGGING-AND-CONTEXT.md`), zero secret fields in logs/metrics/status. | `DET-08`: synthetic sentinel canary scans across captured transport logs, gRPC status errors, metrics, and test output. | **P1 primary gate** (`TestAB21_*`). |
| **AB-02** | Device authentication boundary; attacker attempts to substitute TLS connection or `cloudflared` tunnel hop for `P1-07` Ed25519 challenge proof, or reuse a stream-scoped session across connections or after node disable/remove. | `SC-02`: TLS 1.3 + HTTP/2 never authorize a node; `P1-07` `ADR-034`/`ADR-048` transcript signature + stream-scoped session bound server-side to connection, machine, node, and network (`ADR-048`). | `DET-01`: unauthenticated stream attempt and stale-session rejections. | **P1 (`P1-06`/`P1-07` integration)** (`TestAB02_*`). |
| **AB-15** | Surface/tenant isolation on shared endpoint; caller uses REST/gRPC confusion or cross-surface credentials on `/api/v1` vs `/zedhub.control.v1.*`. | `SC-10`: strict HTTP/2 path + content-type dispatch (`ADR-039`) and per-surface authorization. | `DET-07`: denied cross-surface/cross-scope requests. | **P1 isolation test** (`TestAB15_*`; full API matrix P3). |
| **AB-24** | Trusted edge / controller authority; Cloudflare edge (`ADR-034`) or compromised controller inspects/alters control messages. | `SC-17`: explicit trust boundary documentation; direct public-IP deployment option; `SG-17` authenticated encrypted origin hop. | `DET-06`, `DET-10`: origin/audit monitoring (untrusted on compromised host). | **P5 (`AB-24`)**; boundary documented in P1. |

### Mandatory abuse-case test list (`P1-06`)

All tests use synthetic keys, self-signed/ephemeral test CAs, and canary sentinels only (`C-30`), and are required before `P1-06` can enter `DONE`:

1. **`TestAB04_ControlTransport_OversizedMessageRejected`** — Send unary and streaming payloads exceeding `1 MiB` (`1,048,577` bytes) and `NetmapDelta` payloads exceeding `256 KiB` (`262,145` bytes) (`initial values`) in both client->server and server->client directions; assert immediate rejection before unbounded buffer allocation, zero panics, and clean stream recovery (snapshot resync for oversize delta).
2. **`TestAB04_ControlTransport_CollectionLimitsEnforced`** — Present `NetmapSnapshot`/`NetmapDelta` inputs containing `50` peers (`> 49` `initial value`) or oversized string/byte/slice fields; assert pre-allocation rejection on both controller serializer and agent decoder with zero state mutation.
3. **`TestAB04_ControlTransport_MalformedTruncatedAndFuzzed`** — Feed truncated gRPC/HTTP/2 frames, invalid protobuf wire types, deeply nested messages, invalid UTF-8 strings, and Go fuzz targets (`FuzzControl*` via `go test -fuzz`) into every `P1-06` parser; assert bounded failure, zero panics, and zero goroutine/memory leaks.
4. **`TestAB05_ControlTransport_StreamAndQueueLimits`** — Open `251` concurrent streams (`> 250` `initial value`), attempt duplicate concurrent streams for one `node_id` (`> 1`), and stall a subscriber reader past both the `5 s` write deadline and the `8`-entry / `512 KiB` outbound queue cap (`initial values`); assert excess/slow streams are rejected or evicted without blocking healthy subscribers (`go test -race`).
5. **`TestAB05_ControlTransport_HandshakeAndUnaryDeadlines`** — Hold Connect silent from stream start past the `15 s` handshake deadline; retain the `10 s` unary deadline only for separately specified unary surfaces (initial values, ADR-067), and verify client reconnect backoff delays stay within `[0, min(60s, 1s * 2^attempt)]` full jitter and cancel immediately on context shutdown.
6. **`TestAB10_ControlTransport_NoTLS12OrPlaintextFallback`** — Point `zedhubd` at test listeners offering: (a) plaintext HTTP/1.1 or `h2c`, (b) TLS 1.2 max version, (c) expired X.509 certificate, (d) wrong-hostname SAN certificate, and (e) untrusted CA; assert `zedhubd` fails closed on every case, transmits zero plaintext control RPCs or auth proofs, and never enables `InsecureSkipVerify`.
7. **`TestAB10_ControlTransport_VersionHelloNegotiationAndMismatch`** — Exercise explicit version hello before authentication (`ADR-048`): (a) disjoint `protocol_major` ranges fail closed explicitly before challenge issuance; (b) overlapping major selects highest common minor and succeeds; (c) mismatch between negotiated hello version and transcript/session version fails closed (`AB-10`, `PG-08`).
8. **`TestAB21_ControlTransport_NoSecretsInTransportDiagnostics`** — Inject synthetic sentinel private keys, pre-auth keys, proxy credentials (`ADR-050`), and session IDs across TLS/proxy failures, deadline expiries, parser rejections, stream evictions, and panic recovery; assert captured logs, gRPC status errors, metrics, and test output contain zero sentinels.
9. **`TestAB15_ControlTransport_SharedEndpointSurfaceIsolation`** — Exercise `/zedhub.control.v1.*`, `/api/v1/*`, `/healthz`, and unmatched paths on the single HTTP/2 listener (`ADR-039`); verify invalid content-types/paths fail closed (`404`/`405`/`415`), `/healthz` leaks no node/membership data, and REST/gRPC auth boundaries do not cross.
10. **`TestAB10_ControlTransport_HTTPConnectRejectsTLSInspectionAndFallback`** — Configure `zedhubd` with an explicit HTTP CONNECT proxy (`ADR-050`): (a) a proxy presenting a TLS-inspection certificate (signed by an untrusted/inspection CA rather than the controller's configured identity) MUST be rejected end-to-end; (b) proxy refusal, non-200 `CONNECT`, or invalid proxy auth MUST fail closed without falling back to a direct connection, plaintext, or `InsecureSkipVerify`; (c) valid `CONNECT` tunnel + valid end-to-end controller TLS 1.3 certificate succeeds.
11. **`TestAB10_ControlTransport_OriginMTLSAndTrustedClientHeader`** — Exercise the origin listener (`TCP 8443` `initial value`, `ADR-049`): (a) connections without a valid dedicated `cloudflared` client certificate or from outside the allowed tunnel host/network fail closed; (b) when the mandatory-tunnel + overwrite condition is not satisfied, client-supplied forwarded-address headers are ignored (falling back to machine/global caps only); (c) when mandatory-tunnel + overwrite applies, spoofed client headers cannot override Cloudflare's overwritten client-address header (`SG-17`).
12. **`TestAB02_ControlTransport_StreamScopedSessionNotPortableAndEndsOnDisable`** — Authenticate on Connect stream A (`ADR-048`), then: (a) attempt to reuse the `attempt_id`/session on Connect stream B (including a sibling on the same HTTP/2 connection, ADR-067) without a fresh hello and challenge -> fails closed; (b) disable or remove the node while Connect stream A is active -> active stream ends immediately and further messages on stream A are rejected (ADR-067).
13. **`TestAB05_ControlTransport_TLSAdmissionLimits`** — With a controlled monotonic clock and isolated full buckets, hold `20` source / `200` global TLS handshakes and reject the next (`21`/`201`) before TLS work; separately admit burst `20` source / `200` global and reject the next without refill. Verify refill `10/s` source / `100/s` global and release of slots on success, failure and cancellation. Use multiple sources to isolate the global limit; retain per-budget accepted/rejected counters (`ADR-060`, all limits `initial value`).
14. **`TestAB04_ControlTransport_HelloChallengeAdmissionBeforeParse`** — Isolate source burst `40` at `20/s`, global burst `400` at `200/s`, and known-identity burst `10` at `5/s`; test capacity and capacity-plus-one with a frozen clock, then refill/recovery. Assert rejected malformed and valid hello/challenge requests do not reach the decoder or issuance ledger. Hold `64` handlers and reject handler `65` before parsing; no goroutine queue forms (`ADR-060`, `AB-05`, `initial values`).
15. **`TestAB05_ControlTransport_VerificationPoolRateAndAttemptConsumption`** — Isolate global burst `200` at `100/s`, per-identity burst `10` at `5/s`, and `32` occupied workers; reject the next tokenless submission or worker `33` without verification or queueing. Use valid and invalid synthetic proofs; a first well-formed proof consumes its attempt atomically before verification, failed signatures and retries cannot reuse it, and exhausted gates never evict live ledger entries. Exercise refill/recovery and outer `15 s` expiry without deadline extension; assert worker/handler peaks and rejection counters (`ADR-060`, `ADR-040`, `AB-02`, `initial values`).
16. **`TestAB05_ControlTransport_UntrustedSourceStillGloballyBounded`** — Repeat bucket boundaries with verified source attribution and with it unavailable; arbitrary forwarded headers and changing fake addresses cannot evade global or known-identity buckets. Source buckets apply only after `ADR-049` mandatory-tunnel/overwrite verification. Include sustained over-budget traffic, no work queue and immediate below-limit recovery (`ADR-060`, `SG-17`).
17. **`TestAB21_ControlTransport_AdmissionCountersRedacted`** — Exercise every admission failure and inspect counters/logs/errors for bounded budget categories and zero synthetic secrets, raw source addresses, identity IDs or attempt/session values. Preserve P1-13 resource/latency measurements separately; exact metric schema remains `PG-27` (`ADR-060`).

## 21 — Test plan, acceptance and evidence

The race and overlay runs at `9d8a211` provide local evidence. The following [test strategy](../../docs/TESTING/00-TEST-STRATEGY.md) and [acceptance criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md) rows distinguish review requirements by layer.

| Test layer | Planned cases and assertions | AC / AB mapping | Evidence to retain |
|---|---|---|---|
| **Contract & fuzz** | `buf lint` (`STANDARD`), `buf breaking --against '.git#branch=main,subdir=proto'` (`FILE`), `scripts/proto-check.sh` drift/negative checks; Go `Fuzz*` targets (`go test -fuzz`) for every introduced decoder/validator. | `AC-03`, `AB-04`, `NFR-13`, `NFR-21` | `buf` version output, commit hash, `proto-check.sh` log, fuzz run summaries and crash-free corpus record. |
| **Unit / property** | TLS 1.3 config enforcement (`MinVersion == TLS 1.3`); HTTP/2 route classifier; full-jitter backoff math (`1 s`..`60 s`); monotonic deadline wrappers (`10 s`, `15 s`, `5 s`); bounded queue (`8` entries / `512 KiB`) eviction logic; `49`-peer / `256 KiB` / `1 MiB` validators. | `AC-05`, `AB-04`, `AB-05`, `AB-10` | `go test -race` output, boundary test matrix. |
| **Component integration (`-race` on Linux)** | Real TLS 1.3 + HTTP/2 controller listener and `zedhubd` client: valid handshake & multiplexing (`gRPC` + `/api/v1` + `/healthz`), explicit version hello & stream-scoped session lifecycle (`ADR-048`), HTTP CONNECT proxy + TLS-inspection cert rejection (`ADR-050`), origin mTLS + source-header guard (`ADR-049`), TLS negative matrix (`AB-10`), stream cap `250` & slow-consumer eviction (`AB-05`), deadline cancellations, graceful shutdown goroutine join, canary redaction (`AB-21`). | `AC-05`, `AC-07`, `AB-02`, `AB-04`, `AB-05`, `AB-10`, `AB-15`, `AB-21` | `make test` (`-race`) output on Linux host, sanitized test logs. |
| **Cloudflare Tunnel integration (`SG-17`, `PG-07`, `ADR-049`)** | Origin mTLS (`cloudflared` client cert + controller origin cert on `TCP 8443` `initial value` + tunnel-host listener restriction), trusted client-address header overwrite verification (`ADR-049`), long-lived bidirectional `Connect` stream stability (ADR-067) through Cloudflare Tunnel, enrollment/replay/redaction end-to-end checks. | `AC-05`, `PG-07`, `SG-17`, `ADR-034`, `ADR-049` | Sanitized tunnel test log, origin mTLS & header verification output, stream longevity observation. |
| **Abuse suite (`make test-abuse`)** | Automated `TestAB04_*`, `TestAB05_*`, `TestAB10_*`, `TestAB15_*`, `TestAB21_*` mapped per `scripts/test-abuse.sh`. | `AB-04`, `AB-05`, `AB-10`, `AB-15`, `AB-21` | `make test-abuse` output on Linux VM. |
| **NAT lab (`make test-lab`, Linux VM)** | Required because `P1-06` touches the control protocol (`AGENTS.md`): exercise NATed agent -> reachable controller control path (`zhlab-` namespaces), controller restart recovery (`P1-10`/`P1-13`), and secure-path failure without plaintext fallback. | `AC-05`, `AC-06`, `AC-07`, `AB-10` | Lab host/kernel record, `make test-lab` output, synthetic-only diagnostic summary. |
| **Admission / performance (`ADR-060`)** | Execute §7 P1-13 measurement plan and §20 bucket-capacity/refill, handler/worker, source-unavailable and exhaustion cases; no P1 latency/throughput or CPU acceptance target claimed (`PG-05` / `SG-03` open). | `AB-04`, `AB-05`, `AB-21`, `SG-03` | Local P1-13 host/toolchain/load details, CPU-seconds, goroutines, allocations, queue depth, response/rejection latency and accepted/rejected counts by budget; later owner-approved capacity target. |

**Evidence to retain in `MEMORY/records/` (`ADR-025`)** includes the exact commit, host OS/kernel, pinned Go version (`ADR-149`) and local outputs of `make check`, `make test` (`-race`), `make test-abuse` and Linux `make test-lab`.

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| **Phase work** | ADR-097/101/102/105 settle `PG-32` configuration, identity, CA and pending state. ADR-082 sets the P1 fuzz bar. ADR-121 sets serve limits and the `PG-36` cloudflared identity check at P1-14. P2 waits for P1 exit. |
| **Deployment / release** | Controller ships as static Linux amd64/arm64 binary/container (`ADR-017`, `ADR-016`) listening on private mTLS origin `TCP 8443` (`initial value`, restricted to tunnel host/network per `ADR-049`) behind `cloudflared` (`TCP 443` `initial value`), or direct public `TCP 443` (`initial value`, separate IP if co-hosted with relay per `ADR-039`). Origin/controller TLS and `cloudflared` mTLS client certificates are operator-provisioned (`ADR-039`, `ADR-049`). Release signing/SBOM follow `P0-09`/`ADR-028`. |
| **Operation** | Emit bounded, secret-free structured logs and metrics (`DET-02`, `DET-08`) for TLS/version rejections, parser rejections, active stream count (`<= 250`), queue-overflow evictions, handshake/write deadline timeouts, and reconnect rates. ADR-124/125/130 govern the initial catalog, logging and alerts. |
| **Documentation** | Keep [control.proto](../../proto/zedhub/control/v1/control.proto), [Control protocol](../../docs/PROTOCOL/00-CONTROL-PROTOCOL.md) and [Deployment topologies](../../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md) aligned with approved PG-08 decisions. |
| **Completion record** | Record implementation, review, `buf breaking` checks, fuzzing evidence, and local `make` outputs (`ADR-025`) in `MEMORY/records/`, and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md` in the same commit. |

### Open decisions blocking or constraining `P1-06`

| Backlog / ADR ID | Exact unanswered question | Affected contract | Needed before |
|---|---|---|---|
| **[PG-08](../../TASKS/BACKLOG.md#plan-gaps)** | ADR-048/054/067/083 fix operations, transcript vectors, stream authority and version negotiation. Review enrollment fields separately. P3 owns key rotation. | Sections 03, 05, 09, 14, 19, 20, 21 | Protocol review |
| **[SG-17](../../TASKS/BACKLOG.md#security-gaps)** | ADR-084 sets operator CA issuance and conditional `CF-Connecting-IP` trust. ADR-147 defers origin client-certificate verification, source trust and deployment evidence to P5. | Sections 04, 08, 09, 14, 18, 20, 21, 22 | P5 release acceptance |
| **[PG-07](../../TASKS/BACKLOG.md#plan-gaps)** | ADR-139 sets idle stream keepalives. The tunnel stream run passed on `be62601` (2026-12-22, ADR-156). Deployment review also covers firewall and certificate tables. | Sections 03, 08, 09, 21, 22 | P1-14 |
| **[PG-11](../../TASKS/BACKLOG.md#plan-gaps)** (`ADR-050`, `ADR-081`, `ADR-093`) | **Settled (`ADR-050`, `ADR-081`, `ADR-093`):** direct TLS 1.3 plus explicit HTTP CONNECT proxy for control and relay TCP, end-to-end server identity validation, zero TLS-inspection trust (proxy failure closes connection without fallback), none or Basic auth in a separate root-owned `0600` file (`user:password` <= 1 KiB), and strict JSON proxy config (`url`, `credentialsFile` <= 4 KiB, unknown/repeated fields rejected). **Still open:** P2 relay wire items (relay framing, UDP transport security, destination binding, cross-relay paths, keepalive/queue limits, failover). | Sections 03, 04, 05, 08, 09, 14, 19, 20 | `P2` relay |
| **[SG-03](../../TASKS/BACKLOG.md#security-gaps)** (`ADR-046`, `ADR-060`) | **Settled:** exact pre-auth admission budgets, enforcement, exhaustion behavior and bounded verifier pool (§9.3.1). **Still open:** P1-13 measurements and AB-04/AB-05 evidence with/without source attribution; an owner-approved capacity/CPU target after measurement (`PG-05`). P2 candidate/probe/relay budgets remain P2. | Sections 05, 07, 09, 20, 21 | Runtime acceptance and capacity claims; budgets themselves are decided |
| **[PG-19](../../TASKS/BACKLOG.md#plan-gaps)** (ADR-082) | ADR-082 sets the P1 bar to committed corpus replay plus 60 seconds per parser target without failure. Longer P5 duration, coverage gate and critical/high finding-severity classification remain open. | Sections 09, 20, 21 | P5 fuzz expansion/severity |
| **[PG-05](../../TASKS/BACKLOG.md#plan-gaps)**, **[PG-27](../../TASKS/BACKLOG.md#plan-gaps)**, **[PG-28](../../TASKS/BACKLOG.md#plan-gaps)**, **[PG-29](../../TASKS/BACKLOG.md#plan-gaps)** | ADR-126 sets small-scale targets. ADR-124 defines the initial catalog, ADR-125 assigns log rotation to the service manager and ADR-130 specifies operator-run Alertmanager. Exporter decisions and capacity measurements remain open. | Sections 07, 19, 22 | Performance/observability gates |
