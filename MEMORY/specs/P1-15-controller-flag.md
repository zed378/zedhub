# 15 — `zedhub up --controller <domain>`

**Status:** `WIP` — reconciled for rounds 30 to 33. `--controller` normalization, optional `controllerURL` in `agent.json`, additive `controller_url` in `enrollment-pending.json` and `identity.json`, `ResolveControllerURL`, and `AB-01`/`AB-21` unit, fuzz, and `test/abuse` suites pass on the lab VM (`MEMORY/records/2026-12-07-P1-rounds30-33-epoch-controller-abandon.md`). Overlay lab `run.sh` S1 passes `--controller` alongside configured `controllerURL` in `agent.json`, so omitted-`controllerURL` real-controller lab verification remains pending.

This feature specification defines the Phase 1 (`P1-15`) target contract for `zedhub up --controller <domain>` (`ADR-113`, `PG-40` resolved). It specifies CLI normalization of bare domains and `https` URLs, optional `controllerURL` configuration alongside required `controllerID` and `caFile` trust settings, pre-enrollment and post-enrollment address binding in `enrollment-pending.json` and `identity.json`, refusal of conflicting or post-enrollment destination changes, and protection against sending pre-auth credentials to an unbound controller. It connects [card P1-15](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-15--zedhub-up---controller-domain), [ADR-113](../DECISIONS.md#adr-113--zedhub-up---controller-domain-names-the-controller-for-a-node), [Agent](../../docs/ARCHITECTURE/03-AGENT.md), [Enrollment and node lifecycle](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [P1-05 enrollment specification](P1-05-enrollment.md), [P1-10 Linux agent specification](P1-10-linux-agent.md), [P1-11 local socket specification](P1-11-local-socket.md), and [P1-12 CLI specification](P1-12-cli.md). This document is design specification material only and does not claim that `P1-15` is complete, verified on Linux, or passing in the overlay lab.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P1-15 — `zedhub up --controller <domain>`](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-15--zedhub-up---controller-domain); Phase 1, Core Overlay; surfaces: `cli`, `agent`. Depends on `P1-05` (pre-auth keys and enrollment) and `P1-12` (CLI `up`, `down`, `status`, `ping`), plus accepted Phase 0 Foundation exit (`P0-10`). |
| Baseline and authoring date | Zedhub baseline `2026-12-02`; authored `2026-12-06` from `ADR-113` (`PG-40` resolved `2026-12-06`), Round 30 unit designs/reports (`U176`, `U177`, `U181`), and repository inspection. |
| Decision status | **Accepted (specification/owner):** `ADR-001` (Go module), `ADR-005` (outbound TLS 1.3 gRPC on port 443), `ADR-006` (private keys local), `ADR-010` (single-network tenancy), `ADR-016` (Linux P1; Windows/macOS P4), `ADR-021` & `ADR-034` (controller behind Cloudflare Tunnel as trusted edge or direct public controller), `ADR-025` (no CI for now), `ADR-032` (identity-bound retry, opaque pre-auth keys), `ADR-038` (Linux owner-only key files), `ADR-039` (single controller HTTPS endpoint), `ADR-041` (Zedhub rename), `ADR-044` (restricted Linux local control socket), `ADR-050` (direct TLS 1.3 or explicit HTTP CONNECT proxy, zero TLS-inspection trust), `ADR-053` (`go1.27.4`), `ADR-058` & `ADR-089` (protected installation record carrying `ControllerOrigin`), `ADR-062` (canonical UUID text), `ADR-072` (`zhpa_` pre-auth wire form), `ADR-097` (strict `<= 4 KiB` agent configuration), `ADR-101` (`identity.json` strict JSON), `ADR-102` (`caFile` PEM bundle), `ADR-105` (`enrollment-pending.json` without secret), `ADR-107` (`up --network <uuid>` binding and post-enrollment refusal), `ADR-108` (initial protected record before `identity.json`), `ADR-109` (`down` keeps daemon/socket alive; enrolled daemon connects at start), `ADR-110` (`up` succeeds when gate is open within `60 s` `initial value`), `ADR-111` (process-lifetime `agent.lock`), and **`ADR-113`** (`PG-40` resolved: `--controller <domain|https-url>` normalization, optional `controllerURL` in `agent.json`, required `controllerID` and `caFile`, bound address persisted in `enrollment-pending.json` and `identity.json`, mismatch refusal, pre-auth key sent only to bound address). **Additional accepted decisions:** ADR-116 (P1 node ID/address ping selectors; names in P3 DNS) and ADR-117 (explicit pending abandonment). **Proposed (unresolved):** `ADR-019` (network lock, P5). **Open items constraining full acceptance:** `PG-39` (ADR-117 abandonment implementation/evidence pending), `PG-33` (hidden pre-auth key prompt), `SG-06` (systemd cleanup / P4 transports), `SG-17` / `ADR-085` (Cloudflare Tunnel real stream test at `P1-14`), and legacy v1 address-less `identity.json`/`enrollment-pending.json` upgrade flow (section 22). |
| Traceability | **FR:** `FR-02`, `FR-05`, `FR-07`, `FR-12`, `FR-14`, `FR-22` (without altering `FR-40` route-approval boundaries). **NFR:** `NFR-08`, `NFR-10`, `NFR-12`, `NFR-13`, `NFR-14`, `NFR-22`, `NFR-25`, `NFR-27`. **Constraints:** `C-01`, `C-05`, `C-06`, `C-07`, `C-08`, `C-15`, `C-16`, `C-25`, `C-28`, `C-29`, `C-30`, `C-31`, `C-32`, `C-33`, `C-37`. **Risks:** `R-01`, `R-11`, `R-15`, `R-16`, `R-17`. **Acceptance:** `AC-04`, `AC-05`, `AC-06`, `AC-08`. **Security controls:** `SC-02`, `SC-03`, `SC-08`, `SC-11`, `SC-14`, `SC-18`, `SC-20`. **Abuse cases:** `AB-01` (pre-auth key destination binding), `AB-20` (local control socket boundary), `AB-21` (secret/URL redaction and rejection without echo), `AB-04` (bounded parsers and fuzzing), `AB-10` (no TLS downgrade/redirect). |
| Review roles | CLI/agent implementation review, security review (`AB-01`, `AB-20`, `AB-21`), and Linux overlay-lab/operator review. No named assignees. |

## 02 — Problem and intended outcome

Before `ADR-113` (`PG-40`), `zedhubd` required `controllerURL` in `/etc/zedhub/agent.json` (`ADR-097`), and `zedhub up --controller` only accepted a full `https://...` URL and compared it against that pre-configured `controllerURL`. Operators who deploy the controller behind Cloudflare Tunnel (`ADR-021`) think of the controller as a domain (for example, `controller.example.com`) passed at join time via `zedhub up --controller <domain>`, without duplicating the controller URL inside `agent.json` beforehand, while still keeping cryptographic identity pinning (`controllerID` and `caFile`) root-controlled on the host.

At the same time, allowing a CLI flag to supply the controller address introduces security risks if not strictly bounded:
- An invalid or credential-bearing flag (for example, `https://user:secret@host` or `http://host`) could leak secrets into errors or downgrade TLS (`AB-21`, `AB-10`).
- A flag passed after enrollment—or during an interrupted pending enrollment (`ADR-105`)—or a flag conflicting with `agent.json` could redirect a re-supplied pre-auth key (`AB-01`) or silently rebind an enrolled node to a different endpoint.
- An enrolled daemon restarted without `controllerURL` in `agent.json` would fail to reconnect automatically (`ADR-109`) unless the bound controller address is persisted durably.

**Rounds 30 to 33 implementation boundary:** `--controller` CLI normalization (`internal/cli/controller.go`, `FuzzNormalizeController`), optional `controllerURL` in `agent.json` (`internal/agent/config`), additive `controller_url` in `enrollment-pending.json` and `identity.json` (`internal/agent/identity`, `FuzzParse`, `FuzzParsePending`), `ResolveControllerURL` (`internal/agent/enrollflow`, `internal/agent/bootstrap`), and `test/abuse` (`ab_cli_controller_flag_test.go`, `ab_controller_binding_test.go`, `ab_controller_flag_redirect_test.go`) are implemented and pass `make check`, `make test` (`-race`), `sudo make test-abuse`, and `make build-all` on the lab VM (`MEMORY/records/2026-12-07-P1-rounds30-33-epoch-controller-abandon.md`). Overlay lab `run.sh` S1 currently passes `--controller` alongside a configured `controllerURL` in `agent.json`, so omitted-`controllerURL` / bare-domain real-controller lab verification remains pending. `ADR-116` ping selector refusal is implemented and tested; `ADR-117` `up --abandon-pending` is implemented and tested up to `runtime`/`enrollflow`/`identity`, with `daemon`/`bootstrap` wiring and lab runs pending.

When `P1-15` is complete, the observable outcomes will be:
1. `zedhub up --controller` accepts either a bare domain (`host`, `host:port`, punycode IDN) or an `https` URL, normalizes both identically to `https://host[:port]`, and rejects all disallowed forms (other schemes, userinfo, query, fragment, non-root paths, zone-qualified IP literals, non-ASCII, control characters, and inputs exceeding `2048` bytes) with exit code `2` before reading credentials or calling the daemon and without echoing untrusted input (`AB-21`).
2. `agent.json` allows `controllerURL` to be omitted while continuing to require `controllerID` and `caFile` (`PG-40`); there is no trust-on-first-use and no CLI pin flag.
3. At first enrollment, when `agent.json` omits `controllerURL`, the normalized `--controller` address supplies the controller origin; when `agent.json` configures `controllerURL` and `--controller` specifies a different origin, `up` fails closed before creating pending state or sending credentials.
4. `zedhubd` persists the canonical transport origin (`https://host:port`) in `enrollment-pending.json` before `ENROLL` and in `identity.json` (plus the protected installation record `ControllerOrigin`) upon completion; after enrollment (or while pending), omitting `--controller` reuses the stored address and passing any differing address is refused.
5. `zedhubd` sends the pre-auth key exclusively to the bound controller origin over TLS 1.3 (`caFile`), never following HTTP redirects to another address (`AB-01`).

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included in `P1-15`** | Bare-domain and `https`-URL parsing and normalization in `internal/cli` with a bounded parser and `FuzzNormalizeController`; carrying the normalized address in the existing `controller_url` field of the local `up` payload (`P1-11`); making `controllerURL` optional in `agent.json` while retaining required `controllerID` and `caFile` (`internal/agent/config`); additive optional `controller_url` field in version-1 strict JSON `enrollment-pending.json` and `identity.json` with strict canonical origin validation and fuzz seeds (`internal/agent/identity`); address resolution and mismatch refusal across config, pending file, completed identity, and `--controller` flag (`internal/agent/enrollflow`, `internal/agent/bootstrap`); unit, fuzz, `AB-01`/`AB-20`/`AB-21` abuse tests, and overlay-lab verification against the real controller. |
| **Excluded (later phases or out of scope)** | Trust-on-first-use (TOFU) or CLI `--ca` / `--controller-id` / pin flags (`PG-40` explicitly keeps `controllerID` and `caFile` in `agent.json`); a separate `zedhub join <domain>` command (`ADR-113` rejected alternative); subnet-route or exit-node CLI flags (`ADR-113` confirms subnet routes stay admin-approved controller settings in `P4`, `PG-16`); ADR-117 abandonment implementation (P1-05/P1-11/P1-12), specified below; hidden TTY pre-auth key prompt (`PG-33`, open); authenticated upgrade/migration of pre-`ADR-113` address-less v1 `identity.json` / `enrollment-pending.json` files (unanswered; legacy files retain prior behavior and fail closed if `controllerURL` is also absent); Windows/macOS agent support (`P4`, `Q-09`); Cloudflare Tunnel real-stream test (`P1-14`, `ADR-085`, `SG-17`); L2 bridging, mobile apps, SaaS, Kubernetes (`01-PRODUCT-SCOPE.md`). |
| **Prerequisites** | `P0-10` (accepted foundation exit); `P1-05` (pre-auth enrollment, `ADR-105`, `ADR-107`, `ADR-108`); `P1-11` (restricted local socket protocol carrying `controller_url`); `P1-12` (`zedhub up` CLI). |
| **Downstream consumers** | `P1-13` (integrated overlay and abuse suite), `P1-14` (Phase 1 core overlay exit review, including `ADR-085` Cloudflare Tunnel validation). |
| **Open items constraining `P1-15`** | `PG-39` (ADR-116/117 decided; implementation/evidence pending); `PG-33` (hidden pre-auth key prompt); `SG-06` (systemd cleanup alignment and P4 transports); legacy address-less v1 record upgrade/migration gap identified during `U177` implementation (section 22). |

## 04 — Actors, ownership and permissions

| Actor | Scope | Authority and boundaries |
|---|---|---|
| **Local host administrator (`root`)** | Agent host filesystem & daemon | Owns `/etc/zedhub/agent.json`, `caFile`, and `/var/lib/zedhub/agent/` (`ADR-038`, `ADR-073`, `ADR-112`). Fixes the cryptographic trust root (`controllerID` and `caFile`) and optionally fixes `controllerURL`. `controllerID` and `caFile` cannot be overridden by `zedhub up` flags (`PG-40`). |
| **Authorized local operator (`root` or configured operator group)** | Agent host CLI (`zedhub`) | Authorized by `0600`/`0660` socket permissions and `SO_PEERCRED` (`P1-11`, `ADR-044`) to run `zedhub up --controller <domain|https-url>`. May supply the controller address only for an initial unbound enrollment when `agent.json` omits `controllerURL`; cannot alter `controllerID`, `caFile`, or an already-bound controller address after enrollment or while pending. |
| **Unprivileged local OS user** | Agent host | Denied access to `/run/zedhub/agent.sock` by kernel DAC (`EACCES`) and `SO_PEERCRED` (`AB-20`), and denied access to `/var/lib/zedhub/agent` (`0700`, `ADR-038`). |
| **`zedhubd`** | Local privileged daemon | Sole enforcement point for configuration trust, binding resolution, durable state (`enrollment-pending.json`, `identity.json`, `install.state`), and TLS/gRPC destination selection. Never delegates address-binding authority to the unprivileged CLI wrapper. |
| **Controller & Cloudflare edge** | Coordination infrastructure | Controller authenticates via `caFile` and `controllerID`; Cloudflare Tunnel (`ADR-021`, `ADR-034`) is an accepted trusted control-plane edge. Neither can cause `zedhubd` to redirect a pre-auth key via HTTP redirects to another origin (`AB-01`). |

## 05 — User flows and state transitions

### Primary, denied, and interrupted flows

1. **First enrollment with `--controller <domain>` and omitted `controllerURL` in `agent.json` (`ADR-113`, `PG-40`):**
   - `zedhubd` starts unenrolled with `agent.json` containing `controllerID`, `caFile`, and no `controllerURL` (`Listen` on `/run/zedhub/agent.sock`, state `down`).
   - Operator runs `zedhub up --controller controller.example.com --network <uuid> --preauth-key-file <path>` (or `--preauth-key-stdin`).
   - CLI validates `--controller` locally (`normalizeController` -> `"https://controller.example.com"`), validates `--network`, reads the pre-auth key, writes the `up` payload (`controller_url`, `network`, `preauth_key`) over `/run/zedhub/agent.sock`, and clears its transient key buffer.
   - `zedhubd` (`enrollflow.Preparer.PrepareUp`) parses `controller_url` via `control.ParseControllerURL` into canonical transport origin `"https://controller.example.com:443"`, resolves `(configured="", pending="", requested="https://controller.example.com:443")` -> `"https://controller.example.com:443"`, writes `stateDir/enrollment-pending.json` (`controller_id`, `controller_url`, `network_id`, `client_op_id`; never the pre-auth key) atomically (`0600`), and calls `control.Enroll` to that exact origin only.
   - Upon valid `SelfNode`, `zedhubd` initializes `install.state` with `ControllerOrigin = "https://controller.example.com:443"` (`ADR-108`), atomically writes `stateDir/identity.json` with `controller_url = "https://controller.example.com:443"` (`ADR-101`), removes `enrollment-pending.json` (`ADR-105`), starts the `AUTHENTICATE` stream (`P1-07`/`P1-08`), installs the netmap behind the deny barrier (`P1-09`), and acknowledges `up` once the packet gate is open within `60 s` (`ADR-110`).
2. **Invalid `--controller` input (`AB-21`):**
   - Operator supplies an invalid `--controller` (empty string, `http://...`, `ftp://...`, `https://user:pass@host`, `host?`, `host#`, `host/path`, `https://[fe80::1%25eth0]`, non-ASCII Unicode domain such as `bücher.example`, control/space chars, invalid port `0`/`65536`, or length `> 2048` bytes).
   - `zedhub up` rejects the flag with exit `2` (`ErrInvalidFlag`: `"zedhub up: invalid command flag or argument"`) **before** reading `--preauth-key-stdin`/`--preauth-key-file` and **before** connecting to `/run/zedhub/agent.sock`, echoing zero untrusted input in human or `--json` modes.
3. **Config vs flag conflict (`PG-40` answer 2):**
   - `agent.json` specifies `controllerURL: "https://a.example"` and operator passes `--controller b.example` (or vice versa with different ports such as `a.example:8443` vs `a.example:443`).
   - `PrepareUp` compares canonical origins via `ResolveControllerURL` (`https://a.example:443` != `https://b.example:443`), refuses with `ErrControllerMismatch` (`INVALID_ARGUMENT`, CLI exit `2`), writes no `enrollment-pending.json`, clears `preAuthKey`, and transmits zero credentials.
   - When both resolve to the same canonical origin (e.g., `agent.json` has `"https://controller.example"` and CLI passes `--controller controller.example:443` or `https://controller.example/`), `ResolveControllerURL` normalizes both to `"https://controller.example:443"` and allows the call.
4. **Both config and flag omitted on first enrollment:**
   - `ResolveControllerURL("", "", "")` returns `ErrInvalidBinding` (`INVALID_ARGUMENT`, CLI exit `2`) before pending-file creation or network activity.
5. **Interrupted pending enrollment and retry (`ADR-105`, `ADR-113`):**
   - If `ENROLL` fails or `zedhubd` restarts after `enrollment-pending.json` was written, `enrollment-pending.json` retains `controller_url` (alongside `controller_id`, `network_id`, `client_op_id`, and no pre-auth key).
   - On retry, omitting `--controller` reuses the `controller_url` stored in `enrollment-pending.json`; passing a matching `--controller` succeeds; passing a different `--controller` (or changing `agent.json` `controllerURL` to a different origin) fails closed with `ErrControllerMismatch` (`INVALID_ARGUMENT`, exit `2`) without sending the re-supplied pre-auth key to the alternate controller (`AB-01`). Explicit abandonment follows `ADR-117` below (implementation/evidence pending).
6. **Enrolled restart and post-enrollment `up` (`ADR-109`, `ADR-113`):**
   - When `zedhubd` starts with `identity.json` present and `controllerURL` omitted from `agent.json`, bootstrap reads `identity.json`'s `controller_url`, verifies it matches `cfg.ControllerURL` if configured (failing startup `ErrStartup` on mismatch or if both `cfg.ControllerURL` and `rec.ControllerURL` are empty), and connects automatically (`ADR-109`).
   - Subsequent `zedhub up` after enrollment: omitting `--controller` reuses `identity.json`'s `controller_url`; passing `--controller <different>` fails with `ErrControllerMismatch` (`INVALID_ARGUMENT`, exit `2`) without re-enrolling or touching the active session/credentials.
7. **HTTP redirect attempt by bound server (`AB-01`, `AB-10`):**
   - If the bound HTTPS endpoint responds with an HTTP `301`/`302`/`307`/`308` redirect pointing to another URL, the gRPC/HTTP2 client fails enrollment (`ENROLLMENT_FAILED`, exit `5`) and never connects to or sends the pre-auth key to the redirect target.

### State transitions for `--controller` binding

| Initiating actor | Prior durable state | Config (`agent.json`) | `--controller` input | Resulting state | Observable output & exit code |
|---|---|---|---|---|---|
| Operator (`up`) | Unenrolled (no pending, no identity) | `controllerURL` omitted; `controllerID` + `caFile` set | Valid `domain` or `https` URL + `--network` + key | Pending written with canonical `controller_url`, then `active` (`identity.json` + `install.state` created, pending removed) | `0` once gate opens (`4` `NOT_CONNECTED` if `60 s` deadline elapses while connecting continues) |
| Operator (`up`) | Unenrolled | `controllerURL` omitted | Omitted | Unenrolled (unchanged) | `2` (`INVALID_ARGUMENT`); no pending file, no network call |
| Operator (`up`) | Unenrolled | `controllerURL` set to `A` | Valid `B` (`origin(A) != origin(B)`) | Unenrolled (unchanged) | `2` (`INVALID_ARGUMENT`); key wiped, no pending file, zero requests to `A` or `B` |
| Operator (`up`) | Unenrolled | Any | Invalid syntax / non-HTTPS / userinfo / query / fragment / path / `>2048` B | Unenrolled (unchanged) | `2` (`ErrInvalidFlag`); stdin/key file unread; no socket call; input not echoed (`AB-21`) |
| Operator (`up`) | Pending (`enrollment-pending.json` bound to `A`) | `controllerURL` omitted or `A` | Omitted or matching `A` (+ `--network` + key) | Retry to `A` using same `client_op_id`; `active` on commit | `0` on gate open; `5` if enrollment fails; `A` only contacted |
| Operator (`up`) | Pending (`enrollment-pending.json` bound to `A`) | Any | `B` (`origin(A) != origin(B)`) | Pending unchanged (`A`) | `2` (`INVALID_ARGUMENT`); key wiped, `B` never contacted (`AB-01`) |
| Operator (`up`) | Enrolled (`identity.json` bound to `A`) | `controllerURL` omitted or `A` | Omitted or matching `A` | Connected / `OfflineLease` (`A`) | `0` on gate open (`4` `NOT_CONNECTED` on deadline) |
| Operator (`up`) | Enrolled (`identity.json` bound to `A`) | Any | `B` (`origin(A) != origin(B)`) | Unchanged (`A`) | `2` (`INVALID_ARGUMENT`); key wiped, no re-enrollment, `B` never contacted |
| `zedhubd` start | Enrolled (`identity.json` bound to `A`) | `controllerURL` omitted | N/A | Auto-connect to `A` (`ADR-109`) | Connects to `A`; exit `1` (`ErrStartup`) if `identity.json` also lacks `controller_url` or conflicts with `agent.json` |

### Explicit pending abandonment (ADR-117; implemented up to runtime/enrollflow/identity; daemon/bootstrap wiring and lab pending)

`zedhub up --abandon-pending` requests a local discard, then continues enrollment with a protected pre-auth key supplied by `--preauth-key-file` or `--preauth-key-stdin`. Existing mutual-exclusion, size, format and redaction rules are unchanged; no raw key flag or saved credential is added. The local `up` payload gains optional boolean `abandon_pending`; omitted/false retains ordinary identity-bound retry behavior.

After socket authorization and bounded payload validation, the lifecycle handler calls optional runtime capability `AbandonPending(ctx context.Context) error` before `Up` when true and the runtime implements it. A failure stops the request before `Up`. A runtime without that capability retains ordinary `Up` behavior; the handler never deletes files itself.

The runtime removes `stateDir/enrollment-pending.json` only while no enrollment operation is running and the node is not enrolled. Enrolled nodes refuse with a fixed, input-independent `INVALID_ARGUMENT`-class error (CLI exit `2`). A running enrollment refuses without removing or replacing pending state. Exact active-operation error mapping must be reconciled with U185/U186 before acceptance; no new error code is selected here.

Successful abandonment creates a fresh `client_op_id` (ADR-105) for the next ENROLL and validates the newly supplied controller/network binding (ADR-113/107); configured controller restrictions remain. Atomic removal leaves either the complete old file or absence, never partial JSON. The next ENROLL still requires a complete atomically saved new pending file and a pre-auth key. A later `up` must re-supply the key because it is never persisted.

This local operation neither revokes a credential nor deletes controller membership, reverses redemption, recovers a consumed single-use key, removes private keys, or resets an enrolled revision floor. A lost response may already have committed remotely; a new attempt remains subject to ADR-032 identity/tuple and credential checks. Replay of an old operation still requires fresh machine proof, exact binding, credential verification and current membership checks. Local deletion grants no authority.

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| [FR-02](../../docs/PLAN/02-REQUIREMENTS.md), [FR-05](../../docs/PLAN/02-REQUIREMENTS.md) | Bind pre-auth enrollment to a single canonical controller origin from `--controller` or `agent.json`, persist it across pending retry and completion, and enforce immutability across restarts. | Mismatched config/flag, pending-retry, and post-enrollment `--controller` inputs fail closed before credential transmission; retry and enrolled reconnect reuse the stored origin. | `TestAB01_ControllerFlag_*`, `TestAB01_AB21_ControllerBindingSurvivesRetryAndRestart`, `TestAB01_ControllerConfigConflictBeforeEnrollment`. |
| [FR-07](../../docs/PLAN/02-REQUIREMENTS.md), [FR-22](../../docs/PLAN/02-REQUIREMENTS.md) | Normalize bare domain and `https` forms strictly to `https://host[:port]`, enforce TLS 1.3 verification against `caFile` and `controllerID`, and forbid plaintext, TOFU, or redirect fallback. | Non-HTTPS schemes, credentials, queries, fragments, non-root paths, HTTP redirects, and TLS errors fail closed without contacting an unintended host. | `TestAB21_CLIControllerNormalization`, `TestAB21_CLIControllerInvalidForms`, `TestAB01_ControllerFlag_EnrollmentDoesNotFollowHTTPSRedirect`. |
| [FR-12](../../docs/PLAN/02-REQUIREMENTS.md), [FR-22](../../docs/PLAN/02-REQUIREMENTS.md) | Never echo untrusted `--controller` input (including URL userinfo) or pre-auth credentials in errors, stdout, stderr, JSON output, or logs; scrub key buffers on mismatch/rejection. | Invalid `--controller` strings and synthetic userinfo/keys never appear in CLI, daemon, or structured log output; key byte slices are zeroed. | `TestAB21_CLI_ControllerFlagRejectsBeforeCredentialRead`, `TestAB21_ControllerFlag_UserinfoNeverReachesOutputOrLocalRPC`. |
| [FR-14](../../docs/PLAN/02-REQUIREMENTS.md) | Pass normalized `controller_url` through the existing `up` payload over `/run/zedhub/agent.sock` (`P1-11`); keep binding enforcement inside privileged `zedhubd`. | Unprivileged callers cannot bypass local socket checks or mutate durable controller bindings directly. | `TestAB21_CLI_ControllerFlagNormalizedInWirePayload` plus `P1-11` `TestAB20_*` local socket tests. |

No existing functional requirement in [02-REQUIREMENTS.md](../../docs/PLAN/02-REQUIREMENTS.md) is weakened or relaxed.

## 07 — Quality targets and measurement

Applicable NFRs: `NFR-08` (private keys local), `NFR-10` (no plaintext/unauthenticated fallback), `NFR-12` (no secrets in outputs/fixtures), `NFR-13` (bounded/fuzzed parsers), `NFR-14` (local socket access control), `NFR-22` (pinned `go1.27.4` toolchain), `NFR-25` (cross-platform contract continuity; Linux P1, Windows/macOS P4), and `NFR-27` (secret-free operational diagnostics).

- **Pending performance targets (`PG-05`):** No numeric CLI parsing latency or enrollment-setup SLA is approved or claimed (`PG-05` OPEN).
- **Operational bounds (all inherited `initial values`):**

| Parameter | Value and status | Source |
|---|---|---|
| `--controller` input and normalized output cap | `2048` bytes (`initial value`) | `internal/cli/controller.go`, `localapi.MaxControllerURLBytes`, `state.MaxControllerOriginBytes` |
| DNS hostname / label limits | Max `253` bytes total, `1..63` bytes per label (RFC DNS limits) | `internal/cli/controller.go` (`controllerDNSHost`) |
| `agent.json`, `identity.json`, and `enrollment-pending.json` size limits | `4096` bytes (`4 KiB`) strict JSON (`ADR-097`, `ADR-101`, `ADR-105`) | `internal/agent/config`, `internal/agent/identity` |
| `caFile` PEM bundle size limit | `64 KiB` (`ADR-102`) | `internal/agent/cafile`, `internal/agent/config` |
| `up` operation readiness deadline | `60 s` (`initial value`, `ADR-110`) | `internal/cli/run.go`, `internal/agent/daemon` |

## 08 — Architecture and trust boundaries

```text
  Operator (root or configured operator-group member)
       |
       | zedhub up --controller <domain|https-url> --network <uuid> --preauth-key-file/stdin
       v
  +------------------------------------------------------------------------+
  | zedhub CLI (unprivileged; internal/cli)                                |
  |  - normalizeController(): bare domain / https URL -> https://host[:p]  |
  |  - Rejects invalid inputs BEFORE reading stdin/file or calling socket  |
  |  - Never echoes untrusted --controller input (AB-21)                   |
  |  - Sends normalized value in localapi UpRequest.controller_url         |
  +-----------------------------------+------------------------------------+
                                      | AF_UNIX /run/zedhub/agent.sock (P1-11)
                                      v
  +------------------------------------------------------------------------+
  | zedhubd (privileged; internal/agent/config, enrollflow, identity, etc.)|
  |  - Trust anchor stays in root-owned agent.json: controllerID + caFile  |
  |  - Optional agent.json controllerURL; strict identity/pending files    |
  |  - ResolveControllerURL(configured, stored, requested) -> origin       |
  |  - Persists controller_url in enrollment-pending.json before ENROLL    |
  |  - Persists ControllerOrigin in install.state + controller_url in      |
  |    identity.json on success; wipes transient preAuthKey on every exit  |
  +-----------------------------------+------------------------------------+
                                      | Outbound gRPC over TLS 1.3 (port 443;
                                      | direct or explicit HTTP CONNECT proxy)
                                      | Verified against caFile + controllerID
                                      | (No HTTP redirects; no TOFU)
                                      v
  [Cloudflare Tunnel trusted edge (ADR-021/034)] ---> [zedhub-controller]
```

- **Trust separation (`PG-40`):** The `--controller` flag supplies **only** the network address (origin) at initial enrollment when `agent.json` omits `controllerURL`. Server identity verification still rests strictly on the root-owned `caFile` PEM bundle (`ADR-102`) and exact `controllerID` (`ADR-054`) configured in `/etc/zedhub/agent.json`.
- **No plaintext or TOFU fallback:** If `caFile` does not chain to the TLS 1.3 certificate presented for the resolved hostname, or if the controller's `controllerID` differs, enrollment fails closed.
- **Credential confinement (`AB-01`, `AB-21`):** Pre-auth keys are transmitted only after pending binding durability succeeds and only to the single resolved `origin`.

## 09 — Control protocol contract

`P1-15` introduces **zero changes** to `proto/zedhub/control/v1` gRPC protobuf definitions, machine-key challenge transcripts (`ADR-048`, `ADR-054`), or netmap envelopes (`P1-08`); `buf breaking` is unaffected (`Hard rule 16`).

- **Local IPC contract (`P1-11`):**
  - `zedhub` sends the normalized `--controller` string in the existing `controller_url` JSON field of `localapi.UpRequest` (`UpRequest.ControllerURL`, capped at `MaxControllerURLBytes = 2048` `initial value`), without adding new fields or bumping `localapi.ProtocolVersion` (`1`).
- **Upstream gRPC/TLS transport (`P1-06`, `P1-05`):**
  - `control.ParseControllerURL` parses the resolved controller URL into `ControllerEndpoint{Host, Port, Origin}` where `Origin` always includes an explicit port (`"https://" + net.JoinHostPort(host, strconv.Itoa(int(port)))`, defaulting to `443`).
  - `control.Enroll` and `control.Client` dial only that `Origin` using TLS 1.3, verifying the server certificate against `cfg.RootCAs` (`caFile`) and `Host` as TLS `ServerName` (or via explicit HTTP CONNECT proxy per `ADR-050` with end-to-end TLS). HTTP redirects (`3xx`) are never followed for gRPC enrollment/control.

## 10 — Data plane and WireGuard

Not applicable directly to WireGuard packet handling: `P1-15` affects only controller endpoint selection prior to/during control-plane connection. Indirectly, `install.Config.ControllerOrigin` and `state.ExpectedBinding.ControllerOrigin` (`ADR-089`) bind the protected installation record to the same resolved `origin` so netmaps and peer `AllowedIPs` installed behind the `ADR-029` deny barrier originate from the bound controller only; no `AllowedIPs`, packet filter, or fallback path is broadened (`Hard rules 3, 4, 6`).

## 11 — Agent and local host integration

### CLI normalization (`internal/cli/controller.go`, `internal/cli/run.go`)

- `zedhub up` accepts `--controller <domain|https-url>` (or `--controller=<domain|https-url>`). Passing `--controller=""` explicitly is rejected (`ErrInvalidFlag`, exit `2`); omitting `--controller` passes `""` in `UpPayload.ControllerURL`.
- `normalizeController(raw string)`:
  - Bounds: `1 <= len(raw) <= 2048` (`initial value`), no bytes `<= 0x20` or `>= 0x7f` (rejects spaces, tabs, newlines, NUL, C0/DEL, and non-ASCII Unicode).
  - Delimiter rejection: rejects any `?` or `#` (including trailing empty delimiters like `host?` or `host#`).
  - Scheme handling: if `"://"` is absent, prepends `"https://"`; requires `strings.EqualFold(u.Scheme, "https")`, `u.User == nil`, `u.Opaque == ""`, `u.Host != ""`, `u.Path == ""` or `"/"`, and `u.RawPath == ""`.
  - Host validation: lowercases `u.Hostname()`; rejects empty host, `%` (zone IDs or percent-encoding), and trailing `:` with empty port. Accepts bracketed IPv6 literals (`[...]` validated via `netip.ParseAddr` with `addr.Is6()` and `addr.Zone() == ""`) or ASCII DNS hostnames (`controllerDNSHost`: optional single trailing dot stripped, total length `1..253`, each dot-separated label `1..63` bytes of `[a-z0-9-]` with no leading or trailing `-`; punycode IDNs `xn--...` are accepted, raw Unicode IDNs are rejected).
  - Port validation: if present, decimal digits only, `1..65535`, formatted canonically (`strconv.FormatUint`). Preserves explicit `:443` when provided by the caller and leaves port omitted when caller omitted it (downstream `control.ParseControllerURL` normalizes both to `:443`).
  - Returns `ErrInvalidFlag` on all errors so untrusted input (e.g., userinfo secrets) never appears in `stderr` (`AB-21`).
  - Invoked during `parseCommand` **before** `readSecretFile` / `readStdin` and **before** `Runner.Caller.Call`.

### Agent configuration (`internal/agent/config/config.go`)

- `Config.ControllerURL` is optional when omitted from `agent.json` (`PG-40` answer 2, `ADR-113`).
- `Config.ControllerID` and `Config.CAFile` remain mandatory and validated as before (`ADR-054`, `ADR-102`).
- If the `"controllerURL"` key is present in `agent.json`, its value must be a non-empty valid `https` origin accepted by `control.ParseControllerURL` (neither `null` nor `""` nor bare domain without `https://` is accepted inside `agent.json` strict schema, preserving `ADR-097` strict configuration).
- `Load` continues to verify root ownership, mode restrictions, and `caFile` (`<= 64 KiB` PEM bundle) before returning `*Config`.

### Agent bootstrap and enrollment binding (`internal/agent/enrollflow`, `internal/agent/bootstrap`)

- `enrollflow.New(cfg)` permits `cfg.ControllerURL == ""` when constructing `Preparer`.
- `enrollflow.ResolveControllerURL(configured, stored, requested string) (string, error)` canonicalizes every non-empty argument via `control.ParseControllerURL`, fails with `ErrInvalidBinding` (`INVALID_ARGUMENT`) if any non-empty argument fails parsing or if all three are empty, and fails with `ErrControllerMismatch` (`INVALID_ARGUMENT`) if any two canonical `ep.Origin` values differ.
- `bootstrap.compose` (`internal/agent/bootstrap/run_linux.go`) verifies `ResolveControllerURL(cfg.ControllerURL, rec.ControllerURL, "")` on startup for already-enrolled nodes (`identity.json` present) before initializing dataplane recovery, and `bind` supplies that resolved `origin` to both `install.Config.ControllerOrigin` and `control.ClientConfig.ControllerURL` without mutating `cfg`.

## 12 — NAT traversal, roaming and path selection

Not applicable to `P1-15`: NAT traversal, STUN, disco probing, and relay selection belong to Phase 2 (`PG-10`, `PG-11`, `PG-13`) and use controller-distributed netmap/relay metadata rather than `--controller`.

## 13 — Relay behavior and resource limits

Not applicable to `P1-15`: `zedhub-relay` (`P2`) is advertised via the authenticated netmap (`ADR-039`), not via `zedhub up --controller`.

## 14 — Keys, enrollment and lifecycle

- **Key isolation unchanged (`Hard rule 1`, `P1-02`):** Private machine, WireGuard node, and disco keys remain on the host in `stateDir` (`0700`/`0600`, `ADR-038`). Changing or omitting `controllerURL` in `agent.json` does not alter key custody or `checkExistingKeyCustody`.
- **Pre-auth key handling (`ADR-032`, `ADR-105`, `ADR-113`):**
  - Pre-auth key input remains restricted to `--preauth-key-file` (`mode & 0o077 == 0`) or `--preauth-key-stdin` (raw `--preauth-key` rejected; hidden prompt remains `PG-33`).
  - `PrepareUp` wipes the borrowed `preAuthKey` byte slice via `defer clear(preAuthKey)` on every path, including invalid `--controller`, mismatch refusal (`ErrControllerMismatch`), and enrollment failure.
  - `enrollment-pending.json` never stores the pre-auth key; on retry after daemon restart, the operator re-supplies the key while `enrollment-pending.json` supplies/enforces the bound `controller_url`.
- **Lifecycle states:** `P1-15` introduces no new membership states (`pending`, `active`, `expired`, `disabled`, `removed` per [09-ENROLLMENT-AND-NODE-LIFECYCLE.md](../../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md)) and does not alter `ADR-032` transition guards.

## 15 — Identity, admin authorization and network ACL

- **Local authorization (`ADR-044`, `P1-11`):** `--controller` is accepted only by local callers authorized on `/run/zedhub/agent.sock` (`root` or configured operator group).
- **Controller authentication (`P1-05`, `P1-07`):** The controller validates `ControllerID`, `NetworkID`, `ENROLL` Ed25519 challenge signature, and pre-auth key verifier regardless of which domain/DNS name routed the TLS 1.3 connection.
- **No ACL or visibility change:** `--controller` conveys zero packet ACL or peer-visibility authority (`ADR-029`, `SG-14`).

## 16 — Data model, transactions and migration

Controller SQLite schema (`P1-01`, [00-DATA-MODEL.md](../../docs/DATABASE/00-DATA-MODEL.md)) is unaffected (`P1-15` is agent/CLI only).

On the agent host, `P1-15` extends two strict JSON files under `stateDir` (`0700`/`0600` root-only, atomic `temp` + `fsync` + `RENAME_NOREPLACE` + `fsync(dir)` via `internal/agent/identity`):

| File | Schema & constraints | Binding & compatibility rules |
|---|---|---|
| `stateDir/enrollment-pending.json` (`ADR-105`, `ADR-113`) | Version `1` strict JSON, `<= 4096` bytes; fields: `version` (`1`), `controller_id`, optional `controller_url` (`string`, `omitempty`), `network_id`, `client_op_id` (standard padded base64). Unknown, `null`, empty `controller_url`, duplicate keys, and `node_id` rejected. | Written before `ENROLL` with `controller_url` set to the resolved canonical origin (`https://host:port`). `LoadPending` / `SavePending` / `RemovePending` verify exact field equality (`ErrMismatch` otherwise). |
| `stateDir/identity.json` (`ADR-101`, `ADR-113`) | Version `1` strict JSON, `<= 4096` bytes; fields: `version` (`1`), `controller_id`, optional `controller_url` (`string`, `omitempty`), `network_id`, `node_id`, `client_op_id`. Unknown, `null`, empty `controller_url`, and duplicate keys rejected. | Written atomically after `install.state` initialization (`ADR-108`) with `controller_url` copied from `pending.ControllerURL`. `Save` refuses overwriting an existing different identity (`ErrMismatch`). |
| `stateDir/install.state` (`ADR-089`, `ADR-108`) | Existing v2 HMAC-SHA-256 protected record (`<= 2378` bytes). | `ControllerOrigin` is populated from the single resolved `origin` at `Initialize` and verified against `ResolveControllerURL(cfg.ControllerURL, rec.ControllerURL, "")` on every subsequent start. |

**Legacy v1 compatibility boundary (documented from `U177`):**
Because `controller_url` is an additive optional field in version `1`, older v1 `identity.json` and `enrollment-pending.json` files written before `P1-15` (with no `controller_url` key) remain parseable. However, `ADR-113` defines no authenticated migration or flag-based backfill for those legacy files: if a legacy file lacks `controller_url` and `agent.json` also omits `controllerURL`, both `PrepareUp` and `bootstrap.compose` fail closed rather than letting a CLI `--controller` flag populate or override a legacy identity. Older binaries built before `P1-15` reject `"controller_url"` as an unknown field, so downgrade compatibility for `P1-15`-created state files is not claimed.

**R30 controller-binding format and compatibility (U176/U177/U181):** The local `up` wire field is `controller_url`; configuration uses `controllerURL`. Version-1 strict `identity.json` and `enrollment-pending.json` gain optional `controller_url` without changing their 4096-byte limits. New attempts persist a canonical transport origin (`https://host:port`, including explicit default `:443`); compare configured, supplied and stored values after transport canonicalization. Configuration may omit `controllerURL`, but explicit empty/null is invalid; `controllerID` and `caFile` remain required.

Address-less legacy v1 records remain readable, use the prior configured origin, and fail closed without configured `controllerURL` even when a flag is supplied. A matching flag cannot backfill them; retrying legacy pending state preserves its address-less form, including the resulting identity. No authenticated backfill/migration is specified. Older binaries reject the additive field, so downgrade compatibility is not claimed.

## 17 — REST API, CLI and console

- **REST API (`/api/v1`) and Console (`P4`):** Not applicable to `P1-15`; no management API route or console screen changes.
- **Agent CLI (`zedhub up`):**
  - Usage line updated to reflect `--controller domain|https-url`.
  - Normalized `--controller` flows through `UpPayload.ControllerURL` (`"controller_url"` JSON field).
  - Exit codes follow [P1-12 section 11](P1-12-cli.md#cli-exit-code-table-02-errors-logging-and-contextmd):
    - `2` (`INVALID_ARGUMENT` / `ErrInvalidFlag`): malformed `--controller`, missing `--controller` when `agent.json` omits `controllerURL` on initial enrollment, or `--controller` differing from `agent.json` `controllerURL`, `enrollment-pending.json` `controller_url`, or `identity.json` `controller_url`.
    - `0` / `4` / `5` / `7`: unchanged `ADR-110` / `P1-12` behavior once address resolution passes.
  - All error text passes through `internal/diag.Redact` and omits raw `--controller` inputs (`AB-21`).

## 18 — Addressing, routing and DNS

Not applicable to `P1-15`: `P1-15` handles only the control-plane controller domain/origin resolution before/during control connection. It does not change `P1-04` overlay IPAM, `AllowedIPs`, or `P3` internal DNS (`PG-17`). Per `ADR-113`, subnet routes remain admin-approved controller settings (`P4`, `PG-16`), not peer CLI flags.

## 19 — Failures, recovery and compatibility

| Failure class | Required `P1-15` behavior |
|---|---|
| **Controller loss or partition** | Enrolled daemon reconnects to the durably bound `identity.json` `controller_url` (or `agent.json` `controllerURL`) with `ADR-046` backoff while preserving active tunnels within the `ADR-045` offline lease (`SG-01`); unenrolled `up --controller` fails closed (`CONTROLLER_UNREACHABLE` / `ENROLLMENT_FAILED`) and retains `enrollment-pending.json` with the bound `controller_url`. |
| **Host interruption / daemon restart** | Restart during pending enrollment recovers `controller_url` from `enrollment-pending.json`; operator re-supplies the pre-auth key (`ADR-105`), and any mismatched `--controller` or config change is refused. Restart after completion recovers `controller_url` from `identity.json` even when `agent.json` omits `controllerURL` (`ADR-109`, `ADR-113`). |
| **Corrupt or inconsistent durable binding** | If `agent.json` `controllerURL` and `identity.json` (or `enrollment-pending.json` or `install.state`) disagree, `zedhubd` fails closed (`ErrStartup` / `ErrControllerMismatch` / `ErrIdentityState`) without opening the packet gate or transmitting credentials. |
| **Mixed versions / legacy state** | Legacy address-less v1 `identity.json` / `enrollment-pending.json` files require `controllerURL` in `agent.json` and fail closed if omitted; pre-`P1-15` binaries reject `controller_url` in v1 JSON (downgrade unsupported). |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| **`AB-01`** | Pre-auth key & controller destination integrity; attacker or misconfigured operator passes a different `--controller`, changes `--controller` on pending retry or after enrollment, omits `controllerURL` vs flag mismatch, or bound server returns an HTTP `301`/`302`/`307`/`308` redirect to capture the pre-auth key. | `SC-03`, `ADR-113`: `ResolveControllerURL` refuses any config/pending/identity/flag conflict before enrollment; `enrollment-pending.json` binds `controller_url` before `ENROLL`; `control.Enroll` pins TLS 1.3 + `caFile` + `controllerID` to the single resolved origin and never follows HTTP redirects; `preAuthKey` is wiped on every return path. | `DET-01`, `DET-09`: enrollment/binding failure emitted only as sanitized event class (`binding` / `enrollment`), never logging key or URL. | **P1 (`P1-15`)**: `TestAB01_ControllerFlag_BindingSurvivesEnrollmentAndRestart`, `TestAB01_ControllerFlag_PendingRetryCannotChangeAddress`, `TestAB01_ControllerFlag_EnrollmentDoesNotFollowHTTPSRedirect`, `TestAB01_AB21_ControllerBindingSurvivesRetryAndRestart`, `TestAB01_ControllerConfigConflictBeforeEnrollment`. |
| **`AB-20`** | Privileged local socket boundary; unprivileged user invokes `zedhub up --controller <domain>` or substitutes local socket/state paths. | `SC-14`, `ADR-044`: `zedhub` carries no privilege; `zedhubd` enforces `0600`/`0660` DAC + `SO_PEERCRED` on `/run/zedhub/agent.sock` and `0700`/`0600` on `stateDir` files (`identity.json`, `enrollment-pending.json`). | `DET-09`: denied local socket access logged without secrets. | **P1 (`P1-11`/`P1-12` + `P1-15`)**: `TestAB20_CLI_PermissionErrorsDoNotBypassSocket`, `TestAB20_LocalSocket_*` (root and non-root). |
| **`AB-21`** | Secrets and attacker-supplied URL strings in telemetry; caller passes `--controller https://user:secret@host`, invalid characters, or triggers enrollment failure/logging with synthetic secrets. | `SC-11`, `internal/diag`: `normalizeController` returns constant `ErrInvalidFlag` without echoing input; `enrollflow` returns sentinel errors without wrapping URL/credential details; `EventLogger` emits fixed error categories (`binding`); `preAuthKey` buffers wiped in CLI and `PrepareUp`. | `DET-08`: canary sentinel scans across CLI `stdout`/`stderr`, `--json`, errors, and `slog` output. | **P1 (`P1-15`)**: `TestAB21_CLI_ControllerFlagRejectsBeforeCredentialRead`, `TestAB21_ControllerFlag_UserinfoNeverReachesOutputOrLocalRPC`, `TestAB21_CLIControllerNormalization`, `TestAB21_CLIControllerInvalidForms`. |
| **`AB-04`** | Parser bounds and fuzzing; oversized (`> 2048` B) or malformed `--controller`, `agent.json`, `identity.json`, and `enrollment-pending.json` inputs. | `SC-08`, `C-28`: pre-decode byte caps (`2048` B URL, `4096` B strict JSON), control-char/duplicate-key/unknown-field/null rejection, and fuzz targets. | `DET-02`: parser rejection without unbounded allocation. | **P1 (`P1-15`)**: `FuzzNormalizeController` (`internal/cli`), `FuzzParse` (`internal/agent/config`, `internal/agent/identity`), `FuzzParsePending` (`internal/agent/identity`). |

### ADR-117 abuse and crash obligations (planned, not observed results)

- **AB-01:** serialize abandonment against enrollment; reject an enrolled node without mutation; after discard, require a protected credential and a new operation ID. Replay the old operation under ADR-032, including lost-response and consumed-key cases: local deletion cannot bypass credential or membership checks.
- **AB-21:** cover success, busy/enrolled refusal, cancellation, malformed payload and a stolen/copied pending file. Neither durable file contains the pre-auth key; responses, errors and logs never echo secrets or untrusted inputs. Wipe frame and decoded credential buffers on every return path.
- **AB-20:** unauthorized clients cannot invoke abandonment; root/operator-group permissions and peer credentials remain unchanged. Linux abuse runs must pass as root and an ordinary user without skips.
- **Crash/parser regression:** fault-inject around atomic removal and the next write; assert old complete file or absence, complete new pending state before ENROLL, and no identity/floor reset. Retain existing bounds and fuzz targets, adding boolean payload seeds and malformed-type cases.

## 21 — Test plan, acceptance and evidence

Per [Test Strategy](../../docs/TESTING/00-TEST-STRATEGY.md) and [Acceptance Criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), completion of `P1-15` requires recorded local evidence (`ADR-025`; no CI) across every layer below. As of the Rounds 30 to 33 record (`MEMORY/records/2026-12-07-P1-rounds30-33-epoch-controller-abandon.md`), unit, `test/abuse`, `make check`, `make test` (`-race`), `sudo make test-abuse`, and `make build-all` passed on the Linux lab VM; omitted-`controllerURL` real-controller overlay-lab execution (`test/lab/overlay/run.sh` currently configures `controllerURL` in `agent.json`) and 60 s standalone fuzz logs for the new `P1-15` inputs remain to be completed and recorded.

| Test layer | Planned cases and assertions | Acceptance / AB mapping |
|---|---|---|
| **Unit & fuzz (`internal/cli`, `internal/agent/{config,identity,enrollflow}`)** | `normalizeController` valid bare domains, `:port`, punycode, IPv6/IPv4, `https://.../` canonicalization; rejection of non-HTTPS, userinfo, query, fragment, non-root path, zone IDs, raw Unicode IDN, control chars, invalid ports, `>2048` B; `FuzzNormalizeController` idempotence and error-safety; optional `controllerURL` in `agent.json` with required `controllerID` + `caFile`; strict JSON round-trip and `FuzzParse` / `FuzzParsePending` with `controller_url` seeds (`internal/agent/identity`); `ResolveControllerURL` mismatch and omission handling. | `AC-04`, `AC-08`, `AB-04`, `AB-21`, `NFR-13` |
| **Abuse suite (`make test-abuse`, root and ordinary Linux user without skips)** | `test/abuse/ab_cli_controller_flag_test.go`, `test/abuse/ab_controller_binding_test.go`, and `test/abuse/ab_controller_flag_redirect_test.go`: reject invalid/userinfo `--controller` before stdin/key-file read and before socket RPC without echo; verify normalized `controller_url` on local wire; verify pre-enrollment config-vs-flag mismatch, pending-retry binding persistence and mismatch refusal, post-enrollment `--controller` mismatch refusal, enrolled restart with omitted `controllerURL` in `agent.json`, HTTP `301`/`302`/`307`/`308` non-redirect against a second trusted TLS server recording request counts, key-buffer wiping, and `slog`/error canary redaction. | `AB-01`, `AB-20`, `AB-21`, `AB-10` |
| **Static & cross-build gates (`make check`, `make build-all`)** | `gofmt`, `go vet`, `golangci-lint`, `staticcheck`, `gosec -exclude-generated`, `govulncheck`, `gitleaks`, `scripts/proto-check.sh`, and `make build-all` across Linux (`amd64`/`arm64`/`armv7`) and `ADR-033` targets. | `NFR-22`, `NFR-25` |
| **Real-controller Linux overlay lab (`test/lab/overlay/run.sh`)** | Required by `P1-15` DoD ("Not done before the overlay lab shows it against the real controller"): configure agent with `controllerID` and `caFile` only (`controllerURL` omitted), enroll via `zedhub up --controller <domain-or-host:port> --network <uuid> --preauth-key-file ...` against the real `zedhub-controller`, verify `identity.json` stores `controller_url`, restart `zedhubd` without `controllerURL` in `agent.json` and verify automatic reconnect, verify differing `--controller` is refused, and verify direct WireGuard overlay ping (`AC-06`). | `AC-04`, `AC-05`, `AC-06`, `AC-08` |
| **Performance** | No P1 performance target claimed (`PG-05` open). | N/A (`PG-05`) |

**Evidence to retain in `MEMORY/records/`:** Git commit hash, Linux VM OS/kernel, Go toolchain (`go1.27.4`), outputs of `make check`, `make test` (`-race`), `make test-abuse` (root and ordinary user), 60 s fuzz runs (`ADR-082`) for `FuzzNormalizeController`, `FuzzParse`, and `FuzzParsePending`, `make build-all`, and sanitized overlay-lab transcripts showing real-controller `--controller` enrollment and restart continuity without secret leakage.

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| **Phase work** | `P1-15` sits in Phase 1 after `P1-05` and `P1-12` and is a prerequisite for `P1-14` (Phase 1 exit review). Do not implement P4 subnet-route flags under P1-15. Coordinate ADR-117 abandonment through P1-05/P1-11/P1-12; no silent pending overwrite is permitted. |
| **Deployment / release** | Hosts joining via `zedhub up --controller <domain>` still require `/etc/zedhub/agent.json` (`ADR-112`) with `controllerID` and root-owned `caFile` (`ADR-102`). When the controller sits behind Cloudflare Tunnel (`ADR-021`, `ADR-034`), the operator passes the public tunnel hostname to `--controller`; `caFile` trusts the certificate chain presented at that hostname. |
| **Operation** | Operator documentation and runbooks (`PG-23`) must document bare-domain and `https://` forms of `zedhub up --controller`, explain that `controllerID` and `caFile` remain in `agent.json`, and note that changing a node's controller after enrollment requires re-enrolling on a fresh identity rather than passing a new `--controller` flag. |
| **Documentation** | Reconcile `P1-05`, `P1-11`, `P1-12`, `03-AGENT.md`, and `09-ENROLLMENT-AND-NODE-LIFECYCLE.md` with `ADR-113`; record completion and local `make` evidence (`ADR-025`) in `MEMORY/records/` and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md` upon completion. Never edit `docs/PLAN/` or `docs/SECURITY/` as a side effect (`C-33`). |
| **Completion record** | Record implementation, review, fuzz runs, and overlay-lab evidence against the real controller in `MEMORY/records/` before changing `P1-15` to `DONE`. |

### Open items and tracked dependencies

| ID / source | Exact open item | Affected contract | Needed before |
|---|---|---|---|
| **Legacy v1 record upgrade (`U177` gap report)** | `ADR-113` does not define an authenticated migration or operator command to backfill `controller_url` into pre-`P1-15` v1 `identity.json` or `enrollment-pending.json` files when `controllerURL` is removed from `agent.json` (currently fails closed). | Section 16, 19 | Only if operators will remove `controllerURL` from `agent.json` on hosts enrolled before `P1-15` |
| **[PG-39](../../TASKS/BACKLOG.md#plan-gaps)** | ADR-117 decides explicit `up --abandon-pending` before a fresh enrollment (`cli`/`localapi`/`lifecycle`/`runtime`/`enrollflow`/`identity` and `test/abuse` implemented and tested; `daemon`/`bootstrap` wiring and lab execution pending). | Section 03, 05, 19 | P1-05/P1-10/P1-11/P1-12 (ADR-117 daemon wiring and lab evidence) |
| **[PG-33](../../TASKS/BACKLOG.md#plan-gaps)** | Hidden pre-auth key TTY prompt on `zedhub up` remains undecided (`--preauth-key-file` and `--preauth-key-stdin` are used in P1). | Section 14, 17 | `P1-12` / future CLI UX |
| **[SG-17](../../TASKS/BACKLOG.md#security-gaps)** (`ADR-085`) | Real-controller long-lived stream and enrollment verification through Cloudflare Tunnel. | Section 08, 21 | `P1-14` exit review |
| **[SG-06](../../TASKS/BACKLOG.md#security-gaps)** | Systemd `RuntimeDirectory` cleanup alignment and P4 Windows/macOS local control transports. | Section 11, 20 (`AB-20`) | `P1-14` (`RuntimeDirectory` check) / `P4` (`AC-22`) |
