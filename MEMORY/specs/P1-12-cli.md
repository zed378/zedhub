# 12 — CLI `up`, `down`, `status`, and `ping`

**Status:** `WIP` — reconciled for rounds 30 to 33. CLI `up` (`--network`, `--controller`, `--abandon-pending`), `down`, `status`, and `ping` (ID/address selectors per ADR-116) pass unit, fuzz, `test/abuse`, and overlay lab S1 to S4(d); `daemon`/`bootstrap` `AbandonPending` wiring, hidden TTY prompt (`PG-33`), omitted-`controllerURL` real-controller lab run, and S5/S6/S8 lab completion remain pending.

This feature specification defines the Phase 1 (`P1-12`) target contract for the `zedhub` operator CLI (`cmd/zedhub` and `internal/cli`) on Linux. It specifies the `up`, `down`, `status`, and `ping <peer>` subcommands, safe pre-auth key input, human and structured output schemas, exact CLI exit codes, secret-free actionable error messages, and how `ping` exercises the Phase 1 echo-only direct-path grant (`ADR-029`, `ADR-043`). It connects [card P1-12](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-12--cli-up-down-status-and-ping), [Agent](../../docs/ARCHITECTURE/03-AGENT.md), [Errors, logging, and context](../../docs/ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md), [Local development](../../docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md), and [P1-11 local socket specification](P1-11-local-socket.md). It specifies target behavior; implementation facts and observed evidence are identified separately below.

## 01 — Metadata and traceability

| Field | Specification |
|---|---|
| Task and phase | [P1-12 — CLI up, down, status, and ping](../../TASKS/PHASE-1-CORE-OVERLAY.md#p1-12--cli-up-down-status-and-ping); Phase 1, Core Overlay; surfaces: `cli`, `agent`. Depends on accepted Phase 0 exit (`P0-10`) and `P1-11` (Restricted Linux local control socket). |
| Baseline and authoring date | Zedhub baseline `2026-12-02`; authored `2026-12-02`; updated `2026-12-06` for `ADR-104`–`ADR-110`, Round 25 (`MEMORY/records/2026-12-04-P1-round25-bootstrap-seams.md`), and `ADR-113` (`PG-40` resolved, implemented in `P1-15`). |
| Decision status | **Accepted (specification/owner):** `ADR-001` (Go module), `ADR-002` (L3 WireGuard), `ADR-006` (private keys stay local, `180 days` `initial value`), `ADR-010` (single-network tenancy), `ADR-016` (Linux P1; Windows/macOS P4), `ADR-020` (no copied VPN code), `ADR-025` (no CI for now), `ADR-029` (P1 ping-only grants, minimal reciprocal view, deny barrier), `ADR-032` (pre-auth keys, P1 lifecycle transitions), `ADR-038` (Linux owner-only key files), `ADR-041` (Zedhub rename), `ADR-043` (echo-request initiation with matched replies), `ADR-044` (Linux `/run/zedhub/agent.sock` `0660`/`0600` + peer-cred check), `ADR-045` (`24 h` `initial value` offline lease), `ADR-053` (`go1.27.4`), `ADR-062` (canonical lowercase hyphenated RFC 9562 UUID text), `ADR-072` (`zhpa_` pre-auth key wire form, max 128 bytes), `ADR-097` (agent config fields and `stateDir` enrollment identity), `ADR-098`/`ADR-145` (`1 s` lease check and two `10 s` shutdown budgets for control join and teardown containment, `20 s` total, `initial values`), `ADR-099` (`status` and `ping` response schemas and `family` `ipv4`/`ipv6` default `ipv4`), `ADR-101` (`identity.json`), `ADR-102` (`caFile` PEM bundle), `ADR-104` (optional `interfaceName`, default `zedhub0`, max 15 bytes), `ADR-105` (`enrollment-pending.json` without secret), `ADR-106` (close-only command on refused nftables version), `ADR-107` (`zedhub up --network <uuid>` at first enrollment; different `--network` refused after enrollment), `ADR-108` (initial protected installation record created at enrollment before `identity.json`), `ADR-109` (`down` keeps daemon/socket running; enrolled daemon connects at start; `down` not persisted), `ADR-110` (`up` succeeds only when gate is open within `60 s` `initial value` deadline, else `NOT_CONNECTED` while connecting continues), `ADR-111` (process-lifetime `agent.lock`), `ADR-113` (`PG-40` resolved: `zedhub up --controller <domain|https-url>` normalized to `https://<domain>`, `controllerURL` optional in `agent.json` while `controllerID` and `caFile` remain required, bound address stored in `enrollment-pending.json` and `identity.json` and refused on mismatch, pre-auth key sent only to bound address; implemented per R30 reports; integrated P1-15 verification pending). **Additional accepted decisions:** ADR-116 (P1 node ID/address ping selectors; names in P3 DNS) and ADR-117 (explicit pending abandonment). **Proposed (unresolved):** `ADR-019` (network lock, P5). **Open blocking gaps:** `SG-06` (systemd cleanup and P4 Windows/macOS transport), `SG-13` (live echo-request state bounds, timeout, fragment handling), `PG-08`/`SG-02`/`SG-17` (upstream enrollment/control wire contract), `PG-33` (hidden pre-auth key prompt not decided by `ADR-099`), `PG-38` (`agent.lock` integration/evidence), `PG-39` (ADR-116 selectors and ADR-117 abandonment: implementation/evidence pending), `SG-01` (revocation evidence; protected state: ADR-058/089, exact P1-08 encoding under PG-09), `PG-05` (numeric targets), `PG-15` (packaging), `PG-29` (operational log rotation/clock sync). |
| Traceability | **FR:** `FR-02`, `FR-05`, `FR-09`, `FR-11`, `FR-12`, `FR-14`, `FR-22` (preserving P2 `FR-21` `netcheck` and P3 `FR-34` DNS boundaries). **NFR:** `NFR-08`, `NFR-10`, `NFR-12`, `NFR-13`, `NFR-14`, `NFR-22`, `NFR-25`, `NFR-27`. **Constraints:** `C-01`, `C-05`, `C-08`, `C-21`, `C-28`, `C-29`, `C-30`, `C-31`, `C-32`, `C-33`, `C-37`. **Risks:** `R-01`, `R-05`, `R-15`, `R-17`. **Acceptance:** `AC-06` (`up`/`status`/`ping`/`down` in Linux lab), `AC-08` (local privilege & secret redaction). **Security controls:** `SC-01`, `SC-03`, `SC-04`, `SC-05`, `SC-11`, `SC-14`, `SC-18`, `SC-20`. **Abuse cases:** `AB-20` (unauthorized command invocation), `AB-21` (CLI output, errors, and secret redaction), `AB-01` (surfaced enrollment failures), `AB-12` (peer visibility minimization in `status`/`ping`), `AB-04` (local socket parser bounds). |
| Review roles | CLI/agent implementation review, Linux host-security review, security review (`AB-20`, `AB-21`, `AB-01`), and operator/lab review. No named assignees. |

## 02 — Problem and intended outcome

Linux operators need a single unprivileged-by-default CLI binary (`zedhub`) that interacts with the privileged `zedhubd` daemon exclusively over `/run/zedhub/agent.sock` (`P1-11`, `ADR-044`) to bring the overlay up (including unattended pre-auth enrollment), bring it down cleanly, inspect local connection and visible-peer status, and verify direct WireGuard peer connectivity with `ping`. Without a strict CLI contract:
- Passing a pre-auth key on the command line (e.g., `--preauth-key=<secret>`) would leak the credential into `/proc/<pid>/cmdline`, `ps`, and shell history (`AB-21`, `P1-05` §11).
- Unclear exit codes or verbose errors when `zedhubd` is stopped, permissions fail, or enrollment fails could confuse operators or print raw secrets.
- `zedhub status` or `zedhub ping` could leak ungranted peers (`AB-12`), claim P2 NAT discovery/relay support before it exists (`Hard rule 19`), or imply `down` deletes controller membership.

**Rounds 30 to 33 implementation boundary:** `P1-15` (`--controller <domain|https-url>` normalization, optional `controllerURL` in `agent.json`, persisted `controller_url`) is implemented and passes `make check`, `make test` (`-race`), `sudo make test-abuse`, and `make build-all` on the lab VM (`MEMORY/records/2026-12-07-P1-rounds30-33-epoch-controller-abandon.md`), with omitted-`controllerURL` real-controller lab verification pending. `ADR-116` ping ID/address selector enforcement (`internal/agent/adapters`, `ab_ping_selector_test.go`, `FuzzResolvePeerSelector`) is implemented and tested. `ADR-117` `up --abandon-pending` (`internal/cli`, `localapi`, `lifecycle`, `runtime`, `enrollflow`, `identity`, `ab_abandon_cli_test.go`, `ab_abandon_pending_test.go`, `ab_round31_review_test.go`) is implemented and tested, while `daemon.Supervisor`/`ForwardingHandler` and `bootstrap.prepareAndBind` do not yet delegate `AbandonPending` and overlay lab execution remains pending.

When `P1-11` (`SG-06`), `P1-12`, and `P1-15` are complete, the observable outcomes will be:
1. `zedhub up`, `zedhub down`, `zedhub status`, and `zedhub ping <peer>` communicate solely with `zedhubd` over `/run/zedhub/agent.sock` (configurable `--socket` override alongside separate `interfaceName` and `stateDir` per `ADR-104` for isolated test instances) and never bypass daemon privilege checks (`03-AGENT.md`).
2. `zedhub up` accepts `--controller <domain|https-url>` (`ADR-113`, R30 implementation; integrated verification pending: bare domain normalized to `https://<domain>`, optional in `agent.json`, refused on mismatch against `agent.json` or `identity.json`, with `controllerID` and `caFile` remaining in `agent.json` and no TOFU or pin flag), `--network <uuid>` (canonical RFC 9562 UUID required at first enrollment per `ADR-107`, refused if different after enrollment), and pre-auth enrollment secrets only via safe channels (`--preauth-key-file` or `--preauth-key-stdin`; hidden TTY prompt remains open in `PG-33` and is not decided by `ADR-099`), rejecting raw secret CLI flags and invalid `--controller` forms without echoing input and scrubbing transient buffers (`P1-05` §11, `AB-21`); on retry after a daemon restart during pending enrollment, the operator supplies the pre-auth key again (`ADR-105`).
3. `zedhub status` renders real daemon state, self tunnel metadata, and **only** controller-authorized visible peers (`ADR-029`, `AB-12`), with zero private keys or credentials.
4. `zedhub ping <peer>` executes an echo-only probe over the WireGuard tunnel using existing `ADR-029`/`ADR-043` grants without bypassing policy (resolving `<peer>` by node ID or overlay IP; peer names are deferred to Phase 3 DNS (`ADR-116`)), and truthfully reports direct WireGuard path results without claiming P2 traversal or relay support.
5. `zedhub down` cleanly tears down the overlay while keeping `zedhubd` and `/run/zedhub/agent.sock` running (`ADR-109`) and without deleting controller membership (`09-ENROLLMENT-AND-NODE-LIFECYCLE.md`); `down` is not persisted across daemon restarts (`ADR-109`), and repeated `up`/`down` cycles leave clean state.
6. `zedhub up` exits `0` only once the first netmap is installed and the packet gate is open (`ADR-110`, `60 s` `initial value` deadline); if the deadline expires while connecting continues, it reports `NOT_CONNECTED` (`exit 4`) with an explanation that the agent keeps trying. Every other failure mode (absent daemon, permission denied, invalid/expired/consumed pre-auth key, refused nftables version per `ADR-106`, unavailable/ungranted peer) returns an explicit non-zero exit code (`02-ERRORS-LOGGING-AND-CONTEXT.md`) and an actionable, secret-free diagnostic message on `stderr`.

## 03 — Scope, exclusions and dependencies

| Category | Items |
|---|---|
| **Included in `P1-12`** | `up --abandon-pending` and boolean `abandon_pending` (ADR-117, section 05; implementation/evidence pending); `zedhub` CLI command parser and subcommands `up` (including `--controller <domain\|https-url>` normalization per `ADR-113` implemented per R30 reports; integrated P1-15 verification pending, `--network <uuid>` per `ADR-107`, `60 s` `initial value` deadline and `NOT_CONNECTED` handling per `ADR-110`), `down` (`ADR-109` persistent daemon/socket), `status`, and `ping <peer>` (node ID or IP; peer names deferred to Phase 3 DNS (`ADR-116`)), preserving `--version` and `--help`; safe pre-auth secret input (`--preauth-key-file`, `--preauth-key-stdin`; hidden TTY prompt open in `PG-33`) and explicit rejection of raw CLI secret flags; bounded local socket client speaking `P1-11` versioned protocol; human-readable and `--json` output modes (`ADR-099` `status`/`ping` schemas and `family`); deterministic exit-code catalog (`0..7`); secret-free error formatting via `internal/diag.Redact`; truthful direct-path `ping` output matching `ADR-043` echo-only grants; explicit `UNIMPLEMENTED` failure for `netcheck` in P1; repeated `up`/`down` idempotency/cleanup tests and `AB-20`, `AB-21`, `AB-01` tests. |
| **Excluded (later phases or out of scope)** | `zedhub netcheck` (`P2`, `FR-21`, `P1-12` DoD); relay path reporting and STUN/disco candidate details in `status`/`ping` (`P2`, `PG-10`, `PG-11`); interactive browser login enrollment flow from `zedhub up` (`P3`, `FR-03`, `PG-18`); internal DNS `<node>.<network>.<base-domain>` resolution (`P3`, `PG-17`); subnet router / exit-node flags (`--advertise-routes`, `--exit-node`, `P4`, `ADR-015`, `PG-16`; `ADR-113` confirms subnet routes remain admin-approved controller settings, not peer flags); trust-on-first-use or controller-pin CLI flags (`PG-40`: `controllerID` and `caFile` remain in `agent.json`); peer names (Phase 3 DNS, `ADR-116`); Windows and macOS CLI platform integration (`P4`, `ADR-016`, `Q-09`); controller host admin CLI `zedhub-controller admin ...` (`P1-03` — separate binary and authority); L2 bridging, mobile clients, SaaS, Kubernetes (`01-PRODUCT-SCOPE.md`). |
| **Prerequisites** | `P0-10` (Foundation exit); [P1-11](P1-11-local-socket.md) (Restricted Linux local control socket, blocked on `SG-06` / `PG-38`); [P1-05](P1-05-enrollment.md) (pre-auth enrollment); [P1-08](P1-08-netmap-delivery.md) (netmap sync metadata); [P1-09](P1-09-peer-admission.md) (authorized peer visibility and echo-only grants); [P1-10](P1-10-linux-agent.md) (Linux daemon lifecycle, `nftables` packet gate, and direct WireGuard transport). |
| **Downstream consumers** | `P1-13` (Core overlay integration & `make test-lab` E2E verification); `P1-14` (`AC-06` and `AC-08` exit evidence); `P2` (`netcheck` and relay status extensions); `P4` (`AC-22` Windows/macOS CLI parity). |
| **Open gaps affecting `P1-12`** | **`SG-06`:** systemd `RuntimeDirectory` cleanup alignment and P4 Windows/macOS local transport. **`PG-33`:** hidden pre-auth key prompt. **`PG-38`:** ADR-111 decides process-lifetime ownership; implementation/evidence remain separate. **`PG-39` (decided):** ADR-116 restricts P1 ping to node ID/address and defers names to P3 DNS; ADR-117 specifies explicit pending abandonment. Implementation/evidence remain pending. **`PG-37` (`ADR-106`):** evidence for close-only command on refused nftables version. **`SG-13`:** live echo-request state bounds, timeout, and fragment handling in `zedhubd` for `ping`. **`PG-08`/`SG-02`/`SG-17`:** upstream enrollment/control wire contract. **`SG-01`:** revocation evidence; ADR-057/058/089/108 settle fresh-snapshot restart and protected state, with exact encoding owned by P1-08/PG-09. **`PG-05`:** numeric performance targets. **`PG-29`:** operational log rotation and clock-sync rules. |

## 04 — Actors, ownership and permissions

| Actor | Scope | Authority and boundaries |
|---|---|---|
| **Host `root` (`uid == 0`)** | Local agent host | Authorized to run `zedhub up`, `down`, `status`, `ping` against `/run/zedhub/agent.sock` (`ADR-044`). Cannot inspect private keys through CLI or bypass controller network ACLs. |
| **Explicitly configured operator-group member** | Local agent host (when `zedhubd` is configured with an operator group) | Authorized by `0660` socket mode + `SO_PEERCRED` (`P1-11`) to invoke `zedhub up`, `down`, `status`, `ping`. Cannot read `zedhubd` key files (`0700`/`0600` under `ADR-038`) and cannot elevate privileges through CLI flags. |
| **Unprivileged local OS user** | Local agent host | Can execute the `zedhub` binary (`--help`, `--version`), but every daemon-backed command (`up`, `down`, `status`, `ping`) is rejected by kernel `EACCES` on `/run/zedhub/agent.sock` and by `SO_PEERCRED` inside `zedhubd` (`AB-20`). |
| **Operator passing enrollment key** | Local agent host | Supplies optional `--controller <domain\|https-url>` (`ADR-113` implemented per R30 reports; integrated P1-15 verification pending), `--network <uuid>` at first enrollment (`ADR-107`), and pre-auth key to `zedhub up` only via protected file (`--preauth-key-file`) or stdin (`--preauth-key-stdin`; hidden TTY prompt remains open in `PG-33` per `ADR-099`), re-supplying the key if retrying after a daemon restart (`ADR-105`); `zedhub` never stores or echoes the key and never sends it to an address other than the bound controller (`ADR-113`). `controllerID` and `caFile` remain in `agent.json` (`PG-40`). |
| **`zedhubd`** | Local privileged daemon | Sole enforcement point for socket permissions, WireGuard configuration, `AllowedIPs`, and inbound packet filtering (`03-AGENT.md`). The CLI is an unprivileged client wrapper and holds zero independent privilege (`01-COMPONENTS-AND-BOUNDARIES.md`: "CLI must not bypass privileged socket checks or independently mutate agent networking"). |

## 05 — User flows and state transitions

### Primary, denied, and interrupted flows

1. **`zedhub up [--controller <domain|https-url>] [--network <uuid>] [--abandon-pending] [--preauth-key-file <path> | --preauth-key-stdin]`:**
   - Validates flags locally: `--controller` (bare-domain normalization implemented per R30 U176; integrated verification pending per `ADR-113`) accepts a bare domain (`host`, `host:port`, punycode IDN only) or an `https` URL and normalizes it to `https://host[:port]`, rejecting other schemes, credentials/userinfo, query, fragment, any path other than empty or `/`, IP literals with zone IDs, over-long input (`> 2048` bytes), and control characters with exit `2` without echoing the input (`AB-21`); `--network` when provided must be a canonical lowercase hyphenated RFC 9562 UUID (`ADR-062`, `ADR-107`, exit `2` otherwise); `--preauth-key-file` and `--preauth-key-stdin` are mutually exclusive; any legacy/unknown raw `--preauth-key` flag is rejected with exit code `2` and guidance to use `--preauth-key-file` or `--preauth-key-stdin`.
   - If `--preauth-key-file` is provided: validates the path is not a directory, opens via `O_NOFOLLOW` + `O_NONBLOCK`, confirms regular file with `mode & 0o077 == 0` (`0600`/`0400`, failing closed with exit `2` otherwise), reads bounded `<= 4096` bytes (`initial value`), trims trailing `\r\n`, and validates `zhpa_` form (`ADR-072`).
   - Connects to `/run/zedhub/agent.sock` (or `--socket` override) within connect/request timeout (`--timeout`, default **`60 s`** `initial value` for `up` per `ADR-110`).
   - Sends `up` request (`P1-11`, carrying optional normalized `controller_url`, `network`, and `preauth_key`). Clears the in-memory `preauth_key` byte slice immediately after writing to the socket.
   - If `zedhubd` is already enrolled: activates/resumes control connection (`P1-07`), receives netmap (`P1-08`), installs peers/filters behind deny barrier (`P1-09`), and only once the packet gate is open (`ADR-110`, `state` is `"connected"` or `"offline-lease"`) prints non-secret summary (`state`, `nodeId`, `networkId`, assigned IPs) and exits `0`. Any `--network` different from the enrolled `identity.json` network ID (`ADR-107`) or differing `--controller` from `identity.json` (`ADR-113`, R30 implementation; integrated verification pending) is refused (`INVALID_ARGUMENT`, exit `2`).
   - If the `60 s` (`initial value`) operation deadline expires before the gate opens (`NOT_CONNECTED`, `ADR-110`), `zedhubd` keeps trying to connect in the background and `zedhub up` exits `4` with a safe message stating the overlay is not yet connected and the agent keeps trying.
   - If `zedhubd` is un-enrolled and no `--network` / pre-auth key was supplied (or if neither `agent.json` `controllerURL` nor `--controller` is present, or if both exist and differ per `ADR-113` / `PG-40` in `P1-15`): `zedhubd` returns `NOT_ENROLLED` (or `INVALID_ARGUMENT` if `--network` or `--controller` is missing/invalid/mismatched); `zedhub up` exits non-zero (`5` for `NOT_ENROLLED` with actionable guidance to pass `--preauth-key-file` or `--preauth-key-stdin`, or `2` for `INVALID_ARGUMENT`). If retrying an interrupted pending enrollment after a daemon restart (`ADR-105`), the operator must supply the pre-auth key again (the stored `controller_url` supplies the address; a supplied `--controller` must match); explicit abandonment follows `ADR-117` below (implementation/evidence pending).
   - If enrollment fails (`AB-01`: expired, revoked, consumed, wrong network, conflicting pending binding, manual-approval network unsupported in P1, or controller unreachable): `zedhubd` returns `ENROLLMENT_FAILED` / `CONTROLLER_UNREACHABLE` with zero pre-auth secret echoed; `zedhub` prints sanitized error on `stderr` and exits `5` (or `4`/`7` if controller unreachable/timeout). `zedhubd` never sends the pre-auth key to an address other than the bound controller address (`ADR-113`).
   - **Round 55 implementation clarification (`AB-01`, `AB-21`):** a syntactically valid pre-auth key refused by the controller yields `ENROLLMENT_FAILED` through the daemon supervisor and local lifecycle handler, then CLI exit `5`. `runtime.Managed` preserves the fixed preparation error code while discarding dependency diagnostics; the daemon keeps serving so the operator can retry. This path is covered by `TestAB21_RefusedEnrollmentHandlerPreservesCode` and the CLI remote-error conformance cases; it must not become a generic `INTERNAL` / exit `1` failure.
2. **`zedhub down`:**
   - Connects to `/run/zedhub/agent.sock` and sends `down`.
   - `zedhubd` tears down **only** the overlay (closes the packet gate, stops the control stream, detaches volatile netmap state, and removes owned WireGuard peers/routes/interface and `nftables` table per `P1-10` / `ADR-042`), while keeping local key files (`P1-02`), controller membership (`09-ENROLLMENT-AND-NODE-LIFECYCLE.md`), the `zedhubd` process, and `/run/zedhub/agent.sock` running (`ADR-109`). `down` state is not persisted across daemon restarts (`ADR-109`).
   - `zedhub down` prints `Overlay is down (membership preserved)` (or JSON `{ "state": "down" }`) and exits `0`. Repeated `zedhub down` while already down succeeds idempotently (exit `0`).
3. **`zedhub status [--json]`:**
   - Connects to `/run/zedhub/agent.sock` and sends `status`.
   - Renders the `ADR-099` response fields: `state` (`down`, `connecting`, `connected`, `offline-lease`, `gate-closed`, `abandoning`, `expired`, `disabled`, `removed`), optional `abandoning: true` during `ADR-143`, controller connection (`controllerConnected`), `nodeID`, `networkID`, own `addresses`, packet gate state (`gateOpen`), `leaseExpires` (Unix seconds), and `peers` (each with `nodeID`, `addresses`, `lastHandshake` Unix seconds, `0` for none) for **authorized visible peers only** (`ADR-029`, `SG-14`).
   - During pending-state removal, `state` is `abandoning` and the optional JSON `abandoning` flag is `true`; the runtime's `Starting` flag is false (`ADR-143`). Human output renders `State: abandoning`. The flag is omitted outside abandonment, and the runtime clears the distinct state after either success or failure. Unit coverage does not establish live observation of this transient state in the overlay lab.
   - Never displays private keys, pre-auth keys, tokens, or ungranted peers.
4. **`zedhub ping <peer> [--count N] [--probe-timeout D] [--ipv4|--ipv6] [--json]`:**
   - Validates `<peer>` (`1..256` chars), `--count` (`1..20` `initial value`, default `4`), `--probe-timeout` (`100ms..10s` `initial value`, default `2s`), and address family (`--ipv4` or `--ipv6`, sending `family` as `"ipv4"` or `"ipv6"` with default `"ipv4"` per `ADR-099`).
   - Connects to `/run/zedhub/agent.sock` and sends `ping`.
   - `zedhubd` checks that `<peer>` resolves uniquely within its **currently authorized visible peer list** (`AB-12`, by node ID or assigned overlay IP; peer names are deferred to Phase 3 DNS (`ADR-116`)):
     - If `<peer>` is unknown or ungranted, `zedhubd` returns `PEER_NOT_FOUND` (without leaking whether another ungranted node with that ID/IP exists in the network!). `zedhub ping` exits `6`.
     - For a valid ping request, if the overlay is `down` or the `ADR-029` packet gate is `closed`, `zedhubd` returns `GATE_CLOSED` and `zedhub ping` exits `1`. Invalid request arguments return `INVALID_ARGUMENT` and exit `2`; exit `6` is reserved for peer/policy failures or zero matched replies, as in section 11 (`ADR-099` response contract; `internal/cli/run.go` `classify`).
     - If `<peer>` is in the reciprocal peer view (e.g., `B -> A` exists where `A` is allowed to initiate to `B`, so `B` holds `A` as a peer, OR `A -> B` exists): `zedhubd` checks whether an explicit outbound echo grant exists (or sends ICMP/ICMPv6 Echo Request over the direct WireGuard tunnel and awaits matched Echo Reply per `ADR-043`). If `self -> peer` is not granted (`POLICY_DENIED` locally or dropped by `peer`'s receiving filter), probes time out or fail without ever modifying packet filters or `AllowedIPs` (`03-AGENT.md`).
   - Renders the `ADR-099` summary (`transmitted`, `received`, and minimum, average, and maximum round-trip time: `rttMinMs`, `rttAvgMs`, `rttMaxMs`) reporting `via direct WireGuard`, never claiming P2 STUN/relay. Exits `0` if `received >= 1`, or exits `6` if `received == 0`.
5. **Denied / absent daemon / repeated `up`/`down`:**
   - Unprivileged caller -> `EACCES` or `PERMISSION_DENIED` -> `stderr`: `permission denied accessing local agent socket (/run/zedhub/agent.sock): run as root or a member of the configured operator group` -> exit `3`.
   - Daemon stopped (`ENOENT`/`ECONNREFUSED`) -> `stderr`: `zedhubd is not reachable at /run/zedhub/agent.sock: ensure the daemon is running` -> exit `4`.
   - `zedhub netcheck` invoked in P1 -> `stderr`: `netcheck is not available in Phase 1 (scheduled for Phase 2)` -> exit `2` (or `1`).

### CLI command state transitions

| Initiating actor | Daemon prior state | Local auth (`P1-11`) | CLI command | Resulting daemon state | CLI exit code & observable output |
|---|---|---|---|---|---|
| Authorized operator | `Down` (un-enrolled) | Allowed (`root`/group) | `zedhub up [--controller <domain\|https-url>] --network <uuid> --preauth-key-file <p>` | `Connected` (`active`) if enroll + auth + netmap + gate open within `60 s`; else `Connecting` (`NOT_CONNECTED`) or `Down`/`FailedClosed` | `0` with non-secret self summary (`nodeId`, `networkId`, IPs); `4` on `NOT_CONNECTED` (agent keeps trying, `ADR-110`); `2` if `--controller` is invalid/mismatched; on enroll failure, `5` with redacted reason (`AB-01`, `AB-21`) |
| Authorized operator | `Down` (enrolled) | Allowed | `zedhub up` | `Connected` (`active`) or `OfflineLease` when gate opens within `60 s` (`ADR-110`) | `0` when gate open; `4` (`NOT_CONNECTED` while agent keeps trying); `2` on mismatched `--network` (`ADR-107`) or `--controller` (`ADR-113`); `5` if auth denied |
| Authorized operator | `Connected` / `OfflineLease` / `Down` | Allowed | `zedhub down` | `Down` (overlay removed; `zedhubd` and socket keep running; keys & membership kept; `down` not persisted, `ADR-109`) | `0` (`Overlay is down`); repeated `down` stays `0` |
| Authorized operator | Any running daemon state | Allowed | `zedhub status` | Unchanged | `0` with self state, sync/lease state, and authorized visible peers only (`AB-12`) |
| Authorized operator | Pending enrollment abandonment | Allowed | `zedhub status` during `zedhub up --abandon-pending` | Unchanged by `status`; runtime reports `Abandoning` with `Starting=false` during removal, then clears abandonment on success or failure (`ADR-143`); successful `up` continues with fresh enrollment | `0` with `State: abandoning` and JSON `state: "abandoning"`, `abandoning: true` while removal runs; the optional JSON `abandoning` field is omitted outside that state |
| Authorized operator | `Down` or gate closed | Allowed | Valid `zedhub ping <peer>` | Unchanged | `1` (`GATE_CLOSED`); invalid arguments instead produce `INVALID_ARGUMENT` / exit `2` (section 11, `ADR-099`) |
| Authorized operator | `Connected` (`A -> B` granted) | Allowed | `zedhub ping <B>` | Unchanged (temporary live-request echo tracking per `ADR-043` only) | `0` with direct WireGuard RTT summary when Echo Reply matches |
| Authorized operator | `Connected` (no `A -> B` grant, or `B` unreachable) | Allowed | `zedhub ping <peer>` | Unchanged (zero filter bypass) | `6` (`PEER_NOT_FOUND`, `POLICY_DENIED`, or `0 received` direct-path timeout) |
| Unprivileged user | Any | Denied (`EACCES` / `SO_PEERCRED`) | Any daemon command | Unchanged | `3` with safe permission-denied message (`AB-20`); zero state read |
| Any user | Daemon stopped | N/A | Any daemon command | Unchanged | `4` with safe daemon-unreachable message |

### Explicit pending abandonment (ADR-117; implemented up to runtime/enrollflow/identity; daemon/bootstrap wiring and lab pending)

`zedhub up --abandon-pending` requests a local discard, then continues enrollment with a protected pre-auth key supplied by `--preauth-key-file` or `--preauth-key-stdin`. Existing mutual-exclusion, size, format and redaction rules are unchanged; no raw key flag or saved credential is added. The local `up` payload gains optional boolean `abandon_pending`; omitted/false retains ordinary identity-bound retry behavior.

After socket authorization and bounded payload validation, the lifecycle handler calls optional runtime capability `AbandonPending(ctx context.Context) error` before `Up` when true and the runtime implements it. A failure stops the request before `Up`. A runtime without that capability retains ordinary `Up` behavior; the handler never deletes files itself.

The runtime removes `stateDir/enrollment-pending.json` only while no enrollment operation is running and the node is not enrolled. Enrolled nodes refuse with a fixed, input-independent `INVALID_ARGUMENT`-class error (CLI exit `2`). A running enrollment refuses without removing or replacing pending state. Exact active-operation error mapping must be reconciled with U185/U186 before acceptance; no new error code is selected here.

Successful abandonment creates a fresh `client_op_id` (ADR-105) for the next ENROLL and validates the newly supplied controller/network binding (ADR-113/107); configured controller restrictions remain. Atomic removal leaves either the complete old file or absence, never partial JSON. The next ENROLL still requires a complete atomically saved new pending file and a pre-auth key. A later `up` must re-supply the key because it is never persisted.

This local operation neither revokes a credential nor deletes controller membership, reverses redemption, recovers a consumed single-use key, removes private keys, or resets an enrolled revision floor. A lost response may already have committed remotely; a new attempt remains subject to ADR-032 identity/tuple and credential checks. Replay of an old operation still requires fresh machine proof, exact binding, credential verification and current membership checks. Local deletion grants no authority.

### P1 ping selectors (ADR-116; implemented and tested)

`zedhub ping <node-id-or-overlay-address>` accepts a canonical node ID (ADR-062 lowercase hyphenated UUID) or an assigned overlay address of a currently visible peer. Names and other selectors receive a fixed refusal without echoing the input and without DNS, controller, alias or other external lookup. Valid selectors resolve only against the installed authorized peer view; absent/ungranted peers keep the existing non-disclosing `PEER_NOT_FOUND` behavior. Names wait for Phase 3 DNS; no protocol/name field is added. Existing target bounds, family selection, `FuzzResolvePeerSelector` and echo-grant enforcement remain required.

## 06 — Functional requirements

| Requirement reference | Feature obligation | Observable result | Test reference |
|---|---|---|---|
| [FR-14](../../docs/PLAN/02-REQUIREMENTS.md) | Implement `zedhub up`, `down`, `status`, and `ping <peer>` communicating exclusively through `/run/zedhub/agent.sock` (`P1-11`). | CLI mutates no interfaces/routes/keys directly; all control flows through the daemon socket. | `P1-12` CLI integration & `AC-06`, `AC-08`. |
| [FR-02](../../docs/PLAN/02-REQUIREMENTS.md), [FR-05](../../docs/PLAN/02-REQUIREMENTS.md) | Pass `--controller` as a domain or https URL (`ADR-113`, R30 implementation; integrated verification pending), `--network <uuid>` (`ADR-107`), and pre-auth enrollment keys safely (`--preauth-key-file` / `--preauth-key-stdin`; hidden TTY prompt remains open in `PG-33` per `ADR-099`) and surface lifecycle/enrollment outcomes (`active`, `disabled`, `expired`, `removed`) clearly without logging or echoing secrets. | Raw secret flags, invalid or mismatched `--controller` inputs, and non-canonical `--network` values are rejected without echoing untrusted input; pre-auth keys go only to the bound controller; enrollment failures (`AB-01`) and `NOT_CONNECTED` (`ADR-110`) appear cleanly without secret leakage (`AB-21`). | `P1-12`/`P1-15` enrollment CLI & `AB-01`/`AB-21` tests. |
| [FR-09](../../docs/PLAN/02-REQUIREMENTS.md), [FR-11](../../docs/PLAN/02-REQUIREMENTS.md) | Reflect controller-restart continuity (`offline-lease` vs `connected`) accurately in `status`, and execute `ping` over the direct L3 WireGuard path only (`P1-10`). | `status` shows active tunnels during controller outage; `ping` reports direct WireGuard path without claiming P2 relay/discovery. | `P1-12`/`P1-13` lab restart & `AC-06`/`AC-07` tests. |
| [FR-12](../../docs/PLAN/02-REQUIREMENTS.md), [FR-22](../../docs/PLAN/02-REQUIREMENTS.md) | Never print private keys, pre-auth keys, tokens, cookies, passwords, or TOTP secrets in stdout, stderr, JSON output, or debug traces; fail closed on invalid flags, unreadable secret files, or socket auth failure. | Secret canary scans pass on every success and failure CLI invocation. | `P1-12` `AB-21` sentinel tests; `AC-08`. |
| [FR-21](../../docs/PLAN/02-REQUIREMENTS.md) | Keep `zedhub netcheck` disabled/unimplemented in Phase 1 (`P2` deliverable). | `zedhub netcheck` exits non-zero (`2`) stating Phase 2 scope. | `P1-12` P1 boundary unit test. |

No existing functional requirement in [02-REQUIREMENTS.md](../../docs/PLAN/02-REQUIREMENTS.md) is weakened or relaxed.

## 07 — Quality targets and measurement

Applicable NFRs: `NFR-08` (private keys local), `NFR-10` (fail closed), `NFR-12` (no secrets in outputs/fixtures), `NFR-13` (bounded parsing), `NFR-14` (local control restriction), `NFR-22` (pinned Go toolchain), `NFR-25` (cross-platform contract continuity; Linux P1, Windows/macOS P4), and `NFR-27` (secret-free operational diagnostics).

- **Pending performance targets (`PG-05`):** No CLI startup latency, `ping` RTT SLA, or `status` render-time threshold is approved or claimed (`PG-05` OPEN). Any RTT reported by `zedhub ping` is a runtime measurement of that specific invocation, never a product capacity guarantee.
- **Proposed CLI operational bounds (ALL labelled `initial value`):**

| Parameter | Value and status | Rationale |
|---|---|---|
| `--preauth-key-file` / stdin max read | `4096` bytes (`initial value`) | Prevents reading huge/special files into memory (`C-28`). |
| `--controller` input max length | `2048` bytes (`initial value`, matching `P1-11`) | Bounds normalization before parsing (`C-28`, `AB-04`, `P1-15`; backed by a parser fuzz target). |
| Default `up` socket wait timeout | `60 s` (`initial value`, `ADR-110`) | Bounds local CLI wait until first netmap installation and packet gate opening (`--timeout` configurable; returns `NOT_CONNECTED` exit `4` on expiry while `zedhubd` continues connecting). |
| Default `down` timeout | `25 s` (`initial value`, `ADR-151`) | Covers the `20 s` total stop bound of `ADR-145` plus a `5 s` margin. |
| Default `status` timeout | `10 s` (`initial value`) | Matches the `P1-11` client deadline. |
| `ping` probe defaults and bounds | Default `count = 4`, max `20`; default per-probe `timeout = 2 s`, range `100 ms..10 s` (`initial values`) | Bounds `ping` duration (`<= 60 s` total socket deadline) and live echo-state pressure (`SG-13`). |

## 08 — Architecture and trust boundaries

```text
  Operator (root or configured operator-group member)
       |
       | flags / --preauth-key-file (0600/0400) / stdin (TTY prompt open PG-33)
       v
  +-------------------------------------------------------------------+
  | zedhub CLI (unprivileged client binary; internal/cli)             |
  |  - Rejects raw --preauth-key CLI flags (no ps/history exposure)   |
  |  - Scrubs transient secret buffer after socket write              |
  |  - Applies internal/diag.Redact to all error/diagnostic strings   |
  +---------------------------------+---------------------------------+
                                    | AF_UNIX /run/zedhub/agent.sock (P1-11)
                                    | (Gate 1: 0600/0660; Gate 2: SO_PEERCRED)
                                    v
  +-------------------------------------------------------------------+
  | zedhubd (privileged daemon; P1-10 / P1-11)                        |
  |  - Owns keys (P1-02), netmap (P1-08), WireGuard + nftables (P1-09)|
  |  - Enforces minimal reciprocal peer visibility (AB-12)            |
  |  - Executes echo-only probes via WG tunnel (ADR-029, ADR-043)     |
  +-------------------------------------------------------------------+
```

- **Privilege separation (`01-COMPONENTS-AND-BOUNDARIES.md`):** `zedhub` carries no elevated filesystem or `CAP_NET_ADMIN` privileges of its own (no `setuid`). All privilege lives in `zedhubd`, gated by `/run/zedhub/agent.sock` (`P1-11`).
- **Secret exposure boundary (`AB-21`):** Pre-auth keys enter `zedhub up` only via file, stdin, or hidden prompt, never via process arguments, and are never echoed to `stdout`, `stderr`, or logs.

## 09 — Control protocol contract

`zedhub` does not connect to `zedhub-controller` directly and implements no gRPC/TLS 1.3 controller client; it communicates exclusively with `zedhubd` over the `P1-11` local Unix socket protocol (`/run/zedhub/agent.sock`), which maps to controller operations (`P1-05`..`P1-08`) inside `zedhubd`.

- **Wire mapping (`P1-11` -> `zedhub` CLI):**
  - `zedhub up` -> `method: "up"` (passes bounded normalized `controller_url` per `ADR-113` implemented per R30 reports; integrated P1-15 verification pending, optional canonical `network` UUID per `ADR-107`, and transient `preauth_key` if provided).
  - `zedhub down` -> `method: "down"`.
  - `zedhub status` -> `method: "status"`.
  - `zedhub ping <peer>` -> `method: "ping"` (`target`, `count`, `timeout_ms`, `family`: `"ipv4"` default or `"ipv6"` per `ADR-099`).
- **Size bounds (`C-28`):** `zedhub` enforces the same `maxLocalResponseBytes` (`1 MiB` `initial value`) when reading responses from `/run/zedhub/agent.sock` so a corrupted stream cannot cause unbounded client allocation.

## 10 — Data plane and WireGuard

### How `zedhub ping` uses the P1 echo-only grant (`ADR-029`, `ADR-043`, `PG-04`, `SG-13`)

1. **Grant model (`ADR-029`):** In Phase 1, traffic between two active nodes requires an explicit audited administrator grant (`A -> B`) for ICMP/ICMPv6 echo initiation only. Granting `A -> B` places `{B.id, B.node_pubkey, B.assigned_ips, B.endpoint}` in `A`'s `PeerView` and `{A.id, A.node_pubkey, A.assigned_ips, A.endpoint}` in `B`'s `PeerView` (minimal reciprocal view, `SG-14`), while installing an `InboundEchoGrant(A -> B)` on `B` only. P1 has one IPv4 and one IPv6 per node, at most one numeric UDP endpoint per peer and no routes (ADR-090). The host administrator configures endpoints through `zedhub-controller admin`, matched by explicit agent UDP bind; `zedhub` never publishes or infers an endpoint from control source addresses, and endpoint changes add no authority (ADR-091).
2. **Initiation (`zedhub ping B` on Node `A`):**
   - `zedhub` sends `ping(target = B)` to `A`'s `zedhubd`.
   - `zedhubd` resolves `B` within `A`'s authorized visible peer list (failing with `PEER_NOT_FOUND` if `B` is ungranted/invisible).
   - `zedhubd` checks local authorization state (and/or records a live outgoing echo request `(identifier, sequence, src_node=A, dst_node=B, policy_revision)` per `ADR-043`) and transmits ICMPv4 Echo Request (`type 8, code 0`) or ICMPv6 Echo Request (`type 128, code 0`) into the WireGuard tunnel to `B`'s assigned `/32` or `/128` address.
   - `B`'s WireGuard decrypts and verifies source IP against `A`'s exact `AllowedIPs` (`AB-03`), and `B`'s receiving-agent `nftables` filter (`ADR-042`) permits Echo Request from `A`. `B` sends ICMP/ICMPv6 Echo Reply (`type 0, code 0` / `type 129, code 0`) back over WireGuard.
   - `A`'s receiving filter (`ADR-043`) admits the Echo Reply **only** because it reverses `A`'s live recorded request `(identifier, sequence, identities, revision)` — `B` still cannot initiate unsolicited Echo Requests (`B -> A`) or send TCP/UDP (`AB-11`).
3. **Attempted reverse ping (`zedhub ping A` on Node `B` when only `A -> B` is granted):**
   - Even though `B` holds `A` in its WireGuard peer table for reply encryption (`ADR-029`), `B` has no `A`-initiated permission (`B -> A` is ungranted).
   - `zedhub ping A` on `B` MUST NOT create any temporary rule or bypass. Either `B`'s `zedhubd` refuses immediately (`POLICY_DENIED` because `B` has no outbound grant to `A`) or `A`'s receiving filter drops the unsolicited Echo Request (`DET-03`), resulting in timeout and non-zero CLI exit code (`6`).
4. **P1 direct-path reporting (`P1-12` DoD):** `ping` output explicitly states `via direct WireGuard` (and the peer tunnel IP), never claiming P2 STUN/hole-punching discovery or relay fallback.

## 11 — Agent and local host integration

### CLI command catalog, flags, output schemas, and exit codes

#### Global flags

- `--socket <path>`: Local Unix socket path (default `/run/zedhub/agent.sock` per `ADR-044`). Allows isolated test execution without touching host `/run/zedhub` (when running multiple agents on one host, each agent also requires a distinct `interfaceName` and `stateDir` per `ADR-104`).
- `--timeout <duration>`: Local socket operation timeout (bounded per command).
- `--json`: Emit deterministic machine-readable JSON on `stdout` (still redacted via `internal/diag`; errors emitted consistently on `stderr` or JSON error envelope as specified below).
- `--version` / `-version`: Print `zedhub <version>` and exit `0` (preserving existing [cmd/zedhub/main.go](../../cmd/zedhub/main.go) behavior).
- `--help` / `-h`: Print usage and exit `0`.

#### Subcommands (`P1-12`)

1. **`zedhub up`**:
   - Flags: `--abandon-pending` (ADR-117, section 05), `--controller <domain|https-url>` (`ADR-113` bare-domain normalization implemented per R30 U176; integrated verification pending; accepts bare `host[:port]` with punycode IDN only or `https` URL, normalized to `https://host[:port]`; rejects other schemes, credentials/userinfo, query, fragment, non-`/` paths, zone IDs, control characters, and `> 2048` bytes without echoing input; `controllerID` and `caFile` remain in `agent.json` with no TOFU or pin flag per `PG-40`), `--network <uuid>` (canonical lowercase hyphenated RFC 9562 UUID per `ADR-062`/`ADR-107`, required at first enrollment, optional after enrollment, refused if different after enrollment), `--preauth-key-file <path>`, `--preauth-key-stdin` (read one line from stdin; mutually exclusive with `--preauth-key-file`; hidden TTY prompt remains open in `PG-33` per `ADR-099`). Default `--timeout` is `60 s` (`initial value`, `ADR-110`).
   - Secret safety: **no `--preauth-key <string>` value flag** (if passed, flag parsing rejects it with exit `2` and explains `--preauth-key-file` / `--preauth-key-stdin` so secrets never enter `ps` or shell history). When `--preauth-key-file` points to a regular file, verify `mode & 0o077 == 0` (fail closed with exit `2` if group/world-readable!). Read at most `4096` bytes (`initial value`), strip trailing newline, send over `/run/zedhub/agent.sock`, and zero the byte slice immediately.
   - Sample `stdout` (human):
     ```text
     Overlay is up
       State:      connected
       Node ID:    node-01...
       Network ID: net-01...
       Addresses:  100.64.0.2/32, fd00:1234:5678::2/128
     ```
2. **`zedhub down`**:
   - Flags: global flags only (`--socket`, `--timeout`, `--json`).
   - Sample `stdout` (human): `Overlay is down (membership preserved)`.
3. **`zedhub status`**:
   - Flags: global flags only.
   - Sample `stdout` (human, `ADR-099` schema; `--json` uses `state`, optional `abandoning` per `ADR-143`, `controllerConnected`, `nodeID`, `networkID`, `addresses`, `gateOpen`, `leaseExpires`, `peers` with `nodeID`, `addresses`, `lastHandshake`):
     ```text
     State: connected
     Controller: connected
     Node ID: node-01...
     Network ID: net-01...
     Addresses: 100.64.0.2/32, fd00:1234:5678::2/128
     Packet gate: open
     Lease expires (Unix seconds): 1796385600
     Peers (1 visible):
       node-02...: 100.64.0.3, fd00:1234:5678::3 (last handshake: 1796299200)
     ```
   - When `peers` has no handshake yet: `lastHandshake` is `0` (`ADR-099`).
   - When no peers are authorized: `Peers (0 visible):`.
   - Never prints private keys, pre-auth keys, relay tokens (P2), or ungranted peers.
4. **`zedhub ping <peer>`**:
   - Arguments & flags: `<peer>` (required single argument: node ID or assigned tunnel IP; peer names are deferred to Phase 3 DNS (`ADR-116`) because the installed peer view carries no name), `--count <1..20>` (default `4`, `initial value`), `--probe-timeout <100ms..10s>` (default `2s`, `initial value`), `--ipv4` / `--ipv6` (sets `family` `"ipv4"` or `"ipv6"`, default `"ipv4"` per `ADR-099`).
   - Sample `stdout` (human, `ADR-099` schema; `--json` uses `transmitted`, `received`, `rttMinMs`, `rttAvgMs`, `rttMaxMs`):
     ```text
     PING node-02... via direct WireGuard:
     4 probes transmitted, 4 replies matched
     RTT min/avg/max = 1.150/1.240/1.420 ms
     ```

#### CLI exit-code table (`02-ERRORS-LOGGING-AND-CONTEXT.md`)

| Exit code | Meaning | Triggering conditions |
|---|---|---|
| `0` | Success | Command completed (`ping` matched `>= 1` Echo Reply; `down` idempotent; `--help`/`--version`). |
| `1` | General runtime failure | Unexpected daemon `INTERNAL` error, I/O write error, or overlay gate closed (`GATE_CLOSED`). |
| `2` | Invalid CLI usage / unsupported P1 feature | Unknown flags/subcommands, raw `--preauth-key` flag attempt, invalid `--controller` syntax/over-long input (`ADR-113`) or mismatched `--controller`/`--network` (`INVALID_ARGUMENT`, `ADR-107`/`ADR-113`), non-canonical `--network` UUID (`ADR-107`), missing `<peer>`, out-of-range `--count`/`--timeout`, overly permissive `--preauth-key-file` (`mode & 0o077 != 0`), or `zedhub netcheck` in P1 (`UNIMPLEMENTED`). |
| `3` | Local permission denied (`AB-20`) | `EACCES`/`EPERM` on `/run/zedhub/agent.sock` or daemon `PERMISSION_DENIED` (`SO_PEERCRED` check failed). |
| `4` | Daemon unavailable / not yet connected | Socket absent (`ENOENT`), connection refused (`ECONNREFUSED`), `CONTROLLER_UNREACHABLE` when `up` cannot reach controller to enroll, or `NOT_CONNECTED` when `up` exceeds its `60 s` (`initial value`) readiness deadline while the agent continues connecting (`ADR-110`). |
| `5` | Enrollment or authentication failure (`AB-01`) | `NOT_ENROLLED` (missing key), `ENROLLMENT_FAILED` (expired/revoked/used/wrong-network pre-auth key, conflicting pending binding per `ADR-105`, unsupported P3 approval), or node `disabled`/`expired`/`removed`. |
| `6` | Peer unreachable / policy denied (`AB-12`, `ADR-029`) | `PEER_NOT_FOUND` (unknown or ungranted peer), `POLICY_DENIED` (no outbound echo grant), or `ping` completed with `0` matched replies. |
| `7` | Timeout or cancelled | Operation exceeded `--timeout` or interrupted by `SIGINT`/`SIGTERM`. |
| `1` (generic fallback) | `BUSY` — exit code not decided, owner gap (`PG-41`) | Remote `BUSY` currently falls through `internal/cli/run.go` `classify` to exit `1` with `daemon rejected the operation; inspect daemon status`. This records current behavior only; it does not assign an owner-approved exit code. |

#### Secret-free actionable error messages (`stderr`, `AB-21`)

All error strings pass through `internal/diag.Redact` and follow `<command>: <actionable cause>` without stack traces or secret values:
- Daemon absent: `zedhub status: zedhubd is not reachable at /run/zedhub/agent.sock (is zedhubd running?)`
- Permission denied: `zedhub status: permission denied accessing /run/zedhub/agent.sock (requires root or configured operator group)`
- Enrollment failure: `zedhub up: enrollment rejected by controller (invalid, expired, revoked, or already consumed pre-auth key)` — **never echoes the key**.
- Un-enrolled `up` without key: `zedhub up: node is not enrolled; provide a pre-auth key via --preauth-key-file or --preauth-key-stdin`
- Overlay not connected within `up` deadline (`ADR-110`): `zedhub up: overlay is not connected; the agent keeps trying; inspect daemon status`
- Peer unavailable / ungranted: `zedhub ping: peer "<target>" is not in your authorized peer list or has no active echo grant` (never confirms existence of ungranted peers).

## 12 — NAT traversal, roaming and path selection

Not applicable in Phase 1 (`P2` scope): `zedhub netcheck` (`FR-21`), STUN reflexive checks, disco candidate lists, and relay-vs-direct path upgrade indicators are **excluded** from `P1-12` (`P1-12` DoD: "`zedhub netcheck` remains P2"). `zedhub ping` reports direct WireGuard path only and `zedhub netcheck` fails explicitly with exit code `2`.

## 13 — Relay behavior and resource limits

Not applicable in Phase 1 (`P2` scope): `zedhub-relay` (`PG-11`, `SG-04`) is not present in P1; `zedhub status` and `zedhub ping` must never report relay forwarding or relay tokens in P1.

## 14 — Keys, enrollment and lifecycle

- **Private-key isolation (`Hard rule 1`, `P1-02`):** No `zedhub` CLI command generates, reads, imports, or exports Ed25519 machine private keys or Curve25519 node/disco private keys. `zedhub status` displays public key metadata only.
- **Pre-auth key handling (`P1-05`, `ADR-032`, `ADR-105`, `ADR-107`, `ADR-113`, `AB-21`):** `zedhub up` passes the optional normalized `--controller <domain|https-url>` (`ADR-113` implemented per R30 reports; integrated P1-15 verification pending), canonical `--network <uuid>` (`ADR-107`), and transient enrollment secret to `zedhubd` over `/run/zedhub/agent.sock`, scrubbing its local buffer. CLI diagnostics and shell/process state never retain the key, and `enrollment-pending.json` (`ADR-105`) never persists it (requiring the operator to supply it again after a daemon restart), while storing the bound controller address (`ADR-113` in `P1-15`). `zedhubd` never sends the pre-auth key to an address other than the bound controller address (`ADR-113`).
- **Membership vs `down` (`09-ENROLLMENT-AND-NODE-LIFECYCLE.md`, `ADR-109`):** `zedhub down` removes only the overlay while `zedhubd` and `/run/zedhub/agent.sock` keep running (`ADR-109`), preserving local keys, `identity.json`, the protected revision floor, and controller `active` membership; `down` is not persisted across daemon restarts (an enrolled daemon connects at start, `ADR-109`). Subsequent `zedhub up` reconnects using the node's Ed25519 machine key (`P1-07`) without requiring a new pre-auth key (and rejects a different `--network` per `ADR-107` or differing `--controller` per `ADR-113`). If the node was administratively `disabled`, `expired`, or `removed`, `zedhub up` / `zedhub status` surfaces that non-active lifecycle state cleanly and exits `5`.

## 15 — Identity, admin authorization and network ACL

- **Local authorization (`ADR-044`, `P1-11`):** Every CLI operation hitting `zedhubd` passes kernel DAC (`0600`/`0660`) and `SO_PEERCRED` (`root` or configured operator group).
- **Visibility minimization (`ADR-029`, `SG-14`, `AB-12`):** `zedhub status` and `zedhub ping` reflect only `zedhubd`'s controller-filtered peer view. An operator running `zedhub status` or `zedhub ping <node-C>` on `Node A` (when only `A -> B` is granted) learns zero information about ungranted `Node C`.
- **No ACL bypass (`03-AGENT.md`):** `zedhub ping` operates strictly within `ADR-029` / `ADR-043` echo-only grants and receiving-agent enforcement.

## 16 — Data model, transactions and migration

Not applicable to `P1-12`. `zedhub` is a stateless CLI client (`cmd/zedhub`, `internal/cli`) with no database, local cache file, or migration logic. The daemon owns `stateDir/enrollment-pending.json` (`ADR-105`), `stateDir/identity.json` (`ADR-101`), and the single versioned HMAC-protected revision-floor/pending/committed record and ADR-088 canonical digests (`ADR-058`/`089`/`108`: initial protected record created at enrollment before `identity.json`; once `identity.json` exists, a missing or corrupt record is always an error; exact encoding: P1-08/PG-09). `status` must not imply that a disk record permits offline reopening after daemon restart: a fresh authenticated full snapshot is required (ADR-057). A continuously running daemon retains only its bounded ADR-045 offline lease. SG-01 revocation-convergence evidence remains open.

**R30 controller-binding format and compatibility (U176/U177/U181):** The local `up` wire field is `controller_url`; configuration uses `controllerURL`. Version-1 strict `identity.json` and `enrollment-pending.json` gain optional `controller_url` without changing their 4096-byte limits. New attempts persist a canonical transport origin (`https://host:port`, including explicit default `:443`); compare configured, supplied and stored values after transport canonicalization. Configuration may omit `controllerURL`, but explicit empty/null is invalid; `controllerID` and `caFile` remain required.

Address-less legacy v1 records remain readable, use the prior configured origin, and fail closed without configured `controllerURL` even when a flag is supplied. A matching flag cannot backfill them; retrying legacy pending state preserves its address-less form, including the resulting identity. No authenticated backfill/migration is specified. Older binaries reject the additive field, so downgrade compatibility is not claimed.

## 17 — REST API, CLI and console

`P1-12` defines the **agent host CLI** (`zedhub`), which is distinct from controller administration (`zedhub-controller admin ...` in `P1-03`, REST `/api/v1` in `P3`/`P4`, and the embedded SvelteKit console in `P4` per `ADR-018`).
- `zedhub` never calls `/api/v1` management routes and never handles admin cookies, Argon2id passwords, TOTP codes, or API tokens.
- Both human-readable `stdout` and `--json` output formats follow secret-free redaction (`internal/diag`) and explicit non-zero exit codes (`Section 11`).

## 18 — Addressing, routing and DNS

- **`status` and `ping` addressing:** `status` displays the node's `P1-04` assigned IPv4 (configurable prefix, default from `100.64.0.0/10`) and IPv6 ULA (`/48` network prefix) host addresses plus visible peers' `/32` and `/128` addresses. `ping` accepts a peer's node ID or assigned overlay IPv4/IPv6 address; peer names are deferred to Phase 3 DNS (`ADR-116`) because the installed peer view carries no peer name.
- **Deferred boundaries:** Internal DNS (`<node>.<network>.<base-domain>`, `zh.internal` initial value) belongs to `P3` (`PG-17`), and subnet/exit route flags (`0.0.0.0/0`, `::/0`) belong to `P4` (`ADR-015`, `PG-16`). `zedhub` exposes neither in P1.

## 19 — Failures, recovery and compatibility

| Failure class | Required `P1-12` behavior |
|---|---|
| **Controller loss or partition** | `zedhub status` reports controller disconnection and remaining `24 h` (`initial value`) offline lease (`ADR-045`, `SG-01`); `zedhub ping` works for already-authorized visible direct peers during the valid lease; `zedhub down` succeeds locally while keeping `zedhubd` and the socket running (`ADR-109`); `zedhub up` on an un-enrolled node fails closed with exit `4`, or returns `NOT_CONNECTED` (`exit 4`) after `60 s` while `zedhubd` continues connecting (`ADR-110`). |
| **Relay / direct-path loss** | `zedhub ping` reports packet loss / timeout (`0 replies matched`) and exits `6` without fabricating relay fallback (`P2`) or plaintext bypass (`AB-10`). |
| **Host / daemon interruption** | If `zedhubd` is absent or killed mid-request, `zedhub` exits `4` (absent) or `1`/`7` (EOF/timeout) cleanly with zero panic and no stale lock or orphaned child processes. On restart while enrolled, `zedhubd` automatically connects even if `down` was run previously (`ADR-109`), while keeping the gate closed until a fresh snapshot installs (`ADR-057`). On an unsupported `nftables` version (`!= 1.1.6`), `zedhubd` runs at most one close-only gate command and stays not ready (`ADR-106`). Repeated `zedhub up` / `zedhub down` sequences restore/clean up state deterministically (`P1-12` DoD). |
| **Clock skew** | `zedhub` displays controller/daemon timestamps in UTC RFC 3339 and relies on `zedhubd` monotonic probe timers (`ping` RTT) and `ADR-045` offline-lease / `not_after - 5 min` (`initial value`) state reported by `zedhubd`. |
| **Mixed versions** | If `zedhub` and `zedhubd` disagree on local protocol version (`P1-11`), `zedhub` surfaces an explicit version-mismatch error (`exit 1`/`2`) without silent fallback. |

## 20 — Threats, abuse cases, controls and detection

| AB reference | Asset / actor / scenario | Preventive control | Detection reference | Negative test and phase |
|---|---|---|---|---|
| **`AB-20`** | Privileged `zedhubd` operations; unprivileged local user invokes `zedhub up`/`down`/`status`/`ping` or attempts flag/path tricks to bypass socket checks. | `SC-14`, `ADR-044`: `zedhub` has no elevated capabilities and speaks only via `/run/zedhub/agent.sock` (`0600`/`0660` + `SO_PEERCRED`). | `DET-09`: denied socket access logged by `zedhubd`; CLI exits `3`. | **P1 primary gate (`P1-12`)**: `TestAB20_CLI_*` (`AC-08`). |
| **`AB-21`** | Pre-auth keys (`up`), private keys, tokens; operator or attacker induces CLI errors, `--json`, invalid flags, or bad enrollment responses to expose secrets on `stdout`/`stderr`/process args. | `SC-11`, `internal/diag`: raw `--preauth-key` flag forbidden; `--preauth-key-file` requires `mode & 0o077 == 0`; secret slice scrubbed; `diag.Redact` + `diag.ScanForSecretPatterns` on all CLI output. | `DET-08`: canary sentinel checks across CLI `stdout`/`stderr` and JSON output. | **P1 primary gate (`P1-12`)**: `TestAB21_CLI_*` (`AC-08`). |
| **`AB-01`** | Enrollment integrity; operator passes expired, revoked, consumed, or wrong-network pre-auth key to `zedhub up`. | `SC-03`, `ADR-032`: controller rejects key atomically; `zedhubd` fails closed; `zedhub up` exits `5` with safe non-secret failure message. | `DET-01`: controller enrollment rejection signal (key hash only). | **P1 mandatory (`P1-12`)**: `TestAB01_CLI_EnrollmentFailuresSurfacedSafely`. |
| **`AB-12`** | Peer inventory; caller runs `zedhub status` or `zedhub ping <ungranted-peer>` to enumerate non-authorized nodes. | `SC-05`, `ADR-029`: `zedhubd` holds only minimal reciprocal peer view; `zedhub ping` returns generic `PEER_NOT_FOUND` (`exit 6`). | `DET-06`: view isolation enforced at controller + daemon. | **P1 regression**: `status`/`ping` never reveal ungranted node `C` (`P1-09`/`P1-12`). |

### Mandatory abuse-case test list (`P1-12`)

All tests use synthetic identities/keys and `SYNTHETIC_SECRET_*` sentinels (`Hard rule 12`) and run under `make test` / `make test-abuse` (`scripts/test-abuse.sh` `TestABnn_` mapping) before `P1-12` is marked complete:

1. **`TestAB20_CLI_UnauthorizedCallerDenied`** — Run `zedhub up`, `zedhub down`, `zedhub status`, and `zedhub ping` as an unprivileged OS user outside the configured operator group against a running `zedhubd` socket; assert every command exits `3` with a safe permission-denied message on `stderr` and performs zero daemon mutations.
2. **`TestAB21_CLI_RejectsRawSecretFlagsAndPermissiveKeyFile`** — Invoke `zedhub up --preauth-key SYNTHETIC_SECRET_RAW` and `zedhub up --preauth-key-file <0644-file>`; assert exit code `2` before socket transmission and assert `diag.ScanForSecretPatterns` passes on `stdout` and `stderr` (zero sentinel echoed).
3. **`TestAB21_CLI_OutputAndErrorsRedactSecrets`** — Exercise `zedhub up` (success and enrollment failure with `SYNTHETIC_SECRET_*` via `0600` file and stdin), `zedhub status`, `zedhub down`, `zedhub ping`, daemon-absent (`exit 4`), and malformed daemon error payloads containing synthetic secret patterns; run `diag.ScanForSecretPatterns` over all captured `stdout`, `stderr`, and `--json` outputs.
4. **`TestAB01_CLI_EnrollmentFailuresSurfacedSafely`** — Drive `zedhub up --preauth-key-file` against expired, revoked, already-consumed single-use, wrong-network, and approval-required controller rejections; assert exit code `5`, actionable non-secret error message, and no partial overlay activation (`status` remains un-enrolled/down).
5. **`TestAB01_AB21_CLI_ControllerFlagBindingAndNoRedirect`** *(R30 tests added; integrated acceptance pending, `ADR-113`)* — Exercise bare-domain normalization and `https` URL inputs for `zedhub up --controller`, invalid inputs (other scheme, userinfo, query, fragment, non-`/` path, IPv6 zone, over-long, control chars) rejected without echoing input, mismatched `controllerURL` or post-enrollment `identity.json` address refused, and verification that the pre-auth key is never sent to any unbound address.

### ADR-117 abuse and crash obligations (planned, not observed results)

- **AB-01:** serialize abandonment against enrollment; reject an enrolled node without mutation; after discard, require a protected credential and a new operation ID. Replay the old operation under ADR-032, including lost-response and consumed-key cases: local deletion cannot bypass credential or membership checks.
- **AB-21:** cover success, busy/enrolled refusal, cancellation, malformed payload and a stolen/copied pending file. Neither durable file contains the pre-auth key; responses, errors and logs never echo secrets or untrusted inputs. Wipe frame and decoded credential buffers on every return path.
- **AB-20:** unauthorized clients cannot invoke abandonment; root/operator-group permissions and peer credentials remain unchanged. Linux abuse runs must pass as root and an ordinary user without skips.
- **Crash/parser regression:** fault-inject around atomic removal and the next write; assert old complete file or absence, complete new pending state before ENROLL, and no identity/floor reset. Retain existing bounds and fuzz targets, adding boolean payload seeds and malformed-type cases.

## 21 — Test plan, acceptance and evidence

Per Round 21–22, 24, 25, 27, 29, and 30–33 records (`MEMORY/records/`), `internal/cli`, `internal/cli/localclient`, and `internal/agent/adapters` unit, `ADR-099` schema/family conformance, fuzz (`FuzzLocalClientResponse`, `FuzzCLIResult`, `FuzzCLISecretInput`, `FuzzCommandParsing`, `FuzzParseFamily`, `FuzzNormalizeController`, `FuzzResolvePeerSelector`), and `test/abuse` suites (`ab_cli_controller_flag_test.go`, `ab_abandon_cli_test.go`, `ab_abandon_pending_test.go`, `ab_ping_selector_test.go`) passed on the lab VM, and overlay lab S1 to S4(d) passed after round 33. However, `run.sh` S1 configures `controllerURL` in `agent.json`, so omitted-`controllerURL` real-controller lab verification for `P1-15` remains pending; `daemon`/`bootstrap` `AbandonPending` delegation (`ADR-117`), `S4(e1)` (`ADR-106`), and `S5`/`S6`/`S8` lab runs also remain pending. Per [Test strategy](../../docs/TESTING/00-TEST-STRATEGY.md) and [Acceptance criteria](../../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), completion of `P1-12` requires:

| Test layer | Planned cases and assertions | Acceptance / AB mapping |
|---|---|---|
| **Unit** | Flag parsing & validation (`--controller <domain\|https-url>` normalization and rejection without echo per `ADR-113` + parser fuzz target in `P1-15`, `--network` canonical UUID per `ADR-107`, `--preauth-key-file` vs `--preauth-key-stdin`, rejection of raw `--preauth-key`, `0644` key-file rejection, `--count`/`--probe-timeout` bounds, `netcheck` P1 rejection); exit-code mapping (`0..7`, including `NOT_CONNECTED` -> `4` per `ADR-110`); human and `--json` formatters; `internal/diag` redaction on CLI errors. | `AB-21`, `NFR-12`, `C-28` |
| **Component integration (Linux)** | `zedhub` wired to real `AF_UNIX` `P1-11` socket server / `zedhubd`: repeated `up` -> `status` -> `down` (socket stays alive per `ADR-109`) -> `up` idempotency and interface/route cleanup (`P1-12` DoD); `daemon absent` (`exit 4`), `permission denied` (`exit 3`), `peer not found` / `policy denied` (`exit 6`), `enrollment failed` (`exit 5`), `NOT_CONNECTED` (`exit 4`). | `AC-06`, `AC-08`, `AB-20` |
| **Abuse suite (`make test-abuse`)** | Automated `TestAB20_CLI_*`, `TestAB21_CLI_*`, and `TestAB01_CLI_*` tests under `test/abuse/` verified by `scripts/test-abuse.sh` with `-race` on Linux. | `AB-20`, `AB-21`, `AB-01` |
| **Static & cross-build checks** | `make check` (`gofmt`, `golangci-lint`, `go vet`, `staticcheck`, `gosec`, `govulncheck`, `gitleaks`, proto checks) and `make build-all` (`ADR-033` matrix; remembering Windows/macOS CLI socket transport belongs to `P4`). | `NFR-22`, `NFR-25` |
| **NAT lab (`make test-lab`, Linux VM)** | `P1-13` integrated Linux lab run (one NATed node + one reachable node): enroll both via `zedhub up --network <uuid> --preauth-key-file`, confirm `zedhub status` shows only granted peer, confirm `zedhub ping <B>` succeeds over direct WireGuard (`exit 0`, encrypted underlay capture), confirm reverse `zedhub ping <A>` fails (`exit 6`), restart controller and re-verify continuity (`AC-07`), run `zedhub down` and verify clean overlay teardown while socket remains alive (`ADR-109`). | `AC-06`, `AC-07`, `AC-08` |
| **Performance** | No P1 CLI performance target claimed (`PG-05` open). | N/A (`PG-05`) |

**Evidence to retain in `MEMORY/records/`:** Git commit hash, Linux host OS/kernel, Go toolchain version (`go1.27.4 (ADR-053)`), full outputs of `make check`, `make test` (`-race`), `make test-abuse`, `make test-lab`, and sanitized CLI transcripts proving zero leaked secrets or ungranted peers.

## 22 — Delivery, operations, documentation and open decisions

| Area | Specification |
|---|---|
| **Phase work** | Implement `P1-12` only after `P0-10` is accepted and `P1-11` (`SG-06`) is ready. `P1-12` unblocks `P1-13` (integrated overlay & abuse suite) and `P1-14` (Phase 1 exit review). Do not implement P2 `zedhub netcheck` (`FR-21`), P3 DNS (`PG-17`), or P4 routing flags (`PG-16`) / Windows-macOS socket clients (`SG-06`, `PG-15`) in `P1-12`. |
| **Deployment / release** | `cmd/zedhub` builds across the `ADR-033` matrix (`make build-all`), with Linux `P1` runtime verification and P4 Windows/macOS cross-platform E2E (`AC-22`, `PG-15`). |
| **Operation** | Operator documentation and runbooks (`PG-23`, `P4`) must instruct `--preauth-key-file` (`0600`) or `--preauth-key-stdin`, document exit codes `0..7`, and distinguish `zedhub down` from node disablement/removal. |
| **Documentation** | Record completion evidence and local `make` runs (`ADR-025`) in `MEMORY/records/` and update `TASKS/PROGRESS.md` and `TASKS/PHASE-1-CORE-OVERLAY.md` in the same commit when `P1-12` completes. Never edit `docs/PLAN/` or `docs/SECURITY/` as a side effect (`C-33`). |
| **Open decisions** | **`SG-06` (via `P1-11`):** systemd `RuntimeDirectory` cleanup alignment and P4 Windows/macOS local transport. **`PG-33` (`ADR-099`):** `status` and `ping` response schemas and `family` (`ipv4` default, `ipv6`) are settled by `ADR-099`; the hidden pre-auth key prompt remains OPEN in `PG-33`. **`PG-34` (`ADR-098`/`ADR-145`):** Two `10 s` shutdown budgets (`20 s` total, `initial values`). **`PG-38`:** `agent.lock` (`ADR-111`) integration/evidence. **`PG-39` (decided):** ADR-116 restricts P1 ping to node ID/address and defers names to P3 DNS; ADR-117 specifies explicit pending abandonment. Implementation/evidence remain pending. **`PG-37` (`ADR-106`):** evidence for close-only gate command on refused nftables version. **`PG-40` (`ADR-113`):** resolved — `--controller <domain>` binding and optional `controllerURL`, implemented in `P1-15`. **`ADR-104` / `ADR-105` / `ADR-107` / `ADR-108` / `ADR-109` / `ADR-110` / `ADR-111`:** settled `interfaceName`, pending file, `up --network`, initial protected record, persistent daemon/socket across `down`/auto-connect at enrolled start, `60 s` gate-open `up` readiness (`NOT_CONNECTED`), and `agent.lock`. **`SG-13`:** live echo-request state bounds, timeout, and fragment handling affecting `zedhub ping`. **`PG-08` / `SG-02` / `SG-17`:** upstream enrollment and control wire contract surfaced by `zedhub up`. **`SG-01`:** revocation evidence; ADR-057/058/089/108 settle restart and record integrity, with exact encoding owned by P1-08/PG-09. **`PG-05` / `PG-15` / `PG-29`:** numeric targets, packaging, and operational logging rotation. |
