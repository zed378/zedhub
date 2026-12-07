# 01 — Phase 1: Core Overlay

**Status:** Active phase since 2026-12-03 (Phase 0 exit accepted). Specifications for P1-01 to P1-13 and P1-15 are in `MEMORY/specs/`, and `P1-01b-backup-restore.md` is specified needing owner decisions on section 22 contracts. P1-01 to P1-07 are implemented and in REVIEW. P1-08 to P1-13 and P1-15 are WIP: on the latest shared-VM overlay runs, S1 to S4 (`S4(a)` through `S4(e3)`, including `S4(c)` and `S4(e2)`) pass once scripts wait for the installation barrier to finish; S6 still fails its zero-loss assertion after U233: the R40 coordinator records one lost probe (`seq=9, rc=6`) during reconnect; S5 and S8 have not run; S7 stays pending in `result.txt` and is covered in process only per ADR-115; the `test/lab/tunnel/` stream run (ADR-119) has not run; current Linux full-suite/race gates and Linux `ExitObserver` validation remain unrecorded here. P1-14 stays TODO.

This phase plans the first Linux overlay: controller state, pre-auth enrollment, IP allocation, machine-key authentication, netmap streaming, WireGuard configuration, privileged local agent control, and CLI commands. Connectivity is direct when at least one node has a reachable address. Relays, hole punching, full policy compilation, and other later-phase features are not P1 deliverables.

## Entry and exit

P0 must meet its [foundation exit](PHASE-0-FOUNDATION.md) before any card enters implementation. Read the [task conventions](00-TASK-CONVENTIONS.md), [roadmap](../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md), and [security baseline](../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md). Every card inherits the global Definition of Ready and Definition of Done. Sizes are relative estimates.

| Gate | Required evidence |
|---|---|
| Entry | P0 exit accepted; required feature specifications approved before work touching keys, auth, protocol, database, enrollment, or packet authorization. |
| Controller | Persistent networks, nodes, pre-auth keys, IPAM, and audit table; administrative mutations and audit events commit atomically. |
| Control | Outbound gRPC over TLS 1.3 on controller port 443; fresh machine-key challenge authentication; bounded netmap streaming and reconnect behavior. |
| Linux overlay | Two Linux agents in the lab, one behind NAT and one reachable, exchange WireGuard-encrypted traffic using narrow peer routes. |
| Restart | Controller restart does not drop established tunnels using the last authorized netmap, subject to locally enforceable validity constraints. |
| Security | Automated AB-01..AB-05, AB-20, and AB-21 tests pass; packet admission fails closed even though the general ACL compiler is scheduled for P3. |

P2 starts only after P1's exit review is accepted. A reachable controller is required for enrollment and coordination; members need no public IP. The controller and at least one relay must ultimately be reachable by all members, as described in [deployment topologies](../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md); relay implementation belongs to P2.

## Verification state: lab VM versus in process

The table below separates what has been observed on the shared Linux lab VM from what is established only in process or remains unrun (no CI exists per ADR-025).

| Area / scenario | Lab VM state | In-process state | Remaining gap |
|---|---|---|---|
| Rounds 30 to 35 VM gates (`make check`, `make test -race`, `sudo make test-abuse`, `make build-all`, `test/lab/run.sh`) | Passed through round 35 (`1807 pass`, `47 skip`, `0 fail` at round 35; `nft` 31 / matrix 61; `wg` 3; root hash unchanged) | Covered | Rounds 36 and 37 changes have not yet run full Linux `-race` / root-and-user `make` gates on the lab VM |
| S1: Enrollment & retry (`run.sh`) | Passed on lab VM (with `controllerURL` set in `agent.json`) | Unit, fuzz, and `ab_controller_flag_*` tests exist (`U205` pending Linux run) | Omitted-`controllerURL` real-controller lab run (`P1-15`); `--abandon-pending` lab check |
| S2: Netmap delivery & minimal visibility (`run.sh`) | Passed on lab VM | Unit and `TestAB12_*` tests pass | None for S2 itself |
| S3: Direct IPv4/IPv6 WireGuard ping (`run.sh`, `wireguard-go` only per ADR-118) | Passed on lab VM | Unit and `wg` packet tests pass; `U206` socket selector test pending Linux run | `U206` root and ordinary-user Linux socket run |
| S4(a) to S4(d): Denied ping, protocol, fragment, stale reply, spoof (`s4.sh`) | Passed on lab VM | `nft` matrix and `ab_filter_echo_injection_test.go` exist | None for S4(a) to S4(d) |
| S4(e1): Refused nftables version close-only (`s4.sh`, ADR-106) | Passed on lab VM after `U199` wiring | `ab_nft_version_refusal_close_test.go` exists (`U199` Linux execution pending) | None for S4(e1) |
| S4(e2), S4(e3): Barrier failure & `policy_revision` integrity (`s4.sh`) | Passed on lab VM once scripts wait for the installation barrier to finish | `ab_barrier_failure_isolation_test.go`, `ab_policy_revision_integrity_test.go`, `hostlinux/barrier_failure_linux_test.go` exist (Linux `-race` pending) | Run R36/R37 Linux `-race` tests |
| S5: Grant & node revocation (`s5.sh`) | Not yet run on lab VM | Unit and `TestAB11_*` / `TestAB12_*` / `ab_revocation_flow_test.go` tests exist | Execute `s5.sh` on the lab VM |
| S6: Controller restart & `history_epoch` (`s6.sh`, ADR-114) | Failed zero-loss assertion after U233: one lost probe (`seq=9, rc=6`) during reconnect, per the R40 coordinator record | `ab_history_epoch_*`, `ab_epoch_restart_test.go`, `U208` exhaustion/hard-kill WAL tests exist (R36 Linux `-race` pending) | Resolve S6 apply-window contract with the owner, rerun `s6.sh`, and collect Linux `-race` checks |
| S7: Outage beyond lease, key expiry & backward clock (`ADR-115`) | `pending` in `result.txt` by design (shared VM clock must not change) | Covered in process with injected clocks (`TestAB13_*` across `receiver`, `runtime`, `install`, `adapters`, `test/abuse`) | Retain named in-process evidence for `P1-14`; never report as a lab pass |
| S8: Teardown & interruption cleanup (`run.sh`) | Not yet run on lab VM (P0 `interrupt-test.sh` passed at P0) | `down`, `SIGTERM`, and socket teardown unit/`test/abuse` tests exist | Execute `S8` on the lab VM |
| Tunnel stream experiment (`test/lab/tunnel/`, `P1-14`, `ADR-119`) | Not yet run against a real Cloudflare Tunnel | Offline Python unit/randomized checks, `streamprobe` tests, `FuzzStreamObservation` (30 s native), dry-run checks exist | Run real tunnel stream test; `SG-17` and origin mTLS (`ADR-084`) remain open |
| Rounds 36 and 37 code (`U203`, `U208`, `U212` to `U215`, `U219` to `U221`) & `ExitObserver` | Not yet run in full VM `make` gates | Partial Windows/cross-compile/30 s fuzz checks passed (`U214`, `U213`, `U221`, `U203`); `ExitObserver` / `RuntimeExit` tests added by R38 U222; its report records native runtime/bootstrap passes and incomplete Linux validation | Run `ExitObserver` tests on Linux; run Linux `-race`, root/ordinary-user `test-abuse`, `FuzzAgentEventFields`, and full VM gates |

Latest restart evidence is the round 39 post-U233 VM run recorded in `.codex-runs/R40/COORDINATOR.md`: one lost probe (`seq=9, rc=6`), so S6 still fails the P1-13 zero-loss assertion. The earlier nine-probe loss is superseded. Momentary gate closure is a hypothesis, not an established cause. The owner must decide the apply-window loss budget or whether a provably equal re-apply may omit gate closure; fail-closed behavior remains required pending that decision. The [Phase 1 exit checklist](../MEMORY/records/P1-exit-checklist.md) is a review inventory, not acceptance. ADR-084 origin mTLS verification and SG-17 remain open even if a later stream-only tunnel test passes.

## Decisions and prerequisite specifications

| Reference or gap | Required handling |
|---|---|
| Q-04 / Accepted ADR-004, ADR-024 | SQLite WAL is the accepted P1 backend. Version 1.0 uses a single controller with tested backup and restore; PostgreSQL and HA are not built for 1.0. |
| Q-01 | ADR-021 accepts the controller behind Cloudflare Tunnel (HTTPS and gRPC on 443) and the relay with STUN on its own public VPS with its own TLS certificate. The domain remains unchosen; SG-17 and PG-08 remain open for control-path trust and the protocol contract. |
| Q-02 | Capacity and timeout values must come from approved specifications and be labelled targets or initial values until measured. |
| Bootstrap administration before P3 | P1-03 must specify the controller-host admin CLI authorization boundary. Local accounts, TOTP, sessions, and general admin RBAC remain P3. Any exposed management REST surface must already authorize every request. |
| Default deny before P3 | P1-09 must specify the minimum authorized peer/packet admission model and visibility boundary. Register missing semantics as a plan/security gap through the [backlog](BACKLOG.md) workflow; no permissive temporary policy. |
| Controller outage and validity | P1-08/P1-10 must reconcile cached-netmap operation with locally enforceable validity and fail-closed rules using the reliability specification. Missing cache lifetime or revocation semantics are gaps, not permission to invent indefinite authorization. |
| Protocol bounds | Sizes, queues, challenges, backoff, and rate limits require explicit approved values in feature specs. Missing values block the affected implementation. |

### P1-01 — Repository interface, SQLite schema, and atomic audit

| | |
|---|---|
| **Status** | REVIEW: SQLite repository and atomic audit implemented; `make check/test/test-abuse/build-all` and `test-lab` passed on the lab VM (2026-12-03 record). U211 added `ab_admin_serve_race_test.go` (intermittent `ErrSchemaUninitialized` during `serve` not reproduced; Linux execution pending). `MEMORY/specs/P1-01b-backup-restore.md` specified (U216, needs owner decision on section 22 contracts; no implementation or restore drill) |
| **Size** | L (estimate) |
| **Depends on** | P0-10 |
| **References** | [Data model](../docs/DATABASE/00-DATA-MODEL.md), [Controller](../docs/ARCHITECTURE/02-CONTROLLER.md), [Specification](../MEMORY/specs/P1-01-repository-and-audit.md), [Backup/restore specification](../MEMORY/specs/P1-01b-backup-restore.md), [ADRs](../MEMORY/DECISIONS.md) ADR-004, ADR-024, ADR-029, ADR-036, ADR-037, ADR-051, ADR-053, ADR-061, ADR-062, ADR-122, ADR-123, [Backlog](BACKLOG.md) Q-04, Q-11, PG-21, PG-22 |
| **Waits on** | PG-12, SG-05 (P1-01b spec waits on PG-22) |
| **Specification required** | Yes — schema, migrations, and state changes |
| **Surface** | db, controller |

**Goal** — persist core controller state behind one repository interface, with audit events in the same transaction as administrative mutations.

**Steps** — specify schema constraints and transaction boundaries; implement the accepted SQLite WAL backend and migrations; build repository conformance tests reusable by a future PostgreSQL backend.

**Definition of Done** — the accepted SQLite WAL configuration (ADR-004) is tested. Networks, nodes, public keys, pre-auth-key verifiers, address assignments, and audit records survive restart. Uniqueness and foreign-key constraints reject invalid state. Mutation failure rolls back its audit event, and audit-write failure rolls back its mutation. No node private key or raw enrollment credential is stored. PostgreSQL and HA are not built for 1.0; the controller uses tested backup and restore (ADR-024).

**Abuse cases tested** — AB-01 for transactional consumption primitives; AB-21 for repository errors and diagnostics.

### P1-02 — Node key generation, local storage, and safe diagnostics

| | |
|---|---|
| **Status** | REVIEW — implemented; full gates, AB-20/AB-21 as root and as `nobody`, fuzzing and `test-lab` passed on the lab VM (2026-12-03 record) |
| **Size** | M (estimate) |
| **Depends on** | P0-10 |
| **References** | [Key management](../docs/SECURITY/03-KEY-MANAGEMENT.md), [Agent](../docs/ARCHITECTURE/03-AGENT.md), [Errors and logging](../docs/ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md), [Specification](../MEMORY/specs/P1-02-node-keys.md), [ADRs](../MEMORY/DECISIONS.md) ADR-006, ADR-038, ADR-053 |
| **Waits on** | SG-10 |
| **Specification required** | Yes — private keys and local privilege boundary |
| **Surface** | agent |

**Goal** — create machine and WireGuard node keys on the device and keep their private portions there.

**Steps** — implement Ed25519 machine-key and Curve25519 WireGuard-key generation; specify local storage and permissions; export public identity only; exercise failure paths with captured diagnostics.

**Definition of Done** — restart reuses protected identity. Unprivileged access to key storage is denied. Enrollment and controller requests contain only public keys and required proof, never private keys. Private keys, pre-auth keys, tokens, passwords, session cookies, and TOTP secrets do not appear in logs, errors, metrics, or fixtures. Disco protocol behavior remains P2; expiry/re-auth workflows remain P3, with validity fields preserved in the P1 contract.

**Abuse cases tested** — AB-21 for success, startup failure, malformed input, and reconnect diagnostics; AB-20 for key-storage access checks supporting local privilege isolation.

### P1-03 — Controller bootstrap administration and network lifecycle

| | |
|---|---|
| **Status** | REVIEW: implemented; lab VM gates passed (2026-12-03 round 17 record); U220 added `admin_surface_test.go` and `ab_admin_surface_test.go` (Linux execution pending); the daemon poller test waits for P1-08 |
| **Size** | L (estimate) |
| **Depends on** | P1-01 |
| **References** | [Controller](../docs/ARCHITECTURE/02-CONTROLLER.md), [Management API](../docs/API/01-MANAGEMENT-API.md), [API standards](../docs/API/00-API-STANDARDS.md), [Admin RBAC](../docs/AUTHORIZATION/01-ADMIN-RBAC.md), [Specification](../MEMORY/specs/P1-03-bootstrap-admin.md), [ADRs](../MEMORY/DECISIONS.md) ADR-026, ADR-035, ADR-053 |
| **Waits on** | PG-01 |
| **Specification required** | Yes — administration, authorization, and audited data mutations |
| **Surface** | controller, cli, db |

**Goal** — let an authorized operator bootstrap and administer P1 networks through `zedhub-controller admin ...` without exposing an unauthenticated API.

**Steps** — specify the controller-host bootstrap authorization boundary and its relation to API parity; implement network and node administration needed by P1; keep future account/session mechanisms out of this phase.

**Definition of Done** — authorized bootstrap creates networks and core membership state; unauthorized invocations fail. Any management REST routes exposed in P1 follow `/api/v1`, authorize each request, and reject cross-network access. Console parity remains a P4 requirement, with no console-only design. State-changing admin actions have atomic audit events. Missing bootstrap/API authorization decisions are recorded as blocking backlog gaps, not replaced with temporary open access.

**Abuse cases tested** — AB-01 for membership mutation boundaries; AB-21 for admin errors. Add early AB-15 regression coverage to any exposed network-scoped management route; complete AB-15 coverage remains P3.

### P1-04 — Stable IP allocation per network

| | |
|---|---|
| **Status** | REVIEW — implemented; lab VM gates passed (2026-12-03 round 17 record) |
| **Size** | M (estimate) |
| **Depends on** | P1-01, P1-03 |
| **References** | [Addressing and routing](../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md), [Data model](../docs/DATABASE/00-DATA-MODEL.md), [Specification](../MEMORY/specs/P1-04-ip-allocation.md), [ADRs](../MEMORY/DECISIONS.md) ADR-009, ADR-010, ADR-031, ADR-053, ADR-061 |
| **Waits on** | PG-16 |
| **Specification required** | Yes — address ownership and data constraints |
| **Surface** | controller, db |

**Goal** — allocate stable, unique IPv4 and IPv6 node addresses within one network per node.

**Steps** — implement configurable per-network IPv4 allocation, defaulting to prefixes carved from `100.64.0.0/10`, and IPv6 ULA /48 network allocation; bind addresses transactionally to membership.

**Definition of Done** — concurrent joins cannot allocate duplicate addresses. Restart preserves assignments. Exhaustion fails without a partial enrollment. Invalid prefixes and conflicting assignments are rejected according to the specification. The known overlap risk with ISP and other VPN use is reported without silently changing host routing. Node ownership of every address is available to netmap and AllowedIPs generation; multi-network membership remains Q-06.

**Abuse cases tested** — AB-03 for address-to-peer ownership and attempted duplicate/spoofed assignment; AB-21 for allocation errors.

### P1-05 — Pre-auth keys and enrollment

| | |
|---|---|
| **Status** | REVIEW: implemented; lab VM gates passed (2026-12-03 round 18 record); default node naming resolved (ADR-095, ADR-096); `ADR-117` pending abandonment wired through CLI, socket, `daemon`, `bootstrap`, `enrollflow`, and `identity` (`U201`) and tested in `test/abuse` (`ab_abandon_daemon_test.go`), pending lab verification; `U220` credential audit-rollback tests pending Linux run |
| **Size** | L (estimate) |
| **Depends on** | P1-02, P1-03, P1-04 |
| **References** | [Enrollment lifecycle](../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [Key management](../docs/SECURITY/03-KEY-MANAGEMENT.md), [Data model](../docs/DATABASE/00-DATA-MODEL.md), [Management API](../docs/API/01-MANAGEMENT-API.md), [Specification](../MEMORY/specs/P1-05-enrollment.md), [ADRs](../MEMORY/DECISIONS.md) ADR-032, ADR-034, ADR-048, ADR-049, ADR-053, ADR-054, ADR-061, ADR-062 |
| **Waits on** | PG-08, SG-17 |
| **Specification required** | Yes — enrollment credentials and membership lifecycle |
| **Surface** | controller, agent, db |

**Goal** — enroll a node using an authorized, unexpired pre-auth key with explicit single-use or reusable semantics.

**Steps** — implement issuance, expiry, revocation, and verifier storage; bind enrollment to public machine/node identity and network; consume single-use keys transactionally; specify retry behavior before implementation.

**Definition of Done** — valid joins yield stable assignments. Concurrent reuse cannot create additional memberships with a single-use key. Expired, revoked, wrong-network, and invalid keys fail closed. Reusable keys grant only their configured network and tags; tags must not acquire unimplemented authorization powers. Raw keys are shown only as specified and never logged or persisted in plaintext. Networks requiring manual approval do not activate nodes before the P3 approval workflow exists; unsupported approval configuration fails closed. Interactive login remains P3.

**Abuse cases tested** — AB-01 for leaked, reused, expired, revoked, and concurrent key use; AB-21 for all enrollment diagnostics.

### P1-06 — Bounded control protocol and TLS transport

| | |
|---|---|
| **Status** | REVIEW: transport implemented; lab VM gates and 60 s fuzz runs passed (2026-12-03 round 17 record); U203 wired `serve.Run` and `EventLogger` into live `admin.runServe`; U215 added `64 KiB` cert/CA/key bounds (ADR-121) and removed legacy forwarded-header attribution (`source.go`); U203/U215 Linux `-race` runs and the tunnel test (P1-14, ADR-085, ADR-119) have not run |
| **Size** | L (estimate) |
| **Depends on** | P0-10, P1-02 |
| **References** | [Control protocol](../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [Netmap](../docs/PROTOCOL/01-NETMAP.md), [Go standards](../docs/ENGINEERING/00-GO-STANDARDS.md), [Security baseline](../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), [Specification](../MEMORY/specs/P1-06-control-transport.md), [ADRs](../MEMORY/DECISIONS.md) ADR-034, ADR-039, ADR-046, ADR-048, ADR-049, ADR-050, ADR-053, ADR-054, ADR-060, ADR-121 |
| **Waits on** | PG-07, PG-08, PG-11, PG-19, PG-36 (`cloudflared` identity check at P1-14), SG-03, SG-17 |
| **Specification required** | Yes — network protocol and TLS trust |
| **Surface** | protocol, controller, agent |

**Goal** — establish outbound agent gRPC connections over validated TLS 1.3 to controller port 443.

**Steps** — implement approved protobuf contracts and version negotiation; enforce TLS verification and explicit message/read bounds; add bounded cancellation, deadlines, and parser fuzz targets.

**Definition of Done** — wrong-host, untrusted, expired-certificate, and older-TLS attempts fail without plaintext fallback. Malformed, oversized, unsupported-version, and truncated inputs are rejected before unbounded allocation or work. Every introduced parser has a fuzz target and a size limit. `buf breaking`, protobuf lint, and generation checks pass. The reference deployment is the controller behind Cloudflare Tunnel and the relay on its own public VPS (ADR-021). Remaining PG-07/PG-08/SG-17 requirements—including gRPC-through-tunnel verification, hello/service and support-window details, logical connection identity, certificate issuance/rotation, and header verification—must be resolved before exposing the affected control and enrollment paths; lab certificate provisioning does not settle them. Fuzzing starts with the parser; P5 broadens campaigns rather than postponing this obligation.

**Abuse cases tested** — AB-04 for malformed and oversized control messages; AB-21 for transport errors. Secure-path failure regressions support AB-10 before its P2 gate.

### P1-07 — Machine-key challenge authentication

| | |
|---|---|
| **Status** | REVIEW — implemented; lab VM gates and 60 s transcript fuzz passed (2026-12-03 round 18 record) |
| **Size** | M (estimate) |
| **Depends on** | P1-05, P1-06 |
| **References** | [Control protocol](../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [Key management](../docs/SECURITY/03-KEY-MANAGEMENT.md), [Controller](../docs/ARCHITECTURE/02-CONTROLLER.md), [Specification](../MEMORY/specs/P1-07-machine-key-challenge.md), [ADRs](../MEMORY/DECISIONS.md) ADR-034, ADR-040, ADR-046, ADR-048, ADR-049, ADR-053, ADR-054, ADR-060 |
| **Waits on** | PG-08, SG-02, SG-03, SG-17 |
| **Specification required** | Yes — node authentication and replay prevention |
| **Surface** | protocol, controller, agent |

**Goal** — authenticate enrolled nodes by signing a fresh server nonce with the Ed25519 machine key.

**Steps** — implement the specified challenge context, lifetime, and consumption rules; bind authentication to stored membership; bound unauthenticated work and outstanding challenges.

**Definition of Done** — valid proof authenticates the intended machine/network only. Replayed, expired, substituted, malformed, and already-consumed challenges fail, including across reconnects and controller restarts under the approved protocol. Possession of a WireGuard node key alone cannot satisfy machine-key authentication. Disabled, removed, or otherwise unauthorized membership is denied according to lifecycle state. No unauthenticated netmap stream is created.

**Abuse cases tested** — AB-02 for replay and context substitution; AB-05 for bounded outstanding challenges; AB-21 for proof and credential diagnostics.

### P1-08 — Netmap snapshots, deltas, and reconnect control

| | |
|---|---|
| **Status** | WIP: netmap delivery, outbox poll recovery (ADR-103), durable `history_epoch` counter (ADR-114, `(base << 32) + n`), `MaxUint32` base exhaustion and WAL hard-kill durability tests (U208), policy-revision integrity test (U204), and apply cancellation causes (U213) are in place; overlay lab S1 to S4 pass; S6 still fails its zero-loss assertion after U233: the R40 coordinator records one lost probe (`seq=9, rc=6`) during reconnect; R36/R37 Linux `-race` runs remain pending |
| **Size** | L (estimate) |
| **Depends on** | P1-04, P1-07 |
| **References** | [Netmap](../docs/PROTOCOL/01-NETMAP.md), [Controller](../docs/ARCHITECTURE/02-CONTROLLER.md), [Reliability](../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md), [Specification](../MEMORY/specs/P1-08-netmap-delivery.md), [ADRs](../MEMORY/DECISIONS.md) ADR-029, ADR-030, ADR-045, ADR-046, ADR-051, ADR-053, ADR-055, ADR-057, ADR-058 |
| **Waits on** | PG-09, SG-01, SG-03, SG-16 |
| **Specification required** | Yes — authenticated state distribution and cache validity |
| **Surface** | controller, agent, protocol |

**Goal** — stream authorized peer state to each authenticated node with consistent sequencing and bounded resource use.

**Steps** — implement initial snapshots, sequence validation, specified deltas, and resynchronization; add bounded subscriber queues, cancellation, and reconnect backoff; require P1-09 authorization before distributing peer state.

**Definition of Done** — stream establishment does not disclose peers before authorization. Sequence gaps, duplicates, stale updates, slow consumers, disconnects, and controller restart have deterministic tested handling. Agent updates apply atomically. Connection/subscription limits and reconnect backoff prevent unbounded fan-out or queues. Last-map use respects specified validity limits. The implementation must not invent absent cache or timing semantics; missing semantics block the relevant feature spec.

**Abuse cases tested** — AB-04 for hostile netmap inputs; AB-05 for reconnect storms and subscription floods; AB-21 for stream diagnostics. Early AB-12 visibility regressions support the P3 comprehensive gate.

### P1-09 — Authorized peer admission and narrow WireGuard configuration

| | |
|---|---|
| **Status** | WIP: userspace `wireguard-go` only (ADR-118), deny barrier, narrow `AllowedIPs`, `CloseGateOnVersionRefusal` wiring (`ADR-106`, U199), `256 KiB` / `16,384`-header netlink dump ceiling (`ADR-120`, U212), and apply cancellation causes (U213) are in place; overlay lab S1 to S4 (`S4(a)` through `S4(e3)`) pass once scripts wait for the installation barrier to finish; S5 lab run and R36/R37 Linux `-race` runs remain pending |
| **Size** | L (estimate) |
| **Depends on** | P1-04, P1-05, P1-07 |
| **References** | [WireGuard data plane](../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [ACL policy](../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md), [Agent](../docs/ARCHITECTURE/03-AGENT.md), [Security baseline](../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), [Specification](../MEMORY/specs/P1-09-peer-admission.md), [ADRs](../MEMORY/DECISIONS.md) ADR-029, ADR-042, ADR-043, ADR-053, ADR-055, ADR-056, ADR-057, ADR-061, ADR-062, ADR-106, ADR-118, ADR-120 |
| **Waits on** | PG-09, PG-14, SG-13, SG-14, SG-16 |
| **Specification required** | Yes — packet authorization and privileged tunnel configuration |
| **Surface** | controller, agent |

**Goal** — permit only explicitly authorized peers and inbound packets, with exact per-peer address ownership.

**Steps** — specify the P1 admission/filter subset and visibility rules before implementation; initialize the Linux interface using wireguard-go by default and kernel WireGuard when available; apply routes, peer keys, and packet filtering consistently.

**Definition of Done** — unauthenticated or unauthorized peers receive no tunnel path or peer disclosure. Receiving-agent packet admission is enforced for every packet. AllowedIPs equal each peer's assigned addresses; subnet and default routes are unavailable until P4 admin-approved routing. Spoofed source IPs and cross-network traffic are rejected. Removing authorization removes the effective path without a permissive update window. If the baseline documents cannot define a safe P1 subset before the P3 compiler, register a blocking plan/security gap; do not create allow-all defaults or advance the entire P3 feature set.

**Abuse cases tested** — AB-03 for tunnel-source spoofing and overly wide AllowedIPs. Early AB-11 and AB-12 tests cover the implemented authorization subset; P3 still owes full compiler and visibility coverage.

### P1-10 — Linux agent lifecycle and direct connectivity

| | |
|---|---|
| **Status** | WIP: `zedhubd` process bootstrap (`cmd/zedhubd`, `internal/agent/bootstrap`, `agent.lock` per ADR-111, `hostlinux`, `daemon`, `EventLogger` with `detail=` categories), `CloseGateOnVersionRefusal` wiring (`ADR-106`, U199), `up --abandon-pending` wiring (`ADR-117`, U201), `256 KiB` / `16,384`-header netlink dump ceiling (`ADR-120`, U212), and sanitized apply cancellation causes (U213) are in place; `runtime.Config.ExitObserver` and `EventLogger.RuntimeExit` have R38 U222 tests; Linux/race validation remains incomplete; overlay lab S1 to S4 pass with barrier-aware waits; S5, S6 (zero-loss assertion failing), S8, `--abandon-pending` lab runs, and R36/R37 Linux `-race` runs remain pending; S7 is in process only (ADR-115) |
| **Size** | L (estimate) |
| **Depends on** | P1-02, P1-06, P1-08, P1-09 |
| **References** | [Agent](../docs/ARCHITECTURE/03-AGENT.md), [WireGuard data plane](../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [Reliability](../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md), [Enrollment lifecycle](../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [Specification](../MEMORY/specs/P1-10-linux-agent.md), [ADRs](../MEMORY/DECISIONS.md) ADR-038, ADR-042, ADR-043, ADR-045, ADR-053, ADR-055, ADR-056, ADR-057, ADR-058, ADR-106, ADR-111, ADR-112, ADR-115, ADR-117, ADR-120 |
| **Waits on** | PG-09, PG-14, SG-01, SG-16 |
| **Specification required** | Yes — agent state, keys, and network changes |
| **Surface** | agent, lab |

**Goal** — keep an authorized Linux overlay operating when one peer is reachable and the other initiates outbound traffic behind NAT.

**Steps** — implement daemon startup, enrollment/control connection, last-netmap handling, interface setup, and shutdown; exercise the reachable-peer topology in the lab.

**Definition of Done** — bidirectional IPv4 and IPv6 traffic is encrypted by WireGuard. Nodes do not require inbound port forwarding to join. Controller restart leaves established authorized tunnels working from the last valid netmap and reconnects control with backoff. Locally known invalid membership or expired validity is not revived by cache use. Failed secure setup does not install plaintext or unauthenticated paths. Shutdown and failed startup clean up owned interface/routes without disturbing unrelated host networking. Relay fallback and arbitrary NAT traversal remain P2.

**Abuse cases tested** — AB-03, AB-04, AB-05, and AB-21 through the integrated agent; early AB-10 secure-failure regression coverage.

### P1-11 — Restricted Linux local control socket

| | |
|---|---|
| **Status** | WIP: local socket, `SO_PEERCRED`, `UpRequest.AbandonPending` (`U201`), `FuzzLocalSocketDecode`, `FuzzLocalUpEnvelope` (`U214`), `ADR-099` `status`/`ping` schemas, `ResolvePeer` ID/address selectors (`ADR-116`), and socket selector/contract tests (`U206`, `U219`) are in place; overlay lab S1 to S4 pass; `U206`/`U219` Linux root/ordinary-user socket runs, Linux `FuzzAgentEventFields`, and S5, S6, S8 lab runs remain pending |
| **Size** | M (estimate) |
| **Depends on** | P1-10 |
| **References** | [Agent](../docs/ARCHITECTURE/03-AGENT.md), [Components and boundaries](../docs/ARCHITECTURE/01-COMPONENTS-AND-BOUNDARIES.md), [Security baseline](../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), [Specification](../MEMORY/specs/P1-11-local-socket.md), [ADRs](../MEMORY/DECISIONS.md) ADR-044, ADR-053, ADR-059 |
| **Waits on** | SG-06 |
| **Specification required** | Yes — privileged local API and parser |
| **Surface** | agent, cli |

**Goal** — expose daemon control only to root and an explicitly configured operator group on Linux.

**Steps** — implement the specified local socket contract; verify caller access and socket-directory ownership; bound requests and add parser fuzz targets; test hostile local clients.

**Definition of Done** — unprivileged callers outside the configured group cannot read status or invoke operations. Explicit operator-group members receive only the specified powers. Path substitution, unsafe socket-directory permissions, malformed/oversized requests, and concurrent clients do not create root command execution or disclose keys. Socket creation and restart preserve the permission boundary. No network-accessible equivalent bypasses it. Windows Administrators enforcement is a P4 obligation.

**Abuse cases tested** — AB-20 for unauthorized callers and local privilege escalation attempts; AB-21 for local error output.

### P1-12 — CLI up, down, status, and ping

| | |
|---|---|
| **Status** | WIP: CLI `up` (`--network`, `--controller`, `--abandon-pending`), `down`, `status`, `ping` (ID or overlay address per ADR-116), and `output.go` inactive-node exit `5` fix (U219) are in place; overlay lab S1 to S4 pass; `--abandon-pending` lab check, `U206`/`U219` Linux socket runs, hidden TTY prompt (`PG-33`), and S5, S6, S8 lab runs remain pending |
| **Size** | M (estimate) |
| **Depends on** | P1-11 |
| **References** | [Agent](../docs/ARCHITECTURE/03-AGENT.md), [Local development](../docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md), [Errors and logging](../docs/ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md), [Specification](../MEMORY/specs/P1-12-cli.md), [ADRs](../MEMORY/DECISIONS.md) ADR-043, ADR-053, ADR-059 |
| **Waits on** | SG-06, SG-13 |
| **Specification required** | Yes — CLI enrollment and privileged local control contract |
| **Surface** | cli, agent |

**Goal** — let an authorized Linux operator control and inspect the daemon using `zedhub`.

**Steps** — implement `zedhub up`, `zedhub down`, `zedhub status`, and `zedhub ping <peer>` over the local socket; define error behavior and safe enrollment input in the feature specification.

**Definition of Done** — commands report actual daemon state and actionable safe errors when the daemon is absent, permission is denied, enrollment fails, or a peer is unavailable. Ping reports the tested direct path without claiming P2 discovery or relay support. Repeated up/down is tested for consistent state and cleanup. No private key or enrollment credential appears in output or diagnostic artifacts. `zedhub netcheck` remains P2.

**Abuse cases tested** — AB-20 for unauthorized command invocation; AB-21 for CLI output and failures; AB-01 for surfaced enrollment failures.

### P1-13 — Core overlay integration and abuse suite

| | |
|---|---|
| **Status** | WIP: `test/abuse` P1 suites (including R36/R37 additions) and `test/lab/overlay/` scripts exist; controller serve and S1 to S4 (`S4(a)` through `S4(e3)`, including `S4(c)` and `S4(e2)`) pass on the shared lab VM once scripts wait for the installation barrier to finish; S6 still fails its zero-loss assertion after U233: the R40 coordinator records one lost probe (`seq=9, rc=6`) during reconnect; S5 and S8 have not run; S7 stays pending in `result.txt` and is covered in process only (`ADR-115`, `TestAB13_*`); `test/lab/tunnel/` (`ADR-119`) has not run; R36/R37 Linux `-race` and root/ordinary-user `make test-abuse` runs remain pending |
| **Size** | L (estimate) |
| **Depends on** | P1-01 through P1-12 |
| **References** | [Test strategy](../docs/TESTING/00-TEST-STRATEGY.md), [NAT lab](../docs/TESTING/01-NAT-LAB.md), [Abuse catalog](../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [Acceptance criteria](../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), [Specification](../MEMORY/specs/P1-13-integration-and-abuse-suite.md), [ADRs](../MEMORY/DECISIONS.md) ADR-025, ADR-027, ADR-047, ADR-053, ADR-060 |
| **Waits on** | PG-07, PG-08, PG-09, PG-11, PG-12, PG-14, PG-16, PG-19, SG-01, SG-02, SG-03, SG-06, SG-10, SG-13, SG-14, SG-16, SG-17 |
| **Specification required** | No — acceptance of existing feature specifications |
| **Surface** | controller, agent, cli, protocol, db, lab |

**Goal** — prove P1's integrated behavior and its assigned abuse cases on the reviewed implementation.

**Steps** — run unit, repository, protocol, local privilege, and lab tests; inject controller restart and stream flooding; inspect safe packet and output evidence.

**Definition of Done** — recorded local `make check`, `make test`, and required Linux `make test-lab` runs pass with explicit AB-01..AB-05, AB-20, and AB-21 mappings; the MEMORY record names the host, toolchain, and commit (ADR-025; no CI for now). Tests prove failed/replayed enrollment and challenges do not create authorized state, source spoofing is blocked, parser inputs and subscription work are bounded, unauthorized local clients fail, and diagnostic paths disclose no credentials. Each parser's size bound and fuzz target are exercised. Two Linux nodes, one NATed and one reachable, exchange WireGuard traffic before and after controller restart. Fault-injection results are evidence, not unmeasured performance claims.

**Abuse cases tested** — AB-01, AB-02, AB-03, AB-04, AB-05, AB-20, AB-21; preserve earlier AB-10/AB-11/AB-12/AB-15 regressions without claiming the later phase gates are complete.

### P1-15 — `zedhub up --controller <domain>`

| | |
|---|---|
| **Status** | WIP: `--controller <domain|https-url>` normalization, optional `controllerURL` in `agent.json`, additive `controller_url` in `enrollment-pending.json` and `identity.json`, `ResolveControllerURL`, active-session controller-only override validation in `managed.go` (U221), and `AB-01`/`AB-21` unit, fuzz, and `test/abuse` tests (`ab_controller_flag_restart_test.go`, `u221_binding_test.go`) are implemented; overlay lab S1 passes `--controller` alongside configured `controllerURL` in `agent.json`, so omitted-`controllerURL` real-controller lab verification and U205/U221 Linux `-race` runs remain pending |
| **Size** | S (estimate) |
| **Depends on** | P1-05, P1-12 |
| **References** | [Agent](../docs/ARCHITECTURE/03-AGENT.md), [Enrollment](../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [Specification](../MEMORY/specs/P1-15-controller-flag.md), [CLI specification](../MEMORY/specs/P1-12-cli.md), [ADRs](../MEMORY/DECISIONS.md) ADR-021, ADR-107, ADR-113 |
| **Waits on** | — (PG-40 resolved, ADR-113) |
| **Specification required** | Yes — touches enrollment (amend P1-05 and P1-12) |
| **Surface** | cli, agent |

**Goal** — let an operator join a peer with `zedhub up --controller <domain>` (ADR-113).

**Steps** — accept a bare domain or `https` URL and normalize it; carry it in the local socket `up` payload (already has the controller field); use it as the controller address at first enrollment and bind it in the pending and identity records; refuse a different address after enrollment; keep `controllerID` and `caFile` in the configuration; store the address in `enrollment-pending.json` and `identity.json`; refuse a flag that differs from a configured `controllerURL`; update the specifications and documents.

**Definition of Done** — domain and URL forms parse identically; invalid forms are refused without echoing input; the pre-auth key is never sent to an address other than the bound one; the global DoD is met. Not done before the overlay lab shows it against the real controller.

**Abuse cases tested** — AB-01 and AB-21 (wrong controller, key redirect, output redaction); AB-20 for the socket path.

### P1-14 — Core overlay exit review

| | |
|---|---|
| **Status** | TODO |
| **Size** | S (estimate) |
| **Depends on** | P1-13, P1-15 |
| **References** | [Roadmap](../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md), [Acceptance criteria](../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), [Task conventions](00-TASK-CONVENTIONS.md), [Memory workflow](../MEMORY/README.md), [P1-13 evidence specification](../MEMORY/specs/P1-13-integration-and-abuse-suite.md), [ADRs](../MEMORY/DECISIONS.md) ADR-025, ADR-027, ADR-047, ADR-053, ADR-060 |
| **Waits on** | PG-07, PG-08, PG-09, PG-11, PG-12, PG-14, PG-16, PG-19, SG-01, SG-02, SG-03, SG-06, SG-10, SG-13, SG-14, SG-16, SG-17 |
| **Specification required** | No — evidence review |
| **Surface** | docs, lab |

**Goal** — accept the core-overlay exit using reproducible evidence before P2 begins.

**Steps** — review all P1 DoDs and security mappings; confirm owner decisions and specification gaps were resolved before affected implementations; record the phase outcome through the memory workflow.

**Definition of Done** — all P1 cards and global DoD are satisfied. Reviewed evidence names the commit, lab topology, test commands, TLS and packet captures without sensitive content, and controller-restart results. No broad peer route or temporary allow-all policy remains. The record distinguishes direct reachable-peer support from future hole punching, relay, accounts, ACL compiler, and DNS. Unresolved exit blockers prevent P2 entry.

**Abuse cases tested** — acceptance review of AB-01..AB-05, AB-20, and AB-21 with links to automated evidence.
