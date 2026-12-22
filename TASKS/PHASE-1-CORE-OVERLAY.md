# 01 — Phase 1: Core Overlay

**Status:** Closed. The owner accepted the Phase 1 exit on 2026-12-22 (ADR-163), and all cards are DONE; remaining work is in PG-49. The rest of this paragraph and the card status texts describe the state before the acceptance. Specifications for P1-01 to P1-13, P1-15 and P1-16 are in `MEMORY/specs/`. `P1-01b-backup-restore.md` is now the P5-03 specification (ADR-159) and no Phase 1 work. Owner decisions run to ADR-163 (ADR-152 to ADR-163 accepted 2026-12-22). P1-01 to P1-07 remain REVIEW and P1-16 is in REVIEW; P1-08 to P1-13 and P1-15 remain WIP. The 2026-12-08 shared-VM overlay runs on `ea60464` and `615a4b8` passed controller serve, S1 to S6, S8 and abandonment lifecycle; the latter also passed `p115_omitted_controller_url`. S6 is within ADR-140 in both. `abandon_pending_status` passed on `a4ec6e4` (2026-12-22); S7 remains in process only (ADR-115). The exit tunnel run (ADR-119, ADR-156) passed in both modes on `be62601` (2026-12-22, [record](../MEMORY/records/2026-12-22-P1-14-round68-tunnel-run-and-stalled-streams.md)). P1-14 remains TODO; this evidence does not establish Phase 1 exit, which the owner accepts.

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

The [round 64 record](../MEMORY/records/2026-12-14-P1-13-round64-lab-script-hygiene.md) reports that `make check`, `go test -race ./...` and root tests of `test/abuse` and the agent passed on the lab VM with Go 1.27.5 (ADR-149). Overlay run `202612141845291549411` on 2026-12-14 passed S1 to S6, S8, the abandonment lifecycle and P1-15. S7 remains pending in the lab; the live `abandoning` status passed on `a4ec6e4` (2026-12-22). The [round 66 record](../MEMORY/records/2026-12-15-P1-13-round66-tests-and-spec-status.md) adds in-process crash-ordering, reopen and audit-failure tests and updates the specification status text; it does not change any card status.

The table records earlier observations from the shared Linux lab VM. On 2026-12-08, root ran `sudo bash test/lab/overlay/run.sh` on `615a4b8` (run `202612081632501643145`). Every scenario below that names `ea60464` (run `202612081549301423015`) passed again, plus `p115_omitted_controller_url`. Host root IPv4/IPv6 routes, links and nftables ruleset were unchanged after the run. No CI exists (ADR-025).

| Area / scenario | Lab VM state | Supporting evidence | Remaining gap |
|---|---|---|---|
| Linux local gates | `make check` passed on `4ed4b45`; `make build-all` and root `make test-abuse` passed on `ea60464` | Linux `go test -race ./...` passed on `c40ad94` (53 packages ok); on `4ed4b45` and `615a4b8`: passed (53 packages ok, exit 0) | Mapped AB-nn tests only, unimplemented cases remain incomplete |
| Unprivileged abuse gate | `make test-abuse` as `infra` fails by design: root-only AB-20 socket tests skip and the gate rejects skips | No ordinary-user pass claimed | Use root for the mapped abuse gate |
| Controller serve | `controller_serve` passed on `ea60464` | Latest Linux gates above | None for controller serve itself |
| S1: Enrollment & retry (`run.sh`) | `s1_admin_setup`, `s1_cli_absent_daemon`, `s1_daemon_process_contract`, `s1_enroll` passed on `ea60464` | Unit, fuzz, and `ab_controller_flag_*` tests exist; Linux race evidence above | `p115_omitted_controller_url` passed on `615a4b8` (run `202612081632501643145`); transient abandonment status below |
| S2: Netmap delivery & minimal visibility (`run.sh`) | `s2` passed on `ea60464` | Unit and `TestAB12_*` tests exist; Linux gates above | None for S2 itself |
| S3: Direct IPv4/IPv6 WireGuard ping (`run.sh`, `wireguard-go` only per ADR-118) | `s3` passed on `ea60464` | Unit and `wg` packet tests exist; Linux race and root/unprivileged abuse evidence above | None for S3 itself |
| S4(a) to S4(d): Denied ping, protocol, fragment, stale reply, spoof (`s4.sh`) | Passed on lab VM; `s4` passed on `ea60464` | `nft` matrix and `ab_filter_echo_injection_test.go` exist | None for S4(a) to S4(d) |
| S4(e1): Refused nftables version close-only (`s4.sh`, ADR-106) | Passed on lab VM after `U199` wiring; S4 passed on `ea60464` | `ab_nft_version_refusal_close_test.go` exists; Linux gates above | None for S4(e1) |
| S4(e2), S4(e3): Barrier failure & `policy_revision` integrity (`s4.sh`) | Passed on lab VM with barrier-aware waits; S4 passed on `ea60464` | `ab_barrier_failure_isolation_test.go`, `ab_policy_revision_integrity_test.go`, `hostlinux/barrier_failure_linux_test.go` exist; Linux race evidence above | Linux race passed on `4ed4b45` (53 packages ok) |
| S5: Grant & node revocation (`s5.sh`) | `grant_revoke`, `node_revocation`, `revocation` passed on `ea60464` | Unit and `TestAB11_*` / `TestAB12_*` / `ab_revocation_flow_test.go` tests exist | None for S5 itself |
| S6: Controller restart & `history_epoch` (`s6.sh`, ADR-114, ADR-140) | `s6_controller_restart` passed on `ea60464`: `reconnecting_lost=1`, `max_consecutive_lost=1` | `ab_history_epoch_*`, `ab_epoch_restart_test.go`, `U208` exhaustion/hard-kill WAL tests exist; Linux race evidence above | None for S6 itself; ADR-140 permits at most one lost reconnecting probe, never two consecutive |
| S7: Outage beyond lease, key expiry & backward clock (`ADR-115`) | `pending` in `result.txt` by design (shared VM clock must not change) | Covered in process with injected clocks (`TestAB13_*` across `receiver`, `runtime`, `install`, `adapters`, `test/abuse`) | Retain named in-process evidence for `P1-14`; never report as a lab pass |
| S8: Teardown & interruption cleanup (`run.sh`) | `s8_teardown` passed on `ea60464` | `down`, `SIGTERM`, and socket teardown unit/`test/abuse` tests exist | None for S8 itself |
| Pending enrollment abandonment (ADR-117, ADR-143) | `abandon_pending_lifecycle` passed on `ea60464`; `abandon_pending_status` passed on `a4ec6e4` | Distinct `abandoning` state implemented (ADR-143) | None for this row |
| Tunnel stream experiment (`test/lab/tunnel/`, `P1-14`, `ADR-119`) | Run through the real tunnel on 2026-12-07 ([addenda](../MEMORY/records/2026-12-07-P1-rounds36-40-hardening-and-audits.md)): five-minute idle window passed twice after ADR-139, update delivery verified twice; transport evidence only. Exit run passed on `be62601` on 2026-12-22 ([record](../MEMORY/records/2026-12-22-P1-14-round68-tunnel-run-and-stalled-streams.md)) | Offline Python unit/randomized checks, `streamprobe` tests, `FuzzStreamObservation` (30 s native), dry-run checks exist | None for the stream run (ADR-156); origin mTLS (`ADR-084`) and `SG-17` deferred to P5 (ADR-147) |
| Rounds 36 and 37 code & `ExitObserver` | Linux full-suite race passed on `c40ad94` (53 packages ok); later race result above; root abuse passed on `ea60464` | `ExitObserver` / `RuntimeExit` tests added by R38 U222; no separate per-test Linux result supplied | Linux `FuzzAgentEventFields` ran 120 s on `4ed4b45` with no failure; a short fuzz run, not a coverage claim |

Run `202612081632501643145` on `615a4b8` matched the earlier `ea60464` restart result with `reconnecting_lost=1` and `max_consecutive_lost=1`, passing the ADR-140 budget. The fail-closed barrier remains required; ADR-140 keeps zero loss in `pre_restart`, `controller_down` and `post_restart`. On `4ed4b45`, `make check` passed with pinned Go 1.27.4 gofmt, golangci-lint, vet, staticcheck, gosec, govulncheck, gitleaks, proto lint/drift and buf breaking against main's `proto/` via `BUF_BREAKING_AGAINST`. The [Phase 1 exit checklist](../MEMORY/records/P1-exit-checklist.md) remains a review inventory. ADR-147 defers origin mTLS/SG-17 to P5 release acceptance and the hidden TTY prompt (PG-33) to P4; P1 supports `--preauth-key-file` and `--preauth-key-stdin` only. ADR-152 sets exit `8` for `BUSY` (PG-41). No origin-authentication or `CF-Connecting-IP` claim or Phase 1 exit acceptance follows from these results.

## Decisions and prerequisite specifications

| Reference or gap | Required handling |
|---|---|
| Q-04 / Accepted ADR-004, ADR-024 | SQLite WAL is the accepted P1 backend. Version 1.0 requires a single controller with tested backup and restore. PostgreSQL and HA are out of scope for 1.0. |
| Q-01 | ADR-021 accepts the controller behind Cloudflare Tunnel (HTTPS and gRPC on 443) and the relay with STUN on its own public VPS with its own TLS certificate. The tunnel stream run passed on `be62601` (ADR-156); SG-17 is deferred to P5 (ADR-147); PG-08 remains listed for the protocol contract. |
| Q-02 | Capacity and timeout values must come from approved specifications and be labelled targets or initial values until measured. |
| Bootstrap administration before P3 | P1-03 must specify the controller-host admin CLI authorization boundary. Local accounts, TOTP, sessions, and general admin RBAC remain P3. Any exposed management REST surface must already authorize every request. |
| Default deny before P3 | P1-09 must specify the minimum authorized peer/packet admission model and visibility boundary. Register missing semantics as a plan/security gap through the [backlog](BACKLOG.md) workflow; no permissive temporary policy. |
| Controller outage and validity | P1-08/P1-10 must reconcile cached-netmap operation with locally enforceable validity and fail-closed rules using the reliability specification. Missing cache lifetime or revocation semantics are gaps, not permission to invent indefinite authorization. |
| Protocol bounds | Sizes, queues, challenges, backoff, and rate limits require explicit approved values in feature specs. Missing values block the affected implementation. |

### P1-01 — Repository interface, SQLite schema, and atomic audit

| | |
|---|---|
| **Status** | DONE (ADR-163). Before acceptance, REVIEW: SQLite repository and atomic audit implemented; U211 added `ab_admin_serve_race_test.go`. ADR-141 bounded resources and ADR-142 removed-node retention with address reservations landed. Linux race passed on `c40ad94` (53 packages ok); latest gates are recorded above. Backup and restore moved to P5-03 (ADR-159) |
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
| **Status** | DONE (ADR-163). Before acceptance, REVIEW — implemented; full gates, AB-20/AB-21 as root and as `nobody`, fuzzing and `test-lab` passed on the lab VM (2026-12-03 record) |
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
| **Status** | DONE (ADR-163). Before acceptance, REVIEW: implemented; U220 added `admin_surface_test.go` and `ab_admin_surface_test.go`; S1 admin setup passed on `ea60464`; Linux race passed on `c40ad94` (53 packages ok); latest gates recorded above; the daemon poller test waits for P1-08 |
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
| **Status** | DONE (ADR-163). Before acceptance, REVIEW — implemented; lab VM gates passed (2026-12-03 round 17 record) |
| **Size** | M (estimate) |
| **Depends on** | P1-01, P1-03 |
| **References** | [Addressing and routing](../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md), [Data model](../docs/DATABASE/00-DATA-MODEL.md), [Specification](../MEMORY/specs/P1-04-ip-allocation.md), [ADRs](../MEMORY/DECISIONS.md) ADR-009, ADR-010, ADR-031, ADR-053, ADR-061 |
| **Waits on** | PG-16 |
| **Specification required** | Yes — address ownership and data constraints |
| **Surface** | controller, db |

**Goal** — allocate stable, unique IPv4 and IPv6 node addresses within one network per node.

**Steps** — implement configurable per-network IPv4 allocation, defaulting to prefixes carved from `100.64.0.0/10`, and IPv6 ULA /48 network allocation; bind addresses transactionally to membership.

**Definition of Done** — concurrent joins cannot allocate duplicate addresses. Restart preserves assignments. Exhaustion fails without a partial enrollment. Invalid prefixes and conflicting assignments are rejected according to the specification. The known overlap risk with ISP and other VPN use is reported without silently changing host routing. Node ownership of every address is available to netmap and AllowedIPs generation. Each node belongs to one network in 1.0 (ADR-010, Q-06).

**Abuse cases tested** — AB-03 for address-to-peer ownership and attempted duplicate/spoofed assignment; AB-21 for allocation errors.

### P1-05 — Pre-auth keys and enrollment

| | |
|---|---|
| **Status** | DONE (ADR-163). Before acceptance, REVIEW: implemented; default node naming resolved (ADR-095, ADR-096); ADR-117 abandonment wired through CLI, socket, daemon, bootstrap, enrollment and identity. S1 enrollment and `abandon_pending_lifecycle` passed on `ea60464`; `abandon_pending_status` passed on `a4ec6e4` (ADR-143). Linux race and mapped root abuse evidence recorded above |
| **Size** | L (estimate) |
| **Depends on** | P1-02, P1-03, P1-04 |
| **References** | [Enrollment lifecycle](../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [Key management](../docs/SECURITY/03-KEY-MANAGEMENT.md), [Data model](../docs/DATABASE/00-DATA-MODEL.md), [Management API](../docs/API/01-MANAGEMENT-API.md), [Specification](../MEMORY/specs/P1-05-enrollment.md), [ADRs](../MEMORY/DECISIONS.md) ADR-032, ADR-034, ADR-048, ADR-049, ADR-053, ADR-054, ADR-061, ADR-062 |
| **Waits on** | PG-08; SG-17 deferred to P5 (ADR-147) |
| **Specification required** | Yes — enrollment credentials and membership lifecycle |
| **Surface** | controller, agent, db |

**Goal** — enroll a node using an authorized, unexpired pre-auth key with explicit single-use or reusable semantics.

**Steps** — implement issuance, expiry, revocation, and verifier storage; bind enrollment to public machine/node identity and network; consume single-use keys transactionally; specify retry behavior before implementation.

**Definition of Done** — valid joins yield stable assignments. Concurrent reuse cannot create additional memberships with a single-use key. Expired, revoked, wrong-network, and invalid keys fail closed. Reusable keys grant only their configured network and tags; tags must not acquire unimplemented authorization powers. Raw keys are shown only as specified and never logged or persisted in plaintext. Networks requiring manual approval do not activate nodes before the P3 approval workflow exists; unsupported approval configuration fails closed. Interactive login remains P3.

**Abuse cases tested** — AB-01 for leaked, reused, expired, revoked, and concurrent key use; AB-21 for all enrollment diagnostics.

### P1-06 — Bounded control protocol and TLS transport

| | |
|---|---|
| **Status** | DONE (ADR-163). Before acceptance, REVIEW: transport implemented; U203 live serve wiring and U215 TLS material bounds are in place; ADR-144/ADR-148 stream worker join after handler return landed. Controller serve passed on `ea60464`; Linux race and latest gates recorded above. Tunnel test (P1-14, ADR-085, ADR-119) passed on `be62601` (ADR-156). A stream whose client stops reading is now reset (round 68); origin mTLS/SG-17 deferred to P5 (ADR-147) |
| **Size** | L (estimate) |
| **Depends on** | P0-10, P1-02 |
| **References** | [Control protocol](../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [Netmap](../docs/PROTOCOL/01-NETMAP.md), [Go standards](../docs/ENGINEERING/00-GO-STANDARDS.md), [Security baseline](../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md), [Specification](../MEMORY/specs/P1-06-control-transport.md), [ADRs](../MEMORY/DECISIONS.md) ADR-034, ADR-039, ADR-046, ADR-048, ADR-049, ADR-050, ADR-053, ADR-054, ADR-060, ADR-121 |
| **Waits on** | PG-07, PG-08, PG-11, PG-19, PG-36 (`cloudflared` identity check at P1-14), SG-03; SG-17 deferred to P5 (ADR-147) |
| **Specification required** | Yes — network protocol and TLS trust |
| **Surface** | protocol, controller, agent |

**Goal** — establish outbound agent gRPC connections over validated TLS 1.3 to controller port 443.

**Steps** — implement approved protobuf contracts and version negotiation; enforce TLS verification and explicit message/read bounds; add bounded cancellation, deadlines, and parser fuzz targets.

**Definition of Done** — wrong-host, untrusted, expired-certificate, and older-TLS attempts fail without plaintext fallback. Malformed, oversized, unsupported-version, and truncated inputs are rejected before unbounded allocation or work. Every introduced parser has a fuzz target and a size limit. `buf breaking`, protobuf lint, and generation checks pass. The reference deployment is the controller behind Cloudflare Tunnel and the relay on its own public VPS (ADR-021). Remaining PG-07/PG-08 requirements—including gRPC-through-tunnel verification, hello/service and support-window details, logical connection identity, and certificate issuance/rotation—must be resolved before exposing the affected control and enrollment paths; lab certificate provisioning does not settle them. ADR-147 defers ADR-084 origin client-certificate verification and SG-17 to P5 release acceptance; P1 makes no origin-authentication or `CF-Connecting-IP` claim. Fuzzing starts with the parser; P5 broadens campaigns rather than postponing this obligation.

**Abuse cases tested** — AB-04 for malformed and oversized control messages; AB-21 for transport errors. Secure-path failure regressions support AB-10 before its P2 gate.

### P1-07 — Machine-key challenge authentication

| | |
|---|---|
| **Status** | DONE (ADR-163). Before acceptance, REVIEW — implemented; lab VM gates and 60 s transcript fuzz passed (2026-12-03 round 18 record) |
| **Size** | M (estimate) |
| **Depends on** | P1-05, P1-06 |
| **References** | [Control protocol](../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [Key management](../docs/SECURITY/03-KEY-MANAGEMENT.md), [Controller](../docs/ARCHITECTURE/02-CONTROLLER.md), [Specification](../MEMORY/specs/P1-07-machine-key-challenge.md), [ADRs](../MEMORY/DECISIONS.md) ADR-034, ADR-040, ADR-046, ADR-048, ADR-049, ADR-053, ADR-054, ADR-060 |
| **Waits on** | PG-08, SG-02, SG-03; SG-17 deferred to P5 (ADR-147) |
| **Specification required** | Yes — node authentication and replay prevention |
| **Surface** | protocol, controller, agent |

**Goal** — authenticate enrolled nodes by signing a fresh server nonce with the Ed25519 machine key.

**Steps** — implement the specified challenge context, lifetime, and consumption rules; bind authentication to stored membership; bound unauthenticated work and outstanding challenges.

**Definition of Done** — valid proof authenticates the intended machine/network only. Replayed, expired, substituted, malformed, and already-consumed challenges fail, including across reconnects and controller restarts under the approved protocol. Possession of a WireGuard node key alone cannot satisfy machine-key authentication. Disabled, removed, or otherwise unauthorized membership is denied according to lifecycle state. No unauthenticated netmap stream is created.

**Abuse cases tested** — AB-02 for replay and context substitution; AB-05 for bounded outstanding challenges; AB-21 for proof and credential diagnostics.

### P1-08 — Netmap snapshots, deltas, and reconnect control

| | |
|---|---|
| **Status** | DONE (ADR-163). Before acceptance, WIP: netmap delivery, outbox recovery (ADR-103), durable `history_epoch` (ADR-114), exhaustion/WAL durability, policy-revision integrity and apply cancellation tests are in place; ADR-144/ADR-148 bounded stream join landed. S1 to S6 and S8 passed on `ea60464`; S6 `reconnecting_lost=1`, `max_consecutive_lost=1` passes ADR-140. Linux race and latest gates recorded above |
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
| **Status** | DONE (ADR-163). Before acceptance, WIP: userspace `wireguard-go` (ADR-118), deny barrier, narrow `AllowedIPs`, version-refusal gate closure (ADR-106), netlink dump ceiling (ADR-120) and apply cancellation causes are in place; S1 to S6 and S8 passed on `ea60464`, including S5 grant and node revocation. Linux race and latest gates recorded above |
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
| **Status** | DONE (ADR-163). Before acceptance, WIP: daemon bootstrap, gate closure, abandonment, bounded netlink dump, sanitized apply cancellation and ExitObserver/RuntimeExit tests are in place; ADR-143 abandoning state and ADR-145 shutdown budget containment landed. S1 to S6, S8 and `abandon_pending_lifecycle` passed on `ea60464`; `abandon_pending_status` passed on `a4ec6e4`. S7 stays in process only (ADR-115); Linux race and latest gates recorded above |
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
| **Status** | DONE (ADR-163). Before acceptance, WIP: restricted local socket, parser fuzz targets, status/ping schemas and peer selectors are in place. S1 to S6, S8 and abandonment lifecycle passed on `ea60464`; abandonment status remains pending. Root mapped abuse gate passed on `ea60464`; unprivileged `infra` gate fails by design on root-only AB-20 skips. Linux race evidence recorded above; Linux `FuzzAgentEventFields` ran 120 s on `4ed4b45` with no failure |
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
| **Status** | DONE (ADR-163). Before acceptance, WIP: CLI up/down/status/ping, ADR-143 abandoning state and R55 enrollment-refusal exit 5 landed; R56 P1-12 specification updated; R59 (`615a4b8`) fixed `up` exiting 1 after a daemon restart, verified in the lab. S1 to S6, S8 and abandonment lifecycle passed on `ea60464`; abandonment status remains pending. `BUSY` exits `8` (ADR-152); hidden TTY prompt PG-33 deferred to P4 (ADR-147), with file/stdin input only in P1. Linux race and root/unprivileged abuse results recorded above |
| **Size** | M (estimate) |
| **Depends on** | P1-11 |
| **References** | [Agent](../docs/ARCHITECTURE/03-AGENT.md), [Local development](../docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md), [Errors and logging](../docs/ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md), [Specification](../MEMORY/specs/P1-12-cli.md), [ADRs](../MEMORY/DECISIONS.md) ADR-043, ADR-053, ADR-059 |
| **Waits on** | SG-06, SG-13; PG-33 deferred to P4 (ADR-147) |
| **Specification required** | Yes — CLI enrollment and privileged local control contract |
| **Surface** | cli, agent |

**Goal** — let an authorized Linux operator control and inspect the daemon using `zedhub`.

**Steps** — implement `zedhub up`, `zedhub down`, `zedhub status`, and `zedhub ping <peer>` over the local socket; define error behavior and safe enrollment input in the feature specification.

**Definition of Done** — commands report actual daemon state and actionable safe errors when the daemon is absent, permission is denied, enrollment fails, or a peer is unavailable. Ping reports the tested direct path without claiming P2 discovery or relay support. Repeated up/down is tested for consistent state and cleanup. No private key or enrollment credential appears in output or diagnostic artifacts. `zedhub netcheck` remains P2.

**Abuse cases tested** — AB-20 for unauthorized command invocation; AB-21 for CLI output and failures; AB-01 for surfaced enrollment failures.

### P1-13 — Core overlay integration and abuse suite

| | |
|---|---|
| **Status** | DONE (ADR-163). Before acceptance, WIP: controller serve, S1 to S6, S8 and abandonment lifecycle passed on `ea60464` (run `202612081549301423015`); S6 passes ADR-140 with one lost reconnecting probe and no two consecutive losses. Abandonment status pending; S7 in process only (ADR-115). Root mapped abuse and build-all passed on `ea60464`; unprivileged abuse fails by design on AB-20 skips. Check passed on `4ed4b45`; Linux race passed on `4ed4b45` (53 packages ok). Tunnel stream run passed on `be62601` (ADR-119, ADR-156); unimplemented AB cases remain incomplete |
| **Size** | L (estimate) |
| **Depends on** | P1-01 through P1-12 |
| **References** | [Test strategy](../docs/TESTING/00-TEST-STRATEGY.md), [NAT lab](../docs/TESTING/01-NAT-LAB.md), [Abuse catalog](../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [Acceptance criteria](../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), [Specification](../MEMORY/specs/P1-13-integration-and-abuse-suite.md), [ADRs](../MEMORY/DECISIONS.md) ADR-025, ADR-027, ADR-047, ADR-053, ADR-060 |
| **Waits on** | PG-07, PG-08, PG-09, PG-11, PG-12, PG-14, PG-16, PG-19, SG-01, SG-02, SG-03, SG-06, SG-10, SG-13, SG-14, SG-16; SG-17 deferred to P5 (ADR-147) |
| **Specification required** | No — acceptance of existing feature specifications |
| **Surface** | controller, agent, cli, protocol, db, lab |

**Goal** — prove P1's integrated behavior and its assigned abuse cases on the reviewed implementation.

**Steps** — run unit, repository, protocol, local privilege, and lab tests; inject controller restart and stream flooding; inspect safe packet and output evidence.

**Definition of Done** — recorded local `make check`, `make test`, and required Linux `make test-lab` runs pass with explicit AB-01..AB-05, AB-20, and AB-21 mappings; the MEMORY record names the host, toolchain, and commit (ADR-025; no CI for now). Tests prove failed/replayed enrollment and challenges do not create authorized state, source spoofing is blocked, parser inputs and subscription work are bounded, unauthorized local clients fail, and diagnostic paths disclose no credentials. Each parser's size bound and fuzz target are exercised. Two Linux nodes, one NATed and one reachable, exchange WireGuard traffic before and after controller restart. Fault-injection results are evidence, not unmeasured performance claims.

**Abuse cases tested** — AB-01, AB-02, AB-03, AB-04, AB-05, AB-20, AB-21; preserve earlier AB-10/AB-11/AB-12/AB-15 regressions without claiming the later phase gates are complete.

### P1-15 — `zedhub up --controller <domain>`

| | |
|---|---|
| **Status** | DONE (ADR-163). Before acceptance, WIP: controller flag normalization, optional configured URL, durable enrollment controller binding, active-session override validation and AB-01/AB-21 tests are implemented. S1 enrollment passed on `ea60464`; the omitted-`controllerURL` real-controller lab scenario `p115_omitted_controller_url` passed on `615a4b8` (run `202612081632501643145`). Linux race and latest gates recorded above |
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

### P1-16 — Netmap stream keepalive

| | |
|---|---|
| **Status** | DONE (ADR-163). Before acceptance, REVIEW: opt-in schema fields, controller idle sender, agent receiver with rate cap, validators, fuzz targets, and AB-26 and compatibility tests are implemented (ADR-139, ADR-146). `P114_IDLE=1 P114_DURATION=5m` passed twice through the real tunnel on 2026-12-07 and update delivery was verified twice ([record](../MEMORY/records/2026-12-07-P1-rounds36-40-hardening-and-audits.md)); transport evidence only. The sent and skipped counters are counted in process ([record](../MEMORY/records/2026-12-14-P1-16-keepalive-counters.md)); Linux race, abuse and lab runs on that change are not recorded |
| **Size** | M (estimate) |
| **Depends on** | P1-06, P1-07, P1-08 |
| **References** | [Control protocol](../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [Controller](../docs/ARCHITECTURE/02-CONTROLLER.md), [Agent](../docs/ARCHITECTURE/03-AGENT.md), [Observability](../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md), [Attack surface](../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md) AB-26, [Specification](../MEMORY/specs/P1-16-netmap-keepalive.md), [Timing analysis](../MEMORY/specs/P1-16-keepalive-analysis.md), [ADRs](../MEMORY/DECISIONS.md) ADR-046, ADR-067, ADR-083, ADR-139, ADR-146, ADR-147 |
| **Waits on** | Review; Linux race, abuse and lab evidence for the counters change. Export of the counters waits for PG-27 ([metrics specification](../MEMORY/specs/P1-xx-metrics.md)). The tunnel run (ADR-119, ADR-156) passed and is tracked on P1-14; origin mTLS/SG-17 deferred to P5 (ADR-147) |
| **Specification required** | Yes — changes the control protocol |
| **Surface** | controller, agent, protocol |

**Goal** — keep an authorized but idle netmap stream open through the reference tunnel, which cut idle streams about 120 seconds after the last data, without changing netmap, lease, or authorization semantics.

**Steps** — add the empty `Keepalive` controller payload and the `accepts_keepalive` subscription field without a protocol version bump; send one keepalive from the stream-owned timer after 30 s (`initial value`) without a netmap or keepalive send, only to opted-in subscribers; skip it when the bounded queue is full; accept it on the agent only after the subscription response, at most six per rolling 60 s (`initial value`); add validators, fuzz targets, compatibility and abuse tests; count sent and skipped keepalives.

**Definition of Done** — a stream that did not opt in never receives a keepalive, and older agents and controllers interoperate unchanged. Any netmap or keepalive send resets the idle interval. A full queue skips the keepalive without evicting a netmap or closing the stream; a stalled write still closes it under the existing deadline. The timer stops with the stream. A keepalive changes no view, sequence, history epoch, policy revision, lease, gate, installation state, or status, and is not logged per message. The agent closes on an early, nonempty, or over-cap keepalive. A five-minute idle run through the real tunnel passes; it is not evidence for ADR-084 or SG-17. Sent and skipped keepalives are counted in process without stream, node, network, or session labels, with an AB-21 test; export under the catalog names waits for PG-27.

**Abuse cases tested** — AB-26 (opt-in, idle queue, rate cap, ordering, wire bounds); AB-04 for malformed input; AB-05 for queue behavior; AB-10 for the compatibility matrix; AB-21 for diagnostics.

### P1-14 — Core overlay exit review

| | |
|---|---|
| **Status** | DONE: accepted by the owner on 2026-12-22 (ADR-163) |
| **Size** | S (estimate) |
| **Depends on** | P1-13, P1-15 |
| **References** | [Roadmap](../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md), [Acceptance criteria](../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), [Task conventions](00-TASK-CONVENTIONS.md), [Memory workflow](../MEMORY/README.md), [P1-13 evidence specification](../MEMORY/specs/P1-13-integration-and-abuse-suite.md), [ADRs](../MEMORY/DECISIONS.md) ADR-025, ADR-027, ADR-047, ADR-053, ADR-060 |
| **Waits on** | PG-07, PG-08, PG-09, PG-11, PG-12, PG-14, PG-16, PG-19, SG-01, SG-02, SG-03, SG-06, SG-10, SG-13, SG-14, SG-16; owner acceptance (the ADR-119 tunnel run passed on `be62601`, ADR-156); origin mTLS/SG-17 deferred to P5 (ADR-147) |
| **Specification required** | No — evidence review |
| **Surface** | docs, lab |

**Goal** — accept the core-overlay exit using reproducible evidence before P2 begins.

**Steps** — review all P1 DoDs and security mappings; confirm owner decisions and specification gaps were resolved before affected implementations; record the phase outcome through the memory workflow.

**Definition of Done** — all P1 cards and global DoD are satisfied. Reviewed evidence names the commit, lab topology, test commands, TLS and packet captures without sensitive content, and controller-restart results. No broad peer route or temporary allow-all policy remains. The record distinguishes direct reachable-peer support from future hole punching, relay, accounts, ACL compiler, and DNS. Unresolved exit blockers prevent P2 entry.

**Abuse cases tested** — acceptance review of AB-01..AB-05, AB-20, and AB-21 with links to automated evidence.
