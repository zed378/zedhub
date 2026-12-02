# Backlog

**Status:** Specified — needs owner decision. Baseline: 2026-12-02.

This document records owner questions and unresolved plan/security details for the Zerohub baseline. Every entry below is OPEN unless a later recorded decision changes it. An unresolved answer is not an implementation default, and a Proposed ADR is not accepted merely because a task mentions it.

## Registry rules

| Prefix | Meaning | Closure evidence |
|---|---|---|
| Q-nn | Question for the product owner | Owner answer and affected specification/ADR updates |
| PG-nn | Plan or contract gap found while drafting | Approved plan/contract, affected cards and verification requirements |
| SG-nn | Unresolved security detail or enforcement gap | Approved security contract, abuse-test mapping and affected cards |

IDs are permanent and never reused. Keep closed entries with their decision reference rather than deleting them. The product owner is the decision owner; implementation ownership is unassigned until tasks allocate it.

The phases below identify when an answer is needed. They do not authorize starting a later phase. Mark a card BLOCKED when it cannot meet readiness without an answer.

## Owner questions

| ID | Status | Question | Needed for |
|---|---|---|---|
| Q-01 | ANSWERED 2026-12-02 | Where does the controller run and how is it reachable by all nodes? The reference is a VPS with a public IP; alternatives are an office-router port-forward, reverse tunnel or existing cloud host. Which domain and TLS certificate source? **Answer:** The controller runs behind a Cloudflare Tunnel (HTTPS and gRPC on 443 only). `zerohub-relay` with STUN runs on a separate small VPS with a public IP, because STUN must see real UDP source addresses. Domain name not chosen yet. See ADR-021 and SG-17. | Deployment planning and first controller/relay operation |
| Q-02 | ANSWERED 2026-12-02 | What is the expected first-deployment scale: networks, nodes per network and concurrent relayed sessions? **Answer:** Small: up to 5 networks, 50 nodes per network, 20 concurrent relayed sessions (initial targets). | Performance targets, resource limits and acceptance thresholds |
| Q-03 | ANSWERED 2026-12-02 | Which relay regions/hosts are available, and is relay bandwidth metered? **Answer:** One relay, on the relay VPS of ADR-021. Bandwidth is included in the VPS plan (not metered). | P2 relay deployment and cost planning |
| Q-04 | ANSWERED 2026-12-02 | Confirm SQLite default with PostgreSQL for HA under Proposed ADR-004, or PostgreSQL only. **Answer:** SQLite by default; PostgreSQL only for HA. ADR-004 is Accepted. Because Q-11 rules out HA for 1.0, the PostgreSQL backend is not built for 1.0. | P1 storage implementation; conditional P5 backend scope |
| Q-05 | ANSWERED 2026-12-02 | Should Zerohub integrate an existing in-house identity service through OIDC, or use local accounts only at first? **Answer:** Local accounts with TOTP in P3. OIDC stays optional and may be enabled later; P3-03 is not required for the P3 exit. | Optional P3 OIDC scope |
| Q-06 | ANSWERED 2026-12-02 | Is multi-network membership needed for a single node/device? **Answer:** Not for 1.0; wanted after 1.0. The baseline stays one network per node, but the data model and protocol must not make later multi-network membership impossible. | Future scope; baseline remains exactly one network per node |
| Q-07 | ANSWERED 2026-12-02 | Confirm the console stack: Proposed ADR-018 SvelteKit static SPA or React. **Answer:** SvelteKit with the static adapter, embedded in the controller. ADR-018 is Accepted. | P4 console implementation |
| Q-08 | ANSWERED 2026-12-02 | What is Zerohub's own license: which open-source license, or internal only? **Answer:** Apache-2.0. See ADR-022. | Distribution policy and P5 release readiness |
| Q-09 | ANSWERED 2026-12-02 | Which agent platforms are required at first release: Linux only, or Linux plus Windows and macOS? **Answer:** Linux, Windows and macOS at 1.0 (plan unchanged). The CPU architectures per OS are still PG-30. | Release scope; P4 platform tasks must not be silently dropped |
| Q-10 | ANSWERED 2026-12-02 | What are audit and operational log retention periods? Proposed initial values: audit 1 year, operational logs 30 days. **Answer:** Audit events 1 year, operational logs 30 days (accepted initial values). | P3 audit handling and P4/P5 operations |
| Q-11 | ANSWERED 2026-12-02 | Is the P5 HA controller required, or is one controller with backup/restore sufficient? **Answer:** A single controller with tested backup and restore; no HA for 1.0. See ADR-024. P5-01 and P5-02 are DROPPED and PG-20 is closed. | Conditional P5 HA work and deployment design |
| Q-12 | PARTLY ANSWERED 2026-12-02 | Which repository host, CI platform and issue tracker will be used? YouTrack is available in-house. **Answer:** Repository: GitHub (`zed378/zerohub`). CI: none for now (ADR-025), so P0-08 is deferred. **Still open:** the issue tracker. | P0 repository/CI/tracking setup |
| Q-13 | ANSWERED 2026-12-02 | Which release-signing key custody is required: offline key, hardware token or Sigstore/cosign keyless? **Answer:** Sigstore cosign keyless. See ADR-023. | P0 signing skeleton and P5 release/update verification |

### Reference deployment caveat

Member nodes need no public IP and make outbound connections. The controller and at least one relay must still be reachable from every node. The reference is a small VPS with a public address; a reachable port-forward or reverse tunnel is an alternative. Q-01 chooses the deployment, not whether rendezvous reachability is needed.

## Plan gaps

| ID | Status | Gap | Affected phase | Required resolution |
|---|---|---|---|---|
| PG-01 | OPEN | P1 needs protected management/bootstrap operations, but full local accounts, sessions and RBAC arrive in P3. The controller-host admin CLI is specified without its complete interim authentication contract. | P1, before exposing management operations | Specify early administration and break-glass authentication, exposure and atomic audit behavior without an unauthenticated fallback or premature full P3 implementation |
| PG-02 | CLOSED 2026-12-02 | A default permission table is proposed in [Admin RBAC](../docs/AUTHORIZATION/01-ADMIN-RBAC.md) (owner global; network-admin, network-auditor, member per network; grant, token, last-owner and bootstrap rules). It needs product-owner confirmation. **Accepted by the product owner on 2026-12-02 (ADR-026).** | P3 RBAC; P4 token/console parity; early admin scope in P1 | Confirm or amend the proposed table; on change, update the table, the route catalog and the tests together |
| PG-03 | OPEN | ACL semantics are stated, but the versioned JSON grammar, selector identities, destination forms, protocol/port encoding, assertion grammar and bounds are not selected. | P3 | Approve a schema and examples, invalid-input behavior, version compatibility and compile/assertion test contract |
| PG-04 | DIRECTION DECIDED 2026-12-02 (ADR-029) | Default deny and inbound enforcement are hard rules from first connectivity, while the complete ACL compiler/filter is scheduled for P3. **Decided (ADR-029):** Until the P3 compiler exists, traffic is allowed only by audited admin grants between two named nodes for ICMP/ICMPv6 echo, each direction explicit. **Still open:** exact ICMP/ICMPv6 classes and error handling (with SG-13), bounds, and the enforcement hook (PG-14). | P1 and P2, before overlay access | Define limited early-phase policy/enforcement and abuse evidence without allowing unrestricted peers or starting full P3 work |
| PG-05 | OPEN | Direct setup, relay overhead, netmap fan-out, memory, controller capacity and roaming require numeric targets Q-02 sets the scale (small: 5 networks, 50 nodes per network, 20 relayed sessions); the numeric targets themselves are still to be approved. | Before performance-dependent acceptance; final proof in P5 | Approve labelled targets and measurement conditions; do not invent results or silently choose thresholds |
| PG-06 | OPEN | Signed reproducible binaries and a signature-verifying updater are hard rules, but the updater protocol, trusted-root distribution, rollback protection and card allocation are not specified. | P0 signing plan; P5 release | Specify the update path after Q-13 and map build/sign/update work to cards, including tampered/unsigned rejection; key custody stays SG-09 |
| PG-07 | OPEN | Listener and port allocation: how gRPC control, REST/console HTTPS, ACME validation and a co-hosted relay share TCP 443; STUN/UDP ports; HTTP proxy and TLS-inspection compatibility. TLS on 443 alone is not a proxy compatibility contract. The reference deployment (ADR-021) separates the controller (behind Cloudflare Tunnel) from the relay (own VPS), so listener sharing is needed only for single-host installs; gRPC through Cloudflare must be verified. | P1 controller listener; P2 relay; deployment docs | Approve a listener and port plan and the supported restrictive-egress cases, then update deployment firewall tables |
| PG-08 | OPEN | Control protocol wire contract: protobuf services, signed challenge transcript, session binding, enrollment handoff, key-rotation messages and version negotiation. | P1 | Approve the `.proto` contract and handshake transcript; machine-key replay rules are SG-02 |
| PG-09 | DIRECTION DECIDED 2026-12-02 (ADR-030) | Netmap wire schema, snapshot/delta delivery, sequence numbers, resynchronization after restart, commit-to-stream ordering and atomic apply on the agent. **Decided (ADR-030):** Versioned protobuf envelope bound to network and recipient with history epoch and 64-bit per-view sequence; full snapshot on subscribe and reconnect, then consecutive deltas against the installed base; no resumable replay in P1; publication from a transactional outbox. **Still open:** exact message fields, numeric bounds (SG-03) and queue limits. | P1 | Approve the schema and ordering rules; policy revision consistency is SG-16 |
| PG-10 | OPEN | Disco messages: cryptographic construction, encoding, hint transport through the controller, scheduling and port-mapping lifecycle. | P2 | Approve the message formats and timing; freshness and replay binding are SG-11 |
| PG-11 | OPEN | Relay protocol: framing, UDP transport security, proxy support, destination binding, cross-relay paths, keepalive and queue limits, failover. | P2 | Approve the relay wire contract; relay-token claims and expiry are SG-04 |
| PG-12 | OPEN | Physical database schema: keys, uniqueness, deletion and retention, protected credential columns, migration tooling and isolation level for SQLite and PostgreSQL. | P1 (SQLite); P5 (PostgreSQL, if Q-04/Q-11) | Approve the schema and migration policy; encryption at rest is SG-05 |
| PG-13 | OPEN | NAT traversal parameters: candidate publication limits and validation, probe concurrency, retry/backoff/keepalive values, path ranking and switch hysteresis, roaming timing. | P2 | Approve initial values labelled as such and the lab evidence that justifies them |
| PG-14 | OPEN | Data-plane integration: how wireguard-go and Linux kernel WireGuard share direct and relay transport, where the inbound packet filter hooks in, MTU behavior and bounded queues. | P1 (wireguard-go); P2 (relay path) | Approve the integration design without routing plaintext through infrastructure |
| PG-15 | OPEN | Platform packaging: Windows edition support, Wintun driver distribution, macOS signing and notarization, installer upgrade and rollback. | P4 packaging; P5 release | Approve per-platform packaging after Q-09, Q-13 |
| PG-16 | DIRECTION DECIDED 2026-12-02 (ADR-031) | Routing semantics: IPAM allocation and reuse, prefix overlap with local networks, competing subnet routes, return paths, exit-node selection, failure and DNS behavior, transit ACL semantics. An approved exit node decrypts traffic, unlike a relay. **Decided (ADR-031):** P1 addressing: explicit per-network IPv4 prefix chosen by the admin (from 100.64.0.0/10 by default), random ULA /48, transactional lowest-free allocation, and no reuse of removed nodes' addresses in P1. **Still open:** eligible prefix lengths and host-overlap detection (P1-04 spec); routing parts of PG-16 for P4 stay open. | P1 (IPAM); P4 (subnet routers, exit nodes) | Approve the routing contract before the affected phase |
| PG-17 | OPEN | DNS: naming rules, visibility-filtered records, split-route semantics, caching, upstream transport, listener exposure, host integration and restoration of the previous resolver. | P3 | Approve the DNS contract; resolver restoration security is part of SG-06 |
| PG-18 | DIRECTION DECIDED 2026-12-02 (ADR-032) | Node lifecycle: the full transition matrix, atomic pre-auth key redemption, interactive login callback, re-authentication, key rotation and recovery, retention after removal, revocation distribution. **Decided (ADR-032):** Identity-bound retry: one transaction checks the key, binds machine key and node key, allocates addresses and consumes the key; a retry with the same identity and tuple gets the same result, any other identity is rejected. **Still open:** the full transition matrix beyond P1, interactive login, re-authentication and key rotation (P3). | P1 enrollment; P3 approval and expiry | Approve the state machine and its tests |
| PG-19 | OPEN | Parser fuzzing evidence per phase, and the critical/high finding classification used by the P5 release gate. | Each phase introducing a parser; P5 review | Approve the fuzzing evidence bar and severity scale |
| PG-20 | CLOSED 2026-12-02 | HA controller design: ownership of netmap streams, failover semantics, split-brain prevention. **Not needed for 1.0: Q-11 chose a single controller with backup and restore (ADR-024).** | P5, only if Q-11 requires HA | Approve an HA design or record that backup/restore is sufficient |
| PG-21 | OPEN | Backup RPO and RTO. No recovery-time or data-loss number is promised. | P1 backup; P5 acceptance | Approve labelled targets after Q-02 and Q-11 |
| PG-22 | OPEN | Restore consistency: restore epochs, rejection of stale netmaps, session and token invalidation, signing-key rotation, reconciliation of revocations made after the snapshot. | P1 backup/restore; P5 drill | Approve the restore contract and a restore drill test |
| PG-23 | OPEN | Runbook commands and service actions depend on tooling that does not exist yet. | Each phase that adds an alert | Fill runbooks with real commands when the tooling exists |
| PG-24 | DIRECTION DECIDED 2026-12-02 (ADR-027) | NAT lab fidelity: exact nftables/conntrack construction, port allocation, model calibration, kernel baseline, and the NAT combinations to which the P2 direct-path criterion applies. Plain Linux masquerade is not symmetric NAT unless endpoint-dependent mapping is demonstrated. **Decided (ADR-027):** Explicit nftables profiles (endpoint-independent SNAT plus per-profile inbound filtering for the three cone types; destination-keyed SNAT map for symmetric; two chained routers for CGNAT), calibrated by probing from one fixed socket to several remote tuples, run on a dedicated Linux VM with a pinned image and kernel. **Still open:** exact rules, kernel build, run-scoped UDP port range, calibration assertions and the P2 model-pair list (proposal in the P0-06 spec). | P0 lab; P2 exit | Approve the lab design and the P2 criterion's model list |
| PG-25 | OPEN | Management API rate limits per route group, and the policy for retiring an API version. | P3 (login rate limits); P4 (API tokens); before 1.0 | Approve labelled initial limits and a deprecation period |
| PG-26 | OPEN | Console: supported browser matrix, localization, responsive breakpoints, visual design system. The accessibility target (WCAG 2.2 AA) is set in the console document. | P4 console | Approve the matrix and design system before P4-02 |
| PG-27 | OPEN | Metric names, label schemas, histogram buckets, export protocol and scrape interval. | P1 (first metrics); P4 (P4-08) | Approve a metric catalog with bounded label cardinality and no secret-bearing labels |
| PG-28 | OPEN | Alert thresholds, notification channels and escalation ownership. | P4 (P4-08) | Set thresholds from lab and deployment measurements, labelled as initial values |
| PG-29 | OPEN | Log storage and rotation, disk-pressure behavior, audit export format, timestamp source and clock-sync expectations, and any future sensitive diagnostic mode. | P1 (logging); P3 (audit API); P4 (operations) | Approve the logging and audit export contract; a sensitive diagnostic mode needs its own specification |
| PG-30 | DIRECTION DECIDED 2026-12-02 (ADR-033) | The Windows and macOS architecture matrix for `zerohubd` and `zerohub` is unspecified; ADR-016 does not enumerate these architectures. **Decided (ADR-033):** Windows amd64 and arm64, macOS amd64 and arm64, built as separate per-architecture binaries; no Windows 386, no macOS universal binary. **Still open:** verification that Wintun and the WireGuard userspace integration support Windows arm64; minimum Windows 10/11 releases to test; packaging stays PG-15. | P0 (P0-05); Q-09 | Resolve the supported Windows and macOS architectures under Q-09 and update the [local-development build matrix](../docs/ENGINEERING/04-LOCAL-DEVELOPMENT.md) before accepting the matrix |

PG-01 and PG-04 are sequencing gaps, not proposals to bypass the phase gate. Their resolution must preserve the accepted hard rules while respecting the [roadmap](../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md).

## Security gaps

These entries identify decisions and tests still needed. They are not findings against deployed software; no target implementation exists. SG-01 to SG-11 also appear in the [security controls baseline](../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md) with their SC mapping.

| ID | Status | Gap | Needed by | Required resolution and abuse evidence |
|---|---|---|---|---|
| SG-01 | OPEN | Offline behavior: existing tunnels survive a controller outage on the last netmap, but cached-netmap validity, offline key expiry, revocation propagation delay, clock-skew tolerance and restart during an outage are unspecified. Established-tunnel continuity must not become indefinite stale authorization. | P1 cache/reconnect design; P3 expiry; P5 hardening | Approve offline validity and lifecycle enforcement; cover AB-02, AB-12, AB-13, AB-24 and document the controller-trust limit |
| SG-02 | OPEN | Machine-key challenge nonce lifetime, binding, one-time use, concurrency and replay-cache behavior. | P1 | Approve the challenge contract; cover AB-02 |
| SG-03 | OPEN | Numeric budgets: parser and message sizes, queues, subscriptions, rates, candidates and probes, timeouts, and refusal behavior at each limit. | P1 control protocol; P2 disco and relay | Approve labelled initial values; cover AB-04, AB-05, AB-07 |
| SG-04 | OPEN | Relay-token audience and scope, expiry, replay, revocation, behavior of active sessions, TCP/UDP parity. | P2 | Approve the token contract; cover AB-08 |
| SG-05 | OPEN | Controller database encryption at rest, backup encryption and key custody. | P1 storage; P5 hardening | Approve requirements; cover AB-22 |
| SG-06 | OPEN | Agent host integration: local socket transport and OS access control per platform, operator-group configuration, privileged operation boundaries, restoration of interface, routes and DNS on stop, crash or uninstall. | P1 (Linux); P4 (Windows, macOS) | Approve the per-platform contract; cover AB-17, AB-20 |
| SG-07 | OPEN | Local accounts and sessions: Argon2id parameters, TOTP secret protection, password and factor recovery, throttling and lockout, cookie/session storage, idle and absolute lifetime, logout, session and API-token revocation. | P3 identity; P4 API tokens | Approve lifecycle and recovery rules without a global-admin TOTP bypass; label unmeasured values; cover AB-14, AB-16, AB-21, AB-25 |
| SG-08 | OPEN | Network lock: signature format, offline admin key enrollment, rotation and quorum, recovery, and the exact threat boundary. | P5 (ADR-019) | Approve the design; cover AB-24 |
| SG-09 | DIRECTION DECIDED 2026-12-02 (ADR-028) | Custody is decided: Sigstore cosign keyless (ADR-023). Still open: which signer identities and OIDC issuers verifiers trust, verification when the transparency log is unreachable, and the response if the signer's OIDC account is compromised. **Decided (ADR-028):** One dedicated release OIDC identity, issuer and subject pinned exactly; a CI identity is added later with a bounded migration window, then the manual identity is removed; the Sigstore bundle ships with each artifact and verification works offline; a missing or invalid bundle fails closed. **Still open:** the literal issuer URL and subject, the emergency trust-policy authority, and trust-root update delivery (PG-06). | P0 skeleton (Q-13); P5 release | Approve custody; cover AB-23 |
| SG-10 | OPEN | Per-platform private-key storage, machine-key recovery and rotation, disco-key lifecycle. | P1 (Linux); P4 (Windows, macOS) | Approve storage per platform; cover AB-06, AB-20 |
| SG-11 | OPEN | Disco probe freshness, peer and candidate binding, replay and correlation semantics. | P2 | Approve the binding rules; cover AB-06, AB-07 |
| SG-12 | OPEN | Optional OIDC lacks provider trust/validation, account linking, group/role mapping, global-admin TOTP assurance and outage/recovery rules. | P3 if Q-05 selects OIDC | Approve identity binding and assurance before enabling the provider path; cover AB-14, AB-15, AB-21, AB-25 |
| SG-13 | OPEN | Packet filtering does not yet define permitted return traffic/connection tracking, fragments, non-port protocols or IPv6 control traffic. | Early enforcement under PG-04; full P3 policy | Specify each class without implicit access expansion; verify direct/relay and IPv4/IPv6 behavior under AB-03, AB-10, AB-11 |
| SG-14 | DIRECTION DECIDED 2026-12-02 (ADR-029) | Directional ACL intent must be reconciled with reciprocal WireGuard peer configuration and the rule that nodes learn only peers they may talk to. **Decided (ADR-029):** Minimal reciprocal view: for an A-to-B permission both ends learn only the other's identity, node public key and tunnel addresses; B still may not initiate; unrelated nodes stay invisible. **Still open:** return-traffic semantics (SG-13) and the P3 test matrix. | PG-04 early enforcement; P3 policy/netmap compilation | Define minimum permitted reciprocal disclosure and reply semantics; prove no blanket peer-list distribution or reverse-initiation grant under AB-11, AB-12 |
| SG-15 | DIRECTION DECIDED 2026-12-02 (ADR-032) | Enrollment, interactive-login binding, tag assignment and pre-auth/API credential lifecycles need exact issuance, scope, expiry, replay and revocation contracts. **Decided (ADR-032):** Opaque scoped pre-auth keys: at least 256 random bits (initial value), shown once, only a verifier stored, network-scoped, mandatory expiry (proposed maximum 24 hours, initial value), single use by default, revocable, issued by admins only (ADR-026). **Still open:** API token lifecycle (P4) and interactive enrollment binding (P3). | P1 enrollment; P3 approval; P4 API tokens | Resolve each credential before its phase exposes it; cover AB-01, AB-13, AB-16, AB-21 with no logged secrets |
| SG-16 | DIRECTION DECIDED 2026-12-02 (ADR-029) | Policy/netmap consistency needs revision identity, update ordering, interrupted-install behavior, restart recovery, authorized rollback and stale-update rejection. **Decided (ADR-029):** Deny barrier: validate the complete view, close the packet gate, clear flows no longer allowed, install filter/peer/route state, verify, then reopen; a failed install keeps the gate closed; rollback is a new higher revision, never a replayed old view. **Still open:** revision fields on the wire (PG-09) and restart recovery details. | P1 netmap foundation; P3 policy distribution | Define consistent peer/filter application without transient access widening; cover AB-04, AB-11, AB-12, AB-13 |
| SG-17 | DIRECTION DECIDED 2026-12-02 (ADR-034) | The controller is reached through Cloudflare Tunnel (ADR-021), which terminates TLS. Cloudflare can therefore read control-plane traffic: node public keys, netmaps (peer lists, endpoint addresses), pre-auth keys during enrollment, console passwords and TOTP codes at login, and session cookies. Private keys and user traffic are not exposed. The machine-key challenge cannot rely on TLS channel binding. **Decided (ADR-034):** Cloudflare is an accepted trusted party for the control plane and the console (trusted edge, trusted web origin). No inner encrypted channel. The origin path from cloudflared to the controller must be authenticated and encrypted. The machine-key challenge signs a canonical, domain-separated transcript bound to a controller-created attempt/session identifier instead of TLS channel binding. **Still open:** exact transcript fields and encoding, session handoff and limits (PG-08, SG-02); origin authentication method; tests through the tunnel for enrollment, replay, redaction and long-lived streams. | P1, before P1-05/P1-06/P1-07 expose enrollment and the control protocol | Decide whether Cloudflare is an accepted trusted party or the control protocol and login get an end-to-end layer inside TLS (for example a Noise channel keyed to the controller's public key); define the challenge transcript without TLS binding; cover AB-01, AB-02, AB-14 |

New gaps get the next free number. Do not reuse or redefine an ID.

## Gap-to-document map

| Documents | Gaps they must resolve or preserve |
|---|---|
| [Identity and Sessions](../docs/AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), [Admin RBAC](../docs/AUTHORIZATION/01-ADMIN-RBAC.md) | PG-01, PG-02, SG-07, SG-12, SG-15 |
| [Network ACL Policy](../docs/AUTHORIZATION/02-NETWORK-ACL-POLICY.md) | PG-03, PG-04, SG-13, SG-14, SG-16 |
| [Control Protocol](../docs/PROTOCOL/00-CONTROL-PROTOCOL.md), [Netmap](../docs/PROTOCOL/01-NETMAP.md) | PG-08, PG-09, SG-01, SG-02, SG-03, SG-14, SG-16 |
| [Disco Messages](../docs/PROTOCOL/02-DISCO-MESSAGES.md), [NAT Traversal](../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md) | PG-10, PG-13, SG-03, SG-11 |
| [Relay Protocol](../docs/PROTOCOL/03-RELAY-PROTOCOL.md), [Relay](../docs/ARCHITECTURE/06-RELAY.md) | PG-07, PG-11, SG-03, SG-04 |
| [Controller](../docs/ARCHITECTURE/02-CONTROLLER.md), [Deployment Topologies](../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md) | PG-07, SG-17 |
| [Agent](../docs/ARCHITECTURE/03-AGENT.md), [Data Plane](../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md) | PG-14, SG-01, SG-06, SG-10, SG-14 |
| [Addressing and Routing](../docs/ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md), [DNS](../docs/ARCHITECTURE/08-DNS.md) | PG-16, PG-17, SG-06 |
| [Enrollment and Node Lifecycle](../docs/ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md) | PG-18, SG-01, SG-15 |
| [Data Model](../docs/DATABASE/00-DATA-MODEL.md), [Backup and Restore](../docs/DEVOPS/02-BACKUP-AND-RESTORE.md) | PG-12, PG-21, PG-22, SG-05 |
| [API Standards](../docs/API/00-API-STANDARDS.md), [Management API](../docs/API/01-MANAGEMENT-API.md) | PG-01, PG-02, PG-25, SG-07, SG-15 |
| [Key Management](../docs/SECURITY/03-KEY-MANAGEMENT.md) | SG-01, SG-02, SG-04, SG-08, SG-09, SG-10 |
| [CI/CD and Release](../docs/DEVOPS/01-CI-CD-AND-RELEASE.md) | Q-08, Q-12, Q-13, PG-06, PG-15, SG-09 |
| [Performance Targets and Method](../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md) | Q-02, PG-05 |
| [Test Strategy](../docs/TESTING/00-TEST-STRATEGY.md), [NAT Lab](../docs/TESTING/01-NAT-LAB.md) | PG-19, PG-24 |
| [Runbooks](../docs/DEVOPS/03-RUNBOOKS.md) | PG-23, Q-10 |
| [Logs, Metrics, Alerts](../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) | PG-27, PG-28, PG-29, Q-10 |
| [Console](../docs/FRONTEND/00-CONSOLE.md) | PG-26, Q-07 |

## Proposed and deferred scope

| Item | Current baseline treatment | Decision reference |
|---|---|---|
| SQLite default; PostgreSQL for HA | Accepted; no HA for 1.0, so PostgreSQL is not built for 1.0 | ADR-004, ADR-024 |
| SvelteKit embedded static SPA | Accepted; same-origin session/CSRF and API parity remain required | ADR-018 |
| Network lock | Proposed P5 option; controller fully trusted for membership until then | ADR-019; AB-24 |
| Multi-network node membership | Deferred until after 1.0; one network per node until then, without designs that rule it out | ADR-010, Q-06 |
| L2 bridging, mobile clients and Kubernetes operators | Out of baseline scope | Product scope; any scope change follows the ADR process |
| Third-party VPN compatibility or copied source | No baseline compatibility; no copied VPN source | ADR-020 |

No network-lock claim should be used to describe the baseline as safe against a compromised controller adding a rogue node. A relay sees ciphertext, but traffic metadata remains an AB-09 consideration.

## Resolution workflow

1. Identify the entry and the exact affected requirement, card or phase gate.
2. Obtain an owner decision where product scope or authority is involved.
3. Record rationale and consequences in [Decisions](../MEMORY/DECISIONS.md), preserving Proposed status until accepted.
4. Update the intended specification and dependent task references deliberately.
5. Name the tests and evidence needed for the approved contract.
6. Mark the entry resolved with date and decision reference; do not erase its history.

A resolved design question does not mean its feature is implemented. Task completion still requires the [global DoD](00-TASK-CONVENTIONS.md), card evidence and a memory record.
