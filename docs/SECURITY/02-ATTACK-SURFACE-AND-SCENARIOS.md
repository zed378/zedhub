# 02 — Attack Surface and Scenarios

**Status:** Specified — baseline dated 2026-12-02.

This catalog defines mandatory security abuse cases for Zedhub. Read it before work on keys, enrollment, control messages, relay forwarding, identity, authorization, DNS, routes, storage, local control, or updates. Each case names its test phase and required evidence; no tests or controls are claimed to exist.

## 1. Catalog conventions

AB-01..AB-26 are fixed cross-document identifiers.
Likelihood is a qualitative estimate, not an incident rate.
Impact describes a successful attack before the specified mitigation.
Detection rules are defined in [SECURITY/04](04-DETECTION-AND-INCIDENT-RESPONSE.md).
Security controls are defined in [SECURITY/05](05-SECURITY-CONTROLS-BASELINE.md).
The [test strategy](../TESTING/00-TEST-STRATEGY.md) and [NAT lab](../TESTING/01-NAT-LAB.md) own execution and evidence collection.
Use synthetic credentials and traffic; never include real secrets or user data in results.

## 2. Surface inventory

| Surface | Principal exposure | Cases |
|---|---|---|
| Enrollment and machine-key authentication | Credential misuse, replay, state races | AB-01, AB-02 |
| WireGuard and receiving packet filter | Source spoofing, policy bypass, downgrade | AB-03, AB-10, AB-11 |
| Control RPC and netmap stream | Parser/resource exhaustion, visibility, stale authorization | AB-04, AB-05, AB-12, AB-13 |
| Disco, candidate exchange, STUN | Spoofing, reflection, endpoint manipulation | AB-06, AB-07 |
| Relay transports and metadata | Open forwarding, token misuse, operator observation | AB-08, AB-09 |
| Management API, sessions, tokens, login | CSRF, IDOR, escalation, brute force | AB-14, AB-15, AB-16, AB-25 |
| Agent DNS, routing, local socket | Name poisoning, route abuse, host privilege | AB-17, AB-18, AB-19, AB-20 |
| Telemetry, database, build/update, controller authority | Secret leakage, theft, malicious artifacts, rogue membership | AB-21, AB-22, AB-23, AB-24 |

## 3. Abuse cases

### AB-01 — Rogue enrollment with a leaked or reused pre-auth key

| Field | Specification |
|---|---|
| Asset / actor | Network membership and pre-auth credentials; stolen-key holder or malicious member |
| Scenario | Attacker submits a leaked credential, reuses a consumed single-use key, or races concurrent enrollments |
| Impact | Unauthorized node, stolen enrollment capacity, access within any granted policy |
| Likelihood | Estimate: plausible wherever enrollment credentials are distributed |
| Mitigation | Enforce network, tags, expiry and usage constraints atomically; optional approval keeps node pending; never log key; SC-03, SC-10 |
| Detection | DET-01: failed/repeated enrollment and unexpected successful admissions |
| Test | Reject expired, revoked, wrong-network and consumed credentials; concurrent single-use requests cannot both enroll; reusable key respects scope; approval-required node cannot carry overlay traffic |
| Phase / references | P1; [lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [P1 tasks](../../TASKS/PHASE-1-CORE-OVERLAY.md) |

### AB-02 — Replay of the machine-key auth challenge

| Field | Specification |
|---|---|
| Asset / actor | Device identity and control session; on-path attacker or captured-proof holder |
| Scenario | Replay a signed server nonce in another attempt, session, or identity context |
| Impact | Agent impersonation and unauthorized control-plane access |
| Likelihood | Estimate: plausible if proof lifecycle or binding is incomplete |
| Mitigation | TLS 1.3 and Ed25519 machine-key proof; challenge freshness, single-use verification and context binding require the SG-02 contract; SC-02 |
| Detection | DET-01: replay, unknown-key and invalid-proof rejections |
| Test | Reject reused proof, wrong key and modified challenge; exercise concurrent replay and reconnect; prove failure grants no stream or mutation |
| Phase / references | P1; [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md), [key management](03-KEY-MANAGEMENT.md) |

### AB-03 — Node spoofs another node's tunnel IP

| Field | Specification |
|---|---|
| Asset / actor | Peer identity and packet authorization; malicious member controlling packet source |
| Scenario | Send another member's source IP or exploit overly broad WireGuard AllowedIPs |
| Impact | Impersonation, ACL bypass, traffic interception or routing confusion |
| Likelihood | Estimate: plausible configuration/compiler defect |
| Mitigation | AllowedIPs exactly assigned peer addresses plus approved routes; enforce inbound ACL per packet; SC-05, SC-06 |
| Detection | DET-03: source-validation and ACL drops without payload logging |
| Test | Inject forged IPv4/IPv6 sources; reject unassigned ranges; verify legitimate assigned addresses and explicitly approved routes remain usable |
| Phase / references | P1; [WireGuard](../ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md) |

### AB-04 — Malformed / oversized control protocol message

| Field | Specification |
|---|---|
| Asset / actor | Controller and agent availability; internet attacker or authenticated malicious node |
| Scenario | Feed oversized lengths, malformed fields, nested data or truncated messages to parsers |
| Impact | Memory/CPU exhaustion, crash, inconsistent state |
| Likelihood | Estimate: exposed to routine hostile input |
| Mitigation | Size limits before allocation, bounded reads/work, validation and fuzzed parsers; numeric budgets remain SG-03; SC-08 |
| Detection | DET-02: rejected sizes, parsing failures and resource pressure |
| Test | Boundary and over-limit inputs, truncation and malformed corpus fail safely; fuzz protocol parsers; assert no enrollment/state change on rejected input |
| Phase / references | P1; [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md), [test strategy](../TESTING/00-TEST-STRATEGY.md) |

### AB-05 — Reconnect storm / netmap subscription flood

| Field | Specification |
|---|---|
| Asset / actor | Controller availability and fair service; malicious member or many reconnecting nodes |
| Scenario | Open excessive subscriptions or synchronize reconnects after an outage |
| Impact | Resource exhaustion, delayed policy distribution, denied legitimate sessions |
| Likelihood | Estimate: plausible during outage recovery as well as attack |
| Mitigation | Bounded subscriptions, queues and work; reconnect backoff; admission/fairness limits defined under SG-03; SC-08 |
| Detection | DET-02: subscription counts, reconnect rate and netmap backlog |
| Test | Flood authenticated and unauthenticated attempts; bound resource use and preserve legitimate progress under documented limits; exercise outage recovery |
| Phase / references | P1; [netmap](../PROTOCOL/01-NETMAP.md), [failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md) |

### AB-06 — Disco spoofing to hijack a peer path

| Field | Specification |
|---|---|
| Asset / actor | Authenticated endpoint selection; malicious member or on-path attacker |
| Scenario | Forge or replay ping/pong or call-me-maybe style messages to nominate an attacker path |
| Impact | Redirection, traffic metadata exposure, disruption |
| Likelihood | Estimate: plausible without authenticated probe state |
| Mitigation | Disco-key encryption/authentication; bind accepted replies to peer and probe context; exact freshness and replay/correlation rules remain SG-11; SC-07 |
| Detection | DET-04: invalid probes and unexpected endpoint churn |
| Test | Wrong disco key, forged reply, unsolicited nomination and replay cannot establish a trusted path; WireGuard identity remains required on every path |
| Phase / references | P2; [disco](../PROTOCOL/02-DISCO-MESSAGES.md), [traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md) |

### AB-07 — Candidate injection / reflection

| Field | Specification |
|---|---|
| Asset / actor | Third-party hosts and node availability; malicious node or controller-input attacker |
| Scenario | Publish another host's address as a candidate and cause peers to send probes there |
| Impact | Reflection, scanning side effects, resource waste, endpoint misdirection |
| Likelihood | Estimate: plausible with attacker-controlled candidate fields |
| Mitigation | Authenticate candidate publication and network scope; bound probe volume and STUN responses; candidate validation and amplification budgets remain SG-03; SC-07, SC-08 |
| Detection | DET-04: excessive candidates, probe destinations and rejection counters using bounded metadata |
| Test | Inject third-party, malformed and cross-network candidates; verify bounded probing, no trusted path without authenticated response, and no user plaintext transmission |
| Phase / references | P2; [traversal](../ARCHITECTURE/05-NAT-TRAVERSAL.md), [disco](../PROTOCOL/02-DISCO-MESSAGES.md) |

### AB-08 — Unauthenticated or expired-token relay use

| Field | Specification |
|---|---|
| Asset / actor | Relay bandwidth and authorized forwarding; internet attacker or stolen-token holder |
| Scenario | Request forwarding with absent, forged or expired token, or misuse a valid token's scope |
| Impact | Open relay, bandwidth theft, cross-node impersonation |
| Likelihood | Estimate: exposed service attracts unauthorized attempts |
| Mitigation | Verify controller-signed relay tokens before forwarding; validate expiry and authorized node binding; token audience/replay/revocation details remain SG-04; SC-09 |
| Detection | DET-05: invalid-token use and forwarding/bandwidth anomalies |
| Test | Reject missing, modified, expired and wrong-scope tokens on TCP/TLS and UDP; no forwarding before authentication; active-session expiry behavior follows SG-04 resolution |
| Phase / references | P2; [relay](../ARCHITECTURE/06-RELAY.md), [relay protocol](../PROTOCOL/03-RELAY-PROTOCOL.md) |

### AB-09 — Relay operator traffic analysis

| Field | Specification |
|---|---|
| Asset / actor | Endpoint traffic confidentiality and metadata; relay operator |
| Scenario | Inspect frames, logs, timing, sizes, source addresses and destination node keys |
| Impact | Relationship and activity inference; plaintext exposure if encryption layering is wrong |
| Likelihood | Estimate: metadata observation is inherent for a forwarding operator |
| Mitigation | Forward only WireGuard ciphertext; minimize retained metadata and document limits; no anonymity guarantee; SC-01, SC-11 |
| Detection | DET-05 covers locally observable relay behavior; covert operator collection is not reliably detectable |
| Test | Relay-side synthetic capture contains no test plaintext or node private keys; tampered ciphertext is rejected; document visible metadata as residual risk |
| Phase / references | P2; [relay](../ARCHITECTURE/06-RELAY.md), [assets](00-ASSETS-AND-TRUST-BOUNDARIES.md) |

### AB-10 — Downgrade or plaintext fallback

| Field | Specification |
|---|---|
| Asset / actor | User traffic and peer identity; on-path attacker, relay operator or induced path failure |
| Scenario | Block direct UDP, break TLS, alter negotiation or fail relay to trigger insecure fallback |
| Impact | Plaintext disclosure or unauthenticated connectivity |
| Likelihood | Estimate: failure paths are common sources of defects |
| Mitigation | WireGuard encryption on direct and relayed paths; TLS 1.3 control/relay TCP; fail closed; SC-01, SC-02 |
| Detection | DET-04 and DET-05: path/transport failures without secret or payload logging |
| Test | Block each secure path and offer invalid certificates or unsupported versions; observe connection failure or another authenticated encrypted path, never plaintext |
| Phase / references | P2; [data plane](../ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [control protocol](../PROTOCOL/00-CONTROL-PROTOCOL.md) |

### AB-11 — ACL bypass through policy compilation

| Field | Specification |
|---|---|
| Asset / actor | Peer access restrictions; malicious member or insufficiently privileged policy caller |
| Scenario | Exploit group/tag expansion, ports, address-family handling or stale compiled policy |
| Impact | Unauthorized lateral access |
| Likelihood | Estimate: plausible in a cross-cutting compiler/enforcement contract |
| Mitigation | Versioned validated policy, test assertions, default deny and receiving-agent enforcement on every packet; SC-05 |
| Detection | DET-03 and DET-06: policy rejection, revision changes and deny behavior |
| Test | Negative matrix for users/groups/tags/IPs/ports and IPv4/IPv6; invalid policy cannot broaden access; regression tests exercise compiler output at receiving agent |
| Phase / references | P3; [ACL](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md), [netmap](../PROTOCOL/01-NETMAP.md) |

### AB-12 — Unauthorized peer-list disclosure

| Field | Specification |
|---|---|
| Asset / actor | Network inventory, public keys, endpoints and names; malicious member |
| Scenario | Request full/delta netmaps or reconnect to learn peers outside permitted visibility |
| Impact | Topology disclosure and attack targeting |
| Likelihood | Estimate: plausible if distribution is broader than authorization |
| Mitigation | Compile per-node peer visibility; do not distribute peers the node may not talk to; policy removal must update cached state under SG-01; SC-05 |
| Detection | DET-06: policy/netmap revision mismatches and unexpected inventory access |
| Test | Assert forbidden peer IDs, keys, candidates and names absent in snapshots/deltas; test policy narrowing and resync; previously learned data cannot be made unknown to a malicious host |
| Phase / references | P3; [ACL](../AUTHORIZATION/02-NETWORK-ACL-POLICY.md), [netmap](../PROTOCOL/01-NETMAP.md) |

### AB-13 — Node-key expiry bypass

| Field | Specification |
|---|---|
| Asset / actor | Membership lifetime and peer authorization; expired node owner |
| Scenario | Retain an old netmap or established tunnel, skew clock, or reconnect with an expired node key |
| Impact | Access after required re-authentication |
| Likelihood | Estimate: plausible with cached authorization and offline operation |
| Mitigation | Enforce node-key expiry and re-authentication; define offline/clock/revocation contract before implementation under SG-01; SC-04 |
| Detection | DET-06: expiry, failed renewal and stale peer state |
| Test | Expiry during active traffic, reconnect, controller outage, agent restart and skew; old key cannot regain access by cached state; expected deadlines require SG-01 resolution |
| Phase / references | P3; [lifecycle](../ARCHITECTURE/09-ENROLLMENT-AND-NODE-LIFECYCLE.md), [failure modes](../ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md) |

### AB-14 — Admin session theft / console CSRF

| Field | Specification |
|---|---|
| Asset / actor | Administrative sessions and state; stolen-cookie holder or hostile website |
| Scenario | Replay a session or make the browser submit a state-changing authenticated request cross-site |
| Impact | Unauthorized admin actions within session privileges |
| Likelihood | Estimate: plausible browser/credential attack |
| Mitigation | Protected cookie session, CSRF checks, session lifecycle controls and per-request authorization; global-admin TOTP; SC-10 |
| Detection | DET-07: session failures, rejected CSRF and unexpected administrative activity |
| Test | Reject missing/invalid CSRF proof, wrong origin where applicable, expired/revoked sessions and insufficient roles; a stolen valid session remains a credential until revoked |
| Phase / references | P3; [identity](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), [console](../FRONTEND/00-CONSOLE.md); console integration repeats in P4 |

### AB-15 — Cross-network management API IDOR

| Field | Specification |
|---|---|
| Asset / actor | Tenant state and audit; member or admin of another network |
| Scenario | Substitute network/node/policy/route/user IDs in management requests |
| Impact | Read or mutate another network, escalate privileges |
| Likelihood | Estimate: plausible on every resource-addressed API |
| Mitigation | Authorize every request against role, network and actual resource ownership; atomic admin audit; SC-10, SC-12 |
| Detection | DET-07: denied cross-scope access and anomalous administrative mutations |
| Test | Route-group negative matrix for owner, network-admin, network-auditor and member; cover list/detail/mutation and indirect identifiers; denied mutation writes no state |
| Phase / references | P3; [RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md), [management API](../API/01-MANAGEMENT-API.md) |

### AB-16 — API token leakage / scope escalation

| Field | Specification |
|---|---|
| Asset / actor | API credentials and delegated authority; stolen-token holder or limited token issuer |
| Scenario | Recover a logged token, use outside its network/scope, or create stronger credentials |
| Impact | Unauthorized administrative persistence and data access |
| Likelihood | Estimate: plausible wherever automation credentials are used |
| Mitigation | Store API token hashes; never log token; enforce token scopes and issuer authority at use; SC-10, SC-11 |
| Detection | DET-07 and DET-08: scope failures, credential creation and secret-exposure signals |
| Test | Wrong-scope/network, revoked and invalid tokens fail; limited caller cannot mint expanded authority; storage and telemetry contain no raw token |
| Phase / references | P4; [API standards](../API/00-API-STANDARDS.md), [RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md) |

### AB-17 — DNS hijack through agent resolver

| Field | Specification |
|---|---|
| Asset / actor | Name-to-node identity and host DNS; malicious member, local user or on-path attacker |
| Scenario | Inject unauthorized node names/split routes, poison local answers, or abuse resolver configuration |
| Impact | Traffic redirection, peer disclosure, resolution outage |
| Likelihood | Estimate: plausible at a privileged host integration boundary |
| Mitigation | Authorized network name data and split-DNS administration; restricted local control; preserve host forwarding behavior; DNS lifecycle details remain SG-06; SC-13 |
| Detection | DET-09: rejected DNS configuration and resolver failures without query-content logging |
| Test | Forged/cross-network name data and unauthorized split-DNS changes fail; non-overlay names use previous resolver; test lifecycle restoration and policy-limited names |
| Phase / references | P3; [DNS](../ARCHITECTURE/08-DNS.md), [agent](../ARCHITECTURE/03-AGENT.md) |

### AB-18 — Unapproved subnet advertisement

| Field | Specification |
|---|---|
| Asset / actor | Approved routes and traffic destinations; malicious member/subnet router |
| Scenario | Advertise a broad or overlapping prefix and install it without approval |
| Impact | Traffic interception, blackhole, lateral access |
| Likelihood | Estimate: plausible when route advertisements affect peer configuration |
| Mitigation | Admin approval before effect; ACL and exact approved AllowedIPs; SC-06 |
| Detection | DET-06: pending/approved route changes and unexpected prefix changes |
| Test | Pending/rejected/withdrawn routes do not forward; broader replacement needs approval; validate IPv4/IPv6 and receiving ACL; overlap rules remain an explicit routing contract |
| Phase / references | P4; [routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md), [management API](../API/01-MANAGEMENT-API.md) |

### AB-19 — Exit-node abuse

| Field | Specification |
|---|---|
| Asset / actor | Default routes and egress traffic; malicious member or approved exit operator |
| Scenario | Advertise `0.0.0.0/0` or `::/0` without approval, or capture traffic after legitimate exit decryption |
| Impact | Unauthorized egress redirection, endpoint plaintext observation, connectivity loss |
| Likelihood | Estimate: operator observation is inherent once that exit is used |
| Mitigation | Explicit admin-approved default routes and ACL; disclose exit trust; application encryption remains separate; SC-06 |
| Detection | DET-06: default-route approval/use changes; covert capture at approved exit is not reliably detectable |
| Test | Unapproved defaults never install; approval and withdrawal affect use according to routing contract; authorized exit sees only the traffic intentionally routed through it |
| Phase / references | P4; [routing](../ARCHITECTURE/07-ADDRESSING-AND-ROUTING.md), [actors](01-THREAT-ACTORS.md) |

### AB-20 — Local socket privilege escalation

| Field | Specification |
|---|---|
| Asset / actor | Root/SYSTEM agent authority and node secrets; unprivileged local user |
| Scenario | Connect to permissive socket, abuse local request parsing, or request operations outside delegated group permissions |
| Impact | Host route/DNS manipulation, key theft, privileged execution |
| Likelihood | Estimate: plausible on shared hosts |
| Mitigation | Root/Administrators plus explicit operator group only; bounded validated local requests; no key-export path; group operation contract is SG-06; SC-14 |
| Detection | DET-09: denied local access and privileged configuration failures |
| Test | Unauthorized OS user cannot connect or operate; configured group receives only defined authority; malformed requests fail; repeat on Unix socket and Windows local transport |
| Phase / references | P1; [agent](../ARCHITECTURE/03-AGENT.md); platform integration repeats in P4 |

### AB-21 — Secrets in telemetry

| Field | Specification |
|---|---|
| Asset / actor | Keys, passwords, tokens, sessions and TOTP; telemetry reader or induced-error attacker |
| Scenario | Trigger error/debug/request output that records a credential or private key |
| Impact | Credential theft, persistent unauthorized access |
| Likelihood | Estimate: plausible across success, failure and debug paths |
| Mitigation | Exclude secrets from structured fields, errors, traces and metrics; no real user data in fixtures/artifacts; SC-11 |
| Detection | DET-08: synthetic canary checks and restricted secret-exposure review |
| Test | Synthetic sentinel values never appear in captured logs/errors/metrics/test output on successful and failed operations; exercise debug and panic handling without printing sentinel |
| Phase / references | P1; [logging standards](../ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md), [observability](../OBSERVABILITY/00-LOGS-METRICS-ALERTS.md) |

### AB-22 — Controller database theft

| Field | Specification |
|---|---|
| Asset / actor | Accounts, membership, policy, audit and credential hashes; host/storage attacker |
| Scenario | Copy database, SQLite WAL, snapshots or backups from a server or discarded storage |
| Impact | Inventory disclosure, offline password attacks, identity-secret exposure |
| Likelihood | Estimate: deployment-dependent storage/backup exposure |
| Mitigation | Restrict live and backup access; protect identity secrets; no node private keys; at-rest/backup key custody details remain SG-05; SC-15 |
| Detection | DET-10: database/backup access signals where available; copying by root may evade application detection |
| Test | Unauthorized OS identity cannot read database/WAL/backup; synthetic dump contains no node private or raw API keys; restore preserves scopes/audit; document residual exposure if storage is readable |
| Phase / references | P5; [data model](../DATABASE/00-DATA-MODEL.md), [backup/restore](../DEVOPS/02-BACKUP-AND-RESTORE.md) |

### AB-23 — Malicious update / unsigned binary

| Field | Specification |
|---|---|
| Asset / actor | Agent host integrity and release authority; supply-chain attacker |
| Scenario | Replace artifact, metadata or signature, or serve a malicious release using stolen signing authority |
| Impact | Privileged code execution and network-wide key compromise |
| Likelihood | Estimate: plausible high-impact distribution attack |
| Mitigation | Reproducible tagged source, signed binaries, updater verifies before install; signing custody Q-13 and recovery contract SG-09; SC-16 |
| Detection | DET-11: signature failures, artifact mismatch and unauthorized release activity |
| Test | Reject unsigned, modified and wrong-key artifacts before installation; verify reproducibility evidence; test authorized signing-key recovery once SG-09 is resolved |
| Phase / references | P5; [release process](../DEVOPS/01-CI-CD-AND-RELEASE.md), [playbooks](04-DETECTION-AND-INCIDENT-RESPONSE.md) |

### AB-24 — Compromised controller admits a rogue node

| Field | Specification |
|---|---|
| Asset / actor | Membership and endpoint confidentiality; controller-host attacker |
| Scenario | Controller invents membership, policy and netmap entries for an attacker-controlled peer |
| Impact | Rogue endpoint access and policy compromise without stealing existing node private keys |
| Likelihood | Estimate: conditional on controller compromise; baseline permits this authority |
| Mitigation | Controller hardening and response; proposed ADR-019 network lock is a Phase 5 option, not baseline prevention; SC-17 |
| Detection | DET-06 and DET-10 may reveal membership changes; attacker-controlled controller records are not authoritative evidence |
| Test | Record baseline demonstration of rogue admission as a known trust limit; if approved/enabled, test agents rejecting peers without required offline-admin signatures, including replay/recovery cases under SG-08 |
| Phase / references | P5; [decisions](../../MEMORY/DECISIONS.md), [assets](00-ASSETS-AND-TRUST-BOUNDARIES.md) |

### AB-25 — Password / TOTP brute force

| Field | Specification |
|---|---|
| Asset / actor | Local accounts, global-admin authority and login availability; internet attacker |
| Scenario | Guess passwords or TOTP codes, distribute attempts, replay an accepted code, or induce lockout |
| Impact | Account takeover or denial of legitimate login |
| Likelihood | Estimate: exposed login endpoints attract automated attempts |
| Mitigation | Argon2id passwords; TOTP required for global admins; bounded attempts and safe session issuance; parameters/recovery remain SG-07; SC-10 |
| Detection | DET-07: failed password/TOTP patterns and unusual success after failures |
| Test | Wrong passwords/codes, repeated accepted code and distributed attempts cannot bypass the defined controls; no session before required factors; exercise legitimate recovery without silent factor removal |
| Phase / references | P3; [identity](../AUTHORIZATION/00-IDENTITY-AND-SESSIONS.md), [RBAC](../AUTHORIZATION/01-ADMIN-RBAC.md) |

### AB-26 — Idle control stream keepalive abuse

| Field | Specification |
|---|---|
| Asset / actor | Controller stream and queue capacity; authenticated or unauthenticated peer on the control channel |
| Scenario | Send or withhold keepalives to hold idle streams open, fill the send queue with keepalives, or negotiate keepalive on a stream that did not opt in |
| Impact | Resource exhaustion, a stalled subscriber that never times out, or an unexpected message on a stream that cannot parse it |
| Likelihood | Estimate: a keepalive is a cheap message sent on every idle stream |
| Mitigation | Opt-in only after proof (`accepts_keepalive`, ADR-139); keepalive bounded by the queue limits and the write deadline; no keepalive before authentication; no protocol version change |
| Detection | `stream_close` outcome and reason, `queue_overflow` counts |
| Test | A stream that did not opt in never receives a keepalive; an idle opted-in stream receives them within the interval; a slow subscriber hits the write deadline and the queue bound; oversized or malformed keepalive input is rejected before allocation |
| Phase / references | P1; [ADR-139](../../MEMORY/DECISIONS.md), [P1-16](../../MEMORY/specs/P1-16-netmap-keepalive.md), ADR-146 |

## 4. Completion evidence

An AB-nn case is complete only with reproducible test inputs, expected/observed decisions and phase-task linkage.
Record denial and permitted control cases, including state/audit outcomes where applicable.
Capture no user payload or real credential in evidence.
Cross-platform, console and new transport integrations repeat applicable earlier cases.
Full parser fuzzing coverage is required; Phase 5 does not excuse missing limits or abuse tests in earlier security features.
AB-09, AB-19 and baseline AB-24 include acknowledged trust limits, not claims of complete prevention.
Unresolved SG-nn contracts in [SECURITY/05](05-SECURITY-CONTROLS-BASELINE.md#6-open-security-gaps) block claims for the affected behavior until resolved.
