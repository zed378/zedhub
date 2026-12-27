# 02 — Phase 2: NAT Traversal and Relay

**Status:** Closed. The Phase 2 exit was accepted on 2026-12-27 by delegation of the owner (ADR-194), and all cards are DONE; remaining work is in PG-53. Owner decisions for this phase: ADR-164 to ADR-194.

This phase plans outbound NAT traversal, authenticated discovery, self-hosted relay forwarding, path selection, network-change recovery, router-assisted mapping, and `zedhub netcheck`. Direct paths carry WireGuard ciphertext between peers; relays forward ciphertext they cannot decrypt. Member nodes need no public IP, but the controller and at least one relay must be reachable by every node. Q-01 and Q-03 retain the deployment and relay-host decisions.

## Entry, card conventions, and exit

No P2 work starts before the [P1 exit](PHASE-1-CORE-OVERLAY.md) is accepted. Read the [task conventions](00-TASK-CONVENTIONS.md), [roadmap](../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md), and [abuse catalog](../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md). Cards use the compact form: Size, Depends on, References, Specification required, Surface. All start `TODO` unless explicitly marked otherwise, and inherit the global Definition of Ready and Definition of Done. Sizes are relative estimates.

| Gate | Required evidence |
|---|---|
| Traversal | Two nodes behind every lab NAT combination connect through authenticated encrypted paths. |
| Direct-path target | All lab combinations except symmetric with symmetric, port-restricted or CGNAT establish direct paths; those three use relay (ADR-184). This is a lab acceptance target, not a guarantee for arbitrary real NATs. |
| Relay | TCP/TLS on port 443 (UDP is deferred, ADR-168) forwards only authenticated nodes' WireGuard ciphertext. |
| Upgrade and roaming | Relay is available from the first packet when direct connectivity is unavailable; working direct paths replace relay paths; network changes recover within the approved target. |
| Security | Automated AB-06..AB-10 pass and P1 abuse regressions remain green. |
| Evidence | CI, NAT matrix, fault injection, fuzz targets, and safe captures identify the reviewed commit and environment. |

P3 starts only after all cards and the P2 exit criteria pass. An unmet traversal target becomes a reviewed gap; it must not be hidden by relabelling relay-only success as direct success.

## Decisions and unresolved parameters

| Reference or gap | Required handling |
|---|---|
| Q-01 | Resolve production rendezvous reachability and TLS source before production deployment. Controlled lab endpoints do not decide them. |
| Q-03 | Confirm relay hosts, regions, and bandwidth costs before production rollout. Do not invent a relay fleet. |
| Q-02 | Recovery time, direct setup, relay overhead, and scale targets require owner-approved values and a documented method. |
| Relay/disco wire details | Token claims, validity, replay behavior, message bounds, queue limits, UDP/STUN port configuration, and rate limits must be explicit in approved feature specs before implementation. Missing details follow the [backlog](BACKLOG.md) gap workflow. |
| TCP/TLS egress | TLS on port 443 alone does not prove compatibility with every HTTP proxy or restrictive egress policy. Test the specified deployment path; missing proxy requirements remain a plan gap. |
| Trust | Relays cannot read user plaintext, but see connection and traffic metadata. Controller membership authority remains fully trusted until optional network lock in P5, Proposed ADR-019. |

### P2-01 — STUN discovery and candidate inventory

**Size:** M (estimate) · **Depends on:** P1-14 · **References:** [NAT traversal](../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), [Relay](../docs/ARCHITECTURE/06-RELAY.md), [Disco messages](../docs/PROTOCOL/02-DISCO-MESSAGES.md) · **Specification required:** Yes — network parser and endpoint discovery · **Surface:** agent, relay, protocol

**Goal** — learn reflexive UDP addresses from self-hosted relay STUN endpoints and maintain local, reflexive, and relay candidates.

**DoD** — STUN binding requests/responses use approved bounded parsing and transaction correlation. Local and reflexive candidates are distinguished and invalid or stale observations are rejected. Timeout and unreachable-STUN behavior are deterministic and do not block authenticated relay fallback. Tests observe mappings under every lab fixture, including nested CGNAT and endpoint-dependent mappings. Candidate inventory does not disclose private keys or silently broaden peer visibility. Every new parser has a size limit and fuzz target.

**Abuse cases tested** — AB-07 for hostile/misdirected discovery responses and bounded effects; AB-10 for secure behavior when discovery fails; AB-21 regression for diagnostics.

### P2-02 — Disco keys and authenticated probe messages

**Size:** L (estimate) · **Depends on:** P2-01 · **References:** [Disco messages](../docs/PROTOCOL/02-DISCO-MESSAGES.md), [Key management](../docs/SECURITY/03-KEY-MANAGEMENT.md), [NAT traversal](../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md) · **Specification required:** Yes — keys, encrypted messages, and replay handling · **Surface:** agent, protocol

**Goal** — authenticate encrypted discovery ping, pong, and call-me-maybe-style coordination using per-node Curve25519 disco keys.

**DoD** — disco private keys remain on their generating device and only authorized public keys enter netmaps. The approved protocol defines message authentication/encryption, freshness, context, outstanding probes, and bounded processing. Forged, replayed, wrong-peer, wrong-network, truncated, and oversized probes cannot update a peer path. Parser size limits, fuzz targets, and rate limits are tested. Endpoint reachability alone never authorizes a peer or substitutes for WireGuard encryption. Existing libraries are used under their licenses without copying VPN-project code.

**Abuse cases tested** — AB-06 for spoofing, replay, and path hijack; AB-07 for bounded probe effects; AB-10 for rejection without fallback to unauthenticated discovery.

### P2-03 — Authorized candidate exchange and concurrent hole punching

**Size:** L (estimate) · **Depends on:** P2-01, P2-02 · **References:** [NAT traversal](../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), [Netmap](../docs/PROTOCOL/01-NETMAP.md), [Disco messages](../docs/PROTOCOL/02-DISCO-MESSAGES.md), [Security baseline](../docs/SECURITY/05-SECURITY-CONTROLS-BASELINE.md) · **Specification required:** Yes — control protocol and reflection boundary · **Surface:** controller, agent, protocol, lab

**Goal** — exchange authorized peers' candidates through the controller and probe candidate pairs concurrently within explicit bounds.

**DoD** — candidate publication is bound to authenticated membership and distributed only to authorized peers. Candidate counts, sizes, lifetimes, probe concurrency, and retry rates are bounded by the approved feature spec. Hostile candidates cannot cause unbounded scanning, reflection, or traffic to forbidden destinations under the specified validation rules. A candidate becomes a path only after authenticated confirmation. Netmap sequencing and compatibility checks remain green. No birthday-paradox port spraying is introduced. Tests use controlled third-party sink namespaces to measure and assert limited effects of injected candidates.

**Abuse cases tested** — AB-06, AB-07; retain AB-04 bounds, AB-05 fan-out, and AB-12 peer-disclosure regressions for the extended netmap.

### P2-04 — Controller-signed relay tokens and relay map

**Size:** M (estimate) · **Depends on:** P1-14 · **References:** [Relay protocol](../docs/PROTOCOL/03-RELAY-PROTOCOL.md), [Relay](../docs/ARCHITECTURE/06-RELAY.md), [Netmap](../docs/PROTOCOL/01-NETMAP.md), [Key management](../docs/SECURITY/03-KEY-MANAGEMENT.md) · **Specification required:** Yes — relay authorization, signing, and map contract · **Surface:** controller, relay, protocol

**Goal** — authorize relay use with controller-signed tokens and distribute the operator-configured relay map.

**DoD** — only controller-authenticated eligible nodes receive relay authorization. The approved contract specifies claims, node/network binding, verifier trust, expiry, renewal, clock-skew behavior, and any revocation limitations. Relays reject forged, expired, wrong-context, or otherwise invalid tokens, including at the specified ongoing authorization checks. Signing-key rotation tests preserve only the intended overlap. Relay maps list synthetic lab hosts for tests; production hosts remain Q-03. Relay token signing keys are distinct from device private keys and never appear in output. Admin relay-map changes are atomically audited.

**Abuse cases tested** — AB-08 for open-relay, expired-token, and context-substitution attempts; AB-21 for token/signing diagnostics.

### P2-05 — Relay forwarding over TCP/TLS

**Size:** L (estimate) · **Depends on:** P2-04 · **References:** [Relay protocol](../docs/PROTOCOL/03-RELAY-PROTOCOL.md), [Relay](../docs/ARCHITECTURE/06-RELAY.md), [WireGuard data plane](../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [Deployment topologies](../docs/DEVOPS/00-DEPLOYMENT-TOPOLOGIES.md) · **Specification required:** Yes — relay protocol, authentication, and resource accounting · **Surface:** relay, agent, protocol

**Goal** — forward already encrypted WireGuard packets by destination node key over TCP/TLS on port 443. The UDP transport is deferred to PG-50 (ADR-168).

**DoD** — `zedhub-relay` validates relay authorization before forwarding. The approved protocol defines framing, association of a connection/datagram with authenticated identity, keepalive, destination lookup, and bounded resource use. Oversized frames, invalid destinations, stalled clients, queue overflow, and disconnects have tested handling. No listener opens on UDP 3479. Relay has no WireGuard private key or user-plaintext interface. Relay parsers have size limits and fuzz targets. Co-hosting controller and relay on port 443 follows the approved deployment specification; unresolved listener/routing details block that topology rather than creating an undocumented public port.

**Abuse cases tested** — AB-08 for unauthenticated use, quota/rate enforcement, and expired authorization; AB-09 for metadata exposure review; AB-10 for no plaintext fallback.

### P2-06 — Home relay selection and relay-first delivery

**Size:** M (estimate) · **Depends on:** P2-04, P2-05 · **References:** [Relay](../docs/ARCHITECTURE/06-RELAY.md), [Agent](../docs/ARCHITECTURE/03-AGENT.md), [Netmap](../docs/PROTOCOL/01-NETMAP.md), [Reliability](../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md) · **Specification required:** Yes — relay association and path state · **Surface:** agent, controller, relay

**Goal** — select a home relay using measured latency and make relay delivery available while direct discovery proceeds.

**DoD** — agents measure configured relays and use the specified selection behavior; no invented geographic assumptions replace measurements. Authorized peer relay location updates propagate through bounded netmap updates. Test the first application packet while direct discovery is delayed, including symmetric-to-symmetric NAT. Relay connection, token renewal failure, map removal, and home-relay loss have deterministic tested behavior. Packet forwarding preserves WireGuard ciphertext and receiving-agent authorization. Queue and retry bounds are explicit; total loss of secure paths fails closed.

**Abuse cases tested** — AB-08 for token failures, AB-09 for visible metadata, AB-10 for relay-first secure delivery and total-path failure.

### P2-07 — Path selection and relay-to-direct upgrade

**Size:** L (estimate) · **Depends on:** P2-03, P2-06 · **References:** [NAT traversal](../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), [Agent](../docs/ARCHITECTURE/03-AGENT.md), [WireGuard data plane](../docs/ARCHITECTURE/04-DATA-PLANE-WIREGUARD.md), [Performance method](../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md) · **Specification required:** Yes — authenticated path-selection state machine · **Surface:** agent, lab

**Goal** — select the best working authenticated candidate pair and upgrade established relay traffic to direct delivery.

**DoD** — selection uses measured evidence and the approved stability/switching rules. Path transitions preserve peer identity, exact AllowedIPs, inbound filtering, and encryption. Tests cover direct discovery during relay traffic, failed direct probes, stale observations, direct-path loss, and relay recovery. Peer traffic does not switch to an unauthenticated injected endpoint. Measurements separately report setup latency, relay use, and direct upgrade; they are not generalized into unmeasured performance claims. Symmetric-to-symmetric falls back to relay without port spraying.

**Abuse cases tested** — AB-06 for forged path changes; AB-07 for injected candidates; AB-10 for downgrade and failed-path handling; AB-03 source-ownership regression.

### P2-08 — Router-assisted port mappings

**Size:** M (estimate) · **Depends on:** P2-03, P2-07 · **References:** [NAT traversal](../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), [Agent](../docs/ARCHITECTURE/03-AGENT.md), [NAT lab](../docs/TESTING/01-NAT-LAB.md) · **Specification required:** Yes — local router discovery, parsing, and mapping lifecycle · **Surface:** agent, lab

**Goal** — attempt UPnP-IGD, NAT-PMP, and PCP mappings when the local router offers them.

**DoD** — each protocol is exercised with controlled responder fixtures and explicit size/time bounds plus parser fuzz targets. Created mappings are limited to the approved agent use, renewed and removed according to the feature specification, and converted to candidates only through authenticated path validation. Missing, denied, malformed, malicious, or unreachable router services do not prevent secure relay fallback. No manual router forwarding or public member IP is required. Router responses cannot authorize a new peer, change unrelated routes, or expose arbitrary local services.

**Abuse cases tested** — AB-07 for malicious mapping/candidate responses; AB-06 for candidate validation; AB-10 for failed mapping without insecure fallback.

### P2-09 — Roaming and secure failure recovery

**Size:** L (estimate) · **Depends on:** P2-07, P2-08 · **References:** [Reliability](../docs/ARCHITECTURE/10-RELIABILITY-AND-FAILURE-MODES.md), [NAT traversal](../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), [Non-functional requirements](../docs/PLAN/03-NON-FUNCTIONAL-REQUIREMENTS.md), [Performance method](../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md) · **Specification required:** Yes — roaming, stale state, and recovery timing · **Surface:** agent, controller, relay, lab

**Goal** — recover authenticated connectivity when a member changes network or a direct/relay path fails.

**DoD** — tests change node address, NAT mapping, local network, controller availability, relay availability, and clock offset. Agent refreshes candidates and associations while retaining identity and policy. Unavailable controller behavior uses the last authorized netmap only within specified validity; no new peer membership is accepted from discovery or relay data. Single relay failure is tested with an available configured alternative, and complete relay loss fails closed when no direct path exists. Recovery is measured against the approved target; absent target or cache/clock semantics are blocking specification gaps linked through Q-02 and the backlog workflow.

**Abuse cases tested** — AB-06 for stale/injected path state; AB-08 for token expiry and clock behavior; AB-10 for failure combinations; AB-05 reconnect-storm regression.

### P2-10 — Netcheck and safe path diagnostics

**Size:** M (estimate) · **Depends on:** P2-01, P2-06, P2-07, P2-09 · **References:** [Agent](../docs/ARCHITECTURE/03-AGENT.md), [NAT traversal](../docs/ARCHITECTURE/05-NAT-TRAVERSAL.md), [Logs, metrics, and alerts](../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md), [Errors and logging](../docs/ENGINEERING/02-ERRORS-LOGGING-AND-CONTEXT.md) · **Specification required:** Yes — local diagnostic contract and network probes · **Surface:** cli, agent

**Goal** — expose observed connectivity and path information through `zedhub netcheck`, status, and ping.

**DoD** — netcheck reports tested UDP/STUN reachability, relay latency, and mapping observations without claiming that observations prove every NAT behavior. Ping distinguishes direct and relayed delivery using actual state. Diagnostic probes are bounded, authorized through the restricted local socket, and limited to the specified targets. Failures identify missing reachability without exposing keys or tokens. Controller/relay metadata visibility is documented plainly; no claim of anonymity or traffic-analysis prevention is made. General P4 metrics/alert deployment is not pulled forward.

**Abuse cases tested** — AB-07 for diagnostic probe targets and bounds; AB-09 for metadata review; AB-20 for socket authorization; AB-21 for output hygiene.

### P2-11 — NAT matrix, relay security, and performance evidence

**Size:** L (estimate) · **Depends on:** P2-01 through P2-10 · **References:** [NAT lab](../docs/TESTING/01-NAT-LAB.md), [Test strategy](../docs/TESTING/00-TEST-STRATEGY.md), [Abuse catalog](../docs/SECURITY/02-ATTACK-SURFACE-AND-SCENARIOS.md), [Performance method](../docs/PERFORMANCE/00-TARGETS-AND-METHOD.md), [Acceptance criteria](../docs/PLAN/06-ACCEPTANCE-CRITERIA.md) · **Specification required:** No — acceptance of approved feature specifications · **Surface:** lab, agent, relay, controller, protocol

**Goal** — demonstrate the P2 target topology matrix and its abuse-case coverage without overstating real-network reachability.

**DoD** — execute every pairing of full-cone, restricted-cone, port-restricted, symmetric, and CGNAT fixtures, with direction-dependent behavior exercised. Reports distinguish raw mapping observations, authenticated direct success, relay success, and failure. Direct paths meet the lab target for all combinations except symmetric with symmetric, port-restricted or CGNAT (ADR-184), which demonstrate relay delivery. A failed direct target is an exit blocker requiring a reviewed gap, not an assumed exception. Tests separately cover UDP blocked, TCP/TLS relay-only reachability, first-packet fallback, relay-to-direct upgrade, roaming, token rejection, and relay/controller outages. Size-limit and fuzz tests cover every introduced parser. Q-02-approved timing/overhead targets are measured with environment and method recorded; missing targets do not become invented thresholds.

**Abuse cases tested** — AB-06, AB-07, AB-08, AB-09, AB-10, plus P1 AB-01..AB-05, AB-20, and AB-21 regressions. AB-09 evidence records observable metadata and verifies the relay receives no plaintext; it does not claim a malicious relay cannot retain metadata.

### P2-12 — NAT traversal and relay exit review

**Size:** S (estimate) · **Depends on:** P2-11 · **References:** [Roadmap](../docs/PLAN/05-IMPLEMENTATION-ROADMAP.md), [Acceptance criteria](../docs/PLAN/06-ACCEPTANCE-CRITERIA.md), [Task conventions](00-TASK-CONVENTIONS.md), [Memory workflow](../MEMORY/README.md) · **Specification required:** No — evidence review · **Surface:** docs, lab

**Goal** — accept P2 only after secure connectivity, NAT targets, and measured roaming requirements are demonstrated.

**DoD** — all cards meet their own and global DoD. Review records the tested commit, NAT fixture semantics, full matrix, packet-path evidence, measured timing against labelled targets, regression results, and remaining non-blocking deployment questions. The record states that members need no public IP while rendezvous services must remain reachable. No plaintext, unauthenticated relay path, arbitrary probe spraying, or broad AllowedIPs remains. Production choices Q-01/Q-03 and controller-trust limitations are explicit. Blocking target or security gaps prevent P3 entry; completed evidence is recorded through the memory workflow.

**Abuse cases tested** — acceptance review of AB-06..AB-10 and retained P1 regressions, with automated evidence rather than implementation claims based on this task document.
